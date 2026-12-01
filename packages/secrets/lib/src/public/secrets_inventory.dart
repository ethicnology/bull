import 'dart:async';
import 'dart:io';

import 'package:bip39_mnemonic/bip39_mnemonic.dart';
import 'package:bull_logger/bull_logger.dart';
import 'package:drift/drift.dart' show Value;
import 'package:legacy_storage/coordination.dart';
import 'package:meta/meta.dart';
import 'package:primitives/primitives.dart';
import 'package:secrets/src/data/data.dart'
    show
        inventorySessionChangedFailure,
        inventoryCredentialRequiredFailure,
        inventoryLockedFailure,
        viewNotOpenFailure,
        viewInUseFailure,
        invalidBip85HexLengthFailure,
        unreadableBip85RecordFailure;

import '../data/access_repository.dart';
import '../data/ark_notify_policy.dart';
import '../data/background_veto.dart';
import '../data/backup_guard.dart';
import '../data/secret_repository.dart' show SecretRepository;
import '../data/secrets_database.dart' show SecretsDatabase;
import '../data/boundary.dart' show boundary;
import '../data/credential_ledger.dart';
import '../data/derivation_repository.dart';
import '../data/inventory_import.dart';
import '../data/inventory_repository.dart';
import '../data/inventory_session.dart';
import '../data/inventory_store.dart';
import '../data/ready_inventory_store.dart';
import '../data/view_administration_repository.dart';
import '../data/view_format.dart' show multiViewSupported;
export '../data/ready_inventory_store.dart' show inventoryReadinessFailure;
export '../data/view_administration_repository.dart'
    show SeedDeletion, SeedDeletionClaim;
import '../data/secrets_database.drift.dart' show DerivationsCompanion;
import '../domain/access_attempt.dart';
import '../domain/backup_candidate.dart';
import '../domain/domain.dart';
import '../domain/inventory_backup_verification.dart';
import '../domain/metadata_backup_wallet.dart';
import '../domain/recorded_derivation.dart';
import '../domain/registered_wallet.dart';
import '../domain/wallet_registration.dart';
import 'extensions.dart';
import 'secret.dart';
import 'secrets.dart';
import 'installation_wide_stores.dart';
import 'seed_reference_port.dart';
import 'wallet_inventory.dart';

part 'bip85_derivations.dart';
part 'opened_views.dart';
part 'wallet_catalogue_signal.dart';

/// Seeds held by locally signing wallets of every view, for the one caller
/// that may ask: the deletion check, which must not delete a seed a hidden view
/// still holds. A watch-only origin never keeps a seed alive (#2634); a locked
/// session, an unreadable inventory or an invalid local reference cannot prove
/// the seed unused.
///
/// This is not on [SecretsInventory], which a view's code holds: that list
/// names the seeds of views the session may not open. It is reachable only
/// through `SeedReferences.forInventory`, as the package's own composition.
@internal
SeedReferencePort custodyReferencesOf(SecretsInventory inventory) =>
    _InventoryCustody(inventory);

final class _InventoryCustody implements SeedReferencePort {
  final SecretsInventory _inventory;

  const _InventoryCustody(this._inventory);

  @override
  Future<Result<Set<Fingerprint>, Failure>> getCustodyFingerprints() async =>
      switch (await _inventory._inSession(
        (_, _) => _inventory._wallets.custodyFingerprints(),
      )) {
        Ok(:final value) => Ok(value),
        Err() => const Err(SeedReferencesUnavailable()),
      };
}

/// What the deletion check may know with several views: the seeds the
/// wallets of the view in use hold, and leaving a seed another view still
/// holds by membership alone. Reachable only through
/// `SeedReferences.forInventory`.
@internal
final class ViewCustody {
  final SecretsInventory _inventory;

  const ViewCustody._(this._inventory);

  /// The session in use, for a command to stay in it; null while locked.
  SessionToken? capture() => _inventory.foregroundSession.capture();

  /// Seeds held by locally signing wallets the view in use lists.
  Future<Result<Set<Fingerprint>, Failure>> listed({
    SessionToken? session,
  }) async => switch (await _inventory._inSession(
    (_, view) => _inventory._wallets.viewCustodyFingerprints(view),
    expect: session,
  )) {
    Ok(:final value) => Ok(value),
    Err() => const Err(SeedReferencesUnavailable()),
  };

  /// Seeds the view in use holds, by membership.
  Future<Result<Set<Fingerprint>, Failure>> held({
    SessionToken? session,
  }) async => switch (await _inventory._inSession(
    (_, view) => _inventory._wallets.heldSecrets(view),
    expect: session,
  )) {
    Ok(:final value) => Ok(value),
    Err() => const Err(SeedReferencesUnavailable()),
  };

  /// Takes [parent] out of the view in use and decides, in the same
  /// transaction, whether its words may go: not while another view, opened or
  /// not, a wallet row, or [referencedElsewhere] (another owner) still holds
  /// it. Either way the view and this session lose the seed. When nothing
  /// holds it, it is recorded as pending deletion and [finishDeletion] must
  /// follow.
  ///
  /// With [session], every read and the decision run only in that session.
  Future<Result<SeedDeletion, SecretFailure>> decide(
    Fingerprint parent, {
    required bool referencedElsewhere,
    SessionToken? session,
  }) => _inventory._inSession(expect: session, (_, view) async {
    final token = _inventory._authority.current;
    final decided = await boundary(
      () => decideSeedDeletion(
        _inventory._store.database,
        view: view,
        secret: parent,
        referencedElsewhere: referencedElsewhere,
      ),
      orElse: StoreSecretFailure.new,
    );
    if (decided case Ok() when token != null) {
      _inventory._authority.forgetMade(token, parent);
    }
    return decided;
  });

  /// Deletes the words of a seed pending deletion under one claim: claim the
  /// record, delete the words, clear the claimed record. A seed something
  /// holds again was superseded and keeps its words. Call it holding the
  /// seed's custody lease, which makes [reclaim] safe.
  Future<Result<SeedDeletionClaim, SecretFailure>> finishDeletion(
    Fingerprint parent, {
    required bool reclaim,
  }) =>
      finishSeedDeletion(_inventory._store.database, parent, reclaim: reclaim);

  /// Withdraws [parent]'s pending deletion; its words stay.
  Future<Result<void, SecretFailure>> withdrawDeletion(Fingerprint parent) =>
      boundary(
        () => withdrawSeedDeletion(_inventory._store.database, parent),
        orElse: StoreSecretFailure.new,
      );

  /// The seeds whose words are pending deletion, read without a session.
  Future<Result<List<Fingerprint>, SecretFailure>> pending() => boundary(
    () => pendingSeedDeletions(_inventory._store.database),
    orElse: FetchSecretFailure.new,
  );
}

/// Deletes [parent]'s words under a claim on its pending deletion; a stop
/// after the claim leaves the record for a later run under the lease.
Future<Result<SeedDeletionClaim, SecretFailure>> finishSeedDeletion(
  SecretsDatabase database,
  Fingerprint parent, {
  required bool reclaim,
}) async {
  final SeedDeletionClaim claim;
  switch (await boundary(
    () => claimSeedDeletion(database, parent, reclaim: reclaim),
    orElse: StoreSecretFailure.new,
  )) {
    case Ok(:final value):
      claim = value;
    case Err(:final failure):
      return Err(failure);
  }
  if (claim != SeedDeletionClaim.claimed) return Ok(claim);
  if (await SecretRepository().trash(parent) case Err(:final failure)) {
    return Err(failure);
  }
  return (await boundary(
    () => clearSeedDeletion(database, parent),
    orElse: StoreSecretFailure.new,
  )).map((_) => SeedDeletionClaim.claimed);
}

@internal
ViewCustody viewCustodyOf(SecretsInventory inventory) =>
    ViewCustody._(inventory);

final class _InventoryInstallationWideStores implements InstallationWideStores {
  final InventoryStore _store;
  @override
  final Stream<bool> changes;

  const _InventoryInstallationWideStores(this._store, this.changes);

  @override
  Future<bool> off() => lockedBackgroundVetoed(_store.database);
}

/// The foreground wallet inventory. Access starts with the persisted policy.
/// Lock invalidates any pending read and the next operation checks the session.
final class SecretsInventory implements WalletInventory {
  final InventoryStore _store;
  final AccessRepository _access;
  final InventoryRepository _wallets;
  final DerivationRepository _derivations;
  final BackupGuard _guard;
  final ViewAdministrationRepository _administration;
  final SessionAuthority _authority;
  late final WalletCatalogueSignal walletCatalogue = WalletCatalogueSignal._(
    _authority,
  );
  var _session = 0;
  Future<void>? _pendingDrain;
  final _backgroundVetoChanges = StreamController<bool>.broadcast();

  /// The views opened by the authentications of the live session. Empty while
  /// locked. [_epoch] changes at every lock, so an [OpenedViews] kept across a
  /// lock is refused even after a new unlock.
  var _openedViews = <ViewSummary>[];
  var _epoch = 0;

  /// The credentials the live session opened: those an authentication matched
  /// and those it wrote itself. A proposed PIN is compared, with accounting,
  /// against every other credential. Empty while locked.
  var _openedCredentials = <String>{};

  SecretsInventory._(
    this._store,
    this._access,
    this._guard,
    CredentialLedger ledger,
    this._authority,
  ) : _wallets = InventoryRepository(_store.database),
      _administration = ViewAdministrationRepository(
        _store.database,
        _guard,
        ledger,
      ),
      _derivations = DerivationRepository(_store.database) {
    _authority.bindMemberships(_seedsOf);
    _authority.bindRevisions((secret) => seedRevision(_store.database, secret));
    _authority.bindPendingDeletions(
      (secret) async =>
          await pendingSeedDeletion(_store.database, secret) !=
          SeedDeletionState.none,
    );
  }

  /// The seeds the token's view holds, or null while the file holds one view:
  /// an installation that shows a single view hides nothing from itself.
  Future<Set<String>?> _seedsOf(SessionToken token) async {
    try {
      final views = await _store.database
          .customSelect('SELECT COUNT(*) AS n FROM views')
          .getSingle();
      if (views.read<int>('n') <= 1) return null;
      return {
        for (final fingerprint in await viewSecrets(
          _store.database,
          token.activeView,
        ))
          fingerprint.hex,
      };
    } on Exception {
      // An unreadable membership hides every seed rather than showing all.
      return <String>{};
    }
  }

  bool get _unlocked => _authority.current != null;

  /// Open an existing, admitted inventory. A missing receipt blocks publication.
  ///
  /// [backupVerification] is the composition's one verifier, bound here before
  /// the capability exists. Without it the inventory refuses every decision that
  /// needs a backup proof; no operation lets a caller supply its own.
  ///
  /// [authority] is the session shared with `Secrets`. The inventory is the only
  /// writer: an authentication grants a token, locking revokes it.
  @useResult
  static Future<Result<SecretsInventory, DatabaseOpenFailure>> open({
    required File file,
    required RuntimeAdmission admission,
    InventoryBackupVerification? backupVerification,
    required SessionAuthority authority,
  }) async {
    final opened = await openReadyInventoryStore(
      file,
      admission,
      foreground: true,
    );
    switch (opened) {
      case Err(:final failure):
        return Err(failure);
      case Ok(:final value):
        if (await reconcileInventoryAccess(value.database) case Err(
          :final failure,
        )) {
          await value.close();
          return Err(inventoryReadinessFailure(failure));
        }
        final guard = BackupGuard(backupVerification, value.database);
        final ledger = CredentialLedger(value.database);
        final access = AccessRepository(value.database, guard, ledger);
        switch (await access.protectionAtOpen()) {
          case Err(:final failure):
            await value.close();
            return Err(failure);
          case Ok(value: final protected):
            final inventory = SecretsInventory._(
              value,
              access,
              guard,
              ledger,
              authority,
            );
            if (protected) return Ok(inventory);
            // No view requires a credential: the session starts open.
            switch (await inventory._openWithoutCredential(
              inventory._session,
            )) {
              case Ok():
                return Ok(inventory);
              case Err():
                await inventory.close();
                return const Err(
                  DatabaseFileUnavailable(DatabaseFileProblem.inaccessible),
                );
            }
        }
    }
  }

  @useResult
  Future<Result<bool, SecretFailure>> isProtected() => _access.isProtected();

  @useResult
  Future<Result<AccessAttempt, SecretFailure>> accessStatus() =>
      _access.status();

  /// Whether Ark may notify for [parent] while the app is locked: the rule of
  /// [ArkBackgroundAccess.mayNotify], asked in the foreground so an OS alarm is
  /// scheduled by the same rule there. It reads no seed and is not gated by
  /// the session: it answers a bool about the policy, never about a secret.
  @override
  @useResult
  Future<bool> mayNotifyArk(Fingerprint parent) =>
      arkNotifyPermitted(_store.database, parent);

  /// Whether no session may use secrets right now.
  bool get isLocked => !_unlocked;

  /// True on every lock, false on every unlock, in order.
  Stream<bool> get lockedChanges => _authority.changes.map((t) => t == null);

  /// The view in use, or null while locked.
  ViewId? get activeView {
    final view = _authority.current?.activeView;
    return view == null ? null : ViewId(view);
  }

  /// The views the live session opened, for a host that composes the view
  /// screens. Null while locked: there is no session to administer.
  OpenedViews? get openedViews =>
      _unlocked ? OpenedViews._(this, _epoch) : null;

  /// Presents [candidate] to every credential at once and opens the views it
  /// unlocks. Each credential keeps its own counter: a credential in its
  /// cooldown is not compared, a miss counts against every credential
  /// compared, and a match forgives the matching credentials only. The result
  /// names the views opened and nothing about the others; with several views
  /// supported it shows no attempt count.
  ///
  /// Authenticating inside a live session adds the views the credential opens
  /// and keeps the view in use and its handles. Only a locked inventory starts
  /// a session, on the first opened view by name.
  @useResult
  Future<Result<ViewAuthentication, SecretFailure>> authenticate(
    String candidate,
  ) async {
    if (_pendingDrain != null) return const Err(inventoryLockedFailure);
    final current = _session;
    final outcome = await _access.authenticate(candidate);
    if (current != _session || _pendingDrain != null) {
      return const Err(inventorySessionChangedFailure);
    }
    switch (outcome) {
      case Err(:final failure):
        return Err(failure);
      case Ok(:final value):
        if (!value.attempt.accepted) {
          return Ok(ViewAuthentication._(value.attempt, null));
        }
        final wasLocked = !_unlocked;
        // The remembered view is read before anything is published, so a
        // lock that lands meanwhile still wins.
        final chosen = wasLocked ? await _choose(value.opened) : null;
        if (current != _session || _pendingDrain != null) {
          return const Err(inventorySessionChangedFailure);
        }
        if (wasLocked) _epoch++;
        _openedCredentials = {
          if (!wasLocked) ..._openedCredentials,
          ...value.credentials,
        };
        _mergeOpened(value.opened);
        final opened = OpenedViews._(this, _epoch);
        if (chosen != null) await _startSession(chosen);
        return Ok(ViewAuthentication._(value.attempt, opened));
    }
  }

  /// The flow of an installation that shows one view: authenticate, then open
  /// the view the session would start on.
  @useResult
  Future<Result<AccessAttempt, SecretFailure>> unlock(String candidate) async =>
      (await authenticate(candidate)).map((value) => value.attempt);

  void _mergeOpened(List<ViewSummary> add) {
    final byId = {for (final view in _openedViews) view.id: view};
    for (final view in add) {
      byId[view.id] = view;
    }
    _openedViews = List.unmodifiable(byId.values);
  }

  /// The view a session starts on among [opened] (never empty): the one
  /// opened last when this authentication opened it, otherwise the first by
  /// name. The memory is read only here, after an authentication, and a view
  /// this authentication did not open is never chosen.
  Future<ViewSummary> _choose(List<ViewSummary> opened) async {
    final remembered = switch (await _access.lastView()) {
      Ok(:final value) => value,
      // A memory that cannot be read changes which view opens first, nothing
      // else: it is logged, not hidden, and never decides an access.
      Err(:final failure) => () {
        log.warning(
          'secrets.views.last_view_unreadable ${failure.runtimeType}',
        );
        return null;
      }(),
    };
    return opened.firstWhere(
      (view) => view.id.value == remembered,
      orElse: () => opened.first,
    );
  }

  /// Opens the session on [view]: the grant is synchronous, so nothing can
  /// interleave between the checks that precede it and the token.
  Future<void> _startSession(ViewSummary view) async {
    _authority.grant(view.id.value);
    if (await _access.rememberView(view.id.value) case Err(:final failure)) {
      log.warning('secrets.views.last_view_unwritten ${failure.runtimeType}');
    }
  }

  /// [session] is the generation read before anything was awaited: a lock
  /// that lands during the reads bumps it, and the grant below is refused.
  Future<Result<void, SecretFailure>> _openWithoutCredential(
    int session,
  ) async {
    final opened = await _access.openWithoutCredential();
    switch (opened) {
      case Err(:final failure):
        return Err(failure);
      case Ok(value: null):
        return const Err(inventoryCredentialRequiredFailure);
      case Ok(:final value?):
        if (_unlocked) return const Ok(null);
        final chosen = await _choose(value);
        if (session != _session || _pendingDrain != null || _unlocked) {
          return const Err(inventorySessionChangedFailure);
        }
        _epoch++;
        _mergeOpened(value);
        await _startSession(chosen);
        return const Ok(null);
    }
  }

  /// Closes the inventory, in this order: the admission and the authority
  /// close first, so nothing new starts and no handle reaches key material;
  /// then work already admitted settles. A write that reaches its commit after
  /// the lock is rolled back; one already committed reports its true result.
  ///
  /// What survives a lock after its commit: a command that returns no value
  /// (a PIN change, a background grant, a wallet registration, removal or
  /// property change, a derivation rename or revocation) reports its true
  /// result, because the durable effect exists whatever the session did. It
  /// never publishes a projection of the old view. The one exception is a BIP85
  /// reservation (`reserveHexDerivation`, `reserveMnemonicDerivation`): it hands
  /// a value back and may be derived next, so after a lock it is refused even
  /// when its row committed; the reservation stays recorded and is never
  /// reused.
  ///
  /// Returns false if admitted work had not settled within [drain]. It then
  /// stays closed: the lock never reopens on a timeout, and the operation still
  /// running reports [inventorySessionChangedFailure] when it ends.
  Future<bool> lock({Duration drain = const Duration(seconds: 2)}) async {
    _session++;
    _epoch++;
    _openedViews = <ViewSummary>[];
    _openedCredentials = <String>{};
    final pending = inventoryWritesSettled();
    _pendingDrain = pending;
    _authority.revoke();
    unawaited(
      pending.then((_) {
        if (identical(_pendingDrain, pending)) _pendingDrain = null;
      }),
    );
    try {
      await pending.timeout(drain);
      return true;
    } on TimeoutException {
      return false;
    }
  }

  /// Waits for confirmed completion of any inventory writes admitted before
  /// locking, including when the bounded lock call already timed out.
  Future<void> waitForDrain() async {
    while (true) {
      final pending = _pendingDrain;
      if (pending == null) return;
      await pending;
    }
  }

  @useResult
  Future<Result<void, SecretFailure>> resumeUnprotected() {
    if (_pendingDrain != null) {
      return Future.value(const Err(inventoryLockedFailure));
    }
    return _inSession(requireUnlocked: false, (session, _) async {
      if (_pendingDrain != null) return const Err(inventoryLockedFailure);
      return _openWithoutCredential(session);
    });
  }

  /// The secrets [setCredential] would have to prove, by the same rule. A
  /// first PIN protects every view, so it covers the secrets of every view;
  /// once a PIN exists, those of the active view. Empty means the PIN can be
  /// set; a view holding only watch-only wallets has no seed to prove (D95)
  /// and is still not backed up. Read only: [setCredential] decides again
  /// under the write lock.
  @useResult
  Future<Result<List<Fingerprint>, SecretFailure>> unbackedSecrets() =>
      _inSession((_, view) => _access.unbackedSecrets(view));

  /// Sets the first PIN, which protects every view at once, or changes the
  /// PIN of the active view for every view that shares it, from an
  /// authenticated foreground session. A first PIN needs a tested backup of
  /// every secret it protects, judged by the verifier bound at composition.
  ///
  /// Once the view has a PIN, [currentPin] must be that PIN: it is verified
  /// like an unlock, in the same transaction, before anything else; a wrong
  /// or missing one, or a cooldown, refuses with [AccessRefusedFailure] and a
  /// wrong one is counted. The new PIN is then compared like an unlock entry
  /// against the credentials this session did not open, and joins the one it
  /// matches; the session does not gain that credential's other views.
  @useResult
  Future<Result<void, SecretFailure>> setCredential(
    String candidate, {
    String? currentPin,
  }) => _changingCredential(
    () => _inSession(
      (session, view) async => _granted(
        session,
        await _access.setCredential(
          candidate,
          view,
          opened: _openedCredentials,
          openedViews: {for (final opened in _openedViews) opened.id.value},
          currentPin: currentPin,
        ),
      ),
      preserveCommittedCommand: true,
    ),
  );

  /// Remove access protection from an authenticated foreground session, which
  /// proves [currentPin] as [setCredential] does. A build that supports
  /// several views refuses with [PinRemovalRefusedFailure]: protection is all
  /// or none.
  @useResult
  Future<Result<void, SecretFailure>> removeCredential({String? currentPin}) =>
      _changingCredential(
        () => _inSession(
          (session, view) async => _refreshed(
            session,
            await _access.removeCredential(view, currentPin: currentPin),
          ),
          preserveCommittedCommand: true,
        ),
      );

  /// Records [result]'s credentials as opened by this session and refreshes
  /// the summaries of the views it opened, without adding any.
  /// [session] is the generation the command ran in: a lock that landed
  /// meanwhile already cleared the session's state, which nothing refills.
  Future<Result<void, SecretFailure>> _granted(
    int session,
    Result<Set<String>, SecretFailure> result,
  ) async {
    switch (result) {
      case Err(:final failure):
        return Err(failure);
      case Ok(:final value):
        if (session == _session) {
          _openedCredentials = {..._openedCredentials, ...value};
        }
        return _refreshed(session, const Ok(null));
    }
  }

  Future<Result<void, SecretFailure>> _refreshed(
    int session,
    Result<void, SecretFailure> result,
  ) async {
    if (result is Err || session != _session) return result;
    final views = await _access.summariesOf([
      for (final view in _openedViews) view.id,
    ]);
    if (views case Ok(:final value) when session == _session) {
      _openedViews = List.unmodifiable(value);
    }
    return result;
  }

  /// Whether the installation-wide stores are off (R3), for the members that
  /// own them. Off under the same condition as the locked background veto: a
  /// build with multiple views and any credential, whatever the session.
  late final InstallationWideStores installationWideStores =
      _InventoryInstallationWideStores(_store, _backgroundVetoChanges.stream);

  /// The locked background veto ([BackgroundWalletDescriptors.backgroundVetoed])
  /// read again after every credential command, in a build with multiple
  /// views: when it holds, an owner of alarms or notices made while it did not
  /// withdraws them now instead of at the next background run. A build without
  /// multiple views never fires.
  Stream<bool> get backgroundVetoChanges => _backgroundVetoChanges.stream;

  /// Runs a credential command and signals the veto afterwards, whatever its
  /// result: a command reported failed may still have committed, so the veto
  /// is read again rather than inferred.
  Future<Result<T, SecretFailure>> _changingCredential<T>(
    Future<Result<T, SecretFailure>> Function() command,
  ) async {
    try {
      return await command();
    } finally {
      if (multiViewSupported && !_backgroundVetoChanges.isClosed) {
        final vetoed = await lockedBackgroundVetoed(_store.database);
        if (!_backgroundVetoChanges.isClosed) {
          _backgroundVetoChanges.add(vetoed);
        }
      }
    }
  }

  /// Permit background sync to read the active view's descriptors while locked.
  @useResult
  Future<Result<void, SecretFailure>> setBackgroundEnabled(bool enabled) =>
      _inSession(
        (_, view) => _access.setBackgroundEnabled(enabled, view),
        preserveCommittedCommand: true,
      );

  @useResult
  Future<Result<List<RegisteredWallet>, SecretFailure>> listWallets() =>
      _inSession((_, view) => _wallets.list(view));

  @override
  @useResult
  Future<Result<List<Fingerprint>, SecretFailure>> referencedFingerprints() =>
      _inSession((_, view) => _wallets.referencedFingerprints(view));

  @useResult
  Future<Result<bool, SecretFailure>> hasWallets() async =>
      (await listWallets()).map((wallets) => wallets.isNotEmpty);

  /// Locally signing Bitcoin wallets and their public recovery evidence.
  @useResult
  Future<Result<List<BitcoinRecoveryWallet>, SecretFailure>>
  recoveryWallets() => _inSession((_, view) => _wallets.recoveryWallets(view));

  @useResult
  Future<Result<List<RegisteredWalletDescriptor>, SecretFailure>>
  listDescriptors() {
    final token = _authority.current;
    return token == null
        ? Future.value(const Err(inventoryLockedFailure))
        : listDescriptorsFor(token);
  }

  /// Read-only access to this inventory's foreground grant.
  ForegroundSession get foregroundSession => _authority.foreground;

  /// Reads descriptors only while [token] is this inventory's live grant.
  @useResult
  Future<Result<List<RegisteredWalletDescriptor>, SecretFailure>>
  listDescriptorsFor(SessionToken token) async {
    final result = await _inSession(
      (_, view) => _wallets.descriptors(foregroundView: view),
      expect: token,
    );
    return _authority.isCurrent(token)
        ? result
        : const Err(inventorySessionChangedFailure);
  }

  @useResult
  Future<Result<RegisteredWallet?, SecretFailure>> findWallet(String id) =>
      _inSession((_, view) => _wallets.find(view, id));

  @override
  @useResult
  Future<Result<WalletRegistration, SecretFailure>> readWallet(String id) =>
      _inSession((_, view) => _wallets.read(view, id));

  /// Publishes a joined read only while the session that started it is live.
  /// Exceptions from [read] propagate to the caller.
  @useResult
  Future<Result<T, SecretFailure>> readInSession<T>(
    Future<T> Function() read,
  ) => _inSession((_, _) async => Ok(await read()));

  @override
  @useResult
  Future<Result<WalletSelection, SecretFailure>> walletsForNetwork(
    Network network,
  ) => _inSession((_, view) => _wallets.listForNetwork(view, network));

  /// Reserve the ID before preparing properties owned by other stores. The
  /// callback must not call back into this inventory. If it fails, the wallet
  /// and its membership are not published; a retry prepares its properties.
  /// When passed true, the callback must preserve backup evidence belonging to
  /// the existing secret member and refuse a conflicting wallet identity.
  ///
  /// With several views, a locally signing wallet whose seed the view does not
  /// hold needs the words supplied in this session, and a seed pending
  /// deletion reads as absent. A wallet whose row other views keep joins this
  /// view with its own name, birthday and default flag and the outcome of a
  /// fresh registration; the row is kept and the callback runs for this view,
  /// whose properties other stores key per view.
  @useResult
  Future<Result<void, SecretFailure>> registerWallet(
    RegisteredWallet wallet, {
    Future<Result<void, Failure>> Function(bool existingSecretMember)?
    prepareProperties,
  }) => _inSession(
    (_, view) => _register(wallet, view, prepareProperties),
    preserveCommittedCommand: true,
  );

  Future<Result<void, SecretFailure>> _register(
    RegisteredWallet wallet,
    String view,
    Future<Result<void, Failure>> Function(bool existingSecretMember)?
    prepareProperties,
  ) async {
    final token = _authority.current;
    final secret = Fingerprint.tryParse(wallet.secretFingerprint ?? '');
    return _wallets.register(
      wallet,
      view: view,
      guard: _guard,
      // Both read inside the registration transaction. The words of a seed
      // the session generated, imported or found, or of one its view holds:
      // never inferred from a public fingerprint.
      secretProven: () async =>
          secret == null ||
          (token != null && await _authority.mayUse(token, secret)),
      // With several views, evidence is per view: words retyped in this
      // session are a proof the view in use produced itself.
      backedUp: () async => multiViewSupported && token != null
          ? await _authority.backedUpIn(token)
          : const {},
      prepareProperties: prepareProperties,
    );
  }

  @useResult
  Future<Result<void, SecretFailure>> setWalletProperties({
    required String id,
    required String? label,
    required DateTime? birthday,
    required bool isDefault,
  }) => _inSession(
    (_, view) => _wallets.updateProperties(
      view: view,
      id: id,
      label: label,
      birthday: birthday,
      isDefault: isDefault,
    ),
    preserveCommittedCommand: true,
  );

  /// Takes the wallet out of the view in use, deciding and writing in one
  /// transaction. Its row is deleted only when no other view keeps it; the
  /// outcome is the same either way. A caller deletes state it keeps per
  /// wallet row (a native store) only for [WalletRemoval.rowDeleted], after
  /// this returns; with one view the row always goes.
  ///
  /// [nativeGeneration] is the generation of the wallet's native state when
  /// the caller read it: a row deletion records that cleanup durably in the
  /// same transaction, for [pendingNativeCleanups] to replay after a stop.
  @useResult
  ///
  /// With [session], the removal runs only in that session: a lock or a
  /// switch of view since the caller captured it refuses the command.
  Future<Result<WalletRemoval, SecretFailure>> removeWallet(
    String id, {
    int? nativeGeneration,
    SessionToken? session,
  }) => _inSession(
    (_, view) =>
        _wallets.remove(view: view, id: id, nativeGeneration: nativeGeneration),
    preserveCommittedCommand: true,
    expect: session,
  );

  /// Native cleanups owed by removed wallet rows, for the native runtime to
  /// replay. They name deleted rows only and are read without a session.
  @useResult
  Future<
    Result<
      List<({String walletId, String network, int generation})>,
      SecretFailure
    >
  >
  pendingNativeCleanups() => _wallets.pendingNativeCleanups();

  /// The owed cleanup of [walletId] for [generation] ran, or that generation
  /// is already gone.
  @useResult
  Future<Result<void, SecretFailure>> nativeCleanupDone(
    String walletId,
    int generation,
  ) => _wallets.nativeCleanupDone(walletId, generation);

  /// Operates on historical BIP85 children in the current foreground view.
  Bip85Derivations bip85(Secrets secrets) => Bip85Derivations._(this, secrets);

  @useResult
  Future<Result<List<RecordedDerivation>, SecretFailure>> listDerivations() =>
      _inSession((_, view) => _derivations.list(view));

  @useResult
  Future<Result<RecordedDerivation, SecretFailure>> reserveHexDerivation({
    required Fingerprint parent,
    required int length,
    String? alias,
  }) => _inSession(
    (_, view) => _derivations.reserveHex(
      view: view,
      parent: parent,
      length: length,
      alias: alias,
    ),
  );

  @useResult
  Future<Result<RecordedDerivation, SecretFailure>> reserveMnemonicDerivation({
    required Fingerprint parent,
    required MnemonicLength length,
    required Language language,
    String? alias,
  }) => _inSession(
    (_, view) => _derivations.reserveMnemonic(
      view: view,
      parent: parent,
      length: length,
      language: language,
      alias: alias,
    ),
  );

  @useResult
  Future<Result<void, SecretFailure>> renameDerivation(
    RecordedDerivation derivation,
    String? alias,
  ) => _updateDerivation(derivation, DerivationsCompanion(alias: Value(alias)));

  @useResult
  Future<Result<void, SecretFailure>> setDerivationActive(
    RecordedDerivation derivation, {
    required bool active,
  }) => _updateDerivation(
    derivation,
    DerivationsCompanion(status: Value(active ? 'active' : 'revoked')),
  );

  Future<Result<void, SecretFailure>> _updateDerivation(
    RecordedDerivation derivation,
    DerivationsCompanion change,
  ) => _inSession(
    (_, view) => _derivations.update(
      view: view,
      parentFingerprint: derivation.parentFingerprint,
      path: derivation.path,
      change: change,
    ),
    preserveCommittedCommand: true,
  );

  /// Runs [run] in the session now live, for the view that session opened. The
  /// view comes from the token, never from the caller: a view id supplied by a
  /// caller is not a right (D96).
  Future<Result<T, SecretFailure>> _inSession<T>(
    Future<Result<T, SecretFailure>> Function(int session, String view) run, {
    bool requireUnlocked = true,
    bool preserveCommittedCommand = false,
    SessionToken? expect,
  }) async {
    final token = _authority.current;
    if (requireUnlocked && token == null) {
      return const Err(inventoryLockedFailure);
    }
    // A capability taken in an earlier generation names a session that is
    // over, whoever holds the current one now.
    if (expect != null && !_authority.isCurrent(expect)) {
      return const Err(inventorySessionChangedFailure);
    }
    final session = _session;
    final view = token?.activeView ?? defaultViewId;
    return runInventorySession(
      () => run(session, view),
      isCurrent: () => session == _session,
      preserveCommittedCommand: preserveCommittedCommand,
      onCatalogueCommit: walletCatalogue._committed,
    );
  }

  /// Test seam: a wallet row visible to [view] only, as a second view would
  /// hold one. No public operation can create a view yet.
  @visibleForTesting
  Future<void> insertWalletInViewForTesting({
    required String view,
    required RegisteredWallet wallet,
  }) async {
    final database = _store.database;
    await database.customStatement(
      'INSERT OR IGNORE INTO views (id, name, background_enabled) VALUES (?, ?, 1)',
      [view, view],
    );
    await database.customStatement(
      '''INSERT OR IGNORE INTO wallets (id, secret_fingerprint,
         master_fingerprint, signer, network, xpub, external_descriptor,
         internal_descriptor) VALUES (?, ?, ?, ?, ?, ?, ?, ?)''',
      [
        wallet.id,
        wallet.secretFingerprint,
        wallet.masterFingerprint,
        wallet.signer,
        wallet.network,
        wallet.xpub,
        wallet.externalDescriptor,
        wallet.internalDescriptor,
      ],
    );
    await database.customStatement(
      '''INSERT INTO wallet_members (view_id, wallet_id, label, birthday,
         is_default) VALUES (?, ?, ?, ?, ?)''',
      [
        view,
        wallet.id,
        wallet.label,
        wallet.birthday,
        wallet.isDefault ? 1 : 0,
      ],
    );
    if (wallet.secretFingerprint case final secret?) {
      await database.customStatement(
        'INSERT OR IGNORE INTO view_members (view_id, member) VALUES (?, ?)',
        [view, 'secret:$secret'],
      );
    }
  }

  /// Test seam: makes an existing wallet visible to [view] too, with the
  /// properties the view in use gave it.
  @visibleForTesting
  Future<void> shareWalletWithViewForTesting({
    required String view,
    required String walletId,
  }) async {
    final database = _store.database;
    await database.customStatement(
      'INSERT OR IGNORE INTO views (id, name, background_enabled) VALUES (?, ?, 1)',
      [view, view],
    );
    await database.customStatement(
      'INSERT INTO wallet_members (view_id, wallet_id, label, birthday, '
      'is_default) SELECT ?, wallet_id, label, birthday, is_default '
      'FROM wallet_members WHERE wallet_id = ? LIMIT 1',
      [view, walletId],
    );
    await database.customStatement(
      "INSERT OR IGNORE INTO view_members (view_id, member) SELECT ?, "
      "'secret:' || secret_fingerprint FROM wallets "
      'WHERE id = ? AND secret_fingerprint IS NOT NULL',
      [view, walletId],
    );
  }

  Future<void> close() async {
    await lock();
    await _backgroundVetoChanges.close();
    await walletCatalogue._close();
    await _store.close();
  }
}

/// The metadata backup client cannot fetch raw descriptors from this view.
extension MetadataBackupInventory on SecretsInventory {
  @useResult
  Future<Result<List<MetadataBackupWallet>, SecretFailure>>
  metadataBackupWallets(Secrets secrets) => _inSession((_, view) async {
    final projection = await _wallets.metadataBackupWallets(view);
    if (projection case Err(:final failure)) return Err(failure);
    final wallets =
        (projection as Ok<List<MetadataBackupWallet>, SecretFailure>).value;
    final available = <Fingerprint, bool>{};
    final verified = <MetadataBackupWallet>[];
    for (final wallet in wallets) {
      final reference = wallet.secret;
      if (reference == null) {
        verified.add(wallet);
        continue;
      }
      var present = available[reference];
      if (present == null) {
        switch (await secrets.fetch(reference)) {
          case Ok():
            present = true;
          case Err(failure: SecretNotFoundFailure()):
            present = false;
          case Err(:final failure):
            return Err(failure);
        }
        available[reference] = present;
      }
      verified.add(present ? wallet : MetadataBackupWallet(id: wallet.id));
    }
    return Ok(List.unmodifiable(verified));
  });
}

/// One live session as a backup client sees it: the durable view it reads and
/// whether the authority still holds the exact generation it was issued in.
///
/// A lock revokes it for good: reopening the same view later is a new
/// generation, so an operation started before the lock can never continue
/// after it. [view] is only an identity to partition state by; it grants
/// nothing.
final class BackupSession {
  /// The durable identifier of the view; stable across sessions.
  final String view;
  final SecretsInventory _inventory;
  final int _generation;

  BackupSession._(this.view, this._inventory, this._generation);

  /// False as soon as the session ended, including when the view was reopened.
  bool get isCurrent =>
      _inventory._unlocked && _inventory._session == _generation;
}

/// Metadata backup operations that cannot reach a seed or a descriptor
/// outside the projection above. Every operation takes the [BackupSession] it
/// belongs to and refuses to run once that session is no longer current.
extension MetadataBackupRestore on SecretsInventory {
  /// The live session. Backup state is partitioned by its [BackupSession.view]
  /// and every effect re-checks [BackupSession.isCurrent] immediately before
  /// it starts.
  @useResult
  Future<Result<BackupSession, SecretFailure>> backupSession() => _inSession(
    (generation, view) async => Ok(BackupSession._(view, this, generation)),
  );

  /// The Bitcoin wallets of [network] visible in this session's view, each with
  /// a verdict of exclusivity decided by Secrets from the real memberships and
  /// the BIP138 recipient keys (see `InventoryRepository.backupCandidates`).
  /// Nothing of another view is ever returned.
  @useResult
  Future<Result<List<BackupCandidate>, SecretFailure>> backupCandidates(
    BackupSession session,
    BitcoinNetwork network,
  ) => _inBackupSession(
    session,
    (view) => _wallets.backupCandidates(view, network),
  );

  /// The visible wallet whose network and two public descriptors equal the
  /// given ones. Never matched by identifier.
  @useResult
  Future<Result<String, SecretFailure>> matchPublicWallet({
    required BackupSession session,
    required BitcoinNetwork network,
    required String external,
    required String internal,
  }) => _inBackupSession(
    session,
    (view) => _wallets.matchPublicWallet(
      view: view,
      network: network,
      external: external,
      internal: internal,
    ),
  );

  /// Attaches a label and a birthday to the matching public wallet, only
  /// where the wallet has none. Signer, device and default flag are untouched.
  @useResult
  Future<Result<({bool label, bool birthday}), SecretFailure>>
  restorePublicWalletProperties({
    required BackupSession session,
    required BitcoinNetwork network,
    required String external,
    required String internal,
    required String? label,
    required DateTime? birthday,
  }) => _inBackupSession(
    session,
    (view) => _wallets.restorePublicProperties(
      view: view,
      network: network,
      external: external,
      internal: internal,
      label: label,
      birthday: birthday,
    ),
    isWrite: true,
  );

  /// Merges archived BIP85 records of one parent. All or nothing; it can
  /// add rows and make a child more restricted, never fewer, so the next
  /// index can only rise. It does not lift any recovery block and never
  /// authorizes a new child.
  @useResult
  Future<Result<DerivationMergeReport, SecretFailure>> mergeDerivationArchive({
    required BackupSession session,
    required Fingerprint parent,
    required List<RecordedDerivation> records,
  }) => _inBackupSession(
    session,
    (view) => _derivations.merge(view: view, parent: parent, records: records),
    isWrite: true,
  );

  Future<Result<T, SecretFailure>> _inBackupSession<T>(
    BackupSession session,
    Future<Result<T, SecretFailure>> Function(String view) run, {
    bool isWrite = false,
  }) async {
    if (!session.isCurrent) {
      return const Err(inventorySessionChangedFailure);
    }
    // A write whose transaction committed before the lock reports what
    // happened: hiding a committed change behind a failure would let the
    // caller retry or journal the wrong state.
    return _inSession(
      (_, _) => run(session.view),
      preserveCommittedCommand: isWrite,
    );
  }
}

/// Scope for background sync. Only descriptors in views with an active
/// background grant can leave this capability. It cannot read seeds or PINs.
final class BackgroundWalletDescriptors {
  final InventoryStore _store;
  final InventoryRepository _wallets;

  BackgroundWalletDescriptors._(this._store)
    : _wallets = InventoryRepository(_store.database);

  @useResult
  static Future<Result<BackgroundWalletDescriptors, DatabaseOpenFailure>> open({
    required File file,
    required RuntimeAdmission admission,
  }) async => (await openReadyInventoryStore(
    file,
    admission,
  )).map(BackgroundWalletDescriptors._);

  /// Empty while [backgroundVetoed] holds, read in the same query.
  @useResult
  Future<Result<List<RegisteredWalletDescriptor>, SecretFailure>> list() =>
      _wallets.descriptors();

  /// Whether the locked worker must read no descriptor and create no
  /// notification producer (M5): with multiple views supported and any
  /// credential present. It does not depend on how many views exist. A build
  /// without multiple views always answers false; an unreadable answer is a
  /// veto.
  @useResult
  Future<bool> backgroundVetoed() => lockedBackgroundVetoed(_store.database);

  Future<void> close() => _store.close();
}
