import 'dart:math';

import 'package:drift/drift.dart';
import 'package:meta/meta.dart';
import 'package:primitives/primitives.dart';

import '../domain/domain.dart';
import 'access_repository.dart'
    show Refused, allViewIds, everyViewSecrets, reauthenticated;
import 'backup_guard.dart';
import 'credential_ledger.dart';
import 'boundary.dart';
import 'secret_repository.dart' show SecretRepository;
import 'secrets_database.dart';
import 'secrets_database.drift.dart';
import 'view_format.dart' show multiViewSupported;

/// Changes to the set of views, always decided from the view in use and the
/// views the session opened. A caller names views by id, and an id is only an
/// address: [opened] is what grants the right.
///
/// Typed refusals here are outcomes of reading the memberships, not translated
/// exceptions, like the inventory's own.
final class ViewAdministrationRepository {
  final SecretsDatabase _database;
  final BackupGuard _guard;
  final CredentialLedger _ledger;

  @internal
  const ViewAdministrationRepository(this._database, this._guard, this._ledger);

  /// Makes a view holding the given members of [source], protected as
  /// [protection] says, in one transaction: the view, its members, the
  /// credentials and the backup decision commit together or not at all. Each
  /// member must already belong to [source]: the source view is the
  /// authorized capability for what it shares.
  ///
  /// A PIN of the view's own is a proposal compared against the credentials
  /// outside [opened]; a new view with one starts with background off.
  /// Returns the view and the credentials the session now holds.
  Future<Result<({ViewSummary view, Set<String> credentials}), SecretFailure>>
  create({
    required String source,
    required String name,
    required Set<Fingerprint> secrets,
    required Set<String> publicWallets,
    required ViewProtection protection,
    required Set<String> opened,
    required String? currentPin,
  }) async {
    // A build that supports one view never writes a second: the file would
    // then be unreadable to the next start of that same build.
    if (!multiViewSupported) return const Err(ViewsUnsupportedFailure());
    final clean = _validName(name);
    if (clean == null) return const Err(InvalidViewNameFailure());
    final id = _newId();
    // A PIN of the view's own is compared with every credential: the
    // session first proves the PIN of the view in use, counted like an
    // unlock. Inheriting, or the first PIN, compares nothing yet.
    return reauthenticated(
      _database,
      _ledger,
      viewId: source,
      currentPin: currentPin,
      verify: protection is OwnProtection,
      catalogueChanged: (created) => created.changed,
      command: () async {
        final held = await _members(source);
        final wanted = [for (final secret in secrets) 'secret:${secret.hex}'];
        if (!wanted.every(held.contains) ||
            !(await _publicWalletsOf(source)).containsAll(publicWallets)) {
          throw const Refused(secretNotInViewFailure);
        }
        await _ledger.checkAllOrNone();
        final views = await _database.select(_database.views).get();
        final sourceRow = views.where((view) => view.id == source);
        if (sourceRow.isEmpty) throw const _NoSuchView();
        final inherited = sourceRow.first.credentialId;
        final protectedNow = inherited != null;
        final guarded = switch (protection) {
          InheritedProtection() =>
            protectedNow ? secrets : const <Fingerprint>{},
          EveryViewProtection() || SplitProtection() when !protectedNow => {
            ...await everyViewSecrets(_database),
            ...secrets,
          },
          OwnProtection() when protectedNow => secrets,
          _ => throw const Refused(ViewProtectionConflictFailure()),
        };
        // A first PIN covers every view, all open while none has one: each
        // one's own evidence counts. Otherwise only the source's.
        final everyView =
            protection is EveryViewProtection || protection is SplitProtection;
        final refusal = await _guard.require(
          guarded,
          evidenceOf: everyView ? await allViewIds(_database) : {source},
        );
        if (refusal != null) throw Refused(refusal);
        await _database
            .into(_database.views)
            .insert(ViewsCompanion.insert(id: id, name: clean));
        for (final member in wanted) {
          await _database
              .into(_database.viewMembers)
              .insert(ViewMembersCompanion.insert(viewId: id, member: member));
        }
        for (final secret in secrets) {
          await _copyMemberships(source: source, target: id, secret: secret);
        }
        for (final wallet in publicWallets) {
          await _copyMembership(source: source, target: id, wallet: wallet);
        }
        final granted = <String>{};
        Future<String> settle(String pin, Set<String> session) async {
          final written = await _ledger.settle(
            await _ledger.propose(pin, session),
          );
          if (written.granted) granted.add(written.id);
          return written.id;
        }

        final String? own;
        switch (protection) {
          case InheritedProtection():
            own = inherited;
          case EveryViewProtection(:final pin):
            own = await settle(pin, opened);
            await _protectEveryView(own, except: id);
          case SplitProtection(:final everyView, own: final pin):
            final every = await settle(everyView, opened);
            await _protectEveryView(every, except: id);
            own = await settle(pin, {...opened, ...granted});
          case OwnProtection(:final pin):
            own = await settle(pin, opened);
        }
        final separate =
            protection is SplitProtection || protection is OwnProtection;
        await (_database.update(
          _database.views,
        )..where((view) => view.id.equals(id))).write(
          ViewsCompanion(
            credentialId: Value(own),
            backgroundEnabled: Value(!separate),
          ),
        );
        await _ledger.checkAllOrNone();
        return (
          view: ViewSummary(
            id: ViewId(id),
            name: clean,
            isProtected: own != null,
            backgroundEnabled: !separate,
          ),
          credentials: granted,
          changed: wanted.isNotEmpty || publicWallets.isNotEmpty,
        );
      },
    ).then(
      (result) => result.map(
        (created) => (view: created.view, credentials: created.credentials),
      ),
    );
  }

  /// The secrets [create] would have to prove for [secrets], with a PIN of
  /// the new view's own or not. Read only and PIN-free: [create] decides
  /// again under the write lock.
  Future<Result<List<Fingerprint>, SecretFailure>> unbackedFor({
    required String source,
    required Set<Fingerprint> secrets,
    required bool withPin,
  }) async {
    final candidates = await boundary(() async {
      final view = await (_database.select(
        _database.views,
      )..where((row) => row.id.equals(source))).getSingleOrNull();
      if (view == null) throw const _NoSuchView();
      // Like create: only seeds of the view in use are judged, so the
      // preflight never tells anything about a seed another view holds.
      final held = await _members(source);
      if (!secrets.every((secret) => held.contains('secret:${secret.hex}'))) {
        return null;
      }
      final protectedNow = view.credentialId != null;
      if (!protectedNow && withPin) {
        return (
          secrets: {...await everyViewSecrets(_database), ...secrets},
          views: await allViewIds(_database),
        );
      }
      return (
        secrets: protectedNow ? secrets : const <Fingerprint>{},
        views: {source},
      );
    }, orElse: FetchSecretFailure.new);
    return switch (candidates) {
      Ok(value: (:final secrets, :final views)?) => _guard.missing(
        secrets,
        evidenceOf: views,
      ),
      Ok() => const Err(secretNotInViewFailure),
      Err(:final failure) => Err(failure),
    };
  }

  Future<void> _protectEveryView(String credential, {required String except}) =>
      (_database.update(_database.views)
            ..where((view) => view.id.equals(except).not()))
          .write(ViewsCompanion(credentialId: Value(credential)));

  Future<Result<void, SecretFailure>> rename(String id, String name) async {
    final clean = _validName(name);
    if (clean == null) return const Err(InvalidViewNameFailure());
    return boundary(
      () => inventoryWriteTransaction(_database, () async {
        await (_database.update(_database.views)
              ..where((view) => view.id.equals(id)))
            .write(ViewsCompanion(name: Value(clean)));
      }),
      orElse: StoreSecretFailure.new,
    );
  }

  /// Deletes [id] and its memberships. The last view stays, and so does a
  /// view holding a seed, or listing a wallet, that no other view in [opened]
  /// holds: whether a view the session did not open holds it is never
  /// consulted, so the outcome cannot tell, and no wallet row is ever left
  /// that no view can reach. Removing a wallet and its native state is the
  /// wallet deletion's, with its own checks. A `secret:` membership with no
  /// stored words and no wallet is a leftover and never blocks.
  Future<Result<void, SecretFailure>> delete(
    String id, {
    required Set<String> opened,
  }) async {
    SecretFailure? refused;
    final result = await boundary(
      () => inventoryWriteTransaction(_database, () async {
        await serializeInventoryWrites(_database);
        final leftovers = await _wordlessSecrets(id);
        final views = await _database.select(_database.views).get();
        final target = views.where((view) => view.id == id).firstOrNull;
        if (target == null) throw const _NoSuchView();
        if (views.length < 2) {
          refused = const LastViewFailure();
          return false;
        }
        final members = await _members(id);
        final openedOthers = <String>{};
        for (final view in views.where(
          (view) => view.id != id && opened.contains(view.id),
        )) {
          openedOthers.addAll(await _members(view.id));
        }
        final others = {...opened}..remove(id);
        if (await _unreachableWithout(id, others) ||
            (await _blockingSecrets(
              members,
              leftovers,
            )).any((member) => !openedOthers.contains(member))) {
          refused = const ViewHoldsSecretsFailure();
          return false;
        }
        final listed = await (_database.delete(
          _database.walletMembers,
        )..where((row) => row.viewId.equals(id))).go();
        await (_database.delete(
          _database.viewMembers,
        )..where((row) => row.viewId.equals(id))).go();
        await _database.customStatement(
          'UPDATE access_state SET last_view_id = NULL WHERE last_view_id = ?',
          [id],
        );
        await (_database.delete(
          _database.views,
        )..where((view) => view.id.equals(id))).go();
        // A credential left with no view goes in the same transaction, and
        // with it every skipped set that listed it.
        final credential = target.credentialId;
        if (credential != null) await _ledger.deleteIfUnused(credential);
        return members.isNotEmpty || listed > 0;
      }, catalogueChanged: (changed) => changed),
      orElse: StoreSecretFailure.new,
    );
    final refusal = refused;
    return refusal == null ? result.map((_) {}) : Err(refusal);
  }

  /// Adds a seed held by [source] to [target]. A protected target takes it only
  /// with a tested backup (D66, D97), decided under the same write lock.
  Future<Result<void, SecretFailure>> attach({
    required String source,
    required String target,
    required Fingerprint secret,
  }) async {
    if (!multiViewSupported) return const Err(ViewsUnsupportedFailure());
    SecretFailure? refused;
    final result = await boundary(
      () => inventoryWriteTransaction(_database, () async {
        await serializeInventoryWrites(_database);
        final member = 'secret:${secret.hex}';
        if (!(await _members(source)).contains(member)) {
          refused = secretNotInViewFailure;
          return false;
        }
        final view = await (_database.select(
          _database.views,
        )..where((row) => row.id.equals(target))).getSingleOrNull();
        if (view == null) throw const _NoSuchView();
        if ((await _members(target)).contains(member)) return false;
        if (view.credentialId != null) {
          final held = await viewSecrets(_database, target);
          // Both views are open: the source's evidence or the target's.
          refused = await _guard.require(
            [...held, secret],
            newSecrets: {secret},
            evidenceOf: {source, target},
          );
          if (refused != null) return false;
        }
        await _database
            .into(_database.viewMembers)
            .insertOnConflictUpdate(
              ViewMembersCompanion.insert(viewId: target, member: member),
            );
        await _copyMemberships(source: source, target: target, secret: secret);
        return true;
      }, catalogueChanged: (changed) => changed),
      orElse: StoreSecretFailure.new,
    );
    final refusal = refused;
    return refusal == null ? result.map((_) {}) : Err(refusal);
  }

  /// Removes [secret] and this view's wallets of it from [view] without
  /// touching the seed or any wallet row. Refused unless another view in
  /// [opened] holds it: a view the session did not open is never consulted,
  /// so the outcome cannot tell whether one holds it.
  Future<Result<void, SecretFailure>> detach({
    required String view,
    required Fingerprint secret,
    required Set<String> opened,
  }) async {
    SecretFailure? refused;
    final result = await boundary(
      () => inventoryWriteTransaction(_database, () async {
        await serializeInventoryWrites(_database);
        final leftovers = await _wordlessSecrets(view);
        final member = 'secret:${secret.hex}';
        final others =
            await (_database.select(_database.viewMembers)..where(
                  (row) =>
                      row.member.equals(member) &
                      row.viewId.equals(view).not() &
                      row.viewId.isIn(opened),
                ))
                .get();
        final leftover = (await _blockingSecrets({member}, leftovers)).isEmpty;
        final otherOpened = {...opened}..remove(view);
        if ((others.isEmpty && !leftover) ||
            await _unreachableWithout(view, otherOpened, secret: secret)) {
          refused = const ViewHoldsSecretsFailure();
          return false;
        }
        final left = await leaveSeed(_database, view: view, secret: secret);
        // Leaving by detach voids every proof of the seed so far, as a
        // deletion does: the view takes it back only on words supplied anew.
        await revokeSeedProofs(_database, secret);
        return left;
      }, catalogueChanged: (changed) => changed),
      orElse: StoreSecretFailure.new,
    );
    final refusal = refused;
    return refusal == null ? result.map((_) {}) : Err(refusal);
  }

  /// Whether [view] lists a wallet, of [secret] if given, that no view of
  /// [others] lists: dropping its memberships would leave a row no view
  /// reaches.
  Future<bool> _unreachableWithout(
    String view,
    Set<String> others, {
    Fingerprint? secret,
  }) async =>
      (await _database
              .customSelect(
                'SELECT 1 FROM wallet_members wm JOIN wallets w '
                'ON w.id = wm.wallet_id WHERE wm.view_id = ? '
                '${secret == null ? '' : 'AND w.secret_fingerprint = ? '}'
                'AND NOT EXISTS (SELECT 1 FROM wallet_members o '
                'WHERE o.wallet_id = wm.wallet_id AND o.view_id IN '
                '(${List.filled(others.length, '?').join(',')}))',
                variables: [
                  Variable(view),
                  if (secret != null) Variable(secret.hex),
                  for (final other in others) Variable(other),
                ],
                readsFrom: {_database.walletMembers, _database.wallets},
              )
              .get())
          .isNotEmpty;

  /// [view]'s `secret:` memberships whose words the keystore says are not
  /// stored, read under the transaction's write lock so no registration of the
  /// seed can land between this read and the decision; one it cannot read is
  /// not listed.
  Future<Set<String>> _wordlessSecrets(String view) async {
    final wordless = <String>{};
    for (final member in await _members(view)) {
      if (!member.startsWith('secret:')) continue;
      final secret = Fingerprint.tryParse(member.substring(7));
      if (secret == null) continue;
      if (await SecretRepository().exists(secret) case Ok(value: false)) {
        wordless.add(member);
      }
    }
    return wordless;
  }

  /// The `secret:` members of [members] that hold anything: leftovers, with
  /// no stored words and no wallet row, are dropped with the view and never
  /// block it.
  Future<Set<String>> _blockingSecrets(
    Set<String> members,
    Set<String> wordless,
  ) async => {
    for (final member in members)
      if (member.startsWith('secret:') &&
          !(wordless.contains(member) &&
              (await (_database.select(_database.wallets)..where(
                        (row) =>
                            row.secretFingerprint.equals(member.substring(7)),
                      ))
                      .get())
                  .isEmpty))
        member,
  };

  /// [target] takes this view's memberships of [secret]'s wallets from
  /// [source], with [source]'s properties: never a wallet of it that [source]
  /// does not list.
  Future<void> _copyMemberships({
    required String source,
    required String target,
    required Fingerprint secret,
  }) => _database.customStatement(
    'INSERT OR IGNORE INTO wallet_members '
    '(view_id, wallet_id, label, birthday, is_default) '
    'SELECT ?, wm.wallet_id, wm.label, wm.birthday, wm.is_default '
    'FROM wallet_members wm JOIN wallets w ON w.id = wm.wallet_id '
    'WHERE wm.view_id = ? AND w.secret_fingerprint = ?',
    [target, source, secret.hex],
  );

  Future<void> _copyMembership({
    required String source,
    required String target,
    required String wallet,
  }) => _database.customStatement(
    'INSERT OR IGNORE INTO wallet_members '
    '(view_id, wallet_id, label, birthday, is_default) '
    'SELECT ?, wallet_id, label, birthday, is_default FROM wallet_members '
    'WHERE view_id = ? AND wallet_id = ?',
    [target, source, wallet],
  );

  /// The public wallets [view] lists.
  Future<Set<String>> _publicWalletsOf(String view) async => {
    for (final row
        in await _database
            .customSelect(
              'SELECT w.id FROM wallets w JOIN wallet_members wm '
              'ON wm.view_id = ? AND wm.wallet_id = w.id '
              'WHERE w.secret_fingerprint IS NULL',
              variables: [Variable(view)],
              readsFrom: {_database.wallets, _database.walletMembers},
            )
            .get())
      row.read<String>('id'),
  };

  Future<Set<String>> _members(String view) async => {
    for (final row in await (_database.select(
      _database.viewMembers,
    )..where((row) => row.viewId.equals(view))).get())
      row.member,
  };

  static String? _validName(String name) {
    final clean = name.trim();
    if (clean.isEmpty ||
        clean.length > 64 ||
        clean.contains(RegExp(r'[\r\n]'))) {
      return null;
    }
    return clean;
  }

  static String _newId() {
    final random = Random.secure();
    return 'view-${[for (var i = 0; i < 8; i++) random.nextInt(256).toRadixString(16).padLeft(2, '0')].join()}';
  }
}

/// Drops [secret] and [view]'s memberships of its wallets from [view],
/// without touching the seed or any wallet row; true when anything went.
Future<bool> leaveSeed(
  SecretsDatabase database, {
  required String view,
  required Fingerprint secret,
}) async {
  final listed = await database.customUpdate(
    'DELETE FROM wallet_members WHERE view_id = ? AND wallet_id IN '
    '(SELECT id FROM wallets WHERE secret_fingerprint = ?)',
    variables: [Variable(view), Variable(secret.hex)],
    updates: {database.walletMembers},
    updateKind: UpdateKind.delete,
  );
  final held =
      await (database.delete(database.viewMembers)..where(
            (row) =>
                row.viewId.equals(view) &
                row.member.equals('secret:${secret.hex}'),
          ))
          .go();
  return listed > 0 || held > 0;
}

/// What deleting a seed from a view decided.
enum SeedDeletion {
  /// Something else still holds the seed: the view only left it.
  left,

  /// Nothing holds it: the view left it and its words are pending deletion.
  pending,
}

/// Decides, in one serialized transaction, whether [secret] may lose its
/// words, and drops [view]'s memberships of it either way. The words outlive
/// the deletion when another view holds the seed, opened or not, a wallet row
/// references it, or [referencedElsewhere]. Otherwise the seed is recorded as
/// pending deletion in this same transaction, so no attach, view creation or
/// registration can take it before the keystore entry is gone.
Future<SeedDeletion> decideSeedDeletion(
  SecretsDatabase database, {
  required String view,
  required Fingerprint secret,
  required bool referencedElsewhere,
}) => inventoryWriteTransaction(database, () async {
  await serializeInventoryWrites(database);
  final holders =
      await (database.select(database.viewMembers)..where(
            (row) =>
                row.member.equals('secret:${secret.hex}') &
                row.viewId.equals(view).not(),
          ))
          .get();
  final wallets = await (database.select(
    database.wallets,
  )..where((row) => row.secretFingerprint.equals(secret.hex))).get();
  await leaveSeed(database, view: view, secret: secret);
  await revokeSeedProofs(database, secret);
  if (holders.isNotEmpty || wallets.isNotEmpty || referencedElsewhere) {
    return SeedDeletion.left;
  }
  await database
      .into(database.pendingSeedDeletions)
      .insertOnConflictUpdate(
        PendingSeedDeletionsCompanion.insert(fingerprint: secret.hex),
      );
  return SeedDeletion.pending;
}, catalogueChanged: (_) => true);

/// Voids every proof any connection's session holds of [secret] so far, by
/// incrementing its revision in the caller's transaction: a registration must
/// rest on words supplied after this point.
Future<void> revokeSeedProofs(SecretsDatabase database, Fingerprint secret) =>
    database.customStatement(
      'INSERT INTO seed_revocations (fingerprint, revision) VALUES (?, 1) '
      'ON CONFLICT (fingerprint) DO UPDATE SET revision = revision + 1',
      [secret.hex],
    );

/// [secret]'s current revision, 0 while no proof of it was ever voided.
Future<int> seedRevision(SecretsDatabase database, String secret) async =>
    (await (database.select(
          database.seedRevocations,
        )..where((row) => row.fingerprint.equals(secret))).getSingleOrNull())
        ?.revision ??
    0;

/// A pending seed deletion as a registration sees it.
enum SeedDeletionState {
  /// None: the seed is not being deleted.
  none,

  /// Decided but not running: fresh words supersede it.
  unclaimed,

  /// Running now: the seed reads as absent.
  claimed,
}

/// The pending deletion of [secret], if any.
Future<SeedDeletionState> pendingSeedDeletion(
  SecretsDatabase database,
  String secret,
) async => switch (await (database.select(
  database.pendingSeedDeletions,
)..where((row) => row.fingerprint.equals(secret))).getSingleOrNull()) {
  null => SeedDeletionState.none,
  final row when row.claimed => SeedDeletionState.claimed,
  _ => SeedDeletionState.unclaimed,
};

/// What claiming a pending seed deletion found.
enum SeedDeletionClaim {
  /// Nothing to delete: no record, or something holds the seed again and
  /// the record was superseded.
  gone,

  /// Another run holds it.
  busy,

  /// This run holds it and may delete the words.
  claimed,
}

/// Claims the pending deletion of [secret] for one run, in one serialized
/// transaction that re-checks no view or wallet row holds the seed again,
/// and voids every proof of it so far. [reclaim] takes a claim a stopped run
/// left; only a caller holding the seed's custody lease passes it.
Future<SeedDeletionClaim> claimSeedDeletion(
  SecretsDatabase database,
  Fingerprint secret, {
  required bool reclaim,
}) => inventoryWriteTransaction(database, () async {
  await serializeInventoryWrites(database);
  final row = await (database.select(
    database.pendingSeedDeletions,
  )..where((row) => row.fingerprint.equals(secret.hex))).getSingleOrNull();
  if (row == null) return SeedDeletionClaim.gone;
  final holders = await (database.select(
    database.viewMembers,
  )..where((row) => row.member.equals('secret:${secret.hex}'))).get();
  final wallets = await (database.select(
    database.wallets,
  )..where((row) => row.secretFingerprint.equals(secret.hex))).get();
  if (holders.isNotEmpty || wallets.isNotEmpty) {
    await (database.delete(
      database.pendingSeedDeletions,
    )..where((row) => row.fingerprint.equals(secret.hex))).go();
    return SeedDeletionClaim.gone;
  }
  if (row.claimed && !reclaim) return SeedDeletionClaim.busy;
  await (database.update(database.pendingSeedDeletions)
        ..where((row) => row.fingerprint.equals(secret.hex)))
      .write(const PendingSeedDeletionsCompanion(claimed: Value(true)));
  await revokeSeedProofs(database, secret);
  return SeedDeletionClaim.claimed;
});

/// Clears the claimed pending deletion of [secret] once its words are gone,
/// and voids every proof made while they were being deleted.
Future<void> clearSeedDeletion(SecretsDatabase database, Fingerprint secret) =>
    inventoryWriteTransaction(database, () async {
      await serializeInventoryWrites(database);
      await (database.delete(
        database.pendingSeedDeletions,
      )..where((row) => row.fingerprint.equals(secret.hex) & row.claimed)).go();
      await revokeSeedProofs(database, secret);
    });

/// Withdraws the pending deletion of [secret]: something outside the
/// inventory came to reference it after the decision, so its words stay.
Future<void> withdrawSeedDeletion(
  SecretsDatabase database,
  Fingerprint secret,
) => inventoryWriteTransaction(database, () async {
  await serializeInventoryWrites(database);
  await (database.delete(
    database.pendingSeedDeletions,
  )..where((row) => row.fingerprint.equals(secret.hex))).go();
});

/// The seeds whose words are pending deletion.
Future<List<Fingerprint>> pendingSeedDeletions(
  SecretsDatabase database,
) async => [
  for (final row in await database.select(database.pendingSeedDeletions).get())
    ?Fingerprint.tryParse(row.fingerprint),
];

final class _NoSuchView implements Exception {
  const _NoSuchView();
}
