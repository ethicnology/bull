import 'package:primitives/primitives.dart';

import '../data/view_format.dart' show multiViewSupported;
import '../domain/failures.dart';
import '../domain/inventory_backup_verification.dart';
import '../domain/session_authority.dart' show SessionToken;
import 'parent_custody_admission.dart';
import 'secrets.dart';
import 'secrets_inventory.dart'
    show
        SecretsInventory,
        SeedDeletion,
        SeedDeletionClaim,
        ViewCustody,
        custodyReferencesOf,
        viewCustodyOf;
import 'seed_reference_port.dart';

class SeedReferences {
  final List<SeedReferencePort> _owners;
  final ParentCustodyAdmissionPort admission;
  final InventoryBackupVerification _backups;

  /// With several views, what the deletion reads of the inventory in place of
  /// its global list, the first owner.
  final ViewCustody? _view;

  SeedReferences(
    SeedReferencePort walletCatalog, {
    required this.admission,
    required InventoryBackupVerification backupVerification,
  }) : _owners = [walletCatalog],
       _backups = backupVerification,
       _view = null;

  SeedReferences._inventory(
    SecretsInventory inventory, {
    required this.admission,
    required InventoryBackupVerification backupVerification,
  }) : _owners = [custodyReferencesOf(inventory)],
       _backups = backupVerification,
       _view = multiViewSupported ? viewCustodyOf(inventory) : null;

  /// The deletion check over the wallet inventory of every view. The
  /// inventory is not itself a [SeedReferencePort]: its own list is scoped to
  /// the view in use, and this one is not.
  factory SeedReferences.forInventory(
    SecretsInventory inventory, {
    required ParentCustodyAdmissionPort admission,
    required InventoryBackupVerification backupVerification,
  }) => SeedReferences._inventory(
    inventory,
    admission: admission,
    backupVerification: backupVerification,
  );

  /// Register other custody owners in the composition root before deletion is available.
  void register(SeedReferencePort owner) => _owners.add(owner);

  /// Holds admission from complete inventory through trash and durable outcome.
  ///
  /// With several views, only the wallets the view in use lists count among
  /// the inventory's references, and a seed another view still holds leaves
  /// the view in use instead of being trashed: the outcome is the same, and
  /// no seed is deleted while a view holds it.
  /// The deletion belongs to [session], or else to the session in use when
  /// it is called: a lock or a switch of view before its decision refuses it,
  /// and with several views one asked while locked is refused at once.
  /// A failed final state write may follow a successful trash: failure does not
  /// prove that the secret is still present. Preserve the tombstone.
  Future<Result<void, ParentCustodyFailure>> deleteUnreferenced(
    Secrets secrets,
    Fingerprint parent, {
    bool reconcileBeforeDelete = false,
    SessionToken? session,
  }) {
    final view = _view;
    final initiating = session ?? view?.capture();
    // With several views a deletion asked while locked has no view to run
    // in: refused now, never queued for whatever view the next unlock opens.
    if (view != null && initiating == null) {
      return Future.value(const Err(ParentCustodyInventoryFailure()));
    }
    return _deleteUnreferenced(
      secrets,
      parent,
      reconcileBeforeDelete: reconcileBeforeDelete,
      session: initiating,
    );
  }

  Future<Result<void, ParentCustodyFailure>> _deleteUnreferenced(
    Secrets secrets,
    Fingerprint parent, {
    required bool reconcileBeforeDelete,
    required SessionToken? session,
  }) => admission.runExclusive(parent, (lease) async {
    final ParentCustodyState state;
    switch (lease.readState()) {
      case Ok(:final value):
        state = value;
      case Err(:final failure):
        return Err(failure);
    }
    if (state != ParentCustodyState.ready && !reconcileBeforeDelete) {
      return const Err(ParentCustodyStateFailure());
    }
    switch (await _custody(session: session)) {
      case Ok(:final value) when value.contains(parent):
        return const Err(ParentCustodyReferencedFailure());
      case Err():
        return const Err(ParentCustodyInventoryFailure());
      case Ok():
    }
    // A new deliberate manual deletion is also a foreground recovery request.
    // Orphan cleanup must never silently retry a prior interrupted deletion.
    if (state != ParentCustodyState.ready) {
      switch (await secrets.fetch(parent)) {
        case Err(failure: SecretNotFoundFailure()):
          return state == ParentCustodyState.deleting
              ? lease.markDeleted()
              : const Ok(null);
        case Err():
          return const Err(ParentCustodyDeletionFailure());
        case Ok():
          if (lease.reconcilePresent() case Err(:final failure)) {
            return Err(failure);
          }
      }
    }
    // A seed is forgotten only once the backup owner proves it can be restored.
    // Judged after the reference checks and the reconciliation above, so a
    // referenced seed refuses first and a parent already gone is never asked
    // for a backup it cannot have, and before the tombstone, so a refusal
    // changes no durable state.
    switch (await _backups.verify(parent)) {
      case Ok(value: BackupProof.verified):
        break;
      case Ok(value: BackupProof.missing):
        return const Err(ParentCustodyBackupRequiredFailure());
      case Err():
        return const Err(ParentCustodyBackupUnavailableFailure());
    }
    if (_view case final view?) {
      // Never delete words anything else still holds: another view, opened
      // or not, a wallet row, or another owner. The view in use leaves the
      // seed either way, so leaving reads like a deletion. When nothing holds
      // it, the decision records it as pending deletion in the same
      // transaction: no view can take it before its words are gone, and a
      // stop before then is finished at the next opening.
      final bool elsewhere;
      switch (await _custody(scopedTo: _Scope.installation)) {
        case Ok(:final value):
          elsewhere = value.contains(parent);
        case Err():
          return const Err(ParentCustodyInventoryFailure());
      }
      switch (await view.decide(
        parent,
        referencedElsewhere: elsewhere,
        session: session,
      )) {
        case Ok(value: SeedDeletion.left):
          return const Ok(null);
        case Ok(value: SeedDeletion.pending):
          // Owners outside the inventory (Ark accounts) were read before the
          // decision: read them again under the lease before any word goes.
          switch (await _custody(scopedTo: _Scope.installation)) {
            case Ok(:final value) when value.contains(parent):
              final _ = await view.withdrawDeletion(parent);
              return const Ok(null);
            case Ok():
              break;
            case Err():
              // Unknown is not absent: the replay decides later.
              return const Ok(null);
          }
        case Err():
          return const Err(ParentCustodyDeletionFailure());
      }
      // The decision is final: the words go under this lease, now or at a
      // later replay, and the outcome reads as leaving does. A failure from
      // here on is the replay's to finish, never this caller's to see.
      if (lease.markDeleting() case Err()) return const Ok(null);
      if (await view.finishDeletion(parent, reclaim: true) case Ok(
        value: SeedDeletionClaim.claimed,
      )) {
        final _ = lease.markDeleted();
      }
      return const Ok(null);
    }
    if (lease.markDeleting() case Err(:final failure)) return Err(failure);
    if (await secrets.trash(parent) case Err()) {
      return const Err(ParentCustodyDeletionFailure());
    }
    if (lease.markDeleted() case Err()) {
      return const Err(ParentCustodyDeletionFailure());
    }
    return const Ok(null);
  });

  /// Finishes every seed deletion decided but not completed, each under its
  /// seed's custody lease: a stop, a keystore failure or a busy lease left
  /// it. A seed something holds again keeps its words. Run at start.
  Future<void> finishPendingDeletions() async {
    final view = _view;
    if (view == null) return;
    final List<Fingerprint> pending;
    switch (await view.pending()) {
      case Ok(:final value):
        pending = value;
      case Err():
        return;
    }
    for (final parent in pending) {
      final _ = await admission.runExclusive<void>(parent, (lease) async {
        switch (await _custody(scopedTo: _Scope.installation)) {
          case Ok(:final value) when value.contains(parent):
            final _ = await view.withdrawDeletion(parent);
            return const Ok(null);
          case Ok():
            break;
          case Err():
            return const Ok(null);
        }
        switch (await view.finishDeletion(parent, reclaim: true)) {
          case Ok(value: SeedDeletionClaim.claimed):
            if (lease.readState() case Ok(value: ParentCustodyState.ready)) {
              final _ = lease.markDeleting();
            }
            final _ = lease.markDeleted();
          case Ok() || Err():
            break;
        }
        return const Ok(null);
      });
    }
  }

  /// Whether any owner still refers to [seed], as [deleteUnreferenced] judges
  /// it. The decision is the only thing published, and an unreadable reference
  /// is never an answer of "no". With several views it is the view in use's
  /// answer: its own wallets, and other owners' references to seeds it holds.
  Future<Result<bool, Failure>> isReferenced(Fingerprint seed) async =>
      (await _custody()).map((all) => all.contains(seed));

  /// Every owner's references. With several views, the inventory's are the
  /// wallets the view in use lists, and another owner's (Ark accounts) count
  /// only for seeds that view holds: an owner keeps one list for the whole
  /// installation, so a reference to a seed only other views hold must not
  /// refuse what this view does.
  Future<Result<Set<Fingerprint>, Failure>> _custody({
    _Scope scopedTo = _Scope.viewInUse,
    SessionToken? session,
  }) async {
    final fingerprints = <Fingerprint>{};
    final view = scopedTo == _Scope.viewInUse ? _view : null;
    try {
      Set<Fingerprint>? held;
      if (view != null) {
        switch (await view.held(session: session)) {
          case Ok(:final value):
            held = value;
          case Err():
            return const Err(SeedReferencesUnavailable());
        }
      }
      for (final (index, owner) in List<SeedReferencePort>.of(
        _owners,
      ).indexed) {
        final read = index == 0 && view != null
            ? view.listed(session: session)
            : owner.getCustodyFingerprints();
        switch (await read) {
          case Ok(:final value):
            fingerprints.addAll(
              index == 0 || held == null ? value : value.intersection(held),
            );
          case Err():
            return const Err(SeedReferencesUnavailable());
        }
      }
      return Ok(fingerprints);
    } on Exception {
      return const Err(SeedReferencesUnavailable());
    }
  }
}

enum _Scope { viewInUse, installation }
