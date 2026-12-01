import 'package:primitives/primitives.dart';

import '../data/view_format.dart' show multiViewSupported;
import '../domain/failures.dart';
import '../domain/inventory_backup_verification.dart';
import 'parent_custody_admission.dart';
import 'secrets.dart';
import 'secrets_inventory.dart'
    show SecretsInventory, ViewCustody, custodyReferencesOf, viewCustodyOf;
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
  /// A failed final state write may follow a successful trash: failure does not
  /// prove that the secret is still present. Preserve the tombstone.
  Future<Result<void, ParentCustodyFailure>> deleteUnreferenced(
    Secrets secrets,
    Fingerprint parent, {
    bool reconcileBeforeDelete = false,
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
    switch (await _custody(scoped: true)) {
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
      switch (await view.leaveIfHeldElsewhere(parent)) {
        case Ok(value: true):
          return const Ok(null);
        case Ok():
          break;
        case Err():
          return const Err(ParentCustodyDeletionFailure());
      }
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

  /// Whether any owner still refers to [seed]. The decision is the only thing
  /// published: the list behind it names the seeds of views the caller may not
  /// open, and an unreadable reference is never an answer of "no".
  Future<Result<bool, Failure>> isReferenced(Fingerprint seed) async =>
      (await _custody()).map((all) => all.contains(seed));

  Future<Result<Set<Fingerprint>, Failure>> _custody({
    bool scoped = false,
  }) async {
    final fingerprints = <Fingerprint>{};
    final view = scoped ? _view : null;
    try {
      for (final (index, owner) in List<SeedReferencePort>.of(
        _owners,
      ).indexed) {
        final read = index == 0 && view != null
            ? view.listed()
            : owner.getCustodyFingerprints();
        switch (await read) {
          case Ok(:final value):
            fingerprints.addAll(value);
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
