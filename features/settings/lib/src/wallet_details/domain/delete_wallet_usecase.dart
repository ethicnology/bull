import 'package:bull_logger/bull_logger.dart';
import 'package:meta/meta.dart';
import 'package:primitives/primitives.dart';
import 'package:secrets/custody.dart';
import 'package:secrets/secrets.dart';
import 'package:secrets/storage.dart';
import 'package:signers/storage.dart';
import 'package:swaps/order_swaps.dart';
import 'package:swaps/swaps.dart';
import 'package:sync/sync.dart' show WalletKey;
import 'package:sync/write.dart'
    show WalletNativeLifecycle, unresolvedNativeGeneration;

import 'wallet_details_failure.dart';

/// Deletes one non-default wallet, fail-closed: every check that cannot
/// prove the deletion safe refuses it, the seed is trashed only once no
/// remaining wallet, in any view or owner, references it, and the
/// signer-device association is removed only after the deletion is confirmed.
class DeleteWalletUsecase {
  final SecretsInventory _inventory;
  final WalletNativeLifecycle _native;
  final SwapStore _swaps;
  final OrderSwaps _orders;
  final SeedReferences _references;
  final Secrets _secrets;
  final SignerDevices _signerDevices;

  const DeleteWalletUsecase({
    required this._inventory,
    required this._native,
    required this._swaps,
    required this._orders,
    required this._references,
    required this._secrets,
    required this._signerDevices,
  });

  @useResult
  Future<Result<void, WalletDetailsFailure>> execute(String walletId) async {
    // With several views the whole deletion belongs to the view it started
    // in: a lock or a switch of view before the removal aborts it, and one
    // after it skips the per-view cleanups that would act on another view.
    final session = _inventory.foregroundSession;
    final started = session.capture();
    bool changed() =>
        multiViewSupported && (started == null || !session.isCurrent(started));
    // An Exchange order in flight would be stranded with its wallet.
    switch (await _orders.getPendingOrders()) {
      case Ok(:final value)
          when value.any(
            (order) =>
                order.sourceWalletId == walletId ||
                order.destinationWalletId == walletId,
          ):
        return const Err(WalletDetailsOngoingSwapsFailure());
      case Err(:final failure):
        return Err(
          WalletDetailsUnavailableFailure(
            'pending order check: ${failure.runtimeType}',
          ),
        );
      case Ok():
    }

    final WalletRegistration wallet;
    switch (await _inventory.readWallet(walletId)) {
      case Ok(:final value):
        wallet = value;
      case Err(failure: WalletRegistrationNotFoundFailure()):
        return const Err(WalletDetailsNotFoundFailure());
      case Err(:final failure):
        return Err(WalletDetailsUnavailableFailure('${failure.runtimeType}'));
    }
    if (changed()) return const Err(_sessionChanged);
    if (wallet.isDefault) return const Err(WalletDetailsDefaultFailure());

    switch (await _swaps.ongoing(walletId: walletId)) {
      case Ok(:final value) when value.isNotEmpty:
        return const Err(WalletDetailsOngoingSwapsFailure());
      case Err(:final failure):
        log.warning('Wallet delete failed stage=swap reason=storage');
        return Err(
          WalletDetailsUnavailableFailure(
            'ongoing swap check: ${failure.runtimeType}',
          ),
        );
      case Ok():
    }
    if (changed()) return const Err(_sessionChanged);

    final key = WalletKey(id: wallet.id, network: wallet.network);
    final removed = multiViewSupported
        ? await _removeFromView(key, started)
        : await _removeWithNativeStore(key);
    if (removed case Err(:final failure)) return Err(failure);
    if (await _native.catalogDeleted(key) case Err(:final failure)) {
      return Err(
        WalletDetailsUnavailableFailure('catalog: ${failure.logCode}'),
      );
    }
    log.fine('Wallet deleted outcome=ok');

    // The association decorates a wallet that no longer exists. An orphan row
    // is recoverable; failing the deletion the user asked for is not, so this
    // best-effort cleanup never turns a confirmed deletion into an error.
    if (changed()) {
      log.warning('Wallet delete cleanup skipped reason=session_changed');
      return const Ok(null);
    }
    switch (await _signerDevices.remove(walletId)) {
      case Ok():
        log.fine('Signer device deleted source=wallet_cleanup');
      case Err():
        log.warning('Signer device cleanup failed reason=unavailable');
    }

    // Bitcoin and Liquid default wallets share a seed, so it goes only with
    // the last locally signing wallet derived from it (#2324). A watch-only
    // origin never holds or keeps a seed (#2634).
    final fingerprint = wallet.secretFingerprint;
    if (wallet.signer == WalletSigner.local && fingerprint != null) {
      await _deleteOrphanSeed(
        fingerprint,
        session: multiViewSupported ? started : null,
      );
    }
    return const Ok(null);
  }

  /// One view: the native store is tombstoned before the catalog row goes, so
  /// an interrupted deletion finishes at the next start instead of
  /// resurrecting the wallet.
  Future<Result<void, WalletDetailsFailure>> _removeWithNativeStore(
    WalletKey key,
  ) async {
    if (await _native.delete(key) case Err(:final failure)) {
      return Err(WalletDetailsUnavailableFailure('native: ${failure.logCode}'));
    }
    return _removeRow(key).then((removed) => removed.map((_) {}));
  }

  /// Several views: the inventory decides and writes in one transaction
  /// whether the wallet row goes. Only then, and only if it went, is the
  /// native store deleted, since another view may still use it. A native
  /// failure after the row is gone does not change what the user sees: the
  /// store is unreachable without its row and a later import adopts it.
  Future<Result<void, WalletDetailsFailure>> _removeFromView(
    WalletKey key,
    SessionToken? session,
  ) async {
    // The incarnation this removal deletes: the inventory records its cleanup
    // with the row deletion, and the runtime deletes that generation only,
    // now or at its next start, never a later import of the same wallet.
    final int? generation;
    switch (await _native.generation(key)) {
      case Ok(:final value):
        generation = value;
      case Err():
        // Unreadable now: the cleanup is recorded unresolved and the runtime
        // resolves its generation when it runs it, at the latest at start.
        generation = unresolvedNativeGeneration;
    }
    final WalletRemoval removal;
    switch (await _removeRow(
      key,
      nativeGeneration: generation,
      session: session,
    )) {
      case Ok(:final value):
        removal = value;
      case Err(:final failure):
        return Err(failure);
    }
    if (removal == WalletRemoval.rowDeleted &&
        generation != null &&
        generation != unresolvedNativeGeneration) {
      if (await _native.delete(key, generation: generation) case Err()) {
        log.warning('Wallet native cleanup deferred reason=native');
      }
    }
    return const Ok(null);
  }

  Future<Result<WalletRemoval, WalletDetailsFailure>> _removeRow(
    WalletKey key, {
    int? nativeGeneration,
    SessionToken? session,
  }) async {
    switch (await _inventory.removeWallet(
      key.id,
      nativeGeneration: nativeGeneration,
      session: session,
    )) {
      case Ok(:final value):
        return Ok(value);
      case Err():
        log.severe(
          message: 'Wallet delete failed reason=storage',
          error: 'storage',
          trace: StackTrace.empty,
        );
        return const Err(WalletDetailsUnavailableFailure('inventory'));
    }
  }

  /// Best effort: a failure leaves an orphan seed entry but never fails the
  /// deletion the user asked for. A seed without a tested backup stays too:
  /// keeping key material is recoverable, deleting it is not, and its
  /// membership still needs a proof before the view can take a PIN.
  ///
  /// With [session], the custody decision runs in the view the deletion
  /// started in, or not at all.
  Future<void> _deleteOrphanSeed(
    Fingerprint fingerprint, {
    SessionToken? session,
  }) async {
    switch (await _references.deleteUnreferenced(
      _secrets,
      fingerprint,
      session: session,
    )) {
      case Ok():
        log.fine('Seed deleted source=wallet_cleanup');
      case Err(failure: ParentCustodyReferencedFailure()):
        log.fine('Seed cleanup skipped reason=referenced');
      case Err(failure: ParentCustodyBackupRequiredFailure()):
        log.warning('Seed cleanup refused reason=backup_required');
      case Err(failure: ParentCustodyBackupUnavailableFailure()):
        log.warning('Seed cleanup refused reason=backup_unavailable');
      case Err(failure: ParentCustodyStateFailure()):
        log.warning('Seed cleanup refused reason=custody_state');
      case Err(failure: ParentCustodyMetadataFailure()):
        log.warning('Seed cleanup refused reason=custody_metadata');
      case Err():
        log.warning('Seed cleanup failed reason=references_unavailable');
    }
  }
}

/// The view a deletion started in is no longer the one in use.
const _sessionChanged = WalletDetailsUnavailableFailure('session changed');
