import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:mocktail/mocktail.dart';
import 'package:primitives/primitives.dart';
import 'package:secrets/custody.dart';
import 'package:secrets/secrets.dart';
import 'package:secrets/storage.dart';
import 'package:secrets/testing.dart';
import 'package:settings/src/wallet_details/domain/delete_wallet_usecase.dart';
import 'package:signers/signers.dart' show SignerDevice;
import 'package:swaps/order_swaps.dart';
import 'package:sync/sync.dart' show SyncStorageFailure, WalletKey;
import 'package:sync/write.dart' show unresolvedNativeGeneration;

import '../support/fakes.dart';
import '../support/inventory.dart';

class _MockOrderSwaps extends Mock implements OrderSwaps {}

final class _NoBackups implements InventoryBackupVerification {
  @override
  Future<Result<BackupProof, SecretFailure>> verify(
    Fingerprint secret, {
    ({String walletId, bool regtest})? replacingWallet,
    String? view,
  }) async => const Ok(BackupProof.missing);
}

/// With several views, deleting a wallet another view still lists reads as
/// deleting one it does not, and leaves that view's native store and signer
/// association alone. Run with `--dart-define=BULL_MULTI_VIEW=true`
/// (`make secrets-multiview-test`).
void main() => group(
  'with the multiple-view build',
  _suite,
  skip: multiViewSupported
      ? false
      : 'run with --dart-define=BULL_MULTI_VIEW=true',
);

void _suite() {
  TestWidgetsFlutterBinding.ensureInitialized();

  const id = "wpkh([A1B2C3D4/84h/0h/0h])";

  /// Deletes the watch-only wallet [id] from the view in use, with or without
  /// view U also listing it. Returns what the user sees and what was deleted.
  List<int>? owed;

  Future<
    ({
      List<Object?> visible,
      List<WalletKey> nativeDeleted,
      List<int?> generations,
      Object? device,
    })
  >
  scenario({
    required bool shared,
    bool nativeFails = false,
    bool lockMidway = false,
    bool generationUnreadable = false,
    bool reopenBeforeRemoval = false,
  }) async {
    final directory = await Directory.systemTemp.createTemp('delete-views-');
    FakeSecureStoragePlatform().install();
    final secrets = Secrets(
      authority: unlockedSessionAuthority(),
      scratchDirectory: () async => directory.path,
    );
    final inventory = await InventoryFixture.open();
    try {
      await inventory.register(
        walletRow(id: id, masterFingerprint: 'A1B2C3D4'),
        device: SignerDevice.ledgerNanoX,
      );
      if (shared) {
        await inventory.inventory.shareWalletWithViewForTesting(
          view: 'u',
          walletId: id,
        );
      }
      final native = FakeNativeLifecycle()..generations[id] = 7;
      if (generationUnreadable) {
        native.generationFailure = const SyncStorageFailure();
      }
      if (lockMidway) {
        // The session ends after the removal, before the per-view cleanup.
        native.catalogDeletedOutcome = (_) {
          final _ = inventory.inventory.lock();
          return const Ok(null);
        };
      }
      if (nativeFails) {
        native.deleteOutcome = (_) => const Err(SyncStorageFailure());
      }
      final orders = _MockOrderSwaps();
      when(() => orders.getPendingOrders()).thenAnswer(
        (_) async => const Ok<List<OrderSwapRecord>, SwapFailure>([]),
      );
      final usecase = DeleteWalletUsecase(
        inventory: inventory.inventory,
        native: native,
        swaps: FakeSwapStore()
          ..beforeOngoing = reopenBeforeRemoval
              ? () async {
                  // The session is replaced between the default check and
                  // the removal.
                  await inventory.inventory.lock();
                  final _ = await inventory.inventory.authenticate('');
                }
              : null,
        orders: orders,
        references: SeedReferences.forInventory(
          inventory.inventory,
          admission: SqliteParentCustodyAdmission(
            directory: () async => inventory.directory.path,
            mayCreate: true,
          ),
          backupVerification: _NoBackups(),
        ),
        secrets: secrets,
        signerDevices: inventory.devices,
      );
      final result = await usecase.execute(id);
      owed = switch (await inventory.inventory.pendingNativeCleanups()) {
        Ok(:final value) => [for (final row in value) row.generation],
        Err() => null,
      };
      final found = await inventory.inventory.findWallet(id);
      final device = await inventory.devices.read(id);
      return (
        visible: [
          result is Ok,
          switch (found) {
            Ok(:final value) => value?.id,
            Err() => 'unreadable',
          },
          native.catalogDeletedKeys.map((key) => key.id).toList(),
        ],
        nativeDeleted: List.of(native.deleted),
        generations: List.of(native.deletedGenerations),
        device: switch (device) {
          Ok(:final value) => value,
          Err() => 'unreadable',
        },
      );
    } finally {
      await inventory.close();
      await directory.delete(recursive: true);
    }
  }

  test('the outcome is the same whether or not another view lists the '
      'wallet', () async {
    final alone = await scenario(shared: false);
    final shared = await scenario(shared: true);
    expect(alone.visible, [
      true,
      null,
      [id],
    ]);
    expect(shared.visible, alone.visible);
  });

  test('the native store goes only with the row, after it', () async {
    final alone = await scenario(shared: false);
    expect(alone.nativeDeleted.map((key) => key.id), [id]);
    final shared = await scenario(shared: true);
    expect(shared.nativeDeleted, isEmpty);
  });

  test('a native cleanup that fails reads the same as one that never '
      'ran', () async {
    final alone = await scenario(shared: false, nativeFails: true);
    final shared = await scenario(shared: true, nativeFails: true);
    expect(alone.visible, [
      true,
      null,
      [id],
    ]);
    expect(shared.visible, alone.visible);
  });

  test('the native cleanup names the incarnation the removal saw', () async {
    final alone = await scenario(shared: false);
    expect(alone.generations, [7]);
  });

  test('a session that ends mid-deletion leaves the signer association of '
      'whichever view comes next alone', () async {
    final ended = await scenario(shared: false, lockMidway: true);
    expect(ended.device, SignerDevice.ledgerNanoX);
    final alone = await scenario(shared: false);
    expect(alone.device, isNull);
  });

  test('an unreadable native generation is recorded for the runtime to '
      'resolve, and the deletion completes', () async {
    final unreadable = await scenario(
      shared: false,
      generationUnreadable: true,
    );
    expect(unreadable.visible, [
      true,
      null,
      [id],
    ]);
    expect(unreadable.nativeDeleted, isEmpty);
    expect(owed, [unresolvedNativeGeneration]);
  });

  test('a session replaced before the removal aborts the deletion', () async {
    final replaced = await scenario(shared: false, reopenBeforeRemoval: true);
    expect(replaced.visible.first, isFalse);
    expect(replaced.nativeDeleted, isEmpty);
    expect(replaced.visible[1], id, reason: 'the wallet is still listed');
  });
}
