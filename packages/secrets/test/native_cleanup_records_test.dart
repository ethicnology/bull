import 'package:flutter_test/flutter_test.dart';
import 'package:primitives/primitives.dart';
import 'package:secrets/secrets.dart';
import 'package:secrets/storage.dart';

import 'support/view_fixture.dart';

/// A cleanup owed for a removed wallet's incarnation is claimed before it
/// runs; a registration of the wallet supersedes it until then, and waits out
/// a running one.
void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  late ViewFixture fixture;
  late SecretsInventory inventory;
  final watch = viewWallet('watch');

  setUp(() async {
    fixture = await ViewFixture.create();
    inventory = ok(
      await SecretsInventory.open(
        file: fixture.file,
        admission: fixture.admission,
        authority: SessionAuthority(),
      ),
    );
    ok(await inventory.registerWallet(watch));
    expect(
      ok(await inventory.removeWallet(watch.id, nativeGeneration: 5)),
      WalletRemoval.rowDeleted,
    );
  });

  tearDown(() async {
    await inventory.close();
    await fixture.close();
  });

  test('a registration supersedes a cleanup not yet run', () async {
    ok(await inventory.registerWallet(watch));
    expect(
      ok(await inventory.claimNativeCleanup(watch.id, 5, reclaim: false)),
      isFalse,
    );
    expect(ok(await inventory.pendingNativeCleanups()), isEmpty);
  });

  test('a registration waits out a running cleanup', () async {
    expect(
      ok(await inventory.claimNativeCleanup(watch.id, 5, reclaim: false)),
      isTrue,
    );
    expect(
      ok(await inventory.claimNativeCleanup(watch.id, 5, reclaim: false)),
      isFalse,
      reason: 'one run at a time',
    );
    expect(
      (await inventory.registerWallet(watch) as Err).failure,
      isA<StoreSecretFailure>(),
    );
    ok(await inventory.nativeCleanupDone(watch.id, 5));
    ok(await inventory.registerWallet(watch));
  });

  test('a start reclaims what a stopped run left claimed', () async {
    ok(await inventory.claimNativeCleanup(watch.id, 5, reclaim: false));
    expect(
      ok(await inventory.claimNativeCleanup(watch.id, 5, reclaim: true)),
      isTrue,
    );
  });
}
