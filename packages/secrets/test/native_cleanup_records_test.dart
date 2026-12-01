import 'package:flutter_test/flutter_test.dart';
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

  test('a registration of the wallet leaves its owed cleanup alone, and the '
      'cleanup clears only its own generation', () async {
    // The outcome never depends on the cleanup's progress: the runtime gives
    // the registration a new incarnation and the cleanup proceeds.
    ok(await inventory.registerWallet(watch));
    expect(
      ok(await inventory.pendingNativeCleanups()).map((c) => c.generation),
      [5],
    );
    expect(
      ok(await inventory.removeWallet(watch.id, nativeGeneration: 6)),
      WalletRemoval.rowDeleted,
    );
    ok(await inventory.nativeCleanupDone(watch.id, 5));
    expect(
      ok(await inventory.pendingNativeCleanups()).map((c) => c.generation),
      [6],
    );
  });
}
