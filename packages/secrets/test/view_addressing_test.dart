import 'package:flutter_test/flutter_test.dart';
import 'package:primitives/primitives.dart';
import 'package:secrets/secrets.dart' show Secrets;
import 'package:secrets/storage.dart';

import 'support/view_fixture.dart';

void main() => multiViewSuite(_suite);

void _suite() {
  TestWidgetsFlutterBinding.ensureInitialized();

  late ViewFixture fixture;
  late SessionAuthority authority;
  late SecretsInventory inventory;
  final aPublic = viewWallet('a-public');
  late RegisteredWallet aLocal;
  final bPublic = viewWallet('b-public');
  late RegisteredWallet bLocal;

  setUp(() async {
    fixture = await ViewFixture.create();
    await fixture.sql([
      "INSERT INTO views (id, name, background_enabled) VALUES ('b', 'B', 1)",
    ]);
    authority = SessionAuthority();
    inventory = ok(
      await SecretsInventory.open(
        file: fixture.file,
        admission: fixture.admission,
        authority: authority,
      ),
    );
    // A view takes a seed only with words supplied in the session.
    final secrets = Secrets(
      scratchDirectory: () async => fixture.directory.path,
      authority: authority,
    );
    authority.grant('all');
    final a = ok(await secrets.generate()).id;
    aLocal = viewWallet('a-local', signer: 'local', fingerprint: a.hex);
    ok(await inventory.registerWallet(aPublic));
    ok(await inventory.registerWallet(aLocal));
    authority.grant('b');
    final b = ok(await secrets.generate()).id;
    bLocal = viewWallet('b-local', signer: 'local', fingerprint: b.hex);
    ok(await inventory.registerWallet(bPublic));
    ok(await inventory.registerWallet(bLocal));
  });

  tearDown(() async {
    await inventory.close();
    await fixture.close();
  });

  Future<List<String>> ids() async =>
      ok(await inventory.listWallets()).map((w) => w.id).toList();

  test('every read of the active view stays inside it', () async {
    expect(await ids(), [bLocal.id, bPublic.id]..sort());
    expect(ok(await inventory.findWallet(aPublic.id)), isNull);
    expect(ok(await inventory.findWallet(bPublic.id)), isNotNull);
    expect(await inventory.readWallet(aLocal.id), isA<Err>());
    expect(ok(await inventory.referencedFingerprints()).map((f) => f.hex), [
      bLocal.secretFingerprint,
    ]);
    expect(
      ok(await inventory.listDescriptors()).map((d) => d.id),
      [bLocal.id, bPublic.id]..sort(),
    );
    expect(
      ok(await inventory.walletsForNetwork(BitcoinNetwork.testnet)).wallets
          .map((w) => w.id),
      [bLocal.id, bPublic.id]..sort(),
    );

    authority.grant('all');
    expect(await ids(), [aLocal.id, aPublic.id]..sort());
  });

  test('a write names no view and cannot reach another one', () async {
    expect(
      await inventory.setWalletProperties(
        id: aPublic.id,
        label: 'taken',
        birthday: null,
        isDefault: false,
      ),
      isA<Err>(),
    );
    expect(await inventory.removeWallet(aPublic.id), isA<Err>());
    authority.grant('all');
    final wallet = present(ok(await inventory.findWallet(aPublic.id)));
    expect(wallet.label, 'label-a-public');
  });

  test('the foreground sees only its own view while the background sees every '
      'view that allows it', () async {
    ok(await inventory.setBackgroundEnabled(false));
    final background = ok(
      await BackgroundWalletDescriptors.open(
        file: fixture.file,
        admission: fixture.admission,
      ),
    );
    try {
      final list = ok(await background.list());
      expect(list.map((d) => d.id), [aLocal.id, aPublic.id]..sort());
    } finally {
      await background.close();
    }
  });
}
