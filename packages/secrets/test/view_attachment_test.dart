import 'package:flutter_test/flutter_test.dart';
import 'package:primitives/primitives.dart';
import 'package:secrets/secrets.dart'
    show SecretFailure, SecretNotFoundFailure, Secrets;
import 'package:secrets/storage.dart';

import 'support/view_fixture.dart';

void main() => multiViewSuite(_suite);

void _suite() {
  TestWidgetsFlutterBinding.ensureInitialized();

  late ViewFixture fixture;
  late SessionAuthority authority;
  late SecretsInventory inventory;
  late Secrets secrets;
  late RegisteredWallet owned;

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
    secrets = Secrets(
      scratchDirectory: () async => fixture.directory.path,
      authority: authority,
    );
    authority.grant('all');
    final seed = ok(await secrets.generate()).id;
    owned = viewWallet('owned', signer: 'local', fingerprint: seed.hex);
    ok(await inventory.registerWallet(owned));
  });

  tearDown(() async {
    await inventory.close();
    await fixture.close();
  });

  test('a view cannot claim the secret another view holds by naming its '
      'fingerprint', () async {
    authority.grant('b');
    // A second wallet that only repeats the public fingerprint of view A's
    // seed: it must not make that seed a member of view B.
    final claim = viewWallet(
      'claim',
      signer: 'local',
      fingerprint: present(owned.secretFingerprint),
      network: 'bitcoinRegtest',
    );
    final result = await inventory.registerWallet(claim);
    expect(
      (result as Err<void, SecretFailure>).failure,
      isA<SecretNotFoundFailure>(),
    );
    expect(ok(await inventory.listWallets()), isEmpty);
    expect(ok(await inventory.referencedFingerprints()), isEmpty);
    expect(ok(await inventory.findWallet(owned.id)), isNull);

    authority.grant('all');
    expect(ok(await inventory.listWallets()).map((w) => w.id), [owned.id]);
  });

  test('a secret still registers in the view that holds it', () async {
    final sibling = viewWallet(
      'sibling',
      signer: 'local',
      fingerprint: present(owned.secretFingerprint),
      network: 'bitcoinMainnet',
    );
    ok(await inventory.registerWallet(sibling));
    expect(ok(await inventory.listWallets()), hasLength(2));
  });

  test('a secret whose words the session supplied registers in the active '
      'view', () async {
    authority.grant('b');
    final fresh = ok(await secrets.generate()).id;
    ok(
      await inventory.registerWallet(
        viewWallet('fresh', signer: 'local', fingerprint: fresh.hex),
      ),
    );
    expect(ok(await inventory.referencedFingerprints()), [fresh]);
  });

  test('a fingerprint the session never proved is refused, held by no view '
      'or not', () async {
    authority.grant('b');
    final result = await inventory.registerWallet(
      viewWallet('named', signer: 'local', fingerprint: 'bbbbbbbb'),
    );
    expect(
      (result as Err<void, SecretFailure>).failure,
      isA<SecretNotFoundFailure>(),
    );
    expect(ok(await inventory.listWallets()), isEmpty);
  });
}
