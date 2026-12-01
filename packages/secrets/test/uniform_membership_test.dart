import 'package:flutter_test/flutter_test.dart';
import 'package:primitives/primitives.dart';
import 'package:secrets/secrets.dart';
import 'package:secrets/storage.dart';

import 'support/view_fixture.dart';

const _words = [
  'abandon', 'abandon', 'abandon', 'abandon', 'abandon', 'abandon', //
  'abandon', 'abandon', 'abandon', 'abandon', 'abandon', 'about',
];

/// With one view, as in every release build, registering and removing wallets
/// keeps its previous outcomes and leaves the same rows and memberships.
void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  late ViewFixture fixture;
  late SessionAuthority authority;
  late SecretsInventory inventory;
  late Secrets secrets;

  setUp(() async {
    fixture = await ViewFixture.create();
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
  });

  tearDown(() async {
    await inventory.close();
    await fixture.close();
  });

  test('a duplicate seed or wallet is refused as before', () async {
    final seed = ok(
      await secrets.import(words: _words, language: Language.english),
    ).id;
    final again = await secrets.import(
      words: _words,
      language: Language.english,
    );
    expect(
      (again as Err<Secret, SecretFailure>).failure,
      isA<SecretAlreadyExistsFailure>(),
    );
    final local = viewWallet('mine', signer: 'local', fingerprint: seed.hex);
    ok(await inventory.registerWallet(local));
    expect(
      (await inventory.registerWallet(local) as Err).failure,
      isA<WalletAlreadyRegisteredFailure>(),
    );
  });

  test('removing wallets deletes their rows and keeps the seed membership, '
      'and no other view keeps them', () async {
    final seed = ok(await secrets.generate()).id;
    final local = viewWallet('mine', signer: 'local', fingerprint: seed.hex);
    final sibling = viewWallet(
      'sibling',
      signer: 'local',
      fingerprint: seed.hex,
      network: 'bitcoinMainnet',
    );
    final watch = viewWallet('watch');
    for (final wallet in [local, sibling, watch]) {
      ok(await inventory.registerWallet(wallet));
    }
    // With one view the row always goes, so the caller deletes native state.
    expect(
      ok(await inventory.removeWallet(local.id)),
      WalletRemoval.rowDeleted,
    );
    expect(
      ok(await inventory.removeWallet(watch.id)),
      WalletRemoval.rowDeleted,
    );
    expect(await fixture.walletRows(), {sibling.id});
    expect(await fixture.members(), {('all', 'secret:${seed.hex}')});
    ok(await inventory.removeWallet(sibling.id));
    expect(await fixture.walletRows(), isEmpty);
    expect(await fixture.members(), {('all', 'secret:${seed.hex}')});
    ok(await inventory.registerWallet(local));
    expect(ok(await inventory.listWallets()).map((w) => w.id), [local.id]);
  });

  test('a local wallet registers without the session proving its seed, as '
      'before', () async {
    ok(
      await inventory.registerWallet(
        viewWallet('named', signer: 'local', fingerprint: 'bbbbbbbb'),
      ),
    );
    expect(await fixture.members(), {('all', 'secret:bbbbbbbb')});
  });

  test('a lookup finds the stored words, as before', () async {
    final seed = ok(
      await secrets.import(words: _words, language: Language.english),
    ).id;
    final found = ok(
      await secrets.find(words: _words, language: Language.english),
    );
    expect(found?.id, seed);
    expect(
      ok(await secrets.contains(words: _words, language: Language.english)),
      isTrue,
    );
  });
}
