// Two inventories derive and register seeds; the parallel multi-view run can
// outlast the default 30 seconds.
@Timeout(Duration(minutes: 3))
library;

import 'package:flutter_test/flutter_test.dart';
import 'package:primitives/primitives.dart';
import 'package:secrets/custody.dart';
import 'package:secrets/secrets.dart';
import 'package:secrets/src/public/secrets_inventory.dart'
    show SeedDeletion, SeedDeletionClaim, viewCustodyOf;
import 'package:flutter_secure_storage_platform_interface/flutter_secure_storage_platform_interface.dart'
    show FlutterSecureStoragePlatform;
import 'package:secrets/storage.dart';
import 'package:secrets/testing.dart' show FakeSecureStoragePlatform;

import 'support/view_fixture.dart';

/// A seed loses its words only under one durable decision that no later
/// membership can slip past, and the view that deleted it never regains it.
void main() => multiViewSuite(_suite);

final class _Evidence implements InventoryBackupVerification {
  bool tested = true;

  /// Runs once at the next verification, between a deletion's first reads
  /// and its decision.
  Future<void> Function()? meanwhile;

  @override
  Future<Result<BackupProof, SecretFailure>> verify(
    Fingerprint secret, {
    ({String walletId, bool regtest})? replacingWallet,
    String? view,
  }) async {
    if (meanwhile case final run?) {
      meanwhile = null;
      await run();
    }
    return Ok(tested ? BackupProof.verified : BackupProof.missing);
  }
}

const _words = [
  'legal', 'winner', 'thank', 'year', 'wave', 'sausage', //
  'worth', 'useful', 'legal', 'winner', 'thank', 'yellow',
];

RegisteredWallet _wallet(Fingerprint seed, [String name = 'mine']) =>
    viewWallet(name, signer: 'local', fingerprint: seed.hex);

final class _Connection {
  final SessionAuthority authority;
  final SecretsInventory inventory;
  final Secrets secrets;
  final SeedReferences references;

  _Connection(this.authority, this.inventory, this.secrets, this.references);

  static Future<_Connection> open(
    ViewFixture fixture,
    _Evidence evidence,
  ) async {
    final authority = SessionAuthority();
    final inventory = ok(
      await SecretsInventory.open(
        file: fixture.file,
        admission: fixture.admission,
        authority: authority,
        backupVerification: evidence,
      ),
    );
    return _Connection(
      authority,
      inventory,
      Secrets(
        scratchDirectory: () async => fixture.directory.path,
        authority: authority,
      ),
      SeedReferences.forInventory(
        inventory,
        admission: SqliteParentCustodyAdmission(
          directory: () async => fixture.directory.path,
          mayCreate: true,
        ),
        backupVerification: evidence,
      ),
    );
  }

  Future<Fingerprint> takeWords() async =>
      switch (await secrets.import(words: _words, language: Language.english)) {
        Ok(:final value) => value.id,
        Err(failure: SecretAlreadyExistsFailure(:final id)) => id,
        Err(:final failure) => fail('import failed: $failure'),
      };
}

void _suite() {
  TestWidgetsFlutterBinding.ensureInitialized();

  late ViewFixture fixture;
  late _Evidence evidence;
  late _Connection first;
  late _Connection second;

  setUp(() async {
    fixture = await ViewFixture.create();
    await fixture.sql([
      "INSERT INTO views (id, name, background_enabled) VALUES ('b', 'B', 1)",
    ]);
    evidence = _Evidence();
    first = await _Connection.open(fixture, evidence);
    second = await _Connection.open(fixture, evidence);
  });

  tearDown(() async {
    await first.inventory.close();
    await second.inventory.close();
    await fixture.close();
  });

  test('a registration committed on another connection before the '
      'decision keeps the words', () async {
    final seed = await first.takeWords();
    second.authority.grant('b');
    await second.takeWords();
    ok(await second.inventory.registerWallet(_wallet(seed)));
    final decided = ok(
      await viewCustodyOf(first.inventory)
          .decide(seed, referencedElsewhere: false),
    );
    expect(decided, SeedDeletion.left);
    expect(ok(await second.secrets.fetch(seed)).id, seed);
  });

  /// Whether the keystore still holds [_words]' entry, whatever any view
  /// may see of it.
  Future<bool> stored() async =>
      (FlutterSecureStoragePlatform.instance as FakeSecureStoragePlatform)
          .entries
          .keys
          .any((key) => key.startsWith('seed_'));

  Future<int> pendingRows() =>
      fixture.count('SELECT COUNT(*) AS n FROM pending_seed_deletions');

  test('words proved on another connection after the decision supersede a '
      'deletion not yet running', () async {
    final seed = await first.takeWords();
    final decided = ok(
      await viewCustodyOf(first.inventory)
          .decide(seed, referencedElsewhere: false),
    );
    expect(decided, SeedDeletion.pending);
    second.authority.grant('b');
    await second.takeWords();
    ok(await second.inventory.registerWallet(_wallet(seed)));
    await first.references.finishPendingDeletions();
    expect(await stored(), isTrue);
    expect(await pendingRows(), 0);
    expect(ok(await second.secrets.fetch(seed)).id, seed);
  });

  test('a running deletion reads as absent, and one stopped after its claim '
      'is finished under the lease at the next start', () async {
    final seed = await first.takeWords();
    ok(
      await viewCustodyOf(first.inventory)
          .decide(seed, referencedElsewhere: false),
    );
    // The process claims the deletion, then stops before the words go.
    await fixture.sql(['UPDATE pending_seed_deletions SET claimed = 1']);
    second.authority.grant('b');
    await second.takeWords();
    expect(
      (await second.inventory.registerWallet(_wallet(seed)) as Err).failure,
      isA<SecretNotFoundFailure>(),
    );
    await first.inventory.close();
    first = await _Connection.open(fixture, evidence);
    await first.references.finishPendingDeletions();
    expect(await stored(), isFalse);
    expect(await pendingRows(), 0);
  });

  test('a delayed run never deletes words registered again after another run '
      'finished', () async {
    final seed = await first.takeWords();
    ok(
      await viewCustodyOf(first.inventory)
          .decide(seed, referencedElsewhere: false),
    );
    expect(
      ok(
        await viewCustodyOf(first.inventory)
            .finishDeletion(seed, reclaim: false),
      ),
      SeedDeletionClaim.claimed,
    );
    second.authority.grant('b');
    await second.takeWords();
    ok(await second.inventory.registerWallet(_wallet(seed)));
    expect(
      ok(
        await viewCustodyOf(second.inventory)
            .finishDeletion(seed, reclaim: false),
      ),
      SeedDeletionClaim.gone,
    );
    expect(ok(await second.secrets.fetch(seed)).id, seed);
  });

  test('a view that deleted a seed does not regain it when another view '
      'imports the same words, and leave and trash read the same', () async {
    // All holds the seed, removes its last wallet, then deletes the seed.
    final seed = await first.takeWords();
    ok(await first.inventory.registerWallet(_wallet(seed)));
    ok(await first.inventory.removeWallet(_wallet(seed).id));
    ok(await first.references.deleteUnreferenced(first.secrets, seed));
    final afterTrash = await first.secrets.fetch(seed);
    second.authority.grant('b');
    await second.takeWords();
    ok(await second.inventory.registerWallet(_wallet(seed)));
    final afterImport = await first.secrets.fetch(seed);
    expect(ok(await first.inventory.listWallets()), isEmpty);
    expect(
      (await first.inventory.registerWallet(
        _wallet(seed, 'claim'),
      ) as Err).failure,
      isA<SecretNotFoundFailure>(),
    );
    // Now B holds it: deleting it from All only leaves, with the same reading.
    // The first deletion left its custody record deleted, so this one asks
    // for the reconciliation a manual deletion does.
    await first.takeWords();
    ok(
      await first.references.deleteUnreferenced(
        first.secrets,
        seed,
        reconcileBeforeDelete: true,
      ),
    );
    final afterLeave = await first.secrets.fetch(seed);
    String reading(Result<Secret, SecretFailure> result) => switch (result) {
      Ok() => 'found',
      Err(:final failure) => '${failure.runtimeType}: ${failure.logMessage}',
    };
    expect(afterTrash, isA<Err<Secret, SecretFailure>>());
    expect(
      [reading(afterImport), reading(afterLeave)],
      [reading(afterTrash), reading(afterTrash)],
    );
  });

  test('a leftover membership with no words and no wallet never blocks a '
      'view', () async {
    await fixture.sql([
      "INSERT INTO view_members (view_id, member) VALUES ('b', 'secret:deadbeef')",
    ]);
    final administration = present(first.inventory.openedViews).administration;
    ok(await administration.delete(const ViewId('b')));
  });

  test('a view listing a wallet no other opened view lists stays, and once '
      'views share it the seed can be deleted afterwards', () async {
    final seed = await first.takeWords();
    ok(await first.inventory.registerWallet(_wallet(seed)));
    final opened = present(first.inventory.openedViews);
    // B lists a watch-only wallet no other view lists.
    ok(await opened.activate(const ViewId('b')));
    ok(await first.inventory.registerWallet(viewWallet('watch')));
    ok(await opened.activate(const ViewId('all')));
    expect(
      (await opened.administration.delete(const ViewId('b')) as Err).failure,
      isA<ViewHoldsSecretsFailure>(),
    );
    // Work takes the seed with its wallet: All can go, and no row is left
    // that no view reaches.
    final work = ok(
      await opened.administration.create(name: 'Work', secrets: {seed}),
    );
    ok(await opened.activate(work.id));
    ok(await opened.administration.delete(const ViewId('all')));
    expect(
      ok(await first.inventory.removeWallet(_wallet(seed).id)),
      WalletRemoval.rowDeleted,
    );
    ok(await first.references.deleteUnreferenced(first.secrets, seed));
    expect(
      ok(
        await first.secrets.contains(words: _words, language: Language.english),
      ),
      isFalse,
    );
  });

  test('a seed with a passphrase is proved only with its passphrase', () async {
    ok(await first.inventory.setCredential('1111'));
    evidence.tested = false;
    final seed = ok(
      await first.secrets.import(
        words: _words,
        language: Language.english,
        passphrase: 'pass',
      ),
    );
    ok(await seed.verify.mnemonic(_words));
    expect(
      (await first.inventory.registerWallet(_wallet(seed.id)) as Err).failure,
      isA<BackupRequiredFailure>(),
    );
    expect(ok(await seed.verify.passphrase('wrong')), isFalse);
    expect(
      (await first.inventory.registerWallet(_wallet(seed.id)) as Err).failure,
      isA<BackupRequiredFailure>(),
    );
    ok(await seed.verify.passphrase('pass'));
    ok(await first.inventory.registerWallet(_wallet(seed.id)));
  });

  test('a proof another connection holds from before a deletion no longer '
      'registers the seed', () async {
    final seed = await first.takeWords();
    ok(await first.inventory.registerWallet(_wallet(seed)));
    second.authority.grant('b');
    // B's session proved the words before the deletion.
    await second.takeWords();
    ok(await first.inventory.removeWallet(_wallet(seed).id));
    ok(await first.references.deleteUnreferenced(first.secrets, seed));
    expect(
      (await second.inventory.registerWallet(_wallet(seed)) as Err).failure,
      isA<SecretNotFoundFailure>(),
    );
    // The revision, not a clock, decides: words supplied again prove the seed
    // under the current revision.
    expect(
      await fixture.count('SELECT revision AS n FROM seed_revocations'),
      greaterThan(0),
    );
    await second.takeWords();
    ok(await second.inventory.registerWallet(_wallet(seed)));
  });

  test('a handle taken before its view left the seed reads the same whether '
      'or not another view still holds it', () async {
    final readings = <bool, String>{};
    for (final held in [false, true]) {
      await first.inventory.close();
      await second.inventory.close();
      await fixture.close();
      fixture = await ViewFixture.create();
      await fixture.sql([
        "INSERT INTO views (id, name, background_enabled) VALUES ('b', 'B', 1)",
      ]);
      first = await _Connection.open(fixture, evidence);
      second = await _Connection.open(fixture, evidence);
      final seed = await first.takeWords();
      ok(await first.inventory.registerWallet(_wallet(seed)));
      if (held) {
        second.authority.grant('b');
        await second.takeWords();
        ok(await second.inventory.registerWallet(_wallet(seed, 'theirs')));
      }
      final handle = ok(await first.secrets.fetch(seed));
      ok(await first.inventory.removeWallet(_wallet(seed).id));
      ok(await first.references.deleteUnreferenced(first.secrets, seed));
      readings[held] = switch (await handle.verify.mnemonic(_words)) {
        Ok(:final value) => 'ok $value',
        Err(:final failure) => '${failure.runtimeType}: ${failure.logMessage}',
      };
    }
    expect(readings[true], readings[false]);
    expect(readings[false], startsWith('SecretNotFoundFailure'));
  });

  test('words pending deletion are absent to every lookup', () async {
    final seed = await first.takeWords();
    ok(
      await viewCustodyOf(first.inventory)
          .decide(seed, referencedElsewhere: false),
    );
    second.authority.grant('b');
    expect(
      ok(
        await second.secrets.contains(
          words: _words,
          language: Language.english,
        ),
      ),
      isFalse,
    );
    expect(
      ok(
        await first.secrets.contains(words: _words, language: Language.english),
      ),
      isFalse,
    );
    expect(await stored(), isTrue, reason: 'still in the keystore');
  });

  test('a keystore that refuses the deletion reads the same as leaving the '
      'seed', () async {
    final outcomes = <bool, String>{};
    for (final held in [false, true]) {
      await first.inventory.close();
      await second.inventory.close();
      await fixture.close();
      fixture = await ViewFixture.create();
      await fixture.sql([
        "INSERT INTO views (id, name, background_enabled) VALUES ('b', 'B', 1)",
      ]);
      first = await _Connection.open(fixture, evidence);
      second = await _Connection.open(fixture, evidence);
      final seed = await first.takeWords();
      ok(await first.inventory.registerWallet(_wallet(seed)));
      if (held) {
        second.authority.grant('b');
        await second.takeWords();
        ok(await second.inventory.registerWallet(_wallet(seed, 'theirs')));
      }
      ok(await first.inventory.removeWallet(_wallet(seed).id));
      (FlutterSecureStoragePlatform.instance as FakeSecureStoragePlatform)
              .writesFail =
          true;
      outcomes[held] = switch (await first.references.deleteUnreferenced(
        first.secrets,
        seed,
      )) {
        Ok() => 'ok',
        Err(:final failure) => '${failure.runtimeType}',
      };
      (FlutterSecureStoragePlatform.instance as FakeSecureStoragePlatform)
              .writesFail =
          false;
    }
    expect(outcomes[true], outcomes[false]);
    expect(outcomes[false], 'ok');
  });

  test('a registration resting on words no longer stored is refused under '
      'the write lock', () async {
    second.authority.grant('b');
    final seed = await second.takeWords();
    // The words disappear between the proof and the registration.
    (FlutterSecureStoragePlatform.instance as FakeSecureStoragePlatform).entries
        .remove('seed_${seed.hex}');
    expect(
      (await second.inventory.registerWallet(_wallet(seed)) as Err).failure,
      isA<SecretNotFoundFailure>(),
    );
  });

  for (final carried in [true, false]) {
    test('a seed deletion ${carried ? 'carried' : 'started'} in one view '
        'never decides in the view that replaced it', () async {
      final seed = await first.takeWords();
      ok(await first.inventory.registerWallet(_wallet(seed)));
      ok(await first.inventory.removeWallet(_wallet(seed).id));
      final started = present(first.authority.current);
      // B, opened in the same session as All, holds the seed too, no wallet.
      final opened = present(first.inventory.openedViews);
      ok(await opened.administration.attach(seed, to: const ViewId('b')));
      // The switch lands after the deletion's first reads, before its
      // decision: only the decision's own session check can refuse it.
      evidence.meanwhile = () async =>
          ok(await opened.activate(const ViewId('b')));
      expect(
        await first.references.deleteUnreferenced(
          first.secrets,
          seed,
          session: carried ? started : null,
        ),
        isA<Err<void, ParentCustodyFailure>>(),
      );
      expect(evidence.meanwhile, isNull, reason: 'the reads passed');
      expect(ok(await first.secrets.fetch(seed)).id, seed, reason: 'B kept it');
    });
  }

  test('a seed deletion asked while locked is refused, not run after the '
      'next unlock', () async {
    final seed = await first.takeWords();
    ok(await first.inventory.registerWallet(_wallet(seed)));
    ok(await first.inventory.removeWallet(_wallet(seed).id));
    final view = present(first.authority.current).activeView;
    first.authority.revoke();
    final deletion = first.references.deleteUnreferenced(first.secrets, seed);
    first.authority.grant(view);
    expect(await deletion, isA<Err<void, ParentCustodyFailure>>());
    expect(ok(await first.secrets.fetch(seed)).id, seed);
  });

  test('a view that left a shared seed finds its words no more than after '
      'an unshared deletion', () async {
    final readings = <bool, String>{};
    for (final held in [false, true]) {
      await first.inventory.close();
      await second.inventory.close();
      await fixture.close();
      fixture = await ViewFixture.create();
      await fixture.sql([
        "INSERT INTO views (id, name, background_enabled) VALUES ('b', 'B', 1)",
      ]);
      first = await _Connection.open(fixture, evidence);
      second = await _Connection.open(fixture, evidence);
      final seed = await first.takeWords();
      ok(await first.inventory.registerWallet(_wallet(seed)));
      if (held) {
        second.authority.grant('b');
        await second.takeWords();
        ok(await second.inventory.registerWallet(_wallet(seed, 'theirs')));
      }
      ok(await first.inventory.removeWallet(_wallet(seed).id));
      ok(await first.references.deleteUnreferenced(first.secrets, seed));
      final found = ok(
        await first.secrets.find(words: _words, language: Language.english),
      );
      readings[held] = found == null ? 'absent' : 'found';
    }
    expect(readings[true], readings[false]);
    expect(readings[false], 'absent');
  });

  test('a detached seed comes back only on words supplied anew', () async {
    final seed = await first.takeWords();
    ok(await first.inventory.registerWallet(_wallet(seed)));
    final opened = present(first.inventory.openedViews);
    ok(await opened.administration.attach(seed, to: const ViewId('b')));
    ok(await opened.administration.detach(seed));
    expect(
      (await first.inventory.registerWallet(
        _wallet(seed, 'again'),
      ) as Err).failure,
      isA<SecretNotFoundFailure>(),
    );
    await first.takeWords();
    ok(await first.inventory.registerWallet(_wallet(seed, 'again')));
  });

  test('an owner outside the inventory that refers to the seed after the '
      'decision keeps its words', () async {
    final seed = await first.takeWords();
    ok(await first.inventory.registerWallet(_wallet(seed)));
    ok(await first.inventory.removeWallet(_wallet(seed).id));
    // Ark creates an account for the seed while the deletion is decided.
    final owner = _LateOwner(seed, after: 2);
    first.references.register(owner);
    ok(await first.references.deleteUnreferenced(first.secrets, seed));
    expect(await stored(), isTrue);
    expect(await pendingRows(), 0);
  });
}

/// An owner outside the inventory that starts referring to [seed] after
/// [after] reads.
final class _LateOwner implements SeedReferencePort {
  final Fingerprint seed;
  final int after;
  var _reads = 0;

  _LateOwner(this.seed, {required this.after});

  @override
  Future<Result<Set<Fingerprint>, Failure>> getCustodyFingerprints() async =>
      Ok(++_reads > after ? {seed} : const <Fingerprint>{});
}
