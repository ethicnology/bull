import 'package:flutter_test/flutter_test.dart';
import 'package:primitives/primitives.dart';
import 'package:secrets/custody.dart';
import 'package:secrets/secrets.dart';
import 'package:secrets/storage.dart';

import 'support/view_fixture.dart';

/// Deleting a seed from the view in use reads the same whether or not a view
/// the session did not open still holds it, and never deletes the words while
/// one does.
void main() => multiViewSuite(_suite);

final class _Evidence implements InventoryBackupVerification {
  final Set<Fingerprint> tested = {};

  @override
  Future<Result<BackupProof, SecretFailure>> verify(
    Fingerprint secret, {
    ({String walletId, bool regtest})? replacingWallet,
    String? view,
  }) async =>
      Ok(tested.contains(secret) ? BackupProof.verified : BackupProof.missing);
}

final class _Installation {
  final ViewFixture fixture;
  final SessionAuthority authority;
  final SecretsInventory inventory;
  final Secrets secrets;
  final SeedReferences references;
  final _Evidence evidence;
  final Fingerprint seed;

  _Installation._(
    this.fixture,
    this.authority,
    this.inventory,
    this.secrets,
    this.references,
    this.evidence,
    this.seed,
  );

  /// View All holds a seed and one wallet of it. With [held], view B, which
  /// the session never opens here, holds the seed and lists that wallet too.
  static Future<_Installation> create({required bool held}) async {
    final fixture = await ViewFixture.create();
    await fixture.sql([
      "INSERT INTO views (id, name, background_enabled) VALUES ('b', 'B', 1)",
    ]);
    final authority = SessionAuthority();
    final evidence = _Evidence();
    final inventory = ok(
      await SecretsInventory.open(
        file: fixture.file,
        admission: fixture.admission,
        authority: authority,
        backupVerification: evidence,
      ),
    );
    final secrets = Secrets(
      scratchDirectory: () async => fixture.directory.path,
      authority: authority,
    );
    authority.grant('all');
    final seed = ok(await secrets.generate()).id;
    ok(await inventory.registerWallet(_wallet(seed)));
    if (held) {
      await fixture.sqlWhileOpen(inventory, [
        "INSERT INTO view_members (view_id, member) VALUES ('b', 'secret:${seed.hex}')",
        'INSERT INTO wallet_members (view_id, wallet_id, label, birthday, '
            "is_default) VALUES ('b', '${_wallet(seed).id}', NULL, NULL, 0)",
      ]);
    }
    final references = SeedReferences.forInventory(
      inventory,
      admission: SqliteParentCustodyAdmission(
        directory: () async => fixture.directory.path,
        mayCreate: true,
      ),
      backupVerification: evidence,
    );
    return _Installation._(
      fixture,
      authority,
      inventory,
      secrets,
      references,
      evidence,
      seed,
    );
  }

  Future<void> close() async {
    await inventory.close();
    await fixture.close();
  }
}

RegisteredWallet _wallet(Fingerprint seed) =>
    viewWallet('mine', signer: 'local', fingerprint: seed.hex);

String _outcome(Result<Object?, Failure> result) => switch (result) {
  Ok() => 'ok',
  Err(:final failure) => failure.runtimeType.toString(),
};

void _suite() {
  TestWidgetsFlutterBinding.ensureInitialized();

  Future<List<Object?>> uniform(
    Future<List<Object?>> Function(_Installation installation) steps,
  ) async {
    final transcripts = <bool, List<Object?>>{};
    for (final held in [false, true]) {
      final installation = await _Installation.create(held: held);
      try {
        transcripts[held] = await steps(installation);
      } finally {
        await installation.close();
      }
    }
    expect(transcripts[true], transcripts[false]);
    return transcripts[false] ?? const [];
  }

  Future<List<Object?>> deleteFromView(
    _Installation installation, {
    required bool tested,
  }) async {
    if (tested) installation.evidence.tested.add(installation.seed);
    final seed = installation.seed;
    final referenced = _outcome(
      await installation.references.deleteUnreferenced(
        installation.secrets,
        seed,
      ),
    );
    ok(await installation.inventory.removeWallet(_wallet(seed).id));
    final deleted = _outcome(
      await installation.references.deleteUnreferenced(
        installation.secrets,
        seed,
      ),
    );
    final listed = [
      for (final entry in ok(await installation.secrets.list()))
        if (entry is Secret && entry.id == seed) 'this seed',
    ];
    return [
      referenced,
      deleted,
      listed,
      ok(await installation.secrets.exists(seed)),
      ok(await installation.inventory.listWallets()).length,
    ];
  }

  test('a seed only another view still holds leaves this view as a deleted '
      'one does', () async {
    final transcript = await uniform(
      (installation) => deleteFromView(installation, tested: true),
    );
    expect(transcript, [
      'ParentCustodyReferencedFailure',
      'ok',
      <String>[],
      false,
      0,
    ]);
  });

  test('without a tested backup the refusal is the same', () async {
    final transcript = await uniform(
      (installation) => deleteFromView(installation, tested: false),
    );
    expect(transcript, [
      'ParentCustodyReferencedFailure',
      'ParentCustodyBackupRequiredFailure',
      ['this seed'],
      true,
      0,
    ]);
  });

  test(
    'the view that still holds the seed keeps its words and its wallet',
    () async {
      final installation = await _Installation.create(held: true);
      addTearDown(installation.close);
      await deleteFromView(installation, tested: true);
      installation.authority.grant('b');
      expect(
        ok(await installation.secrets.fetch(installation.seed)).id,
        installation.seed,
      );
      expect(ok(await installation.inventory.listWallets()).map((w) => w.id), [
        _wallet(installation.seed).id,
      ]);
    },
  );

  test('another owner\'s reference to a seed only other views hold neither '
      'counts nor refuses', () async {
    final transcripts = <bool, List<Object?>>{};
    for (final held in [false, true]) {
      final fixture = await ViewFixture.create();
      await fixture.sql([
        "INSERT INTO views (id, name, background_enabled) VALUES ('b', 'B', 1)",
      ]);
      final authority = SessionAuthority();
      final evidence = _Evidence();
      final inventory = ok(
        await SecretsInventory.open(
          file: fixture.file,
          admission: fixture.admission,
          authority: authority,
          backupVerification: evidence,
        ),
      );
      try {
        final secrets = Secrets(
          scratchDirectory: () async => fixture.directory.path,
          authority: authority,
        );
        authority.grant('b');
        final seed = ok(await secrets.generate()).id;
        if (held) ok(await inventory.registerWallet(_wallet(seed)));
        final references = SeedReferences.forInventory(
          inventory,
          admission: SqliteParentCustodyAdmission(
            directory: () async => fixture.directory.path,
            mayCreate: true,
          ),
          backupVerification: evidence,
        );
        // An installation-wide owner, as Ark accounts are, refers to the
        // seed of view B.
        if (held) references.register(_Owner({seed}));
        authority.grant('all');
        transcripts[held] = [
          ok(await references.isReferenced(seed)),
          _outcome(await references.deleteUnreferenced(secrets, seed)),
        ];
      } finally {
        await inventory.close();
        await fixture.close();
      }
    }
    expect(transcripts[true], transcripts[false]);
    expect(transcripts[false], [false, 'ParentCustodyBackupRequiredFailure']);
  });

  test('words of a seed only an unopened view holds are never deleted, and '
      'the deletion reads the same', () async {
    const words = [
      'legal', 'winner', 'thank', 'year', 'wave', 'sausage', //
      'worth', 'useful', 'legal', 'winner', 'thank', 'yellow',
    ];
    final transcripts = <bool, List<Object?>>{};
    for (final held in [false, true]) {
      final fixture = await ViewFixture.create();
      await fixture.sql([
        "INSERT INTO views (id, name, background_enabled) VALUES ('b', 'B', 1)",
      ]);
      final authority = SessionAuthority();
      final evidence = _Evidence();
      final inventory = ok(
        await SecretsInventory.open(
          file: fixture.file,
          admission: fixture.admission,
          authority: authority,
          backupVerification: evidence,
        ),
      );
      try {
        final secrets = Secrets(
          scratchDirectory: () async => fixture.directory.path,
          authority: authority,
        );
        final references = SeedReferences.forInventory(
          inventory,
          admission: SqliteParentCustodyAdmission(
            directory: () async => fixture.directory.path,
            mayCreate: true,
          ),
          backupVerification: evidence,
        );
        if (held) {
          authority.grant('b');
          final seed = ok(
            await secrets.import(words: words, language: Language.english),
          ).id;
          ok(await inventory.registerWallet(_wallet(seed)));
        }
        // The exact path of the review: the session imports the words, which
        // grants it the seed before any membership, then deletes it.
        authority.grant('all');
        final seed = ok(
          await secrets.import(words: words, language: Language.english),
        ).id;
        evidence.tested.add(seed);
        final deleted = await references.deleteUnreferenced(secrets, seed);
        transcripts[held] = [
          _outcome(deleted),
          _outcome(await secrets.fetch(seed)),
        ];
        if (held) {
          authority.grant('b');
          expect(ok(await secrets.fetch(seed)).id, seed);
          expect(ok(await inventory.listWallets()).map((wallet) => wallet.id), [
            _wallet(seed).id,
          ]);
        }
      } finally {
        await inventory.close();
        await fixture.close();
      }
    }
    expect(transcripts[true], transcripts[false]);
    expect(transcripts[false], ['ok', 'SecretNotFoundFailure']);
  });
}

final class _Owner implements SeedReferencePort {
  final Set<Fingerprint> references;

  _Owner(this.references);

  @override
  Future<Result<Set<Fingerprint>, Failure>> getCustodyFingerprints() async =>
      Ok(references);
}
