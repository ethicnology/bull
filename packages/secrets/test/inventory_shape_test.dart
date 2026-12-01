import 'package:flutter_test/flutter_test.dart';
import 'package:primitives/primitives.dart';
import 'package:secrets/secrets.dart';
import 'package:secrets/src/data/inventory_store.dart';

import 'support/view_fixture.dart';

/// Schema v1 is unpublished: a development file written before one of its
/// tables is refused, never adapted.
void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  final outdated = <String, List<String>>{
    'a file without pending_seed_deletions': [
      'DROP TABLE pending_seed_deletions',
    ],
    'a file without pending_native_cleanups': [
      'DROP TABLE pending_native_cleanups',
    ],
    'a file whose seed revocations hold a time, not a revision': [
      'DROP TABLE seed_revocations',
      'CREATE TABLE seed_revocations (fingerprint TEXT NOT NULL PRIMARY KEY, '
          'revoked_at INTEGER NOT NULL)',
    ],
    'a file with one native cleanup per wallet': [
      'DROP TABLE pending_native_cleanups',
      'CREATE TABLE pending_native_cleanups (wallet_id TEXT NOT NULL '
          'PRIMARY KEY, network TEXT NOT NULL, generation INTEGER NOT NULL, '
          'claimed INTEGER NOT NULL DEFAULT 0)',
    ],
  };
  for (final MapEntry(key: shape, value: statements) in outdated.entries) {
    test('$shape is refused as a schema mismatch', () async {
      final fixture = await ViewFixture.create();
      addTearDown(fixture.close);
      await fixture.sql(statements);
      final opened = await InventoryStore.open(
        fixture.file,
        fixture.admission,
        existing: true,
      );
      expect(
        opened,
        isA<Err<InventoryStore, DatabaseOpenFailure>>().having(
          (result) => result.failure,
          'failure',
          const DatabaseFileUnavailable(DatabaseFileProblem.schemaMismatch),
        ),
      );
    });
  }
}
