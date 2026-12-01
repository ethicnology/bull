import 'package:flutter_test/flutter_test.dart';
import 'package:primitives/primitives.dart';
import 'package:secrets/secrets.dart';
import 'package:secrets/src/data/inventory_store.dart';

import 'support/view_fixture.dart';

/// Schema v1 is unpublished: a development file written before one of its
/// tables is refused, never adapted.
void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  for (final table in ['pending_seed_deletions', 'pending_native_cleanups']) {
    test('a file without $table is refused as a schema mismatch', () async {
      final fixture = await ViewFixture.create();
      addTearDown(fixture.close);
      await fixture.sql(['DROP TABLE $table']);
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
