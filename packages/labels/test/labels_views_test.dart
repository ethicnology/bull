import 'package:drift/native.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:labels/src/data/drift_labels_repository.dart';
import 'package:labels/src/data/frozen_utxos_freeze_store.dart';
import 'package:labels/src/domain/new_label.dart';
import 'package:labels/src/domain/primitive/label_type.dart';
import 'package:primitives/primitives.dart';
import 'package:secrets/storage.dart'
    show SessionAuthority, WalletPropertyScope;
import 'package:secrets/testing.dart' show openViewForTesting;
import 'package:sync/sync.dart' show FrozenOutpoint;

import 'support/labels_test_database.dart';

/// With several views each view keeps its own labels and freezes: a view that
/// imports a wallet another view holds never reads that view's.
void main() {
  late LabelsTestDatabase db;
  late SessionAuthority authority;
  late DriftLabelsRepository labels;
  late FrozenUtxosFreezeStore freezes;
  final txid = 'a' * 64;

  setUp(() {
    db = LabelsTestDatabase(NativeDatabase.memory());
    authority = SessionAuthority();
    final scope = WalletPropertyScope.multiViewForTesting(authority);
    labels = DriftLabelsRepository(database: db, scope: scope);
    freezes = FrozenUtxosFreezeStore(database: db, scope: scope);
  });

  tearDown(() async => db.close());

  test('labels are kept per view in use', () async {
    openViewForTesting(authority, 'all');
    await labels.store(
      NewLabel(type: LabelType.transaction, reference: txid, label: 'rent'),
    );
    openViewForTesting(authority, 'view-b');
    expect(await labels.fetchByReference(txid), isEmpty);
    expect(await labels.fetchAll(), isEmpty);
    final own = await labels.store(
      NewLabel(type: LabelType.transaction, reference: txid, label: 'gift'),
    );
    expect(own.reference, txid);
    expect((await labels.fetchByReference(txid)).map((label) => label.label), [
      'gift',
    ]);
    final rent = (await db.select(db.labelsTable).get()).firstWhere(
      (row) => row.label == 'rent',
    );
    await labels.trash(rent.id);
    openViewForTesting(authority, 'all');
    expect(
      (await labels.fetchAll()).map((label) => (label.label, label.reference)),
      [('rent', txid)],
    );
  });

  test('freezes are kept per view in use', () async {
    final frozen = FrozenOutpoint((txId: txid, vout: 0), origin: 'wallet');
    openViewForTesting(authority, 'all');
    expect(await freezes.freeze([frozen]), isA<Ok>());
    openViewForTesting(authority, 'view-b');
    expect(_value(await freezes.readAll()), isEmpty);
    expect(await freezes.unfreeze([(txId: txid, vout: 0)]), isA<Ok>());
    openViewForTesting(authority, 'all');
    expect(_value(await freezes.readAll()).map((row) => row.origin), [
      'wallet',
    ]);
  });
}

T _value<T, F extends Failure>(Result<T, F> result) => switch (result) {
  Ok(:final value) => value,
  Err(:final failure) => fail('Unexpected $failure'),
};
