import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:primitives/primitives.dart';
import 'package:rust_bindings/bdk.dart' as bdk;
import 'package:sync/sync.dart';
import 'package:sync/testing.dart' show MemoryFreezeStore;
import 'package:sync/write.dart';

/// A removal's native cleanup deletes the incarnation it saw, and never a
/// later import of the same wallet; a cleanup owed across a stop runs at the
/// next start.
final class _Catalog implements WalletCatalogPort {
  final Map<String, PublicWalletDescriptor> rows = {};

  @override
  Future<Result<List<PublicWalletDescriptor>, SyncFailure>> list() async =>
      Ok(rows.values.toList());

  @override
  Future<Result<PublicWalletDescriptor, SyncFailure>> find(
    WalletKey key,
  ) async => switch (rows[key.id]) {
    final descriptor? when descriptor.key == key => Ok(descriptor),
    _ => const Err(SyncNotFoundFailure()),
  };
}

final class _Cleanups implements NativeCleanupPort {
  final List<NativeCleanup> owed = [];
  final List<NativeCleanup> completed = [];
  bool failDone = false;
  bool failPending = false;

  @override
  Future<Result<List<NativeCleanup>, SyncFailure>> pending() async =>
      failPending ? const Err(SyncStorageFailure()) : Ok(List.of(owed));

  @override
  Future<Result<void, SyncFailure>> done(NativeCleanup cleanup) async {
    if (failDone) return const Err(SyncStorageFailure());
    owed.remove(cleanup);
    completed.add(cleanup);
    return const Ok(null);
  }
}

final class _Reserved implements ReservedAddressPort {
  @override
  Future<Result<bool, SyncFailure>> isReserved(
    WalletKey key,
    String address,
  ) async => const Ok(false);
}

final class _NoInputReservations implements InputReservationPort {
  @override
  Future<Result<List<InputReservation>, SyncFailure>> reservations() async =>
      const Ok([]);
}

final class _Offline implements WalletConnectionPort {
  @override
  Future<Result<T, SyncFailure>> run<T>({
    required Network network,
    required Future<Result<T, SyncFailure>> Function(WalletConnection)
    operation,
    required bool Function(SyncFailure) mayRetry,
  }) => throw StateError('Provisioning must be offline');
}

T _value<T>(Result<T, SyncFailure> result) => switch (result) {
  Ok(:final value) => value,
  Err(:final failure) => fail('Unexpected $failure'),
};

PublicWalletDescriptor _descriptor() {
  final mnemonic = bdk.Mnemonic.fromString(
    mnemonic:
        'abandon abandon abandon abandon abandon abandon abandon abandon '
        'abandon abandon abandon about',
  );
  final secret = bdk.DescriptorSecretKey(
    networkKind: bdk.NetworkKind.test,
    mnemonic: mnemonic,
    password: null,
  );
  String derive(bdk.KeychainKind chain) {
    final descriptor = bdk.Descriptor.newBip84(
      secretKey: secret,
      keychainKind: chain,
      networkKind: bdk.NetworkKind.test,
    );
    try {
      return descriptor.toString();
    } finally {
      descriptor.dispose();
    }
  }

  const id = 'wpkh([aabbccdd/84h/1h/0h])';
  final row = BitcoinWalletDescriptor(
    key: WalletKey(id: id, network: BitcoinNetwork.testnet),
    scriptType: ScriptType.bip84,
    origin: id,
    externalDescriptor: derive(bdk.KeychainKind.external_),
    internalDescriptor: derive(bdk.KeychainKind.internal),
  );
  secret.dispose();
  mnemonic.dispose();
  return row;
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  late Directory directory;
  late _Catalog catalog;
  late _Cleanups cleanups;
  late PublicWalletDescriptor row;

  WalletNativeRuntime open() => WalletNativeRuntime.open(
    catalog: catalog,
    cleanups: cleanups,
    reserved: _Reserved(),
    inputReservations: _NoInputReservations(),
    deleteCatalogEntry: (key) async {
      catalog.rows.remove(key.id);
      return const Ok(null);
    },
    catalogRemovedFirst: true,
    sync: ElectrumSync(
      connections: _Offline(),
      documentsDirectory: () async => directory.path,
      readRevision: (_) async => const Err(SyncNotFoundFailure()),
    ),
    documentsDirectory: () async => directory.path,
    freezes: MemoryFreezeStore(),
    connections: _Offline(),
  );

  setUp(() {
    directory = Directory.systemTemp.createTempSync('native-cleanup-');
    catalog = _Catalog();
    cleanups = _Cleanups();
    row = _descriptor();
  });

  tearDown(() => directory.deleteSync(recursive: true));

  test('an import during a pending cleanup starts a new incarnation the '
      'late cleanup leaves alone', () async {
    final runtime = open();
    addTearDown(runtime.close);
    catalog.rows[row.key.id] = row;
    _value(await runtime.create(row.key));
    final removed = present(_value(await runtime.generation(row.key)));
    // The row goes and its cleanup is owed, but has not run yet.
    catalog.rows.remove(row.key.id);
    cleanups.owed.add((key: row.key, generation: removed));
    // Another view imports the same wallet before the cleanup runs.
    _value(await runtime.prepareCreate(row.key));
    catalog.rows[row.key.id] = row;
    _value(await runtime.create(row.key));
    final reimported = present(_value(await runtime.generation(row.key)));
    expect(reimported, isNot(removed));
    expect(cleanups.owed, isEmpty);
    // The deletion's own late cleanup names the removed incarnation.
    _value(await runtime.delete(row.key, generation: removed));
    expect(_value(await runtime.generation(row.key)), reimported);
    _value(await runtime.receive(row.key));
  });

  test('a cleanup owed across a stop runs at the next start', () async {
    var runtime = open();
    catalog.rows[row.key.id] = row;
    _value(await runtime.create(row.key));
    final removed = present(_value(await runtime.generation(row.key)));
    await runtime.close();
    catalog.rows.remove(row.key.id);
    cleanups.owed.add((key: row.key, generation: removed));
    runtime = open();
    addTearDown(runtime.close);
    _value(await runtime.initialize());
    expect(cleanups.owed, isEmpty);
    expect(cleanups.completed, [(key: row.key, generation: removed)]);
    expect(
      await runtime.receive(row.key),
      isA<Err<({String address, int index}), SyncFailure>>(),
    );
  });

  test(
    'a cleanup that fails at start never blocks the other wallets',
    () async {
      final runtime = open();
      addTearDown(runtime.close);
      catalog.rows[row.key.id] = row;
      final broken = (
        key: WalletKey(id: 'unusable', network: BitcoinNetwork.regtest),
        generation: 1,
      );
      cleanups.owed.add(broken);
      _value(await runtime.initialize());
      _value(await runtime.receive(row.key));
      expect(cleanups.owed, [broken], reason: 'kept for the next start');
    },
  );

  test('a registration during an owed cleanup gets a new incarnation the '
      'late cleanup leaves alone', () async {
    final runtime = open();
    addTearDown(runtime.close);
    catalog.rows[row.key.id] = row;
    _value(await runtime.create(row.key));
    final removed = present(_value(await runtime.generation(row.key)));
    // An importer prepared while another view still held the row; that view
    // then deleted the last row, owing a cleanup of this generation.
    _value(await runtime.prepareCreate(row.key));
    cleanups.owed.add((key: row.key, generation: removed));
    // The importer registers and creates before the cleanup runs.
    _value(await runtime.create(row.key));
    final created = present(_value(await runtime.generation(row.key)));
    expect(created, isNot(removed));
    expect(cleanups.owed, isEmpty);
    // The removal's own cleanup runs late, on the generation it recorded.
    _value(await runtime.delete(row.key, generation: removed));
    expect(_value(await runtime.generation(row.key)), created);
    _value(await runtime.receive(row.key));
  });

  test('an unresolved cleanup deletes the current state of a wallet no '
      'catalog entry names, and leaves a re-registered one', () async {
    var runtime = open();
    catalog.rows[row.key.id] = row;
    _value(await runtime.create(row.key));
    await runtime.close();
    const unresolved = unresolvedNativeGeneration;
    cleanups.owed.add((key: row.key, generation: unresolved));
    // Re-registered: the cleanup reads as done and the store stays.
    runtime = open();
    _value(await runtime.initialize());
    expect(cleanups.owed, isEmpty);
    _value(await runtime.receive(row.key));
    await runtime.close();
    // Not named any more: the current state goes.
    catalog.rows.remove(row.key.id);
    cleanups.owed.add((key: row.key, generation: unresolved));
    runtime = open();
    addTearDown(runtime.close);
    _value(await runtime.initialize());
    expect(cleanups.owed, isEmpty);
    expect(
      _value(await runtime.readRevision(row.key)).lifecycle,
      WalletLifecycle.deleted,
    );
  });

  test('a stop after a replacement tombstone keeps the registered row and '
      'creates a new incarnation', () async {
    var runtime = open();
    catalog.rows[row.key.id] = row;
    _value(await runtime.create(row.key));
    final removed = present(_value(await runtime.generation(row.key)));
    // The registration's replacement tombstoned the owed generation, then
    // the app stopped before the new incarnation was created.
    cleanups.owed.add((key: row.key, generation: removed));
    _value(await runtime.delete(row.key));
    await runtime.close();
    runtime = open();
    addTearDown(runtime.close);
    _value(await runtime.initialize());
    expect(catalog.rows, contains(row.key.id));
    expect(cleanups.owed, isEmpty);
    expect(
      present(_value(await runtime.generation(row.key))),
      greaterThan(removed),
    );
    _value(await runtime.receive(row.key));
  });

  test('a stop after the replacement is created but before its cleanup is '
      'acknowledged keeps the new incarnation', () async {
    var runtime = open();
    catalog.rows[row.key.id] = row;
    _value(await runtime.create(row.key));
    final removed = present(_value(await runtime.generation(row.key)));
    _value(await runtime.delete(row.key));
    _value(await runtime.create(row.key));
    final created = present(_value(await runtime.generation(row.key)));
    await runtime.close();
    cleanups.owed.add((key: row.key, generation: removed));
    runtime = open();
    addTearDown(runtime.close);
    _value(await runtime.initialize());
    expect(catalog.rows, contains(row.key.id));
    expect(cleanups.owed, isEmpty);
    expect(_value(await runtime.generation(row.key)), created);
    _value(await runtime.receive(row.key));
  });

  test('a cleanup another runtime runs during an import of the same wallet '
      'never costs the imported row its place, across a stop', () async {
    final importer = open();
    catalog.rows[row.key.id] = row;
    _value(await importer.create(row.key));
    final removed = present(_value(await importer.generation(row.key)));
    catalog.rows.remove(row.key.id);
    // The import prepares while the removed incarnation is still active.
    _value(await importer.prepareCreate(row.key));
    // Another runtime, a second connection, runs the removal's cleanup to
    // its end before the import registers.
    cleanups.owed.add((key: row.key, generation: removed));
    final other = open();
    _value(await other.delete(row.key, generation: removed));
    await other.close();
    expect(cleanups.owed, isEmpty);
    // The import registers its row, and the app stops before it creates.
    catalog.rows[row.key.id] = row;
    await importer.close();
    final runtime = open();
    addTearDown(runtime.close);
    _value(await runtime.initialize());
    expect(catalog.rows, contains(row.key.id));
    expect(
      present(_value(await runtime.generation(row.key))),
      greaterThan(removed),
    );
    _value(await runtime.receive(row.key));
  });

  test('a listed wallet over a tombstone keeps its row when the cleanup '
      'records cannot be read at start', () async {
    var runtime = open();
    catalog.rows[row.key.id] = row;
    _value(await runtime.create(row.key));
    final removed = present(_value(await runtime.generation(row.key)));
    cleanups.owed.add((key: row.key, generation: removed));
    _value(await runtime.delete(row.key));
    await runtime.close();
    cleanups.failPending = true;
    runtime = open();
    addTearDown(runtime.close);
    final _ = await runtime.initialize();
    expect(catalog.rows, contains(row.key.id));
  });

  test('an outstanding cleanup that fails never fails an import of the same '
      'wallet', () async {
    final runtime = open();
    addTearDown(runtime.close);
    catalog.rows[row.key.id] = row;
    _value(await runtime.create(row.key));
    final removed = present(_value(await runtime.generation(row.key)));
    catalog.rows.remove(row.key.id);
    cleanups
      ..owed.add((key: row.key, generation: removed))
      ..failDone = true;
    _value(await runtime.prepareCreate(row.key));
    catalog.rows[row.key.id] = row;
    _value(await runtime.create(row.key));
    expect(
      present(_value(await runtime.generation(row.key))),
      greaterThan(removed),
    );
    expect(cleanups.owed, [(key: row.key, generation: removed)]);
    _value(await runtime.receive(row.key));
  });

  test('an import is refused before registration while the cleanup records '
      'cannot be read', () async {
    final runtime = open();
    addTearDown(runtime.close);
    cleanups.failPending = true;
    expect(await runtime.prepareCreate(row.key), isA<Err<void, SyncFailure>>());
  });

  for (final atStart in [false, true]) {
    test('an unresolved cleanup never rebuilds a listed wallet '
        '${atStart ? 'at start' : 'at its registration'}', () async {
      var runtime = open();
      catalog.rows[row.key.id] = row;
      _value(await runtime.create(row.key));
      _value(await runtime.receive(row.key, advance: true));
      _value(await runtime.receive(row.key, advance: true));
      final generation = present(_value(await runtime.generation(row.key)));
      final issued = present(_value(await runtime.issuedReceiveIndex(row.key)));
      cleanups.owed.add((key: row.key, generation: unresolvedNativeGeneration));
      if (atStart) {
        await runtime.close();
        runtime = open();
        _value(await runtime.initialize());
      } else {
        _value(await runtime.create(row.key));
      }
      addTearDown(runtime.close);
      expect(cleanups.owed, isEmpty);
      expect(_value(await runtime.generation(row.key)), generation);
      expect(_value(await runtime.issuedReceiveIndex(row.key)), issued);
    });
  }

  test(
    'a replacement whose deletion keeps failing refuses the creation, '
    'keeps the row and the owed cleanup, and succeeds once it can delete',
    () async {
      final runtime = open();
      addTearDown(runtime.close);
      catalog.rows[row.key.id] = row;
      _value(await runtime.create(row.key));
      final removed = present(_value(await runtime.generation(row.key)));
      cleanups.owed.add((key: row.key, generation: removed));
      // The store cannot be unlinked: the removed incarnation is never adopted.
      await Process.run('chmod', ['0555', directory.path]);
      addTearDown(() => Process.run('chmod', ['0755', directory.path]));
      expect(await runtime.create(row.key), isA<Err<void, SyncFailure>>());
      expect(catalog.rows, contains(row.key.id));
      expect(cleanups.owed, [(key: row.key, generation: removed)]);
      await Process.run('chmod', ['0755', directory.path]);
      _value(await runtime.create(row.key));
      expect(
        present(_value(await runtime.generation(row.key))),
        greaterThan(removed),
      );
      expect(cleanups.owed, isEmpty);
      _value(await runtime.receive(row.key));
    },
  );
}

T present<T extends Object>(T? value) {
  if (value case final found?) return found;
  fail('expected a value, found null');
}
