import 'dart:io';

import 'package:bull_recoverbull/storage.dart';
import 'package:bull_recoverbull/testing.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:legacy_storage/coordination.dart';
import 'package:primitives/primitives.dart';
import 'package:secrets/storage.dart'
    show SessionAuthority, WalletPropertyDraft, WalletPropertyScope;
import 'package:secrets/testing.dart' show openViewForTesting;
import 'package:sqlite3/sqlite3.dart';

/// With several views each view keeps its own backup facts for a wallet: one
/// view's tested backup is never another view's evidence.
void main() {
  test('backup facts are kept per view in use', () async {
    final directory = await Directory.systemTemp.createTemp('backups-views-');
    addTearDown(() => directory.delete(recursive: true));
    final file = File('${directory.path}/legacy.sqlite');
    final source = LegacySource(file, splitV1SourceSchemaVersion);
    final db = sqlite3.open(file.path);
    db.userVersion = source.schemaVersion;
    db.execute('''
      CREATE TABLE wallet_metadatas (
        id TEXT PRIMARY KEY, network TEXT, signer TEXT, master_fingerprint TEXT,
        is_encrypted_vault_tested INTEGER, is_physical_backup_tested INTEGER,
        latest_encrypted_backup INTEGER, latest_physical_backup INTEGER
      )
    ''');
    db.execute('''
      INSERT INTO wallet_metadatas VALUES
        ('w', 'bitcoinTestnet', 'local', '12345678', 0, 0, NULL, NULL)
    ''');
    db.close();
    final gate = NativeFileGate(File('${directory.path}/gate'));
    final owner = recoverBullCutoverForTesting(
      file: File('${directory.path}/recoverbull.sqlite'),
      standalone: File('${directory.path}/standalone.sqlite'),
      regtest: false,
    );
    final exclusive = await gate.acquire(
      exclusive: true,
      timeout: Duration.zero,
    ) as ExclusiveAdmission;
    try {
      final prepared = _ok(
        await owner.participant.prepare(exclusive, OwnerOrigin.legacy),
      );
      _ok(await prepared.importLegacy(source));
      _ok(await prepared.close());
    } finally {
      await exclusive.close();
    }
    final admission = await gate.acquire(
      exclusive: false,
      timeout: Duration.zero,
    ) as RuntimeAdmission;
    addTearDown(admission.close);
    final authority = SessionAuthority();
    final store = _ok(
      await RecoverBullWalletBackups.open(
        cutover: owner,
        admission: admission,
        legacy: source,
        scope: WalletPropertyScope.multiViewForTesting(authority),
      ),
    );
    addTearDown(store.close);
    final properties = RecoverBullWalletProperties(
      backups: store,
      regtestBackups: store,
    );
    final fingerprint = Fingerprint('12345678');
    Future<bool> tested({String? view}) async =>
        _ok(await store.projection(fingerprint, view: view))
            .physicalBackupTested;

    openViewForTesting(authority, 'all');
    _ok(
      await store.recordPhysicalVerification(
        walletId: 'w',
        fingerprint: fingerprint,
      ),
    );
    expect(await tested(), isTrue);

    openViewForTesting(authority, 'view-b');
    expect(await tested(), isFalse, reason: 'another view tested it');
    expect(_ok(await store.read('w')), isNull);
    _ok(
      await properties.prepareWallet(
        WalletPropertyDraft(
          id: 'w',
          network: BitcoinNetwork.testnet,
          secretFingerprint: fingerprint,
          signerDevice: null,
          existingSecretMember: false,
        ),
      ),
    );
    expect(await tested(), isFalse);
    expect(await tested(view: 'all'), isTrue, reason: 'named view');
    _ok(
      await store.recordPhysicalVerification(
        walletId: 'w',
        fingerprint: fingerprint,
      ),
    );
    expect(await tested(), isTrue);
  });
}

T _ok<T, F extends Failure>(Result<T, F> result) => result.fold(
  (value) => value,
  (failure) => fail('Unexpected ${failure.runtimeType}'),
);
