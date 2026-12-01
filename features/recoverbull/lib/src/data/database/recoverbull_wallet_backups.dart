import 'package:drift/drift.dart';
import 'package:legacy_storage/coordination.dart';
import 'package:legacy_storage/owner_database.dart';
import 'package:meta/meta.dart';
import 'package:primitives/primitives.dart';
import 'package:secrets/storage.dart' show WalletPropertyScope;

import '../../domain/recoverbull_failure.dart';
import '../../domain/wallet_backup_usage.dart';
import '../recoverbull_storage_failure.dart';
import 'recoverbull_cutover.dart';
import 'recoverbull_database.dart';
import 'wallet_backup_import.dart';

/// Backup facts per wallet. With several views each view keeps its own,
/// keyed through [WalletPropertyScope]: a view's backup decisions never rest
/// on another view's evidence.
final class RecoverBullWalletBackups {
  final OwnerDatabase<RecoverBullDatabase> _store;
  final WalletPropertyScope _scope;

  const RecoverBullWalletBackups._(this._store, this._scope);

  @useResult
  static Future<Result<RecoverBullWalletBackups, RecoverBullFailure>> open({
    required RecoverBullCutover cutover,
    required RuntimeAdmission admission,
    required LegacySource legacy,
    WalletPropertyScope scope = const WalletPropertyScope.unscoped(),
  }) async {
    switch (await cutover.open(admission)) {
      case Err():
        return const Err(VaultStorageFailure());
      case Ok(:final value):
        var published = false;
        try {
          await importLegacyWalletBackupUsages(
            value.database,
            legacy,
            regtest: cutover.regtest,
          );
          published = true;
          return Ok(RecoverBullWalletBackups._(value, scope));
        } on Exception catch (error) {
          return Err(recoverBullStorageFailure(error));
        } finally {
          if (!published) await value.handle.close();
        }
    }
  }

  RecoverBullDatabase get _database => _store.database;

  @useResult
  Future<Result<WalletBackupUsage?, RecoverBullFailure>> read(
    String walletId,
  ) => _result(() async {
    final query = _database.select(_database.recoverbullWalletBackups)
      ..where((row) => row.walletId.equals(_scope.key(walletId)));
    final row = await query.getSingleOrNull();
    return row == null
        ? null
        : _withWalletId(backupUsageFromRow(row), walletId);
  });

  /// Claims a wallet usage without changing evidence for another identity.
  /// Existing members retain the evidence for their already-authorized seed.
  @internal
  Future<Result<void, RecoverBullFailure>> prepare(
    WalletBackupUsage given, {
    required bool preserveVerified,
  }) => _result(
    () => _database.transaction(() async {
      final usage = _withWalletId(given, _scope.key(given.walletId));
      final table = _database.recoverbullWalletBackups;
      // Claim the write lock before reading, including across connections.
      await _database.customStatement(
        'UPDATE recoverbull_wallet_backups SET wallet_id = wallet_id WHERE wallet_id = ?',
        [usage.walletId],
      );
      final existing = await (_database.select(
        table,
      )..where((row) => row.walletId.equals(usage.walletId))).getSingleOrNull();
      if (existing != null &&
          existing.secretFingerprint != usage.secretFingerprint) {
        throw const FormatException('wallet backup identity mismatch');
      }
      if (existing != null && preserveVerified) return;
      await _database
          .into(table)
          .insertOnConflictUpdate(backupUsageCompanion(usage));
    }),
  );

  /// Records a successful challenge for the verified secret in this store,
  /// on every wallet of that secret the view in use keeps facts for.
  @useResult
  Future<Result<void, RecoverBullFailure>> recordPhysicalVerification({
    required String walletId,
    required Fingerprint fingerprint,
  }) async {
    try {
      final table = _database.recoverbullWalletBackups;
      final rows = await (_database.select(
        table,
      )..where((row) => row.secretFingerprint.equals(fingerprint.hex))).get();
      final key = _scope.key(walletId);
      if (!rows.any((row) => row.walletId == key)) {
        return const Err(VaultStorageFailure());
      }
      final owned = [
        for (final row in rows)
          if (_scope.owns(row.walletId)) row.walletId,
      ];
      await (_database.update(
        table,
      )..where((row) => row.walletId.isIn(owned))).write(
        RecoverbullWalletBackupsCompanion(
          physicalBackupTested: const Value(true),
          latestPhysicalBackup: Value(DateTime.now().millisecondsSinceEpoch),
        ),
      );
      return const Ok(null);
    } on Exception catch (error) {
      return Err(recoverBullStorageFailure(error));
    }
  }

  /// The backup facts of [fingerprint] the view in use, or [view], keeps. The vault
  /// records of the whole installation count for the first view only.
  @useResult
  Future<Result<SecretBackupProjection, RecoverBullFailure>> projection(
    Fingerprint fingerprint, {
    String? excludingWalletId,
    String? view,
  }) {
    final scope = view == null ? _scope : _scope.forView(view);
    return _result(
      () => readSecretBackupProjection(
        _database,
        fingerprint.hex,
        excludingWalletId: excludingWalletId == null
            ? null
            : scope.key(excludingWalletId),
        owns: scope.owns,
        includeVaultStatus: scope.isFirstView,
      ),
    );
  }

  Future<Result<T, RecoverBullFailure>> _result<T>(
    Future<T> Function() operation,
  ) async {
    try {
      return Ok(await operation());
    } on Exception catch (error) {
      return Err(recoverBullStorageFailure(error));
    }
  }

  Future<void> close() => _store.handle.close();
}

/// Package-internal: lets the runtime storage reuse this owner's connection
/// instead of opening a second one on the same file. The capability export
/// names only [RecoverBullWalletBackups], so this extension stays private.
extension RecoverBullWalletBackupsConnection on RecoverBullWalletBackups {
  RecoverBullDatabase get connection => _store.database;
}

/// Fixture-only access; exposed exclusively from the testing library.
Future<Result<void, RecoverBullFailure>> writeWalletBackupForTesting(
  RecoverBullWalletBackups backups,
  WalletBackupUsage usage,
) => backups._result(() async {
  await backups._database
      .into(backups._database.recoverbullWalletBackups)
      .insertOnConflictUpdate(backupUsageCompanion(usage));
});

Future<Result<void, RecoverBullFailure>> removeWalletBackupForTesting(
  RecoverBullWalletBackups backups,
  String walletId,
) => backups._result(() async {
  await (backups._database.delete(
    backups._database.recoverbullWalletBackups,
  )..where((row) => row.walletId.equals(walletId))).go();
});

WalletBackupUsage _withWalletId(WalletBackupUsage usage, String walletId) => (
  walletId: walletId,
  secretFingerprint: usage.secretFingerprint,
  encryptedVaultTested: usage.encryptedVaultTested,
  physicalBackupTested: usage.physicalBackupTested,
  latestEncryptedBackup: usage.latestEncryptedBackup,
  latestPhysicalBackup: usage.latestPhysicalBackup,
);
