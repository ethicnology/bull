import 'package:drift/drift.dart';
import 'package:meta/meta.dart';

import 'secrets_database.drift.dart';

class Wallets extends Table {
  @internal
  Wallets();

  TextColumn get id => text()();
  TextColumn get secretFingerprint => text().nullable()();
  TextColumn get masterFingerprint => text()();
  TextColumn get signer => text()();
  TextColumn get network => text()();
  TextColumn get xpub => text()();
  TextColumn get externalDescriptor => text()();
  TextColumn get internalDescriptor => text()();

  @override
  Set<Column> get primaryKey => {id};
}

/// A view lists a wallet only through its own row here, and keeps its own
/// name, birthday and default flag for it: two views holding one wallet never
/// read each other's. A locally signing wallet is listed only while the view
/// also holds its seed's `secret:` membership.
class WalletMembers extends Table {
  @internal
  WalletMembers();

  TextColumn get viewId => text()();
  TextColumn get walletId =>
      text().references(Wallets, #id, onDelete: KeyAction.cascade)();
  TextColumn get label => text().nullable()();
  TextColumn get birthday => text().nullable()();
  BoolColumn get isDefault => boolean()();

  @override
  Set<Column> get primaryKey => {viewId, walletId};
}

/// A seed whose words are being deleted. Written in the same transaction as
/// the decision that nothing holds it any more, so no view can take it before
/// the keystore entry is gone; replayed at the next opening if the process
/// stopped in between.
class PendingSeedDeletions extends Table {
  @internal
  PendingSeedDeletions();

  TextColumn get fingerprint => text()();

  /// Taken by the run deleting the words now. A registration with words
  /// proved after the decision supersedes an unclaimed deletion and reads a
  /// claimed one as absent; a run under the seed's custody lease reclaims
  /// what a stopped run left.
  BoolColumn get claimed => boolean().withDefault(const Constant(false))();

  @override
  Set<Column> get primaryKey => {fingerprint};
}

/// A seed's revision, incremented in the transaction where a view leaves it,
/// its words become pending deletion or they are being deleted, by any
/// connection. A proof a session holds of the seed (words it generated,
/// imported or retyped) records the revision it was made under and counts
/// only while it is still the current one: no clock decides it.
class SeedRevocations extends Table {
  @internal
  SeedRevocations();

  TextColumn get fingerprint => text()();
  IntColumn get revision => integer()();

  @override
  Set<Column> get primaryKey => {fingerprint};
}

/// Native state of a deleted wallet row still to delete: the incarnation the
/// removal saw, written in the same transaction as the row deletion, so a
/// cleanup replayed after a stop never reaches a later import of the wallet.
class PendingNativeCleanups extends Table {
  @internal
  PendingNativeCleanups();

  TextColumn get walletId => text()();
  TextColumn get network => text()();
  IntColumn get generation => integer()();

  /// Taken by the cleanup that is deleting this incarnation now. A
  /// registration of the wallet supersedes an unclaimed cleanup and waits out
  /// a claimed one; a start reclaims what a stopped process left claimed.
  BoolColumn get claimed => boolean().withDefault(const Constant(false))();

  @override
  Set<Column> get primaryKey => {walletId};
}

class Derivations extends Table {
  @internal
  Derivations();

  TextColumn get parentFingerprint => text()();
  TextColumn get path => text()();
  TextColumn get application => text()();
  TextColumn get status => text()();
  TextColumn get alias => text().nullable()();

  @override
  Set<Column> get primaryKey => {parentFingerprint, path};
}

class Credentials extends Table {
  @internal
  Credentials();

  TextColumn get id => text()();
  TextColumn get scheme => text()();
  BlobColumn get salt => blob()();
  TextColumn get params => text()();
  BlobColumn get verifier => blob()();

  /// Entries compared against this credential and refused since it last
  /// matched. Each credential keeps its own count, so a PIN that opens some
  /// views never forgives the guesses spent on another.
  IntColumn get failedAttempts => integer().withDefault(const Constant(0))();

  /// Wall-clock end of this credential's cooldown, bounded when read.
  IntColumn get lockedUntil => integer().nullable()();

  @override
  Set<Column> get primaryKey => {id};

  @override
  List<String> get customConstraints => ['CHECK (failed_attempts >= 0)'];
}

/// Credentials a proposed PIN could not be compared against because they were
/// in their cooldown when [credentialId] was written. The comparison owed is
/// charged the next time an unlock matches [credentialId].
class CredentialSkips extends Table {
  @internal
  CredentialSkips();

  @ReferenceName('recordedSkips')
  TextColumn get credentialId =>
      text().references(Credentials, #id, onDelete: KeyAction.cascade)();
  @ReferenceName('skippedBy')
  TextColumn get skippedId =>
      text().references(Credentials, #id, onDelete: KeyAction.cascade)();

  @override
  Set<Column> get primaryKey => {credentialId, skippedId};
}

@DataClassName('AccessViewRow')
class Views extends Table {
  @internal
  Views();

  TextColumn get id => text()();
  TextColumn get name => text()();
  BoolColumn get backgroundEnabled =>
      boolean().withDefault(const Constant(true))();
  TextColumn get credentialId =>
      text().nullable().references(Credentials, #id)();

  @override
  Set<Column> get primaryKey => {id};
}

class ViewMembers extends Table {
  @internal
  ViewMembers();

  TextColumn get viewId =>
      text().references(Views, #id, onDelete: KeyAction.cascade)();
  TextColumn get member => text()();

  @override
  Set<Column> get primaryKey => {viewId, member};
}

@DataClassName('AccessStateRow')
class AccessState extends Table {
  @internal
  AccessState();

  IntColumn get singleton => integer()();
  TextColumn get importReceipt => text()();

  /// The view opened last, so the next opening starts there. A memory, never a
  /// right: it is read only after an authentication and only among the views
  /// that authentication opened.
  TextColumn get lastViewId => text().nullable()();

  @override
  Set<Column> get primaryKey => {singleton};

  @override
  List<String> get customConstraints => ['CHECK (singleton = 1)'];
}

@DriftDatabase(
  tables: [
    Wallets,
    WalletMembers,
    PendingSeedDeletions,
    PendingNativeCleanups,
    SeedRevocations,
    Derivations,
    Credentials,
    CredentialSkips,
    Views,
    ViewMembers,
    AccessState,
  ],
)
final class SecretsDatabase extends $SecretsDatabase {
  @internal
  SecretsDatabase(super.executor);

  @override
  int get schemaVersion => 1;

  @override
  MigrationStrategy get migration => MigrationStrategy(
    onCreate: (migrator) => transaction(() async {
      // Drift writes user_version outside onCreate. A restart between those
      // commits must keep the tables that already exist.
      for (final table in allTables) {
        await migrator.createTable(table);
      }
    }),
    beforeOpen: (_) => customStatement('PRAGMA foreign_keys = ON'),
  );
}
