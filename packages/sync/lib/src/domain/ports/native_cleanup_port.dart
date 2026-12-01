import 'package:meta/meta.dart';
import 'package:primitives/primitives.dart';

import '../sync_failure.dart';
import '../wallet_key.dart';

/// The native state of a removed wallet still to delete: the incarnation the
/// removal saw, by its generation.
typedef NativeCleanup = ({WalletKey key, int generation});

/// The generation of a cleanup recorded when the native state could not be
/// read: the run resolves it, deleting the state only while no catalog entry
/// names the wallet again.
const unresolvedNativeGeneration = -1;

/// Durable record of native cleanups owed by wallet removals, kept by the
/// catalog's owner in the same transaction as each removed row. The runtime
/// replays it at start and before preparing an import of the same wallet, and
/// deletes only the recorded generation, never a later incarnation.
abstract interface class NativeCleanupPort {
  @useResult
  Future<Result<List<NativeCleanup>, SyncFailure>> pending();

  /// Takes [cleanup] before running it: false when it is gone, superseded by
  /// a registration of the wallet, or held by another run. [reclaim] takes a
  /// claim a stopped run left; only a start passes it.
  @useResult
  Future<Result<bool, SyncFailure>> claim(
    NativeCleanup cleanup, {
    required bool reclaim,
  });

  /// The cleanup ran, or its generation is already gone.
  @useResult
  Future<Result<void, SyncFailure>> done(NativeCleanup cleanup);
}
