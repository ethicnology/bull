/// A Bitcoin wallet visible in the calling view, with the verdict a metadata
/// backup needs: whether every BIP138 recipient key it would encrypt to is its
/// own. With one view that covers the whole installation; with several it is
/// judged among the calling view's wallets only, so it never tells anything
/// about another view.
final class BackupCandidate {
  final String walletId;

  /// False when its row is visible in another view (with one view) or one of
  /// its recipient keys is carried by another wallet the verdict compares.
  /// Never backed up, never offered a restore.
  final bool exclusive;

  const BackupCandidate({required this.walletId, required this.exclusive});
}
