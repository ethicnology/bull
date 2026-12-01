/// What removing a wallet from the view in use did to its wallet row. The
/// view sees the same outcome either way; a caller that keeps state per
/// wallet row, such as a native store, deletes it only with the row.
enum WalletRemoval {
  /// No view keeps the wallet any more: its row is gone.
  rowDeleted,

  /// Another view keeps the wallet: only this view's membership is gone.
  membershipOnly,
}
