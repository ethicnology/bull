import 'package:meta/meta.dart';

import '../data/inventory_import.dart' show defaultViewId;
import '../data/view_format.dart' show multiViewSupported;
import '../domain/session_authority.dart';

/// The key under which a store outside this package keeps a property of a
/// wallet, or of a seed, for the view in use.
///
/// Two views holding one wallet each keep their own signer association,
/// backup facts and labels: a store keys them with [key] and reads back only
/// keys it [owns]. The first view, and every view of a build that supports
/// one, keeps the bare id, so a single-view installation stores exactly what
/// it stored before. While locked no view is in use and the bare id is used.
final class WalletPropertyScope {
  final SessionAuthority? _authority;
  final bool _multiView;
  final String? _view;

  /// Keys by the view [authority] has in use, in a build that supports
  /// several views; the bare id otherwise.
  WalletPropertyScope.of(SessionAuthority authority)
    : _authority = authority,
      _multiView = multiViewSupported,
      _view = null;

  /// Every key is the bare id: one view, or a test without views.
  const WalletPropertyScope.unscoped()
    : _authority = null,
      _multiView = false,
      _view = null;

  /// Test seam: scopes as a build supporting several views would.
  @visibleForTesting
  WalletPropertyScope.multiViewForTesting(SessionAuthority authority)
    : _authority = authority,
      _multiView = true,
      _view = null;

  const WalletPropertyScope._fixed(this._multiView, String view)
    : _authority = null,
      _view = view;

  /// The same keys for [view] instead of the view in use. Only for decisions
  /// about views the session opened, such as a first PIN over every view.
  WalletPropertyScope forView(String view) =>
      WalletPropertyScope._fixed(_multiView, view);

  /// Separates a view from the id it scopes. Never part of an id.
  static const separator = '\u001f';

  String? get _prefix {
    final view = _view ?? _authority?.current?.activeView;
    if (!_multiView || view == null || view == defaultViewId) return null;
    return '$view$separator';
  }

  /// The key of [id], a wallet id or a seed fingerprint, for the view in use.
  String key(String id) => '${_prefix ?? ''}$id';

  /// Whether [key] belongs to the view in use.
  bool owns(String key) => switch (_prefix) {
    null => !key.contains(separator),
    final prefix => key.startsWith(prefix),
  };

  /// The id a key [owns] stands for, without the view in use.
  String idOf(String key) {
    final index = key.indexOf(separator);
    return index < 0 ? key : key.substring(index + separator.length);
  }

  /// Whether the view in use is the first one, which also owns the evidence
  /// recorded before views existed.
  bool get isFirstView => _prefix == null;
}
