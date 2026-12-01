import 'dart:async';

import 'package:meta/meta.dart';
import 'package:primitives/primitives.dart';

/// The proof that one authentication happened. It names the view that was
/// opened and the generation of that opening; it carries no key material.
///
/// Only a [SessionAuthority] makes one, and only when the inventory has
/// authenticated. A handle that captured a token stops working the moment the
/// authority moves on, including after a later unlock: that opening is a new
/// generation, not the one the handle was issued in.
final class SessionToken {
  /// The view the authentication opened.
  final String activeView;

  /// Increases on every grant from the same authority.
  final int generation;

  const SessionToken._(this.activeView, this.generation);

  @override
  String toString() => 'SessionToken($activeView, #$generation)';
}

/// Who may use secrets right now.
///
/// One authority is built by the composition before the inventory and shared
/// by it and by `Secrets`. Locking revokes the current token before anything
/// waits, so no new operation starts and no handle already handed out can
/// reach key material again. A killed process restarts locked.
final class SessionAuthority {
  SessionToken? _current;
  var _generation = 0;
  Future<Set<String>?> Function(SessionToken)? _memberships;
  Future<int> Function(String secret)? _revisions;
  Future<bool> Function(String secret)? _pendingDeletions;

  /// The seed revision each proof of the session was made under: a proof
  /// counts only while that revision is the seed's current one.
  final _madeInSession = <String, int>{};
  final _backedUpInSession = <String, int>{};
  final _wordsOnlyInSession = <String, int>{};
  final _changes = StreamController<SessionToken?>.broadcast(sync: true);

  @internal
  late final ForegroundSession foreground = ForegroundSession._(this);

  SessionAuthority();

  /// The token of the session that may use secrets; null while locked.
  SessionToken? get current => _current;

  /// Every grant and revocation, in order.
  Stream<SessionToken?> get changes => _changes.stream;

  /// Gives the authority the way to ask which seeds a view holds. Bound once by
  /// the inventory that owns the memberships; the answer is null while the file
  /// holds a single view, where nothing is hidden from anything.
  @internal
  void bindMemberships(Future<Set<String>?> Function(SessionToken) read) {
    _memberships = read;
  }

  /// Gives the authority a seed's durable revision, incremented whenever a
  /// view leaves the seed or its words are deleted, by any connection: a
  /// proof made under an earlier revision no longer counts.
  @internal
  void bindRevisions(Future<int> Function(String secret) read) {
    _revisions = read;
  }

  Future<int> _revisionOf(String secret) async =>
      await _revisions?.call(secret) ?? 0;

  /// Gives the authority the way to ask whether a seed's words are pending
  /// deletion, by any connection: such words read as absent everywhere.
  @internal
  void bindPendingDeletions(Future<bool> Function(String secret) read) {
    _pendingDeletions = read;
  }

  /// Whether [id]'s words are pending deletion.
  @internal
  Future<bool> isPendingDeletion(Fingerprint id) async =>
      await _pendingDeletions?.call(id.hex) ?? false;

  /// The entries of [proofs] made under their seed's current revision.
  Future<Set<String>> _unrevoked(Map<String, int> proofs) async {
    final current = <String>{};
    for (final MapEntry(key: secret, value: revision) in proofs.entries) {
      if (revision == await _revisionOf(secret)) current.add(secret);
    }
    return current;
  }

  /// Whether the session of [token] may find, list, test for or use the seed
  /// [id]: it belongs to the view in use, or this session just made or
  /// received it and has not registered it yet.
  @internal
  Future<bool> mayUse(SessionToken token, Fingerprint id) async {
    final visible = await visibleTo(token);
    return visible == null || visible.contains(id.hex);
  }

  /// The seeds [token]'s view holds, or null when every seed is visible.
  @internal
  Future<Set<String>?> visibleTo(SessionToken token) async {
    if (!isCurrent(token)) return <String>{};
    final read = _memberships;
    final members = read == null ? null : await read(token);
    if (members == null) return null;
    final made = await _unrevoked(_madeInSession);
    if (!isCurrent(token)) return <String>{};
    return {...members, ...made};
  }

  /// [id]'s current revision, for a caller to read before it validates what
  /// a proof rests on.
  @internal
  Future<int> revisionOf(Fingerprint id) => _revisionOf(id.hex);

  /// Records a seed the session just generated, imported or proved the words
  /// of, so it stays usable until the view registers it.
  ///
  /// With [revision], read before the proof was validated, the proof keeps
  /// that revision: a view leaving the seed meanwhile voids it.
  @internal
  Future<void> noteMade(
    SessionToken token,
    Fingerprint id, {
    int? revision,
  }) async {
    final made = revision ?? await _revisionOf(id.hex);
    if (isCurrent(token)) _madeInSession[id.hex] = made;
  }

  /// Records retyped words of [id]. They prove a backup when they alone
  /// derive the seed ([complete]); with a passphrase, only once
  /// [notePassphraseProved] follows in the same session.
  @internal
  Future<void> noteWordsProved(
    SessionToken token,
    Fingerprint id, {
    required bool complete,
  }) async {
    final revision = await _revisionOf(id.hex);
    if (!isCurrent(token)) return;
    if (complete) {
      _backedUpInSession[id.hex] = revision;
    } else {
      _wordsOnlyInSession[id.hex] = revision;
    }
  }

  /// Records the retyped passphrase of [id]: with its words retyped in this
  /// session, the seed is proved.
  @internal
  void notePassphraseProved(SessionToken token, Fingerprint id) {
    // The proof is as old as its words: a revocation between the two
    // retypings voids it.
    if (_wordsOnlyInSession[id.hex] case final wordsAt? when isCurrent(token)) {
      _backedUpInSession[id.hex] = wordsAt;
    }
  }

  /// The seeds whose backup this session proved.
  @internal
  Future<Set<Fingerprint>> backedUpIn(SessionToken token) async {
    if (!isCurrent(token)) return const {};
    final proved = await _unrevoked(_backedUpInSession);
    if (!isCurrent(token)) return const {};
    return {for (final hex in proved) ?Fingerprint.tryParse(hex)};
  }

  /// Forgets that the session made or proved [id], once the view in use has
  /// left that seed: it is then out of reach, as a deleted one is.
  @internal
  void forgetMade(SessionToken token, Fingerprint id) {
    if (isCurrent(token)) {
      _madeInSession.remove(id.hex);
      _backedUpInSession.remove(id.hex);
      _wordsOnlyInSession.remove(id.hex);
    }
  }

  /// Whether [token] is the exact live grant made by this authority.
  bool isCurrent(SessionToken token) => identical(_current, token);

  /// Opens a session for [view]. Called by the inventory after authentication.
  @internal
  SessionToken grant(String view) {
    final token = SessionToken._(view, ++_generation);
    _madeInSession.clear();
    _backedUpInSession.clear();
    _wordsOnlyInSession.clear();
    _current = token;
    _changes.add(token);
    return token;
  }

  /// Closes the session. Idempotent. Called by the inventory on lock.
  @internal
  void revoke() {
    if (_current == null) return;
    _madeInSession.clear();
    _backedUpInSession.clear();
    _wordsOnlyInSession.clear();
    _current = null;
    _changes.add(null);
  }
}

/// Read-only observation of the foreground grant from one authority.
final class ForegroundSession {
  final SessionAuthority _authority;

  const ForegroundSession._(this._authority);

  /// The live grant, or null while locked.
  SessionToken? capture() => _authority.current;

  /// Whether [token] is still this authority's live grant.
  bool isCurrent(SessionToken token) => _authority.isCurrent(token);

  /// Replacements and revocations, in order. Use [capture] for initial state.
  Stream<SessionToken?> get changes => _authority.changes;
}

/// One session as seen by an operation or a handle: the authority and the
/// token captured when the work began. It never refreshes itself.
final class SessionScope {
  final SessionAuthority _authority;
  final SessionToken token;

  @internal
  const SessionScope(this._authority, this.token);

  /// Whether the session this scope was taken in is still the live one.
  bool get isCurrent => _authority.isCurrent(token);

  /// Whether this session's view may still use [id], now.
  @internal
  Future<bool> mayUse(Fingerprint id) => _authority.mayUse(token, id);

  /// Records words of [id] the user retyped in this session.
  @internal
  Future<void> noteWordsProved(Fingerprint id, {required bool complete}) =>
      _authority.noteWordsProved(token, id, complete: complete);

  /// Records the passphrase of [id] the user retyped in this session.
  @internal
  void notePassphraseProved(Fingerprint id) =>
      _authority.notePassphraseProved(token, id);
}
