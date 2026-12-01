import '../domain/session_authority.dart';

/// A session that already authenticated, for tests whose subject is not the
/// lock. Tests of the lock itself build a [SessionAuthority] and drive it
/// through a real inventory.
SessionAuthority unlockedSessionAuthority() => SessionAuthority()..grant('all');

/// Puts [view] in use on [authority], as an authentication that opened it
/// would, for tests of stores that keep properties per view.
void openViewForTesting(SessionAuthority authority, String view) =>
    authority.grant(view);

/// Ends the session on [authority], as a lock would.
void lockForTesting(SessionAuthority authority) => authority.revoke();
