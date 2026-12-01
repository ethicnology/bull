// Each scenario derives PINs for two installations; under the parallel
// multi-view run that outlasts the default 30 seconds.
@Timeout(Duration(minutes: 3))
library;

import 'package:flutter_test/flutter_test.dart';
import 'package:primitives/primitives.dart';
import 'package:secrets/secrets.dart';
import 'package:secrets/storage.dart';

import 'support/view_fixture.dart';

/// Administration reads as the same outcome whether or not a view the session
/// did not open holds what it touches: the session can never tell.
void main() => multiViewSuite(_suite);

/// Backup evidence as the backup owner keeps it with several views: per view
/// in use, so one view's tested backup is no proof for another.
final class _Evidence implements InventoryBackupVerification {
  final WalletPropertyScope scope;
  final Set<String> tested = {};

  _Evidence(this.scope);

  /// The view in use tested its backup of [secret].
  void record(Fingerprint secret) => tested.add(scope.key(secret.hex));

  @override
  Future<Result<BackupProof, SecretFailure>> verify(
    Fingerprint secret, {
    ({String walletId, bool regtest})? replacingWallet,
    String? view,
  }) async => Ok(
    tested.contains(
          (view == null ? scope : scope.forView(view)).key(secret.hex),
        )
        ? BackupProof.verified
        : BackupProof.missing,
  );
}

const _words = [
  'abandon', 'abandon', 'abandon', 'abandon', 'abandon', 'abandon', //
  'abandon', 'abandon', 'abandon', 'abandon', 'abandon', 'about',
];

/// What Hidden, a view the session never opens, holds of what the session is
/// about to touch.
enum _Holder {
  /// Nothing: Hidden is empty.
  none,

  /// Hidden imported [_words] and registered the wallets the session is about
  /// to register, and one more wallet of the same seed.
  registered,

  /// Mine was made from Hidden, so both hold the seed of [_words] and the
  /// watch-only wallet.
  shared,
}

/// One installation: views All and Hidden behind PIN 1111, which the session
/// never opens, and Mine and Other behind PIN 2222, which it does. Seeds are
/// registered before the PINs: a protected view never takes a seed it lists
/// no wallet of.
final class _Installation {
  final ViewFixture fixture;
  final SecretsInventory inventory;
  final Secrets secrets;
  final OpenedViews opened;
  final ViewId mine;
  final ViewId other;

  _Installation._(
    this.fixture,
    this.inventory,
    this.secrets,
    this.opened,
    this.mine,
    this.other,
  );

  /// With [mineHolds], Mine lists the local and the watch-only wallet of
  /// [_words] before the PINs, registered by Mine unless it shares them.
  static Future<_Installation> create(
    _Holder holder, {
    bool mineHolds = false,
  }) async {
    final fixture = await ViewFixture.create();
    final authority = SessionAuthority();
    final evidence = _Evidence(
      WalletPropertyScope.multiViewForTesting(authority),
    );
    final inventory = ok(
      await SecretsInventory.open(
        file: fixture.file,
        admission: fixture.admission,
        authority: authority,
        backupVerification: evidence,
      ),
    );
    final secrets = Secrets(
      scratchDirectory: () async => fixture.directory.path,
      authority: authority,
    );
    OpenedViews views() => present(inventory.openedViews);
    final hidden = ok(await views().administration.create(name: 'Hidden'));
    ok(await views().activate(hidden.id));
    final Fingerprint? seed;
    if (holder == _Holder.none) {
      seed = null;
    } else {
      seed = ok(await secrets.import(words: _words, language: Language.english))
          .id;
      for (final wallet in [
        _hiddenLocal(seed),
        if (holder == _Holder.registered) _extra(seed),
        _watch,
      ]) {
        ok(await inventory.registerWallet(wallet));
      }
      // Hidden tested its backup of the seed.
      evidence.record(seed);
    }
    final shared = holder == _Holder.shared && seed != null;
    final mine = ok(
      await views().administration.create(
        name: 'Mine',
        secrets: shared ? {seed} : const {},
        publicWallets: shared ? {_watch.id} : const {},
      ),
    );
    ok(await views().activate(mine.id));
    final other = ok(await views().administration.create(name: 'Other'));
    final installation = _Installation._(
      fixture,
      inventory,
      secrets,
      views(),
      mine.id,
      other.id,
    );
    if (mineHolds) evidence.record(await installation.holdWallets());
    ok(await inventory.setCredential('1111'));
    ok(
      await views().administration.setPin(mine.id, '2222', currentPin: '1111'),
    );
    // The current PIN asked is the view in use's, Mine's, now 2222.
    ok(
      await views().administration.setPin(other.id, '2222', currentPin: '2222'),
    );
    await inventory.lock();
    final opened = present(ok(await inventory.authenticate('2222')).views);
    expect(opened.views.map((view) => view.name), ['Mine', 'Other']);
    ok(await opened.activate(mine.id));
    return _Installation._(
      fixture,
      inventory,
      secrets,
      opened,
      mine.id,
      other.id,
    );
  }

  ViewAdministration get administration => opened.administration;

  /// The session supplies [_words]. Set-up only: whether the import itself
  /// reads the same is the first test's subject, so this one does not depend
  /// on it.
  Future<Fingerprint> takeSeed() async {
    switch (await secrets.import(words: _words, language: Language.english)) {
      case Ok(:final value):
        return value.id;
      case Err(failure: SecretAlreadyExistsFailure()):
        return present(
          ok(await secrets.find(words: _words, language: Language.english)),
        ).id;
      case Err(:final failure):
        fail('import failed: $failure');
    }
  }

  /// Mine lists the local and the watch-only wallet, registered here unless
  /// Mine already shares them. Set-up only, like [takeSeed].
  Future<Fingerprint> holdWallets() async {
    final seed = await takeSeed();
    final listed = await wallets();
    for (final wallet in [_local(seed), _watch]) {
      if (!listed.contains(wallet.id)) {
        ok(await inventory.registerWallet(wallet));
      }
    }
    return seed;
  }

  Future<List<String>> wallets() async =>
      ok(await inventory.listWallets()).map((wallet) => wallet.id).toList();

  /// The owner of Hidden comes back.
  Future<void> openHidden() async {
    await inventory.lock();
    final views = present(ok(await inventory.authenticate('1111')).views);
    final hidden = views.views.singleWhere((view) => view.name == 'Hidden');
    ok(await views.activate(hidden.id));
  }

  /// The owner of Mine comes back.
  Future<void> openMine() async {
    await inventory.lock();
    final views = present(ok(await inventory.authenticate('2222')).views);
    ok(await views.activate(mine));
  }

  /// What the owner of Hidden finds when they come back.
  Future<List<String>> hiddenWallets() async {
    await openHidden();
    return wallets();
  }

  Future<void> close() async {
    await inventory.close();
    await fixture.close();
  }
}

RegisteredWallet _local(Fingerprint seed) =>
    viewWallet('mine', signer: 'local', fingerprint: seed.hex);

/// Hidden's own registration of the wallet Mine calls [_local]: same row,
/// another checksum, name and default flag.
RegisteredWallet _hiddenLocal(Fingerprint seed) {
  final wallet = _local(seed);
  return RegisteredWallet(
    id: wallet.id,
    secretFingerprint: wallet.secretFingerprint,
    masterFingerprint: wallet.masterFingerprint,
    signer: wallet.signer,
    network: wallet.network,
    xpub: wallet.xpub,
    externalDescriptor: '${wallet.externalDescriptor}#checksum',
    internalDescriptor: wallet.internalDescriptor,
    label: 'hidden-label',
    birthday: null,
    isDefault: true,
  );
}

RegisteredWallet _extra(Fingerprint seed) => viewWallet(
  'extra',
  signer: 'local',
  fingerprint: seed.hex,
  network: 'bitcoinMainnet',
);

final _watch = viewWallet('watch');

String _outcome(Result<Object?, SecretFailure> result) => switch (result) {
  Ok() => 'ok',
  Err(:final failure) => failure.runtimeType.toString(),
};

void _suite() {
  TestWidgetsFlutterBinding.ensureInitialized();

  /// Runs [steps] once in an installation where Hidden holds nothing and once
  /// where it holds as [holder] says, and expects the two transcripts to be
  /// equal.
  Future<List<Object?>> uniform(
    _Holder holder,
    Future<List<Object?>> Function(_Installation installation) steps, {
    bool mineHolds = false,
  }) async {
    final transcripts = <_Holder, List<Object?>>{};
    for (final held in [_Holder.none, holder]) {
      final installation = await _Installation.create(
        held,
        mineHolds: mineHolds,
      );
      try {
        transcripts[held] = await steps(installation);
      } finally {
        await installation.close();
      }
    }
    expect(transcripts[holder], transcripts[_Holder.none]);
    return transcripts[_Holder.none] ?? const [];
  }

  test('importing words and wallets another view holds reads as a fresh '
      'import', () async {
    final transcript = await uniform(_Holder.registered, (installation) async {
      final imported = await installation.secrets.import(
        words: _words,
        language: Language.english,
      );
      final seed = await installation.takeSeed();
      return [
        _outcome(imported),
        _outcome(await installation.inventory.registerWallet(_local(seed))),
        _outcome(await installation.inventory.registerWallet(_watch)),
        await installation.wallets(),
        _outcome(await installation.secrets.fetch(seed)),
        _outcome(
          await ok(await installation.secrets.fetch(seed)).verify
              .mnemonic(_words),
        ),
        _outcome(await installation.inventory.registerWallet(_local(seed))),
        await installation.wallets(),
      ];
    });
    // A protected view takes a seed on its own evidence only, held elsewhere
    // or not: none before the words are retyped in this session, then a proof
    // it produced itself.
    expect(transcript, [
      'ok',
      'BackupRequiredFailure',
      'ok',
      [_watch.id],
      'ok',
      'ok',
      'ok',
      [_local(Fingerprint('73c5da0a')).id, _watch.id],
    ]);
  });

  test('a wallet of a seed the view holds joins it the same way when another '
      'view registered it first', () async {
    final transcript = await uniform(_Holder.registered, (installation) async {
      final seed = await installation.takeSeed();
      return [
        _outcome(await installation.inventory.registerWallet(_extra(seed))),
        await installation.wallets(),
      ];
    }, mineHolds: true);
    final seed = Fingerprint('73c5da0a');
    expect(transcript, [
      'ok',
      [_extra(seed).id, _local(seed).id, _watch.id],
    ]);
  });

  test('removing a seed wallet or a watch-only wallet reads the same, and '
      'the view that did not take part keeps them', () async {
    final transcript = await uniform(_Holder.shared, (installation) async {
      final seed = await installation.holdWallets();
      return [
        _outcome(await installation.inventory.removeWallet(_local(seed).id)),
        _outcome(await installation.inventory.removeWallet(_watch.id)),
        await installation.wallets(),
        _outcome(await installation.inventory.registerWallet(_local(seed))),
        await installation.wallets(),
      ];
    }, mineHolds: true);
    expect(transcript, [
      'ok',
      'ok',
      <String>[],
      'ok',
      [_local(Fingerprint('73c5da0a')).id],
    ]);
  });

  test(
    'the owner of the other view still finds every wallet it held',
    () async {
      final installation = await _Installation.create(
        _Holder.shared,
        mineHolds: true,
      );
      addTearDown(installation.close);
      final seed = await installation.holdWallets();
      ok(await installation.inventory.removeWallet(_local(seed).id));
      ok(await installation.inventory.removeWallet(_watch.id));
      expect(
        await installation.hiddenWallets(),
        unorderedEquals([_local(seed).id, _watch.id]),
      );
    },
  );

  test(
    'a seed passed on carries what the view in use no longer lists',
    () async {
      final transcript = await uniform(_Holder.shared, (installation) async {
        final seed = await installation.holdWallets();
        ok(await installation.inventory.removeWallet(_local(seed).id));
        final administration = installation.administration;
        ok(await administration.attach(seed, to: installation.other));
        final made = ok(
          await administration.create(name: 'Copy', secrets: {seed}),
        );
        ok(await installation.opened.activate(installation.other));
        final inOther = await installation.wallets();
        ok(await installation.opened.activate(made.id));
        return [inOther, await installation.wallets()];
      }, mineHolds: true);
      expect(transcript, [<String>[], <String>[]]);
    },
  );

  test('detaching a seed and deleting a view decide on the opened views '
      'only', () async {
    final transcript = await uniform(_Holder.shared, (installation) async {
      final seed = await installation.holdWallets();
      final administration = installation.administration;
      final lone = _outcome(await administration.detach(seed));
      final attached = _outcome(
        await administration.attach(seed, to: installation.other),
      );
      final moved = _outcome(await administration.detach(seed));
      final afterDetach = await installation.wallets();
      ok(await installation.opened.activate(installation.other));
      final listedInOther = await installation.wallets();
      ok(await installation.opened.activate(installation.mine));
      final deleted = _outcome(
        await installation.opened.administration.delete(installation.other),
      );
      return [lone, attached, moved, afterDetach, listedInOther, deleted];
    }, mineHolds: true);
    expect(transcript, [
      'ViewHoldsSecretsFailure',
      'ok',
      'ok',
      [_watch.id],
      [viewWallet('mine', signer: 'local', fingerprint: '73c5da0a').id],
      'ViewHoldsSecretsFailure',
    ]);
  });

  test('a fingerprint the session never proved is no right to a seed, held '
      'or not', () async {
    final transcript = await uniform(_Holder.registered, (installation) async {
      // Only the public fingerprint of [_words], never the words themselves.
      final named = present(Fingerprint.tryParse('73c5da0a'));
      final claim = await installation.inventory.registerWallet(_local(named));
      return [_outcome(claim), await installation.wallets()];
    });
    expect(transcript, ['SecretNotFoundFailure', <String>[]]);
  });

  test('a joining view keeps its own name and default flag, and edits only '
      'its own', () async {
    final transcript = await uniform(_Holder.registered, (installation) async {
      final seed = await installation.takeSeed();
      ok(
        await ok(await installation.secrets.fetch(seed)).verify
            .mnemonic(_words),
      );
      ok(await installation.inventory.registerWallet(_local(seed)));
      final joined = present(
        ok(await installation.inventory.findWallet(_local(seed).id)),
      );
      ok(
        await installation.inventory.setWalletProperties(
          id: joined.id,
          label: 'renamed',
          birthday: null,
          isDefault: false,
        ),
      );
      final renamed = present(
        ok(await installation.inventory.findWallet(_local(seed).id)),
      );
      return [joined.label, joined.isDefault, renamed.label];
    });
    expect(transcript, ['label-mine', false, 'renamed']);
  });

  test('the view that registered first keeps its own properties', () async {
    final installation = await _Installation.create(_Holder.registered);
    addTearDown(installation.close);
    final seed = await installation.takeSeed();
    ok(
      await ok(await installation.secrets.fetch(seed)).verify.mnemonic(_words),
    );
    ok(await installation.inventory.registerWallet(_local(seed)));
    ok(
      await installation.inventory.setWalletProperties(
        id: _local(seed).id,
        label: 'renamed',
        birthday: null,
        isDefault: false,
      ),
    );
    await installation.openHidden();
    final kept = present(
      ok(await installation.inventory.findWallet(_local(seed).id)),
    );
    expect([kept.label, kept.isDefault], ['hidden-label', true]);
  });

  test('a wallet another holder of the seed registers later stays out of '
      'this view', () async {
    final installation = await _Installation.create(
      _Holder.shared,
      mineHolds: true,
    );
    addTearDown(installation.close);
    final seed = await installation.takeSeed();
    ok(await installation.inventory.removeWallet(_local(seed).id));
    await installation.openHidden();
    ok(await installation.inventory.registerWallet(_extra(seed)));
    await installation.openMine();
    expect(await installation.wallets(), [_watch.id]);
    ok(
      await ok(await installation.secrets.fetch(seed)).verify.mnemonic(_words),
    );
    ok(await installation.inventory.registerWallet(_local(seed)));
    expect(await installation.wallets(), [_local(seed).id, _watch.id]);
  });
}
