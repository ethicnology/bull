import 'package:bull_logger/bull_logger.dart';
import 'package:labels/src/domain/formatted_labels.dart';
import 'package:labels/src/domain/label_failure.dart';
import 'package:labels/src/domain/label_format.dart';
import 'package:labels/src/domain/labels_converter_port_registry.dart';
import 'package:labels/src/domain/labels_repository_port.dart';
import 'package:labels/src/domain/labels_view_scope.dart';
import 'package:labels/src/domain/wallet_freeze_port.dart';
import 'package:meta/meta.dart';
import 'package:primitives/primitives.dart';

class ExportLabelsUsecase {
  final LabelsRepositoryPort _labelRepository;
  final LabelsConverterPortRegistry _converterRegistry;
  final WalletFreezePort _walletFreeze;
  final LabelsViewScope _views;

  ExportLabelsUsecase({
    required this._labelRepository,
    required this._converterRegistry,
    required this._walletFreeze,
    required this._views,
  });

  /// The serialized labels, ready to write to a file.
  ///
  /// The boundary for the label store and the converter, so the cubit no
  /// longer catches on its behalf.
  @useResult
  Future<Result<String, LabelFailure>> call(LabelFormat format) async {
    try {
      // One view captured before anything is read: a lock or a view switch
      // before the file is delivered refuses the export.
      final LabelsView view;
      switch (await _views.current()) {
        case Ok(:final value):
          view = value;
        case Err():
          return const Err(LabelsExportFailure());
      }
      final labels = await _labelRepository.fetchAll();
      // Freeze state is projected onto BIP329 `spendable` at the boundary — it is
      // not stored as a label. The global frozen set is wallet-attributed via the
      // origin each row carries; only wallets the view holds export theirs.
      final frozen = <({String walletId, String txId, int vout})>[];
      final held = <String, bool>{};
      for (final freeze in await _walletFreeze.getAllFrozen()) {
        var holds = held[freeze.walletId];
        if (holds == null) {
          switch (await view.holdsWallet(freeze.walletId)) {
            case Ok(:final value):
              holds = held[freeze.walletId] = value;
            case Err():
              // An unreadable view is a visible failure, never a smaller file.
              return const Err(LabelsExportFailure());
          }
        }
        if (holds) frozen.add(freeze);
      }
      final converter = _converterRegistry.getConverter(format);
      final formattedLabels = converter.convertTo(
        format: format,
        labels: labels,
        frozen: frozen,
      );
      if (!view.isCurrent) return const Err(LabelsExportFailure());
      return Ok(_getExportString(formattedLabels));
    } on Object catch (e, st) {
      // warning, not severe: the reason can quote the labels being exported.
      log.warning('Failed to export labels', error: e, trace: st);
      return const Err(LabelsExportFailure());
    }
  }

  String _getExportString(FormattedLabels formattedLabels) {
    switch (formattedLabels) {
      case FormattedLabelsBIP329():
        return formattedLabels.jsonl;
    }
  }
}
