import 'package:crossconnect_app/src/rust/api.dart' as frb_api;
import 'package:crossconnect_app/src/rust/api_types_phase2.dart';
import 'package:crossconnect_app/src/rust/frb_generated.dart';

/// Thin Phase 2 control-plane facade keeping Phase 1 widget test doubles untouched.
abstract class Phase2Client {
  Future<List<RemoteRootDto>> listRemoteRoots(String peerIdHex);
  Future<DirListingDto> listRemoteDir({
    required String peerIdHex,
    required String rootId,
    required String relPath,
    String cursor = '',
  });
  Future<FilePreviewRangeDto> readRemotePreview({
    required String peerIdHex,
    required String rootId,
    required String relPath,
    required BigInt offset,
    required int length,
  });
  Future<void> remoteMkdir({
    required String peerIdHex,
    required String rootId,
    required String relPath,
  });
  Future<void> remoteMove({
    required String peerIdHex,
    required String rootId,
    required String srcRel,
    required String dstRel,
    String policy = 'auto_rename',
  });
  Future<void> remoteCopy({
    required String peerIdHex,
    required String rootId,
    required String srcRel,
    required String dstRel,
    String policy = 'auto_rename',
  });
  Future<void> remoteDelete({
    required String peerIdHex,
    required String rootId,
    required String relPath,
    bool recursive = false,
  });
  Future<String> startUpload({
    required String peerIdHex,
    required String rootId,
    required String remoteDir,
    required String localFilePath,
    String conflictPolicy = 'auto_rename',
  });
  Future<String> startDownload({
    required String peerIdHex,
    required String rootId,
    required String remotePath,
    String? localDestDir,
  });
  Future<bool> pauseTransfer(String eventId);
  Future<void> resumeTransfer(String eventId);
  Future<bool> cancelTransfer(String eventId);
  Future<List<ActiveTransferDto>> listActiveTransfers();
  Future<String> getDefaultDownloadDir();
  Future<String> setDefaultDownloadDir(String path);
  Future<List<MeshSessionDto>> listMeshSessions({int limit = 100});
  Future<List<TransferHistoryItemDto>> searchTransferHistory({
    String? query,
    String? direction,
    String? status,
    String? peerIdHex,
    int limit = 200,
  });
  Future<void> deleteHistoryEvent(String eventId, {bool allOwnDevices = false});
  Future<void> clearHistory({bool allOwnDevices = false});
  Future<ClipboardStatusDto> getClipboardStatus();
  Future<void> setClipboardPaused(bool paused);
  Future<bool> sendClipboardNow();
  Future<KvmStatusDto> getKvmStatus();
  Future<KvmLayoutDto> saveKvmLayout(KvmLayoutDto layout);
  Future<void> setKvmFocus(String? targetPeerHex);
}

class FrbPhase2Client implements Phase2Client {
  const FrbPhase2Client();

  void _checkReady() {
    if (!RustLib.instance.initialized) {
      throw StateError('CrossConnect runtime is not initialized yet.');
    }
  }

  @override
  Future<List<RemoteRootDto>> listRemoteRoots(String peerIdHex) async {
    _checkReady();
    return frb_api.listRemoteRoots(peerIdHex: peerIdHex);
  }

  @override
  Future<DirListingDto> listRemoteDir({
    required String peerIdHex,
    required String rootId,
    required String relPath,
    String cursor = '',
  }) async {
    _checkReady();
    return frb_api.listRemoteDir(
      peerIdHex: peerIdHex,
      rootId: rootId,
      relPath: relPath,
      cursor: cursor,
    );
  }

  @override
  Future<FilePreviewRangeDto> readRemotePreview({
    required String peerIdHex,
    required String rootId,
    required String relPath,
    required BigInt offset,
    required int length,
  }) async {
    _checkReady();
    return frb_api.readRemotePreview(
      peerIdHex: peerIdHex,
      rootId: rootId,
      relPath: relPath,
      offset: offset,
      length: length,
    );
  }

  @override
  Future<void> remoteMkdir({
    required String peerIdHex,
    required String rootId,
    required String relPath,
  }) async {
    _checkReady();
    await frb_api.remoteMkdir(
      peerIdHex: peerIdHex,
      rootId: rootId,
      relPath: relPath,
    );
  }

  @override
  Future<void> remoteMove({
    required String peerIdHex,
    required String rootId,
    required String srcRel,
    required String dstRel,
    String policy = 'auto_rename',
  }) async {
    _checkReady();
    await frb_api.remoteMove(
      peerIdHex: peerIdHex,
      rootId: rootId,
      srcRel: srcRel,
      dstRel: dstRel,
      policy: policy,
    );
  }

  @override
  Future<void> remoteCopy({
    required String peerIdHex,
    required String rootId,
    required String srcRel,
    required String dstRel,
    String policy = 'auto_rename',
  }) async {
    _checkReady();
    await frb_api.remoteCopy(
      peerIdHex: peerIdHex,
      rootId: rootId,
      srcRel: srcRel,
      dstRel: dstRel,
      policy: policy,
    );
  }

  @override
  Future<void> remoteDelete({
    required String peerIdHex,
    required String rootId,
    required String relPath,
    bool recursive = false,
  }) async {
    _checkReady();
    await frb_api.remoteDelete(
      peerIdHex: peerIdHex,
      rootId: rootId,
      relPath: relPath,
      recursive: recursive,
    );
  }

  @override
  Future<String> startUpload({
    required String peerIdHex,
    required String rootId,
    required String remoteDir,
    required String localFilePath,
    String conflictPolicy = 'auto_rename',
  }) async {
    _checkReady();
    return frb_api.startUpload(
      peerIdHex: peerIdHex,
      rootId: rootId,
      remoteDir: remoteDir,
      localFilePath: localFilePath,
      conflictPolicy: conflictPolicy,
    );
  }

  @override
  Future<String> startDownload({
    required String peerIdHex,
    required String rootId,
    required String remotePath,
    String? localDestDir,
  }) async {
    _checkReady();
    return frb_api.startDownload(
      peerIdHex: peerIdHex,
      rootId: rootId,
      remotePath: remotePath,
      localDestDir: localDestDir,
    );
  }

  @override
  Future<bool> pauseTransfer(String eventId) async {
    _checkReady();
    return frb_api.pauseTransfer(eventId: eventId);
  }

  @override
  Future<void> resumeTransfer(String eventId) async {
    _checkReady();
    await frb_api.resumeTransfer(eventId: eventId);
  }

  @override
  Future<bool> cancelTransfer(String eventId) async {
    _checkReady();
    return frb_api.cancelTransfer(eventId: eventId);
  }

  @override
  Future<List<ActiveTransferDto>> listActiveTransfers() async {
    _checkReady();
    return frb_api.listActiveTransfers();
  }

  @override
  Future<String> getDefaultDownloadDir() async {
    _checkReady();
    return frb_api.getDefaultDownloadDir();
  }

  @override
  Future<String> setDefaultDownloadDir(String path) async {
    _checkReady();
    return frb_api.setDefaultDownloadDir(path: path);
  }

  @override
  Future<List<MeshSessionDto>> listMeshSessions({int limit = 100}) async {
    _checkReady();
    return frb_api.listMeshSessions(limit: limit);
  }

  @override
  Future<List<TransferHistoryItemDto>> searchTransferHistory({
    String? query,
    String? direction,
    String? status,
    String? peerIdHex,
    int limit = 200,
  }) async {
    _checkReady();
    return frb_api.searchTransferHistory(
      query: query,
      direction: direction,
      status: status,
      peerIdHex: peerIdHex,
      limit: limit,
    );
  }

  @override
  Future<void> deleteHistoryEvent(
    String eventId, {
    bool allOwnDevices = false,
  }) async {
    _checkReady();
    await frb_api.deleteHistoryEvent(
      eventId: eventId,
      allOwnDevices: allOwnDevices,
    );
  }

  @override
  Future<void> clearHistory({bool allOwnDevices = false}) async {
    _checkReady();
    await frb_api.clearHistory(allOwnDevices: allOwnDevices);
  }

  @override
  Future<ClipboardStatusDto> getClipboardStatus() async {
    _checkReady();
    return frb_api.getClipboardStatus();
  }

  @override
  Future<void> setClipboardPaused(bool paused) async {
    _checkReady();
    await frb_api.setClipboardPaused(paused: paused);
  }

  @override
  Future<bool> sendClipboardNow() async {
    _checkReady();
    return frb_api.sendClipboardNow();
  }

  @override
  Future<KvmStatusDto> getKvmStatus() async {
    _checkReady();
    return frb_api.getKvmStatus();
  }

  @override
  Future<KvmLayoutDto> saveKvmLayout(KvmLayoutDto layout) async {
    _checkReady();
    return frb_api.saveKvmLayout(layout: layout);
  }

  @override
  Future<void> setKvmFocus(String? targetPeerHex) async {
    _checkReady();
    await frb_api.setKvmFocus(targetPeerHex: targetPeerHex);
  }
}
