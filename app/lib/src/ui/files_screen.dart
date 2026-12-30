import 'package:crossconnect_app/src/rust/api_types_phase2.dart';
import 'package:crossconnect_app/src/state/files_channel.dart';
import 'package:crossconnect_app/src/state/models.dart';
import 'package:crossconnect_app/src/state/phase2_client.dart';
import 'package:crossconnect_app/src/ui/widgets/file_preview_sheet.dart';
import 'package:crossconnect_app/src/ui/widgets/files_banners.dart';
import 'package:crossconnect_app/src/ui/widgets/files_dialogs.dart';
import 'package:crossconnect_app/src/ui/widgets/files_entry_list.dart';
import 'package:crossconnect_app/src/ui/widgets/files_toolbar.dart';
import 'package:crossconnect_app/src/ui/widgets/transfers_bar.dart';
import 'package:material_ui/material_ui.dart';

/// Unified Remote File Manager (browses paired peers' scoped storage over QUIC).
class FilesScreen extends StatefulWidget {
  const FilesScreen({
    super.key,
    required this.client,
    required this.snapshot,
    required this.onOpenPermissionSettings,
  });

  final Phase2Client client;
  final CcRuntimeSnapshot snapshot;
  final Future<void> Function(String targetId) onOpenPermissionSettings;

  @override
  State<FilesScreen> createState() => _FilesScreenState();
}

class _FilesScreenState extends State<FilesScreen> {
  String? _selectedPeerHex;
  List<RemoteRootDto> _roots = const [];
  String? _selectedRootId;
  String _relPath = '';
  String _nextCursor = '';
  List<FileEntryDto> _entries = const [];
  List<ActiveTransferDto> _transfers = const [];
  final Set<String> _selectedPaths = {};
  String _conflictPolicy = 'auto_rename';
  bool _loading = false;
  bool _loadingMore = false;
  String? _error;

  @override
  void initState() {
    super.initState();
    _syncPeerAndLoad();
    CrossConnectFilesChannel.setDroppedFilesHandler(_handleDroppedFiles);
    _checkPendingShared();
  }

  @override
  void didUpdateWidget(covariant FilesScreen oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (_selectedPeerHex == null) {
      _syncPeerAndLoad();
    } else {
      _loadTransfers();
    }
  }

  @override
  void dispose() {
    CrossConnectFilesChannel.clearHandler();
    super.dispose();
  }

  void _syncPeerAndLoad() {
    final online = widget.snapshot.paired
        .where((p) => p.state == .online)
        .toList();
    if (online.isNotEmpty) {
      _selectedPeerHex = online.first.peerIdHex;
      _loadRoots();
    }
    _loadTransfers();
  }

  Future<void> _checkPendingShared() async {
    final shared = await CrossConnectFilesChannel.takeSharedFiles();
    if (shared.isNotEmpty) _handleDroppedFiles(shared);
  }

  void _handleDroppedFiles(List<String> paths) {
    for (final p in paths) {
      _uploadPath(p);
    }
  }

  Future<void> _loadTransfers() async {
    try {
      final list = await widget.client.listActiveTransfers();
      if (mounted) setState(() => _transfers = list);
    } catch (_) {}
  }

  Future<void> _loadRoots() async {
    final peer = _selectedPeerHex;
    if (peer == null) return;
    setState(() {
      _loading = true;
      _error = null;
      _roots = const [];
      _entries = const [];
      _selectedPaths.clear();
    });
    try {
      final roots = await widget.client.listRemoteRoots(peer);
      if (!mounted) return;
      setState(() {
        _roots = roots;
        _selectedRootId = roots.isNotEmpty ? roots.first.rootId : null;
        _relPath = '';
      });
      if (_selectedRootId != null) {
        await _loadDir();
      } else {
        setState(() => _loading = false);
      }
    } catch (err) {
      if (mounted) {
        setState(() {
          _loading = false;
          _error = '$err';
        });
      }
    }
  }

  Future<void> _loadDir({bool append = false}) async {
    final peer = _selectedPeerHex;
    final root = _selectedRootId;
    if (peer == null || root == null) return;
    if (append && (_nextCursor.isEmpty || _loadingMore)) return;
    setState(() {
      if (append) {
        _loadingMore = true;
      } else {
        _loading = true;
        _nextCursor = '';
        _selectedPaths.clear();
      }
      _error = null;
    });
    try {
      final listing = await widget.client.listRemoteDir(
        peerIdHex: peer,
        rootId: root,
        relPath: _relPath,
        cursor: append ? _nextCursor : '',
      );
      if (!mounted) return;
      setState(() {
        _entries = append ? [..._entries, ...listing.entries] : listing.entries;
        _nextCursor = listing.nextCursor;
        _loading = false;
        _loadingMore = false;
      });
    } catch (err) {
      if (mounted) {
        setState(() {
          _loading = false;
          _loadingMore = false;
          if (append) {
            _snack('Load more failed: $err');
          } else {
            _error = '$err';
          }
        });
      }
    }
    await _loadTransfers();
  }

  Future<void> _transferOp(Future<Object?> Function() op, String label) async {
    try {
      await op();
      await _loadTransfers();
    } catch (err) {
      _snack('$label failed: $err');
    }
  }

  Future<void> _uploadPath(String localPath) async {
    final peer = _selectedPeerHex;
    final root = _selectedRootId;
    if (peer == null || root == null) return;
    try {
      await widget.client.startUpload(
        peerIdHex: peer,
        rootId: root,
        remoteDir: _relPath,
        localFilePath: localPath,
        conflictPolicy: _conflictPolicy,
      );
      await _loadTransfers();
      if (mounted) {
        ScaffoldMessenger.of(context)
            .showSnackBar(const SnackBar(content: Text('Upload started')));
      }
    } catch (err) {
      _snack('Upload failed: $err');
    }
  }

  Future<void> _pickAndUpload() async {
    final picked = await CrossConnectFilesChannel.pickFile();
    if (picked != null) await _uploadPath(picked);
  }

  Future<void> _createFolder() async {
    final peer = _selectedPeerHex;
    final root = _selectedRootId;
    if (peer == null || root == null) return;
    final name = await showNewFolderDialog(context);
    if (name == null) return;
    try {
      final target = _relPath.isEmpty ? name : '$_relPath/$name';
      await widget.client.remoteMkdir(
        peerIdHex: peer,
        rootId: root,
        relPath: target,
      );
      await _loadDir();
    } catch (err) {
      _snack('Create folder failed: $err');
    }
  }

  Future<void> _deleteSelected() async {
    final peer = _selectedPeerHex;
    final root = _selectedRootId;
    if (peer == null || root == null || _selectedPaths.isEmpty) return;
    if (!await showDeleteSelectedDialog(context, _selectedPaths.length)) return;
    for (final p in _selectedPaths.toList()) {
      try {
        final isDir = _entries.any((e) => e.relativePath == p && e.isDir);
        await widget.client.remoteDelete(
          peerIdHex: peer,
          rootId: root,
          relPath: p,
          recursive: isDir,
        );
      } catch (err) {
        _snack('Delete failed: $err');
      }
    }
    await _loadDir();
  }

  void _openPreview(FileEntryDto entry) {
    final peer = _selectedPeerHex;
    if (peer == null) return;
    showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      builder: (_) => FilePreviewSheet(
        client: widget.client,
        peerIdHex: peer,
        entry: entry,
        onDownload: () => _downloadEntry(entry),
      ),
    );
  }

  Future<void> _downloadEntry(FileEntryDto entry) async {
    final peer = _selectedPeerHex;
    if (peer == null) return;
    try {
      await widget.client.startDownload(
        peerIdHex: peer,
        rootId: entry.rootId,
        remotePath: entry.relativePath,
      );
      await _loadTransfers();
      _snack('Downloading ${entry.name}');
    } catch (err) {
      _snack('Download failed: $err');
    }
  }

  void _snack(String msg) {
    if (!mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(msg)));
  }

  @override
  Widget build(BuildContext context) {
    final allFilesPerm = widget.snapshot.permissions.items
        .where((i) => i.id == 'all_files_storage')
        .firstOrNull;
    final paired = widget.snapshot.paired;
    final selectedPeer = paired
        .where((p) => p.peerIdHex == _selectedPeerHex)
        .firstOrNull;
    final remoteFiles = _entries.where((e) => !e.isDir).toList();
    final imagesOnly =
        selectedPeer?.osKind == .android &&
        !_loading &&
        _error == null &&
        remoteFiles.isNotEmpty &&
        remoteFiles.every((e) => e.mimeType.startsWith('image/'));
    return Padding(
      padding: const EdgeInsets.all(16),
      child: Column(
        crossAxisAlignment: .stretch,
        children: [
          FilesAccessBanner(
            allFilesPerm: allFilesPerm,
            imagesOnlyRemoteAndroid: imagesOnly,
            onGrant: () => widget.onOpenPermissionSettings('all_files_storage'),
          ),
          TransfersBar(
            transfers: _transfers,
            onPause: (id) =>
                _transferOp(() => widget.client.pauseTransfer(id), 'Pause'),
            onResume: (id) =>
                _transferOp(() => widget.client.resumeTransfer(id), 'Resume'),
            onCancel: (id) =>
                _transferOp(() => widget.client.cancelTransfer(id), 'Cancel'),
          ),
          FilesToolbar(
            paired: paired,
            selectedPeerHex: _selectedPeerHex,
            roots: _roots,
            selectedRootId: _selectedRootId,
            conflictPolicy: _conflictPolicy,
            selectedCount: _selectedPaths.length,
            onPeerChanged: (v) {
              setState(() => _selectedPeerHex = v);
              _loadRoots();
            },
            onRootChanged: (v) {
              setState(() {
                _selectedRootId = v;
                _relPath = '';
              });
              _loadDir();
            },
            onUpload: _pickAndUpload,
            onNewFolder: _createFolder,
            onConflictChanged: (v) => setState(() => _conflictPolicy = v),
            onDeleteSelected: _deleteSelected,
            onRefresh: _loadDir,
          ),
          const SizedBox(height: 8),
          if (_relPath.isNotEmpty)
            Align(
              alignment: .centerLeft,
              child: TextButton.icon(
                onPressed: () {
                  final parts = _relPath.split('/');
                  parts.removeLast();
                  setState(() => _relPath = parts.join('/'));
                  _loadDir();
                },
                icon: const Icon(Icons.arrow_upward),
                label: Text('Up from /$_relPath'),
              ),
            ),
          const SizedBox(height: 8),
          Expanded(
            child: FilesEntryList(
              client: widget.client,
              peerIdHex: _selectedPeerHex,
              loading: _loading,
              loadingMore: _loadingMore,
              error: _error,
              entries: _entries,
              selectedPaths: _selectedPaths,
              hasMore: _nextCursor.isNotEmpty,
              onToggleSelection: (rel, checked) => setState(
                () => checked
                    ? _selectedPaths.add(rel)
                    : _selectedPaths.remove(rel),
              ),
              onOpenDir: (rel) {
                setState(() => _relPath = rel);
                _loadDir();
              },
              onPreview: _openPreview,
              onDownload: _downloadEntry,
              onLoadMore: () => _loadDir(append: true),
            ),
          ),
        ],
      ),
    );
  }
}
