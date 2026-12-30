import 'package:crossconnect_app/src/state/models.dart';
import 'package:material_ui/material_ui.dart';

/// Contextual All Files Access guidance banner for [FilesScreen].
class FilesAccessBanner extends StatelessWidget {
  const FilesAccessBanner({
    super.key,
    required this.allFilesPerm,
    required this.imagesOnlyRemoteAndroid,
    required this.onGrant,
  });

  final CcPermissionItem? allFilesPerm;
  final bool imagesOnlyRemoteAndroid;
  final VoidCallback onGrant;

  @override
  Widget build(BuildContext context) {
    final perm = allFilesPerm;
    if (perm != null && perm.status != 'granted') {
      return Card(
        margin: const EdgeInsets.only(bottom: 12),
        child: ListTile(
          leading: const Icon(Icons.folder_off_outlined),
          title: const Text('All Files Access needed on Android'),
          subtitle: Text(perm.explanation),
          trailing: TextButton(onPressed: onGrant, child: const Text('Grant')),
        ),
      );
    }
    if (imagesOnlyRemoteAndroid) {
      return const Card(
        margin: EdgeInsets.only(bottom: 12),
        child: ListTile(
          leading: Icon(Icons.info_outline),
          title: Text('Only image files visible from Android?'),
          subtitle: Text(
            'On your Android device, open CrossConnect → Settings and enable '
            'All Files Access so PDFs, videos, APKs, and docs appear.',
          ),
        ),
      );
    }
    return const SizedBox.shrink();
  }
}
