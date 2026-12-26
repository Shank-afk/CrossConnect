import 'package:crossconnect_app/src/ui/widgets/status_badge.dart';
import 'package:material_ui/material_ui.dart';

/// Honest, non-deceptive placeholder screen for planned Phase 2–5 capabilities.
class PlannedTab extends StatelessWidget {
  const PlannedTab({
    super.key,
    required this.title,
    required this.subtitle,
    required this.items,
  });

  final String title;
  final String subtitle;
  final List<PlannedFeatureItem> items;

  @override
  Widget build(BuildContext context) {
    final textTheme = Theme.of(context).textTheme;
    return SingleChildScrollView(
      padding: const EdgeInsets.all(20),
      child: Center(
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 680),
          child: Column(
            crossAxisAlignment: .stretch,
            children: [
              Semantics(
                header: true,
                child: Text(title, style: textTheme.headlineSmall),
              ),
              const SizedBox(height: 6),
              Text(subtitle, style: textTheme.bodyMedium),
              const SizedBox(height: 16),
              for (final item in items)
                Padding(
                  padding: const EdgeInsets.only(bottom: 12),
                  child: Card(
                    child: Padding(
                      padding: const EdgeInsets.all(16),
                      child: Column(
                        crossAxisAlignment: .start,
                        children: [
                          Wrap(
                            spacing: 10,
                            runSpacing: 8,
                            crossAxisAlignment: .center,
                            children: [
                              ExcludeSemantics(child: Icon(item.icon)),
                              Text(item.name, style: textTheme.titleMedium),
                              StatusBadge(
                                icon: Icons.schedule,
                                label: 'Planned · Phase ${item.phase}',
                                tone: .neutral,
                              ),
                            ],
                          ),
                          const SizedBox(height: 8),
                          Text(item.description, style: textTheme.bodyMedium),
                        ],
                      ),
                    ),
                  ),
                ),
            ],
          ),
        ),
      ),
    );
  }
}

class PlannedFeatureItem {
  const PlannedFeatureItem({
    required this.icon,
    required this.name,
    required this.phase,
    required this.description,
  });

  final IconData icon;
  final String name;
  final int phase;
  final String description;
}
