use crate::output::script::{backup_relative_path, category_directory};
use crate::scanner::traversal::{Classification, Confidence, ScannedItem};

fn is_backupable(item: &ScannedItem) -> bool {
    item.path_is_utf8 && item.has_supported_type()
}

/// Location of the item inside the backup destination, using the same
/// category/relative layout as the generated backup script.
fn backup_location(item: &ScannedItem) -> String {
    match (
        category_directory(item.classification),
        backup_relative_path(item),
    ) {
        (Some(category), Some(relative)) => format!("{category}/{relative}"),
        _ => item.path.clone(),
    }
}

fn push_item_details(markdown: &mut String, item: &ScannedItem) {
    markdown.push_str(&format!(
        "  * Backup location: {}\n",
        inline_code(&backup_location(item))
    ));
    if let Some(desc) = &item.description {
        markdown.push_str(&format!("  * Reason: {}\n", inline_code(desc)));
    }
    if item.confidence == Confidence::Low {
        markdown.push_str("  * Confidence: low — verify this classification manually.\n");
    }
    if item.collapsed {
        markdown.push_str(
            "  * Collapsed subtree: the backup contains only the directory itself; \
             its contents are not copied file-by-file.\n",
        );
    }
    if let Some(target) = &item.target {
        markdown.push_str(&format!("  * Symlink target: {}\n", inline_code(target)));
    }
    let entries = item.effective_entry_count();
    if entries > 1 {
        markdown.push_str(&format!("  * Entries in collapsed subtree: {entries}\n"));
    }
    markdown.push_str(&format!(
        "  * Size: {} bytes\n",
        item.effective_subtree_size()
    ));
}

fn inline_code(value: &str) -> String {
    let mut display = String::new();
    for character in value.chars() {
        match character {
            '\n' => display.push_str("\\n"),
            '\r' => display.push_str("\\r"),
            '\t' => display.push_str("\\t"),
            character if character.is_control() => {
                display.push_str(&format!("\\u{{{:x}}}", character as u32));
            }
            character => display.push(character),
        }
    }

    let mut max_backtick_run = 0;
    let mut current_backtick_run = 0;
    for character in display.chars() {
        if character == '`' {
            current_backtick_run += 1;
            max_backtick_run = max_backtick_run.max(current_backtick_run);
        } else {
            current_backtick_run = 0;
        }
    }

    let fence = "`".repeat(max_backtick_run + 1);
    format!("{fence} {display} {fence}")
}

/// Generates a Markdown checklist for restoration on the new machine.
pub fn generate_restore_checklist(items: &[ScannedItem]) -> String {
    let mut markdown = String::new();
    markdown.push_str("# nix-migrate Restoration Checklist\n\n");
    markdown.push_str("This checklist helps you restore your configurations, data, and secrets on your new machine.\n\n");

    markdown.push_str("## Summary of Backed-Up Items\n\n");

    let total_entries: usize = items.iter().map(ScannedItem::effective_entry_count).sum();
    let managed = items
        .iter()
        .filter(|i| i.classification == Classification::Managed)
        .count();
    let cache: usize = items
        .iter()
        .filter(|i| i.classification == Classification::Cache)
        .map(ScannedItem::effective_entry_count)
        .sum();
    let config = items
        .iter()
        .filter(|i| i.classification == Classification::Config && is_backupable(i))
        .count();
    let data = items
        .iter()
        .filter(|i| i.classification == Classification::Data && is_backupable(i))
        .count();
    let secrets = items
        .iter()
        .filter(|i| i.classification == Classification::Secrets && is_backupable(i))
        .count();
    let unknown = items
        .iter()
        .filter(|i| i.classification == Classification::Unknown && is_backupable(i))
        .count();
    let special = items
        .iter()
        .filter(|i| {
            i.classification != Classification::Managed
                && i.classification != Classification::Cache
                && !is_backupable(i)
        })
        .count();

    markdown.push_str(&format!("- **Total entries scanned**: {total_entries}\n"));
    markdown.push_str(&format!("- **Scan records**: {}\n", items.len()));
    markdown.push_str(&format!("- **Nix-managed (skipped)**: {}\n", managed));
    markdown.push_str(&format!("- **Cache entries (skipped)**: {}\n", cache));
    markdown.push_str(&format!("- **Secrets to restore**: {}\n", secrets));
    markdown.push_str(&format!("- **Configurations to restore**: {}\n", config));
    markdown.push_str(&format!("- **User data to restore**: {}\n", data));
    markdown.push_str(&format!("- **Unclassified items**: {}\n", unknown));
    if special > 0 {
        markdown.push_str(&format!(
            "- **Special filesystem entries (not backed up)**: {}\n",
            special
        ));
    }
    markdown.push('\n');

    if secrets > 0 {
        markdown.push_str("## 🔐 Secrets Restoration Checklist\n\n");
        markdown.push_str("Secrets must be handled manually with extreme care.\n\n");
        for item in items
            .iter()
            .filter(|i| i.classification == Classification::Secrets && is_backupable(i))
        {
            markdown.push_str(&format!(
                "- [ ] Restore {} to original location\n",
                inline_code(&item.path)
            ));
            push_item_details(&mut markdown, item);
        }
        markdown.push('\n');
    }

    if config > 0 {
        markdown.push_str("## ⚙️ Configuration Restoration Checklist\n\n");
        markdown.push_str("Verify which configurations are now managed by Nix/home-manager before copying these files back.\n\n");
        for item in items
            .iter()
            .filter(|i| i.classification == Classification::Config && is_backupable(i))
        {
            markdown.push_str(&format!("- [ ] Restore {}\n", inline_code(&item.path)));
            push_item_details(&mut markdown, item);
        }
        markdown.push('\n');
    }

    if data > 0 {
        markdown.push_str("## 📁 User Data Restoration Checklist\n\n");
        markdown.push_str("Restore state/share data for applications to avoid losing local application state.\n\n");
        for item in items
            .iter()
            .filter(|i| i.classification == Classification::Data && is_backupable(i))
        {
            markdown.push_str(&format!("- [ ] Restore {}\n", inline_code(&item.path)));
            push_item_details(&mut markdown, item);
        }
        markdown.push('\n');
    }

    if unknown > 0 {
        markdown.push_str("## ❓ Unclassified Items Restoration Checklist\n\n");
        markdown.push_str(
            "These items could not be automatically identified. Please inspect them manually.\n\n",
        );
        for item in items
            .iter()
            .filter(|i| i.classification == Classification::Unknown && is_backupable(i))
        {
            markdown.push_str(&format!(
                "- [ ] Inspect and restore {} if needed\n",
                inline_code(&item.path)
            ));
            push_item_details(&mut markdown, item);
        }
        markdown.push('\n');
    }

    if special > 0 {
        markdown.push_str("## ⚠️ Skipped Entries Requiring Manual Review\n\n");
        markdown.push_str(
            "These entries were not included in the backup script because they are special \
             filesystem entries or have non-UTF-8 paths. Handle them manually if they matter.\n\n",
        );
        for item in items.iter().filter(|i| {
            i.classification != Classification::Managed
                && i.classification != Classification::Cache
                && !is_backupable(i)
        }) {
            markdown.push_str(&format!(
                "- [ ] Manually handle {}\n",
                inline_code(&item.path)
            ));
            if let Some(desc) = &item.description {
                markdown.push_str(&format!("  * Reason: {}\n", inline_code(desc)));
            }
        }
        markdown.push('\n');
    }

    markdown.push_str("## 🚀 Restoration Best Practices\n\n");
    markdown.push_str("1. **First boots**: Set up your NixOS/home-manager configuration *before* restoring manually-backed-up dotfiles.\n");
    markdown.push_str("2. **Avoid clobbering**: If home-manager has already created a symlink for a file, DO NOT overwrite it. Instead, integrate the settings into your Nix configuration.\n");
    markdown.push_str("3. **Permissions**: Ensure private keys (e.g. in `.ssh`) have correct permissions (`600` or `700`) after restoring.\n");

    markdown
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_restore_checklist() {
        let items = vec![
            ScannedItem {
                path: "/home/user/.config/app.toml".to_string(),
                path_is_utf8: true,
                relative_path: ".config/app.toml".to_string(),
                target: None,
                classification: Classification::Config,
                confidence: Confidence::High,
                collapsed: false,
                entry_count: 1,
                subtree_size: 0,
                is_dir: false,
                is_file: true,
                is_symlink: false,
                size: 120,
                description: Some("Config file".to_string()),
            },
            ScannedItem {
                path: "/home/user/.ssh/id_rsa".to_string(),
                path_is_utf8: true,
                relative_path: ".ssh/id_rsa".to_string(),
                target: None,
                classification: Classification::Secrets,
                confidence: Confidence::High,
                collapsed: false,
                entry_count: 1,
                subtree_size: 0,
                is_dir: false,
                is_file: true,
                is_symlink: false,
                size: 1600,
                description: Some("Secrets file".to_string()),
            },
        ];

        let checklist = generate_restore_checklist(&items);
        assert!(checklist.contains("# nix-migrate Restoration Checklist"));
        assert!(checklist.contains("Secrets Restoration Checklist"));
        assert!(checklist.contains(".config/app.toml"));
        assert!(checklist.contains(".ssh/id_rsa"));
        // Restore mapping: backup destination is shown alongside the
        // original path, using the script's category layout.
        assert!(checklist.contains("Backup location:"));
        assert!(checklist.contains("config/.config/app.toml"));
        assert!(checklist.contains("secrets/.ssh/id_rsa"));
        assert!(checklist.contains("Size: 120 bytes"));
    }

    #[test]
    fn checklist_escapes_control_characters_and_backticks() {
        let item = ScannedItem {
            path: "/home/user/`file\n- [x] forged".to_string(),
            path_is_utf8: true,
            relative_path: "`file\n- [x] forged".to_string(),
            target: None,
            classification: Classification::Unknown,
            confidence: Confidence::Medium,
            collapsed: false,
            entry_count: 1,
            subtree_size: 0,
            is_dir: false,
            is_file: true,
            is_symlink: false,
            size: 0,
            description: Some("reason\n# forged heading".to_string()),
        };

        let checklist = generate_restore_checklist(&[item]);
        assert!(checklist.contains("\\n- [x] forged"));
        assert!(checklist.contains("\\n# forged heading"));
        assert!(!checklist.contains("\n- [x] forged"));
        assert!(!checklist.contains("\n# forged heading"));
    }

    #[test]
    fn inline_code_neutralizes_structure_for_adversarial_inputs() {
        // Property-style check: escaped output must never contain a raw
        // newline or other control character, so it cannot forge Markdown
        // structure, whatever the input filename/description contains.
        let samples = [
            "plain",
            "`one backtick`",
            "``two`` and ```three```",
            "line\n- [x] forged item",
            "# forged heading\r\nsecond line",
            "tab\tand\u{0007}bell",
            "- [ ] unchecked",
            "",
        ];
        for sample in samples {
            let escaped = inline_code(sample);
            assert!(
                !escaped
                    .chars()
                    .any(|c| c == '\n' || c == '\r' || c.is_control()),
                "escaped output must contain no raw control characters: {escaped:?}"
            );
            assert!(
                escaped.starts_with('`'),
                "escaped output must be an inline code span: {escaped:?}"
            );
        }
        // The fence must stay longer than any backtick run in the input.
        let escaped = inline_code("a ```` b");
        assert!(
            escaped.starts_with("````` "),
            "fence too short: {escaped:?}"
        );
    }

    #[test]
    fn special_files_are_named_for_manual_handling_but_not_for_restore() {
        let special = ScannedItem {
            path: "/tmp/example-socket".to_string(),
            path_is_utf8: true,
            relative_path: "example-socket".to_string(),
            target: None,
            classification: Classification::Unknown,
            confidence: Confidence::Medium,
            collapsed: false,
            entry_count: 1,
            subtree_size: 0,
            is_dir: false,
            is_file: false,
            is_symlink: false,
            size: 0,
            description: Some("Socket".to_string()),
        };
        let checklist = generate_restore_checklist(&[special]);

        assert!(checklist.contains("Special filesystem entries (not backed up)**: 1"));
        assert!(checklist.contains("Skipped Entries Requiring Manual Review"));
        assert!(checklist.contains("example-socket"));
        assert!(
            !checklist.contains("Restore `/tmp/example-socket`"),
            "skipped entries must not be presented as restorable backup items: {checklist}"
        );
    }
}
