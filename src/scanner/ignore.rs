use crate::scanner::classify::Classification;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::str::FromStr;

#[derive(Debug, Clone)]
struct ClassificationOverride {
    classification: Classification,
    pattern: String,
}

#[derive(Debug, Default, Clone)]
pub struct IgnoreList {
    patterns: Vec<String>,
    overrides: Vec<ClassificationOverride>,
}

fn pattern_matches(pattern: &str, rel_path: &Path, rel_str: &str) -> bool {
    if let Some(clean_pattern) = pattern.strip_prefix('/') {
        rel_str == clean_pattern || rel_str.starts_with(&format!("{clean_pattern}/"))
    } else {
        rel_path
            .components()
            .any(|component| component.as_os_str().to_str() == Some(pattern))
            || rel_str == pattern
            || rel_str.contains(&format!("/{pattern}/"))
            || rel_str.starts_with(&format!("{pattern}/"))
            || rel_str.ends_with(&format!("/{pattern}"))
    }
}

impl IgnoreList {
    /// Loads patterns from a .nix-migrate-ignore file.
    pub fn load_from_file(path: &Path) -> std::io::Result<Self> {
        let file = match File::open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(IgnoreList::default());
            }
            Err(error) => return Err(error),
        };

        let mut patterns = Vec::new();
        let mut overrides = Vec::new();
        let reader = BufReader::new(file);
        for (index, line) in reader.lines().enumerate() {
            let line = line?;
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if trimmed == "classify"
                || trimmed.starts_with("classify ")
                || trimmed.starts_with("classify\t")
            {
                let tokens: Vec<&str> = trimmed.split_whitespace().collect();
                if tokens.len() != 3 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!(
                            "invalid classify directive on line {}: expected 'classify <Classification> <pattern>'",
                            index + 1
                        ),
                    ));
                }
                let classification = Classification::from_str(tokens[1]).map_err(|error| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("invalid classify directive on line {}: {error}", index + 1),
                    )
                })?;
                overrides.push(ClassificationOverride {
                    classification,
                    pattern: tokens[2].to_string(),
                });
                continue;
            }
            patterns.push(trimmed.to_string());
        }
        Ok(IgnoreList {
            patterns,
            overrides,
        })
    }

    /// Checks if a given path is ignored relative to the root scan directory.
    pub fn is_ignored(&self, path: &Path, root: &Path) -> bool {
        let rel_path = path.strip_prefix(root).unwrap_or(path);
        let rel_str = rel_path.to_string_lossy();
        self.patterns
            .iter()
            .any(|pattern| pattern_matches(pattern, rel_path, &rel_str))
    }

    /// Returns the user classification override matching a path, if any.
    /// Overrides are checked in file order; the first match wins.
    pub fn classification_override(&self, path: &Path, root: &Path) -> Option<Classification> {
        let rel_path = path.strip_prefix(root).unwrap_or(path);
        let rel_str = rel_path.to_string_lossy();
        self.overrides
            .iter()
            .find(|entry| pattern_matches(&entry.pattern, rel_path, &rel_str))
            .map(|entry| entry.classification)
    }

    /// Get a list of the parsed patterns.
    pub fn patterns(&self) -> &[String] {
        &self.patterns
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::tempdir;

    #[test]
    fn test_ignore_list() -> std::io::Result<()> {
        let dir = tempdir()?;
        let ignore_file_path = dir.path().join(".nix-migrate-ignore");

        let mut file = File::create(&ignore_file_path)?;
        writeln!(file, "# This is a comment")?;
        writeln!(file)?;
        writeln!(file, "node_modules")?;
        writeln!(file, "/absolute_only")?;
        writeln!(file, ".cache")?;

        let list = IgnoreList::load_from_file(&ignore_file_path)?;
        assert_eq!(list.patterns().len(), 3);

        let root = dir.path();

        // Testing relative only pattern: node_modules
        assert!(list.is_ignored(&root.join("node_modules"), root));
        assert!(list.is_ignored(&root.join("subfolder").join("node_modules"), root));
        assert!(list.is_ignored(
            &root.join("subfolder").join("node_modules").join("nested"),
            root
        ));

        // Testing absolute/root prefix pattern: /absolute_only
        assert!(list.is_ignored(&root.join("absolute_only"), root));
        assert!(list.is_ignored(&root.join("absolute_only").join("nested"), root));
        assert!(!list.is_ignored(&root.join("subfolder").join("absolute_only"), root));

        // Non-ignored paths
        assert!(!list.is_ignored(&root.join("src"), root));
        assert!(!list.is_ignored(&root.join("Cargo.toml"), root));

        Ok(())
    }

    #[test]
    fn classify_directives_parse_and_match() -> std::io::Result<()> {
        use std::io::Write as _;

        let dir = tempdir()?;
        let ignore_file_path = dir.path().join(".nix-migrate-ignore");
        let mut file = File::create(&ignore_file_path)?;
        writeln!(file, "classify Secrets gh-token")?;
        writeln!(file, "classify Data /notes")?;
        drop(file);

        let list = IgnoreList::load_from_file(&ignore_file_path)?;
        let root = dir.path();
        assert_eq!(
            list.classification_override(&root.join("repo/gh-token"), root),
            Some(Classification::Secrets)
        );
        assert_eq!(
            list.classification_override(&root.join("notes/todo.md"), root),
            Some(Classification::Data)
        );
        assert_eq!(
            list.classification_override(&root.join("sub/notes/todo.md"), root),
            None
        );
        assert!(list.patterns().is_empty());
        Ok(())
    }

    #[test]
    fn invalid_classify_directive_is_an_error() -> std::io::Result<()> {
        use std::io::Write as _;

        let dir = tempdir()?;
        let ignore_file_path = dir.path().join(".nix-migrate-ignore");
        let mut file = File::create(&ignore_file_path)?;
        writeln!(file, "classify Bogus somewhere")?;
        drop(file);

        assert!(IgnoreList::load_from_file(&ignore_file_path).is_err());
        Ok(())
    }

    #[test]
    fn missing_ignore_file_means_no_patterns() -> std::io::Result<()> {
        let dir = tempdir()?;
        let missing_file = dir.path().join("does-not-exist");

        let list = IgnoreList::load_from_file(&missing_file)?;
        assert!(list.patterns().is_empty());

        Ok(())
    }
}
