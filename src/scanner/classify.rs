use serde::{Deserialize, Serialize};
use std::path::{Component, Path};
use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Hash, schemars::JsonSchema)]
#[serde(rename_all = "PascalCase")]
pub enum Classification {
    Managed,
    Config,
    Data,
    Cache,
    Secrets,
    Unknown,
}

impl FromStr for Classification {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.to_ascii_lowercase().as_str() {
            "managed" => Ok(Self::Managed),
            "config" => Ok(Self::Config),
            "data" => Ok(Self::Data),
            "cache" => Ok(Self::Cache),
            "secrets" => Ok(Self::Secrets),
            "unknown" => Ok(Self::Unknown),
            other => Err(format!("unknown classification '{other}'")),
        }
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, Hash, schemars::JsonSchema,
)]
#[serde(rename_all = "PascalCase")]
pub enum Confidence {
    High,
    #[default]
    Medium,
    Low,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassificationResult {
    pub classification: Classification,
    pub reason: String,
    pub confidence: Confidence,
}

fn result(
    classification: Classification,
    reason: &str,
    confidence: Confidence,
) -> ClassificationResult {
    ClassificationResult {
        classification,
        reason: reason.to_string(),
        confidence,
    }
}

/// Classifies a path relative to the scan root.
///
/// Classification is heuristic and deliberately ordered: curated application
/// paths first, then Secrets, Cache, Config, and finally Data. A user
/// override (from a `classify ...` ignore-file directive) takes precedence
/// over every heuristic rule; Nix-managed detection happens before this
/// function is consulted and is not overridden here.
pub fn classify_path(
    root: &Path,
    path: &Path,
    user_override: Option<Classification>,
) -> ClassificationResult {
    if let Some(classification) = user_override {
        return result(
            classification,
            "User classification override",
            Confidence::High,
        );
    }

    let rel_path = path.strip_prefix(root).unwrap_or(path);
    let file_name = path
        .file_name()
        .map(|f| f.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    let components: Vec<String> = rel_path
        .components()
        .filter_map(|component| match component {
            Component::Normal(name) => Some(name.to_string_lossy().to_lowercase()),
            _ => None,
        })
        .collect();
    let has_component = |name: &str| components.iter().any(|component| component == name);
    let has_component_pair = |first: &str, second: &str| {
        components
            .windows(2)
            .any(|pair| pair[0] == first && pair[1] == second)
    };
    let has_component_triple = |first: &str, second: &str, third: &str| {
        components
            .windows(3)
            .any(|triple| triple[0] == first && triple[1] == second && triple[2] == third)
    };

    // Curated application paths whose generic classification would be
    // actively misleading.
    if has_component(".password-store")
        || has_component(".aws")
        || has_component_triple(".local", "share", "keyrings")
        || has_component_pair(".config", "age")
    {
        return result(
            Classification::Secrets,
            "Known credential store location",
            Confidence::High,
        );
    }

    // Check for Secrets
    let env_file = file_name == ".env" || file_name.starts_with(".env.");
    let ssh_private_key = (file_name.starts_with("id_rsa")
        || file_name.starts_with("id_ed25519")
        || file_name.starts_with("id_ecdsa")
        || file_name.starts_with("id_dsa"))
        && !file_name.ends_with(".pub");
    let strong_secret = ssh_private_key
        || env_file
        || file_name == ".netrc"
        || file_name.ends_with(".pem")
        || file_name.ends_with(".key")
        || file_name.ends_with(".p12")
        || file_name.ends_with(".pfx");
    if has_component(".ssh")
        || has_component(".gnupg")
        || ssh_private_key
        || file_name.contains("credential")
        || file_name == "auth.json"
        || file_name.contains("secret")
        || file_name.contains("token")
        || file_name == ".netrc"
        || file_name.ends_with(".pem")
        || file_name.ends_with(".key")
        || file_name.ends_with(".p12")
        || file_name.ends_with(".pfx")
        || has_component_pair(".docker", "config.json")
        || env_file
    {
        return result(
            Classification::Secrets,
            "Likely contains sensitive credentials or keys",
            if strong_secret {
                Confidence::High
            } else {
                Confidence::Medium
            },
        );
    }

    // Browser profiles mix logins with regenerable state; they are backed
    // up as Data, but only safely with the browser closed.
    if has_component(".mozilla")
        || has_component_pair(".config", "google-chrome")
        || has_component_pair(".config", "chromium")
        || has_component_pair(".config", "BraveSoftware")
        || has_component_pair(".config", "microsoft-edge")
    {
        return result(
            Classification::Data,
            "Browser profile; close the browser before backing up or restoring",
            Confidence::Medium,
        );
    }

    // Check for Cache
    let known_cache_component = [
        ".cache",
        "node_modules",
        ".rustup",
        ".venv",
        ".tox",
        "__pycache__",
        "target",
    ]
    .iter()
    .any(|name| has_component(name));
    if known_cache_component
        || [
            "cache",
            "tmp",
            "temp",
            ".direnv",
            ".npm",
            ".pytest_cache",
            ".mypy_cache",
            "gcache",
        ]
        .iter()
        .any(|name| has_component(name))
        || has_component_triple(".local", "share", "Trash")
        || has_component_pair(".cargo", "registry")
        || has_component_pair(".cargo", "git")
    {
        return result(
            Classification::Cache,
            "Transient build artifact, package or runtime cache",
            if known_cache_component {
                Confidence::High
            } else {
                Confidence::Medium
            },
        );
    }

    // Check for Config
    let rc_file = file_name.ends_with(".rc")
        || (file_name.starts_with('.') && file_name.ends_with("rc"))
        || matches!(
            file_name.as_str(),
            ".profile" | ".bash_profile" | ".zprofile" | ".zshenv"
        );
    if has_component(".config") || rc_file {
        return result(
            Classification::Config,
            "Application configuration file or directory",
            Confidence::High,
        );
    }
    if file_name.ends_with(".conf")
        || file_name.ends_with(".config")
        || file_name.ends_with(".json")
        || file_name.ends_with(".yaml")
        || file_name.ends_with(".yml")
        || file_name.ends_with(".toml")
        || file_name.ends_with(".ini")
    {
        return result(
            Classification::Config,
            "Application configuration file or directory",
            Confidence::Low,
        );
    }

    // Check for Data
    if has_component(".local") {
        return result(
            Classification::Data,
            "User data, documents, media, or local application database",
            Confidence::High,
        );
    }
    if file_name.ends_with(".db")
        || file_name.ends_with(".sqlite")
        || file_name.ends_with(".sqlite3")
        || file_name.ends_with(".png")
        || file_name.ends_with(".jpg")
        || file_name.ends_with(".jpeg")
        || file_name.ends_with(".pdf")
        || file_name.ends_with(".mp3")
        || file_name.ends_with(".mp4")
        || file_name.ends_with(".txt")
        || file_name.ends_with(".md")
    {
        return result(
            Classification::Data,
            "User data, documents, media, or local application database",
            Confidence::Low,
        );
    }

    // Default to Unknown
    result(
        Classification::Unknown,
        "Unclassified file or directory",
        Confidence::Low,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn classify(relative: &str) -> ClassificationResult {
        let root = PathBuf::from("/home/user");
        classify_path(&root, &root.join(relative), None)
    }

    #[test]
    fn curated_paths_beat_generic_extension_rules() {
        let result = classify(".local/share/keyrings/login.keyring");
        assert_eq!(result.classification, Classification::Secrets);
        assert_eq!(result.confidence, Confidence::High);

        let result = classify(".mozilla/firefox/example.default-release/logins.json");
        assert_eq!(result.classification, Classification::Data);
        assert_eq!(result.confidence, Confidence::Medium);

        let result = classify(".aws/credentials");
        assert_eq!(result.classification, Classification::Secrets);
    }

    #[test]
    fn confidence_reflects_rule_specificity() {
        assert_eq!(classify(".ssh/id_ed25519").confidence, Confidence::High);
        assert_eq!(
            classify("notes/token-ideas.txt").confidence,
            Confidence::Medium
        );
        assert_eq!(
            classify(".config/app/settings.toml").confidence,
            Confidence::High
        );
        assert_eq!(
            classify("Documents/settings.toml").confidence,
            Confidence::Low
        );
        assert_eq!(classify("miscellaneous").confidence, Confidence::Low);
    }

    #[test]
    fn user_override_wins_over_heuristics() {
        let root = PathBuf::from("/home/user");
        let result = classify_path(
            &root,
            &root.join(".config/app.toml"),
            Some(Classification::Data),
        );
        assert_eq!(result.classification, Classification::Data);
        assert_eq!(result.confidence, Confidence::High);
    }

    #[test]
    fn classification_names_parse_case_insensitively() {
        assert_eq!(
            Classification::from_str("cache").expect("cache parses"),
            Classification::Cache
        );
        assert_eq!(
            Classification::from_str("SECRETS").expect("secrets parses"),
            Classification::Secrets
        );
        assert!(Classification::from_str("bogus").is_err());
    }
}
