use anyhow::{Context, Result};
use log::{debug, info, warn};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

/// Default configuration file name
pub const DEFAULT_CONFIG_NAME: &str = ".yrlint.yml";

/// Configuration for the YARA rule linter
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    /// Required metadata fields in YARA rules
    #[serde(default = "default_required_meta")]
    pub required_meta: Vec<String>,

    /// Pattern for rule names
    #[serde(default)]
    pub name_pattern: Option<String>,

    /// Maximum number of strings per rule
    #[serde(default = "default_max_strings", deserialize_with = "lenient::usize")]
    pub max_strings_per_rule: usize,

    /// Minimum length for string atoms to be efficient
    #[serde(
        default = "default_min_atom_length",
        deserialize_with = "lenient::usize"
    )]
    pub min_atom_length: usize,

    /// Regex fragments to forbid for performance reasons (compared as literal text)
    #[serde(default)]
    pub forbid_patterns: Vec<String>,

    /// Allowed YARA modules
    #[serde(default = "default_allowed_modules")]
    pub allowed_modules: HashSet<String>,

    /// Maximum length of rule names
    #[serde(
        default = "default_max_rule_name_length",
        deserialize_with = "lenient::usize"
    )]
    pub max_rule_name_length: usize,

    /// Reserved for duplicate string checks across rules; not implemented yet
    #[serde(default, deserialize_with = "lenient::bool")]
    pub check_cross_rule_duplicates: bool,

    /// Warn about unused strings (not referenced in condition)
    #[serde(default = "default_true", deserialize_with = "lenient::bool")]
    pub warn_unused_strings: bool,

    /// Check condition order (filesize and cheap checks first)
    #[serde(default = "default_true", deserialize_with = "lenient::bool")]
    pub check_condition_order: bool,

    /// Warn about loops with large iteration ranges
    #[serde(default = "default_true", deserialize_with = "lenient::bool")]
    pub warn_large_loops: bool,

    /// Largest distance between the ends of a loop's range that is not flagged. It is 10
    /// for `(5000..5010)`, which is 11 iterations. For a range that depends on `filesize`
    /// but has a limit, an estimate of the largest distance counts, which can be too high.
    /// A range that grows with the file, such as `(0..filesize)`, is always flagged.
    /// A range that does not use `filesize` and whose end depends on matches or bytes, such
    /// as `(0..#a)` or `(0..uint32(0))`, is flagged only if it is too large in every file,
    /// so it can be larger than this without a warning.
    ///
    /// If the end is fixed, the lowest start counts, also below 0: `(int8(0)..1000)` has a
    /// distance of up to 1128. A start without a limit, as in `(#a - @a..1000)`, gives a
    /// warning with "no limit" in place of the distance. The variable of an outer loop has
    /// the limits of its range or list; other names count as 0 or more.
    #[serde(default = "default_loop_max_size", deserialize_with = "lenient::usize")]
    pub loop_max_size: usize,

    /// Check for rule complexity (condition depth/size)
    #[serde(default = "default_true", deserialize_with = "lenient::bool")]
    pub check_rule_complexity: bool,

    /// Maximum depth of nested conditions
    #[serde(
        default = "default_max_condition_depth",
        deserialize_with = "lenient::usize"
    )]
    pub max_condition_depth: usize,

    /// Enforce YARA-X compatibility
    #[serde(default, deserialize_with = "lenient::bool")]
    pub enforce_yara_x: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            required_meta: default_required_meta(),
            name_pattern: None,
            max_strings_per_rule: default_max_strings(),
            min_atom_length: default_min_atom_length(),
            forbid_patterns: vec![
                String::from(".*"),
                String::from(".+"),
                String::from(".*?"),
                String::from(".{10,}"),
            ],
            allowed_modules: default_allowed_modules(),
            max_rule_name_length: default_max_rule_name_length(),
            check_cross_rule_duplicates: false,
            warn_unused_strings: true,
            check_condition_order: true,
            warn_large_loops: true,
            loop_max_size: default_loop_max_size(),
            check_rule_complexity: true,
            max_condition_depth: default_max_condition_depth(),
            enforce_yara_x: false,
        }
    }
}

fn default_required_meta() -> Vec<String> {
    vec![
        "description".to_string(),
        "author".to_string(),
        "date".to_string(),
    ]
}

fn default_max_strings() -> usize {
    100
}

fn default_min_atom_length() -> usize {
    4
}

fn default_allowed_modules() -> HashSet<String> {
    vec![
        "pe".to_string(),
        "elf".to_string(),
        "math".to_string(),
        "hash".to_string(),
        "cuckoo".to_string(),
        "magic".to_string(),
        "dotnet".to_string(),
        "time".to_string(),
    ]
    .into_iter()
    .collect()
}

fn default_max_rule_name_length() -> usize {
    128
}

fn default_true() -> bool {
    true
}

fn default_loop_max_size() -> usize {
    1024
}

fn default_max_condition_depth() -> usize {
    5
}

/// Load configuration from a YAML file
pub fn load_config<P: AsRef<Path>>(path: P) -> Result<Config> {
    let path = path.as_ref();

    // If the specified path exists, use it
    if path.exists() {
        let config_str = fs::read_to_string(path)
            .with_context(|| format!("Failed to read config file: {}", path.display()))?;

        let config = serde_saphyr::from_str(&config_str)
            .with_context(|| format!("Failed to parse config file: {}", path.display()))?;

        info!("Loaded configuration from {}", path.display());
        return Ok(config);
    }

    // If the specified path doesn't exist, check for the default config in the current directory
    let default_path = PathBuf::from(DEFAULT_CONFIG_NAME);
    if default_path.exists() {
        let config_str = fs::read_to_string(&default_path).with_context(|| {
            format!(
                "Failed to read default config file: {}",
                default_path.display()
            )
        })?;

        let config = serde_saphyr::from_str(&config_str).with_context(|| {
            format!(
                "Failed to parse default config file: {}",
                default_path.display()
            )
        })?;

        info!(
            "Loaded default configuration from {}",
            default_path.display()
        );
        return Ok(config);
    }

    // If no config file exists, use the default configuration
    warn!("No configuration file found, using default configuration");
    debug!("Default configuration: {:?}", Config::default());
    Ok(Config::default())
}

/// Write the default configuration to a YAML file
pub fn write_default_config<P: AsRef<Path>>(path: P) -> Result<()> {
    let config = Config::default();
    let yaml =
        serde_saphyr::to_string(&config).context("Failed to serialize default configuration")?;

    fs::write(path, yaml).context("Failed to write default configuration file")?;

    Ok(())
}

/// Lenient scalar readers for config fields.
///
/// serde-saphyr 3 treats quoted YAML scalars as strings, so `"false"` or `"125"`
/// no longer fill a `bool` or `usize` field on their own. These helpers keep
/// accepting the quoted spellings that earlier releases read, alongside plain
/// YAML booleans and integers. The accepted spellings are those of serde-saphyr
/// 2.2.0's `parse_yaml11_bool` and `parse_int_unsigned`.
mod lenient {
    use serde::de::{self, Deserializer, Unexpected, Visitor};
    use std::fmt;

    /// Strip the padding YAML allows around a scalar.
    fn trim(s: &str) -> &str {
        s.trim_matches([' ', '\t', '\r', '\n'])
    }

    /// Parse an integer with an optional `+`, an optional `0x`, `0o` or `0b`
    /// prefix, and single underscores between digits.
    ///
    /// Zero-padded decimals such as `010` are rejected because YAML 1.1 reads
    /// them as octal.
    fn parse_usize(s: &str) -> Option<usize> {
        let s = trim(s);
        let s = s.strip_prefix('+').unwrap_or(s);
        let (radix, digits) = match s.get(..2) {
            Some("0x" | "0X") => (16, &s[2..]),
            Some("0o" | "0O") => (8, &s[2..]),
            Some("0b" | "0B") => (2, &s[2..]),
            _ => (10, s),
        };
        if radix == 10 && digits.len() > 1 && digits.starts_with('0') {
            return None;
        }
        let well_formed = digits
            .split('_')
            .all(|group| !group.is_empty() && group.chars().all(|c| c.is_digit(radix)));
        if !well_formed {
            return None;
        }
        usize::from_str_radix(&digits.replace('_', ""), radix).ok()
    }

    /// Parse a YAML 1.1 boolean in any letter case.
    fn parse_bool(s: &str) -> Option<bool> {
        match trim(s).to_ascii_lowercase().as_str() {
            "true" | "yes" | "on" | "y" => Some(true),
            "false" | "no" | "off" | "n" => Some(false),
            _ => None,
        }
    }

    pub fn usize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<usize, D::Error> {
        struct UsizeVisitor;

        impl Visitor<'_> for UsizeVisitor {
            type Value = usize;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a non-negative integer or a quoted integer")
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> Result<usize, E> {
                usize::try_from(v).map_err(|_| E::invalid_value(Unexpected::Unsigned(v), &self))
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> Result<usize, E> {
                usize::try_from(v).map_err(|_| E::invalid_value(Unexpected::Signed(v), &self))
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<usize, E> {
                parse_usize(v).ok_or_else(|| E::invalid_value(Unexpected::Str(v), &self))
            }
        }

        deserializer.deserialize_any(UsizeVisitor)
    }

    pub fn bool<'de, D: Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
        struct BoolVisitor;

        impl Visitor<'_> for BoolVisitor {
            type Value = bool;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a boolean or a quoted boolean")
            }

            fn visit_bool<E: de::Error>(self, v: bool) -> Result<bool, E> {
                Ok(v)
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<bool, E> {
                parse_bool(v).ok_or_else(|| E::invalid_value(Unexpected::Str(v), &self))
            }
        }

        deserializer.deserialize_any(BoolVisitor)
    }
}
