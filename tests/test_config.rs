use std::fs;
use std::path::Path;
use tempfile::tempdir;
use yrlint::config::{load_config, write_default_config, Config};

/// Load a config file holding only the given YAML.
fn load_yaml(yaml: &str) -> anyhow::Result<Config> {
    let temp_dir = tempdir().unwrap();
    let config_path = temp_dir.path().join("test_config.yml");
    fs::write(&config_path, yaml).unwrap();
    load_config(&config_path)
}

#[test]
fn test_default_config() {
    let config = Config::default();

    // Check default values
    assert_eq!(config.min_atom_length, 4);
    assert_eq!(config.max_strings_per_rule, 100);
    assert!(config.required_meta.contains(&"description".to_string()));
    assert!(config.required_meta.contains(&"author".to_string()));
    assert!(config.required_meta.contains(&"date".to_string()));
}

#[test]
fn test_load_config() {
    let temp_dir = tempdir().unwrap();
    let config_path = temp_dir.path().join("test_config.yml");

    // Create a test config file
    let config_content = r#"
# Test config
required_meta:
  - description
  - author
  - date
  - test_field
min_atom_length: 6
max_strings_per_rule: 50
"#;

    fs::write(&config_path, config_content).unwrap();

    // Load the config
    let config = load_config(&config_path).unwrap();

    // Check loaded values
    assert_eq!(config.min_atom_length, 6);
    assert_eq!(config.max_strings_per_rule, 50);
    assert!(config.required_meta.contains(&"test_field".to_string()));
}

#[test]
fn test_load_config_with_quoted_boolean_and_numeric_limits() {
    let temp_dir = tempdir().unwrap();
    let config_path = temp_dir.path().join("test_config.yml");
    fs::write(
        &config_path,
        r#"warn_unused_strings: "false"
max_strings_per_rule: "125"
min_atom_length: 8
"#,
    )
    .unwrap();

    let config = load_config(&config_path).unwrap();
    assert!(!config.warn_unused_strings);
    assert_eq!(config.max_strings_per_rule, 125);
    assert_eq!(config.min_atom_length, 8);
}

#[test]
fn test_load_config_accepts_quoted_booleans() {
    let cases = [
        (true, ["true", "yes", "on", "y"]),
        (false, ["false", "no", "off", "n"]),
    ];
    for (expected, spellings) in cases {
        for spelling in spellings {
            let upper = spelling.to_uppercase();
            let capitalized = format!("{}{}", &upper[..1], &spelling[1..]);
            for value in [spelling, &upper, &capitalized] {
                for quoted in [
                    format!("\"{value}\""),
                    format!("'{value}'"),
                    format!("\" {value} \""),
                ] {
                    // The two fields have opposite defaults, so an ignored value shows up.
                    let yaml = format!("warn_unused_strings: {quoted}\nenforce_yara_x: {quoted}\n");
                    let config = load_yaml(&yaml).unwrap_or_else(|e| panic!("{yaml}: {e:#}"));
                    assert_eq!(config.warn_unused_strings, expected, "{yaml}");
                    assert_eq!(config.enforce_yara_x, expected, "{yaml}");
                }
            }
        }
    }
}

#[test]
fn test_load_config_accepts_quoted_integers() {
    for (value, expected) in [
        ("0", 0),
        ("125", 125),
        ("+125", 125),
        (" 125 ", 125),
        ("1_024", 1024),
        ("1_0_2_4", 1024),
        ("0x64", 100),
        ("0XfF", 255),
        ("0x1_00", 256),
        ("+0x10", 16),
        ("0o17", 15),
        ("0O1_7", 15),
        ("0b101", 5),
        ("0B1_01", 5),
    ] {
        for quote in ['"', '\''] {
            let yaml = format!(
                "max_strings_per_rule: {quote}{value}{quote}\nloop_max_size: {quote}{value}{quote}\n"
            );
            let config = load_yaml(&yaml).unwrap_or_else(|e| panic!("{yaml}: {e:#}"));
            assert_eq!(config.max_strings_per_rule, expected, "{yaml}");
            assert_eq!(config.loop_max_size, expected, "{yaml}");
        }
    }
}

#[test]
fn test_load_config_rejects_invalid_integers() {
    for value in [
        // Null, negative and float values, plain and quoted
        "",
        "~",
        "null",
        "\"\"",
        "\"~\"",
        "\"null\"",
        "-5",
        "\"-5\"",
        "\"-0x10\"",
        "1.5",
        "1.0",
        "1e3",
        "\"1.5\"",
        "\"1.0\"",
        "\"1e3\"",
        // Misplaced underscores
        "\"_1\"",
        "\"1_\"",
        "\"1__024\"",
        "\"0x_64\"",
        "\"0x64_\"",
        // Missing digits, or digits outside the radix
        "\"0x\"",
        "\"0xg\"",
        "\"0o18\"",
        "\"0b102\"",
        "\"++5\"",
        "\"0x+5\"",
        // Zero-padded decimals, which YAML 1.1 reads as octal
        "\"007\"",
        "\"0_1\"",
        // Larger than any usize
        "\"0x1_0000_0000_0000_0000\"",
        "\"many\"",
    ] {
        assert_rejected("max_strings_per_rule", value);
    }
}

#[test]
fn test_load_config_rejects_invalid_booleans() {
    for value in [
        "",
        "~",
        "null",
        "\"\"",
        "\"~\"",
        "\"null\"",
        "-1",
        "\"-1\"",
        "1.0",
        "\"1.0\"",
        "0",
        "\"1\"",
        "\"t\"",
        "\"yy\"",
        "\"maybe\"",
    ] {
        assert_rejected("warn_unused_strings", value);
    }
}

fn assert_rejected(field: &str, value: &str) {
    match load_yaml(&format!("{field}: {value}\n")) {
        Ok(config) => panic!("{field}: {value} should be rejected, got {config:?}"),
        Err(e) => assert!(
            e.to_string().contains("Failed to parse config file"),
            "{field}: {value}: {e:#}"
        ),
    }
}

#[test]
fn test_write_default_config() {
    let temp_dir = tempdir().unwrap();
    let config_path = temp_dir.path().join("default_config.yml");

    // Write default config
    write_default_config(&config_path).unwrap();

    // Check that the file exists
    assert!(config_path.exists());

    // Load the written config
    let config = load_config(&config_path).unwrap();

    // Check that it matches default values
    let default_config = Config::default();
    assert_eq!(config.min_atom_length, default_config.min_atom_length);
    assert_eq!(
        config.max_strings_per_rule,
        default_config.max_strings_per_rule
    );
}

#[test]
fn test_load_nonexistent_config() {
    // Try to load a config that doesn't exist
    let config = load_config(Path::new("nonexistent_config.yml")).unwrap();

    // Should return default config
    let default_config = Config::default();
    assert_eq!(config.min_atom_length, default_config.min_atom_length);
}
