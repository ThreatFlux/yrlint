use crate::config::Config;
use crate::linter::{IssueSeverity, LintIssue};
use crate::parser::{find_section, mask_literals, Rule};
use regex::Regex;

/// Metadata field names to replace, with the name to use instead
const INCONSISTENT_NAMES: [(&str, &str); 3] = [
    ("desc", "description"),
    ("author_name", "author"),
    ("created", "date"),
];

/// Check rule metadata for required fields and formatting
pub fn check(rule: &Rule, config: &Config) -> Vec<LintIssue> {
    let mut issues = Vec::new();

    // Names to replace, except those that the configuration requires
    let inconsistent_names: Vec<_> = INCONSISTENT_NAMES
        .into_iter()
        .filter(|(old_name, _)| !config.required_meta.iter().any(|name| name == old_name))
        .collect();

    // Check for required metadata fields
    for field in &config.required_meta {
        if !rule.metadata.contains_key(field) {
            // Prefer renaming a field that holds the value over adding an empty one
            let suggested_fix = inconsistent_names
                .iter()
                .find(|(old, new)| new == field && rule.metadata.contains_key(*old))
                .and_then(|(old, new)| rename_metadata_field(rule, old, new))
                .or_else(|| add_metadata_field(rule, field));

            issues.push(LintIssue {
                rule_name: rule.name.clone(),
                file_path: rule.source_file.display().to_string(),
                line: rule.line_number,
                severity: IssueSeverity::Error,
                code: "MISSING_REQUIRED_META".to_string(),
                message: format!("Rule is missing required metadata field '{}'", field),
                suggested_fix,
            });
        }
    }

    // Check for empty metadata values
    for (key, value) in &rule.metadata {
        if value.trim().is_empty() {
            issues.push(LintIssue {
                rule_name: rule.name.clone(),
                file_path: rule.source_file.display().to_string(),
                line: rule.line_number,
                severity: IssueSeverity::Warning,
                code: "EMPTY_META_VALUE".to_string(),
                message: format!("Metadata field '{}' has an empty value", key),
                suggested_fix: None,
            });
        }
    }

    // Check for metadata field name consistency
    // For example, if 'desc' is used instead of 'description'
    for (old_name, new_name) in inconsistent_names {
        if rule.metadata.contains_key(old_name) && !rule.metadata.contains_key(new_name) {
            issues.push(LintIssue {
                rule_name: rule.name.clone(),
                file_path: rule.source_file.display().to_string(),
                line: rule.line_number,
                severity: IssueSeverity::Warning,
                code: "INCONSISTENT_META_NAME".to_string(),
                message: format!(
                    "Use '{}' instead of '{}' for consistency",
                    new_name, old_name
                ),
                suggested_fix: rename_metadata_field(rule, old_name, new_name),
            });
        }
    }

    issues
}

/// Generate a fix for adding a missing metadata field
fn add_metadata_field(rule: &Rule, field: &str) -> Option<String> {
    let newline = if rule.source.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let masked = mask_literals(&rule.source);

    // Add the field at the top of the metadata section, or add a section with it
    let (position, mut addition, indent) = match find_section(&masked, "meta") {
        Some(section) => (section.start, String::new(), "        "),
        None => (
            masked.find('{')? + 1,
            format!("{}    meta:", newline),
            "    ",
        ),
    };
    addition.push_str(&format!("{}        {} = \"\"", newline, field));

    let (before, after) = rule.source.split_at(position);
    let masked_line = masked[position..].lines().next().unwrap_or("");
    if masked_line.trim().is_empty() {
        // Only a comment can follow on this line, so the line break is there already
        Some(format!("{}{}{}", before, addition, after))
    } else {
        let after = after.trim_start();
        Some(format!(
            "{}{}{}{}{}",
            before, addition, newline, indent, after
        ))
    }
}

/// Generate a fix for renaming a metadata field
fn rename_metadata_field(rule: &Rule, old_name: &str, new_name: &str) -> Option<String> {
    let masked = mask_literals(&rule.source);
    let section = find_section(&masked, "meta")?;
    let field = Regex::new(&format!(r"\b{}\s*=", regex::escape(old_name))).unwrap();
    let start = section.start + field.find(&masked[section])?.start();

    let mut source = rule.source.clone();
    source.replace_range(start..start + old_name.len(), new_name);
    Some(source)
}
