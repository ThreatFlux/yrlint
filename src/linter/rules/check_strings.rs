use crate::config::Config;
use crate::linter::{IssueSeverity, LintIssue};
use crate::parser::{
    find_section, find_string_references, mask_literals, reference_covers, Rule, StringType,
};
use regex::Regex;

/// Check rule strings for performance and best practices
pub fn check(rule: &Rule, config: &Config) -> Vec<LintIssue> {
    let mut issues = Vec::new();

    let unbounded_pattern = Regex::new(r"\.\*|\.\+|\{[0-9]+,\}").unwrap();
    let has_literal = Regex::new(r"[a-zA-Z0-9_]{4,}").unwrap();

    // Comments, which a hex string can contain
    let comment = Regex::new(r"//[^\n]*|(?s:/\*.*?\*/)").unwrap();

    // Check for too many strings
    if rule.strings.len() > config.max_strings_per_rule {
        issues.push(LintIssue {
            rule_name: rule.name.clone(),
            file_path: rule.source_file.display().to_string(),
            line: rule.line_number,
            severity: IssueSeverity::Warning,
            code: "TOO_MANY_STRINGS".to_string(),
            message: format!(
                "Rule has too many strings: {} (max {})",
                rule.strings.len(),
                config.max_strings_per_rule
            ),
            suggested_fix: None, // No automatic fix, would need to split the rule
        });
    }

    // Check for unused strings (defined but not used in condition)
    if config.warn_unused_strings {
        for string in &rule.strings {
            if !string.is_private
                && !string.is_anonymous()
                && !rule.string_refs.contains(&string.identifier)
            {
                issues.push(LintIssue {
                    rule_name: rule.name.clone(),
                    file_path: rule.source_file.display().to_string(),
                    line: rule.line_number,
                    severity: IssueSeverity::Warning,
                    code: "UNUSED_STRING".to_string(),
                    message: format!(
                        "String '{}' is defined but not used in the condition",
                        string.identifier
                    ),
                    suggested_fix: make_string_private(rule, &string.identifier),
                });
            }
        }
    }

    // Check string length and content
    for string in &rule.strings {
        // Check for short text strings
        if string.string_type == StringType::Text {
            let text = text_bytes(&string.value);

            if text.len() < config.min_atom_length {
                issues.push(LintIssue {
                    rule_name: rule.name.clone(),
                    file_path: rule.source_file.display().to_string(),
                    line: rule.line_number,
                    severity: IssueSeverity::Warning,
                    code: "SHORT_STRING".to_string(),
                    message: format!(
                        "String '{}' is too short: {} bytes (min {})",
                        string.identifier,
                        text.len(),
                        config.min_atom_length
                    ),
                    suggested_fix: None, // No automatic fix, need more context
                });
            }

            // Check for nocase on short strings (could be inefficient)
            if text.len() < 6 && string.modifiers.contains(&"nocase".to_string()) {
                issues.push(LintIssue {
                    rule_name: rule.name.clone(),
                    file_path: rule.source_file.display().to_string(),
                    line: rule.line_number,
                    severity: IssueSeverity::Info,
                    code: "NOCASE_ON_SHORT_STRING".to_string(),
                    message: format!(
                        "Using 'nocase' on short string '{}' may be inefficient",
                        string.identifier
                    ),
                    suggested_fix: None, // No automatic fix, need more context
                });
            }

            // Check for repeated bytes (like "AAAA")
            if text.len() >= 3 && text.iter().all(|byte| *byte == text[0]) {
                issues.push(LintIssue {
                    rule_name: rule.name.clone(),
                    file_path: rule.source_file.display().to_string(),
                    line: rule.line_number,
                    severity: IssueSeverity::Warning,
                    code: "REPEATED_BYTES".to_string(),
                    message: format!(
                        "String '{}' contains only repeated bytes and may match too frequently",
                        string.identifier
                    ),
                    suggested_fix: None, // No automatic fix, need more context
                });
            }
        }

        // Check for inefficient regex patterns
        if string.string_type == StringType::Regex {
            let value = &string.value;

            // Check for forbidden patterns
            for forbidden in &config.forbid_patterns {
                if value.contains(forbidden) {
                    issues.push(LintIssue {
                        rule_name: rule.name.clone(),
                        file_path: rule.source_file.display().to_string(),
                        line: rule.line_number,
                        severity: IssueSeverity::Warning,
                        code: "FORBIDDEN_REGEX_PATTERN".to_string(),
                        message: format!(
                            "String '{}' contains forbidden regex pattern: {}",
                            string.identifier, forbidden
                        ),
                        suggested_fix: None, // No automatic fix, need more context
                    });
                }
            }

            // Check for unbounded quantifiers
            if unbounded_pattern.is_match(value) {
                issues.push(LintIssue {
                    rule_name: rule.name.clone(),
                    file_path: rule.source_file.display().to_string(),
                    line: rule.line_number,
                    severity: IssueSeverity::Warning,
                    code: "UNBOUNDED_REGEX".to_string(),
                    message: format!(
                        "String '{}' contains unbounded regex quantifiers which may cause excessive backtracking",
                        string.identifier
                    ),
                    suggested_fix: None, // No automatic fix, need more context
                });
            }

            // Check for regex with no literal segment
            if !has_literal.is_match(value) {
                issues.push(LintIssue {
                    rule_name: rule.name.clone(),
                    file_path: rule.source_file.display().to_string(),
                    line: rule.line_number,
                    severity: IssueSeverity::Info,
                    code: "NO_LITERAL_IN_REGEX".to_string(),
                    message: format!(
                        "String '{}' does not contain a literal segment of 4+ characters for efficient matching",
                        string.identifier
                    ),
                    suggested_fix: None, // No automatic fix, need more context
                });
            }
        }

        // Check for hex strings with too many wildcards
        if string.string_type == StringType::Hex {
            let value = comment.replace_all(&string.value, "");

            // Count wildcards (?) in hex pattern (simplified approach)
            let wildcard_count = value.chars().filter(|&c| c == '?').count();
            let total_length = value.len();

            if total_length > 0 && (wildcard_count as f64 / total_length as f64) > 0.5 {
                issues.push(LintIssue {
                    rule_name: rule.name.clone(),
                    file_path: rule.source_file.display().to_string(),
                    line: rule.line_number,
                    severity: IssueSeverity::Warning,
                    code: "TOO_MANY_WILDCARDS".to_string(),
                    message: format!(
                        "Hex string '{}' has too many wildcards (>50%), consider adding more specific bytes",
                        string.identifier
                    ),
                    suggested_fix: None, // No automatic fix, need more context
                });
            }

            // Check for long sequences of wildcards
            if value.contains("??????????") {
                // 5+ consecutive wildcards (10 ? chars)
                issues.push(LintIssue {
                    rule_name: rule.name.clone(),
                    file_path: rule.source_file.display().to_string(),
                    line: rule.line_number,
                    severity: IssueSeverity::Warning,
                    code: "LONG_WILDCARD_SEQUENCE".to_string(),
                    message: format!(
                        "Hex string '{}' contains a long sequence of wildcards, consider adding more specific bytes",
                        string.identifier
                    ),
                    suggested_fix: None, // No automatic fix, need more context
                });
            }
        }
    }

    issues
}

/// Generate a fix to make an unused string private by adding an underscore prefix
///
/// Returns `None` if the new name is taken or if a set in the condition covers it.
fn make_string_private(rule: &Rule, string_id: &str) -> Option<String> {
    let private_id = format!("$_{}", string_id.strip_prefix('$')?);
    let masked = mask_literals(&rule.source);

    let condition = find_section(&masked, "condition").map_or("", |section| &masked[section]);
    if rule.strings.iter().any(|s| s.identifier == private_id)
        || find_string_references(condition)
            .iter()
            .any(|reference| reference_covers(reference, &private_id))
    {
        return None;
    }

    let strings = find_section(&masked, "strings")?;
    let definition = Regex::new(&format!(r"{}\s*=", regex::escape(string_id))).unwrap();
    let start = strings.start + definition.find(&masked[strings])?.start();

    let mut source = rule.source.clone();
    source.replace_range(start..start + string_id.len(), &private_id);
    Some(source)
}

/// Return the bytes that a text string matches, with its escape sequences
/// decoded and without its quotes, if present
pub(super) fn text_bytes(value: &str) -> Vec<u8> {
    let value = value
        .strip_prefix('"')
        .and_then(|value| value.strip_suffix('"'))
        .unwrap_or(value);
    let mut text = Vec::new();
    let mut rest = value.as_bytes();

    while let [byte, tail @ ..] = rest {
        let (decoded, length) = match (byte, tail) {
            (b'\\', [b'x', digits @ ..]) => {
                let code = digits
                    .get(..2)
                    .and_then(|digits| std::str::from_utf8(digits).ok())
                    .and_then(|digits| u8::from_str_radix(digits, 16).ok());
                code.map_or((b'\\', 1), |code| (code, 4))
            }
            (b'\\', [b'n', ..]) => (b'\n', 2),
            (b'\\', [b'r', ..]) => (b'\r', 2),
            (b'\\', [b't', ..]) => (b'\t', 2),
            (b'\\', [escaped, ..]) => (*escaped, 2),
            _ => (*byte, 1),
        };
        text.push(decoded);
        rest = &rest[length..];
    }

    text
}
