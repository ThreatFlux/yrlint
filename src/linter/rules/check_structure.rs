use super::check_strings::text_bytes;
use super::expression::{evaluate_with, groups};
use super::loops::find_loops;
use crate::config::Config;
use crate::linter::{IssueSeverity, LintIssue};
use crate::parser::{mask_literals, Rule};
use regex::Regex;

/// Check rule structure for YARA best practices
pub fn check(rule: &Rule, config: &Config) -> Vec<LintIssue> {
    let mut issues = Vec::new();

    // Check rule modifiers for YARA-X compatibility
    if config.enforce_yara_x {
        check_yara_x_compatibility(rule, &mut issues);
    }

    // Check for missing required sections
    check_required_sections(rule, &mut issues);

    // Check for balanced structures (this would be better done during parsing,
    // but we include it here for completeness)
    check_balanced_structure(rule, &mut issues);

    issues
}

/// Check rule modifiers for YARA-X compatibility
fn check_yara_x_compatibility(rule: &Rule, issues: &mut Vec<LintIssue>) {
    // Check for duplicate modifiers (not allowed in YARA-X)
    let masked = mask_literals(&rule.source);

    for modifier in ["private", "global"] {
        if let Some(fixed_source) = remove_duplicate_modifiers(&rule.source, &masked, modifier) {
            issues.push(LintIssue {
                rule_name: rule.name.clone(),
                file_path: rule.source_file.display().to_string(),
                line: rule.line_number,
                severity: IssueSeverity::Error,
                code: "YARA_X_DUPLICATE_MODIFIER".to_string(),
                message: "YARA-X doesn't allow duplicate rule modifiers".to_string(),
                suggested_fix: Some(fixed_source),
            });
        }
    }

    // Check for negative array indices (not allowed in YARA-X)
    let loops = find_loops(&masked);
    let has_negative_index = groups(&masked).iter().any(|(start, text)| {
        masked[..*start].ends_with('[')
            && evaluate_with(text, &loops.names_at(*start))
                .and_then(|index| index.highest())
                .is_some_and(|highest| highest < 0)
    });
    if has_negative_index {
        issues.push(LintIssue {
            rule_name: rule.name.clone(),
            file_path: rule.source_file.display().to_string(),
            line: rule.line_number,
            severity: IssueSeverity::Error,
            code: "YARA_X_NEGATIVE_INDEX".to_string(),
            message: "YARA-X doesn't allow negative array indices".to_string(),
            suggested_fix: None, // Would need to rewrite the array access logic
        });
    }

    // Check for base64 modifiers on strings less than 3 bytes
    for string in &rule.strings {
        if string.modifiers.iter().any(|m| m.starts_with("base64")) {
            let length = text_bytes(&string.value).len();

            if length < 3 {
                issues.push(LintIssue {
                    rule_name: rule.name.clone(),
                    file_path: rule.source_file.display().to_string(),
                    line: rule.line_number,
                    severity: IssueSeverity::Error,
                    code: "YARA_X_BASE64_TOO_SHORT".to_string(),
                    message: format!(
                        "YARA-X requires base64 modifiers only on strings >= 3 bytes (found {})",
                        length
                    ),
                    suggested_fix: None, // Would need to modify the string or remove the modifier
                });
            }
        }
    }
}

/// Remove every use of a modifier but the first from the text before `rule`, or
/// return `None` if there is only one
fn remove_duplicate_modifiers(source: &str, masked: &str, modifier: &str) -> Option<String> {
    let header = &masked[..Regex::new(r"\brule\b").unwrap().find(masked)?.start()];
    let duplicates: Vec<_> = Regex::new(&format!(r"\b{modifier}\b"))
        .unwrap()
        .find_iter(header)
        .skip(1)
        .map(|duplicate| duplicate.range())
        .collect();

    let mut fixed_source = source.to_string();
    for range in duplicates.iter().rev() {
        // Take the space after it too, because a line break before it can end a comment
        let rest = &source[range.end..];
        let space = rest.len() - rest.trim_start().len();
        fixed_source.replace_range(range.start..range.end + space, "");
    }

    (!duplicates.is_empty()).then_some(fixed_source)
}

/// Check for missing required sections
fn check_required_sections(rule: &Rule, issues: &mut Vec<LintIssue>) {
    // Condition section is required, with more in it than comments
    if mask_literals(&rule.condition).trim().is_empty() {
        issues.push(LintIssue {
            rule_name: rule.name.clone(),
            file_path: rule.source_file.display().to_string(),
            line: rule.line_number,
            severity: IssueSeverity::Error,
            code: "MISSING_CONDITION".to_string(),
            message: "Rule is missing required condition section".to_string(),
            suggested_fix: None, // Can't auto-fix missing condition
        });
    }

    // Check if a string is referenced in the condition but not defined
    for string_ref in &rule.string_refs {
        let exists = rule.strings.iter().any(|s| &s.identifier == string_ref);

        if !exists {
            issues.push(LintIssue {
                rule_name: rule.name.clone(),
                file_path: rule.source_file.display().to_string(),
                line: rule.line_number,
                severity: IssueSeverity::Error,
                code: "UNDEFINED_STRING".to_string(),
                message: format!(
                    "String '{}' is used in condition but not defined",
                    string_ref
                ),
                suggested_fix: None, // Can't auto-fix undefined strings
            });
        }
    }
}

/// Check for balanced structures (braces, parentheses)
fn check_balanced_structure(rule: &Rule, issues: &mut Vec<LintIssue>) {
    // Brackets in comments and literals do not count
    let source = mask_literals(&rule.source);

    // Check for balanced braces
    let open_braces = source.chars().filter(|&c| c == '{').count();
    let close_braces = source.chars().filter(|&c| c == '}').count();

    if open_braces != close_braces {
        issues.push(LintIssue {
            rule_name: rule.name.clone(),
            file_path: rule.source_file.display().to_string(),
            line: rule.line_number,
            severity: IssueSeverity::Error,
            code: "UNBALANCED_BRACES".to_string(),
            message: format!(
                "Rule has unbalanced braces: {} opening, {} closing",
                open_braces, close_braces
            ),
            suggested_fix: None, // Can't auto-fix unbalanced braces
        });
    }

    // Check for balanced parentheses
    let open_parens = source.chars().filter(|&c| c == '(').count();
    let close_parens = source.chars().filter(|&c| c == ')').count();

    if open_parens != close_parens {
        issues.push(LintIssue {
            rule_name: rule.name.clone(),
            file_path: rule.source_file.display().to_string(),
            line: rule.line_number,
            severity: IssueSeverity::Error,
            code: "UNBALANCED_PARENTHESES".to_string(),
            message: format!(
                "Rule has unbalanced parentheses: {} opening, {} closing",
                open_parens, close_parens
            ),
            suggested_fix: None, // Can't auto-fix unbalanced parentheses
        });
    }
}
