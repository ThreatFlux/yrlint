pub mod rules;

use crate::config::Config;
use crate::parser::{parse_with_ranges, read_file, Rule};
use anyhow::{Context, Result};
use log::{debug, info};
use rules::{check_condition, check_metadata, check_naming, check_strings, check_structure};
use std::fs;
use std::ops::Range;
use std::path::Path;

/// Represents a lint issue found in a YARA rule
#[derive(Debug, Clone)]
pub struct LintIssue {
    /// Rule name
    pub rule_name: String,

    /// Source file path
    pub file_path: String,

    /// Line number in the source file
    pub line: usize,

    /// Issue severity (error, warning, info)
    pub severity: IssueSeverity,

    /// Issue code (for categorization)
    pub code: String,

    /// Issue message
    pub message: String,

    /// Suggested fix (if available)
    pub suggested_fix: Option<String>,
}

/// Severity of a lint issue
#[derive(Debug, Clone, PartialEq)]
pub enum IssueSeverity {
    Error,
    Warning,
    Info,
}

/// Results of linting a set of YARA rule files
#[derive(Debug)]
pub struct LintResults {
    /// Lint issues found
    pub issues: Vec<LintIssue>,

    /// Number of files linted
    pub files_count: usize,

    /// Number of rules linted
    pub rules_count: usize,

    /// Number of errors found
    pub error_count: usize,

    /// Number of warnings found
    pub warning_count: usize,

    /// Number of informational issues found
    pub info_count: usize,

    /// Number of fixes applied
    pub fixed_count: usize,
}

impl LintResults {
    /// Create a new empty LintResults
    pub fn new() -> Self {
        Self {
            issues: Vec::new(),
            files_count: 0,
            rules_count: 0,
            error_count: 0,
            warning_count: 0,
            info_count: 0,
            fixed_count: 0,
        }
    }

    /// Add a lint issue to the results
    pub fn add_issue(&mut self, issue: LintIssue) {
        match issue.severity {
            IssueSeverity::Error => self.error_count += 1,
            IssueSeverity::Warning => self.warning_count += 1,
            IssueSeverity::Info => self.info_count += 1,
        }
        self.issues.push(issue);
    }

    /// Check if there are any errors in the results
    pub fn has_errors(&self) -> bool {
        self.error_count > 0
    }

    /// Increment the fixed count
    pub fn increment_fixed(&mut self) {
        self.fixed_count += 1;
    }
}

impl Default for LintResults {
    fn default() -> Self {
        Self::new()
    }
}

/// Lint a set of YARA rule files
pub fn lint_files<P: AsRef<Path>>(files: &[P], config: &Config, fix: bool) -> Result<LintResults> {
    let mut results = LintResults::new();
    results.files_count = files.len();

    for file in files {
        let file_path = file.as_ref();
        debug!("Linting file: {}", file_path.display());

        // Parse the YARA rule file
        let parsed = read_file(file_path).and_then(|content| {
            let (rules, ranges) = parse_with_ranges(&content, file_path)?;
            Ok((content, rules, ranges))
        });
        let (content, rules, ranges) = match parsed {
            Ok(parsed) => parsed,
            Err(e) => {
                let issue = LintIssue {
                    rule_name: String::new(),
                    file_path: file_path.display().to_string(),
                    line: 0,
                    severity: IssueSeverity::Error,
                    code: "PARSE_ERROR".to_string(),
                    message: format!("Failed to parse YARA rule file: {}", e),
                    suggested_fix: None,
                };
                results.add_issue(issue);
                continue;
            }
        };

        results.rules_count += rules.len();

        // Lint each rule in the file
        let rule_issues = lint_rules(&rules, config);

        // Every fix is a new source for the whole rule, so take one per rule
        let mut fixes = Vec::new();
        if fix {
            for ((rule, range), issues) in rules.iter().zip(ranges).zip(&rule_issues) {
                let new_source = issues
                    .iter()
                    .filter_map(|issue| issue.suggested_fix.as_deref())
                    .find(|new_source| *new_source != rule.source);
                if let Some(new_source) = new_source {
                    fixes.push(Fix {
                        range,
                        old_source: &rule.source,
                        new_source,
                    });
                }
            }
        }

        // Add issues to results
        for issue in rule_issues.iter().flatten() {
            results.add_issue(issue.clone());
        }

        // Check for modules that no rule in the file uses
        for issue in check_condition::check_unused_imports(file_path, &content, &rules) {
            results.add_issue(issue);
        }

        if !fixes.is_empty() {
            results.fixed_count += apply_fixes(file_path, &fixes)?;
        }
    }

    info!(
        "Lint results: {} files, {} rules, {} errors, {} warnings, {} info, {} fixed",
        results.files_count,
        results.rules_count,
        results.error_count,
        results.warning_count,
        results.info_count,
        results.fixed_count
    );

    Ok(results)
}

/// Lint a set of YARA rules and return the issues of each rule, in rule order
fn lint_rules(rules: &[Rule], config: &Config) -> Vec<Vec<LintIssue>> {
    let mut rule_issues = Vec::new();

    for rule in rules {
        let mut issues = Vec::new();

        // Check rule structure
        let mut structure_issues = check_structure::check(rule, config);
        issues.append(&mut structure_issues);

        // Check rule metadata
        let mut metadata_issues = check_metadata::check(rule, config);
        issues.append(&mut metadata_issues);

        // Check rule naming
        let mut naming_issues = check_naming::check(rule, config);
        issues.append(&mut naming_issues);

        // Check rule strings
        let mut string_issues = check_strings::check(rule, config);
        issues.append(&mut string_issues);

        // Check rule condition
        let mut condition_issues = check_condition::check(rule, config);
        issues.append(&mut condition_issues);

        rule_issues.push(issues);
    }

    // Check for cross-rule issues
    if config.check_cross_rule_duplicates {
        // Add cross-rule duplication checks
        // This is a placeholder - actual implementation would compare strings across rules
    }

    rule_issues
}

/// New source for the rule at a byte range of its file
struct Fix<'a> {
    range: Range<usize>,
    old_source: &'a str,
    new_source: &'a str,
}

/// Apply fixes, in file order, to a YARA rule file and return how many were made
fn apply_fixes(file_path: &Path, fixes: &[Fix]) -> Result<usize> {
    // Read the file again, as it can have changed since it was parsed
    let content = fs::read_to_string(file_path)
        .with_context(|| format!("Failed to read file for fixing: {}", file_path.display()))?;
    let (fixed_content, fixed_count) = replace_sources(&content, fixes);

    if fixed_count > 0 {
        fs::write(file_path, fixed_content).with_context(|| {
            format!(
                "Failed to write fixed content to file: {}",
                file_path.display()
            )
        })?;

        info!("Applied fixes to file: {}", file_path.display());
    }

    Ok(fixed_count)
}

/// Replace rules in the content of a file, and count the replacements
///
/// A rule that is not at its range any more is left alone.
fn replace_sources(content: &str, fixes: &[Fix]) -> (String, usize) {
    let mut fixed_content = content.to_string();
    let mut fixed_count = 0;

    // Work backwards, so that the ranges of earlier rules stay valid
    for fix in fixes.iter().rev() {
        if content.get(fix.range.clone()) == Some(fix.old_source) {
            fixed_content.replace_range(fix.range.clone(), fix.new_source);
            fixed_count += 1;
        }
    }

    (fixed_content, fixed_count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_replace_sources_skips_a_rule_that_moved() {
        let fix = |range, old_source| Fix {
            range,
            old_source,
            new_source: "new rule",
        };
        let fixes = [fix(0..5, "rule1"), fix(6..11, "rule2")];

        for (content, expected) in [
            ("rule1 rule2", ("new rule new rule", 2)),
            ("rule1 xrule2", ("new rule xrule2", 1)),
            ("rul\u{e9}1 rule2", ("rul\u{e9}1 rule2", 0)),
            ("rule1", ("new rule", 1)),
        ] {
            let (fixed, count) = replace_sources(content, &fixes);
            assert_eq!((fixed.as_str(), count), expected);
        }
    }
}
