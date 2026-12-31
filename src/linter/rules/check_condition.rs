use super::expression::{evaluate, groups, range_bounds};
use crate::config::Config;
use crate::linter::{IssueSeverity, LintIssue};
use crate::parser::{find_imports, has_includes, mask_literals, Rule};
use regex::Regex;
use std::collections::HashSet;
use std::path::Path;

/// Check rule condition for performance and correctness
pub fn check(rule: &Rule, config: &Config) -> Vec<LintIssue> {
    let mut issues = Vec::new();

    // Get the condition string, without its comments and literals
    let condition = &mask_literals(&rule.condition);

    // Check for loops with large iteration ranges
    if config.warn_large_loops {
        check_large_loops(rule, condition, config, &mut issues);
    }

    // Check condition order (filesize and cheap checks should come first)
    if config.check_condition_order {
        check_condition_order(rule, condition, &mut issues);
    }

    // Check for rule complexity
    if config.check_rule_complexity {
        check_rule_complexity(rule, condition, config, &mut issues);
    }

    // Check for used modules and if they're allowed
    check_allowed_modules(rule, condition, config, &mut issues);

    issues
}

/// Check for loops with large iteration ranges
fn check_large_loops(rule: &Rule, condition: &str, config: &Config, issues: &mut Vec<LintIssue>) {
    // Change the names of strings, which can be keywords such as `$for`
    let string_name = Regex::new(r"([$#@!])([a-zA-Z0-9_]+)").unwrap();
    let condition = &string_name.replace_all(condition, "${1}_$2");

    // What a loop goes over: `for any i in (`. No colon comes before it, so a range
    // after `in` in the body of a loop does not count.
    let loop_start = Regex::new(r"\bfor\b[^:]*?\bin\s*\(").unwrap();
    let is_large = |steps| usize::try_from(steps).is_ok_and(|steps| steps > config.loop_max_size);
    let mut over_filesize = false;
    let mut largest_range = 0;
    let groups = groups(condition);
    for start in loop_start.find_iter(condition) {
        // It can also be a list of values, which has no bounds
        let bounds = groups.get(&start.end()).and_then(|text| range_bounds(text));
        let Some((lower, upper)) = bounds else {
            continue;
        };
        let (Some(lower), Some(upper)) = (evaluate(lower), evaluate(upper)) else {
            continue;
        };
        let has_fixed_end = upper.constant().is_some();
        let Some(steps) = upper.steps_from(lower) else {
            continue;
        };
        let most = steps.highest();
        if steps.uses_filesize() && steps.constant().is_none() {
            // Without a limit, the number of steps grows with the file
            over_filesize |= most.is_none_or(is_large);
        } else {
            // Matches and bytes can make a range longer, but only the steps that it has in
            // every file count, unless its end is fixed
            let counted = if has_fixed_end {
                most.unwrap_or(i64::MAX)
            } else {
                steps.lowest().unwrap_or(0)
            };
            largest_range = largest_range.max(counted);
        }
    }

    if over_filesize {
        issues.push(LintIssue {
            rule_name: rule.name.clone(),
            file_path: rule.source_file.display().to_string(),
            line: rule.line_number,
            severity: IssueSeverity::Warning,
            code: "LARGE_LOOP_RANGE".to_string(),
            message: "Loop iterates over filesize range, which may be very inefficient".to_string(),
            suggested_fix: None, // No automatic fix, need more context
        });
    }

    if is_large(largest_range) {
        issues.push(LintIssue {
            rule_name: rule.name.clone(),
            file_path: rule.source_file.display().to_string(),
            line: rule.line_number,
            severity: IssueSeverity::Warning,
            code: "LARGE_LOOP_CONSTANT".to_string(),
            message: format!(
                "Loop goes over a large range: {} (max recommended: {})",
                if largest_range == i64::MAX {
                    "no limit".to_string()
                } else {
                    largest_range.to_string()
                },
                config.loop_max_size
            ),
            suggested_fix: None, // No automatic fix, need more context
        });
    }
}

/// Check condition order (filesize and cheap checks should come first)
fn check_condition_order(rule: &Rule, condition: &str, issues: &mut Vec<LintIssue>) {
    // Check if the condition contains filesize check
    let has_filesize = condition.contains("filesize");

    // Check if it has string checks
    let named_strings: Vec<_> = rule.strings.iter().filter(|s| !s.is_anonymous()).collect();
    let has_strings = named_strings
        .iter()
        .any(|s| condition.contains(&s.identifier));

    // Check if the filesize check is first in an AND condition
    if has_filesize && has_strings {
        // This is a simplified approach - in reality we'd need to parse the condition AST
        // to accurately determine the order of operations

        // Check for patterns like "string_check and filesize < X" (string check before filesize)
        let string_then_filesize = named_strings.iter().any(|s| {
            let pattern = format!(r"{}\s+and\s+filesize\b", regex::escape(&s.identifier));
            Regex::new(&pattern).unwrap().is_match(condition)
        });

        if string_then_filesize {
            issues.push(LintIssue {
                rule_name: rule.name.clone(),
                file_path: rule.source_file.display().to_string(),
                line: rule.line_number,
                severity: IssueSeverity::Info,
                code: "INEFFICIENT_CONDITION_ORDER".to_string(),
                message:
                    "Consider putting filesize checks before string checks for better performance"
                        .to_string(),
                suggested_fix: None, // No automatic fix, would need to rewrite the condition
            });
        }
    }

    // Check for file type checks (magic headers)
    let has_file_header_check = condition.contains("uint32(0)") || condition.contains("uint16(0)");

    // If we have a file header check but it's not at the beginning of the condition
    if has_file_header_check && !condition.trim_start().starts_with("uint") {
        issues.push(LintIssue {
            rule_name: rule.name.clone(),
            file_path: rule.source_file.display().to_string(),
            line: rule.line_number,
            severity: IssueSeverity::Info,
            code: "HEADER_CHECK_NOT_FIRST".to_string(),
            message:
                "Consider putting file header checks first in the condition for better performance"
                    .to_string(),
            suggested_fix: None, // No automatic fix, would need to rewrite the condition
        });
    }
}

/// Check for rule complexity (condition depth/size)
fn check_rule_complexity(
    rule: &Rule,
    condition: &str,
    config: &Config,
    issues: &mut Vec<LintIssue>,
) {
    // Count nesting level by counting parentheses depth
    let mut max_depth: usize = 0;
    let mut current_depth: usize = 0;

    for c in condition.chars() {
        if c == '(' {
            current_depth += 1;
            max_depth = max_depth.max(current_depth);
        } else if c == ')' {
            current_depth = current_depth.saturating_sub(1);
        }
    }

    if max_depth > config.max_condition_depth {
        issues.push(LintIssue {
            rule_name: rule.name.clone(),
            file_path: rule.source_file.display().to_string(),
            line: rule.line_number,
            severity: IssueSeverity::Warning,
            code: "CONDITION_TOO_COMPLEX".to_string(),
            message: format!(
                "Condition is too complex with nesting depth of {} (max {})",
                max_depth, config.max_condition_depth
            ),
            suggested_fix: None, // No automatic fix, would need to simplify the condition
        });
    }

    // Check condition length (rough approximation of complexity)
    let condition_length = condition.len();
    if condition_length > 500 {
        issues.push(LintIssue {
            rule_name: rule.name.clone(),
            file_path: rule.source_file.display().to_string(),
            line: rule.line_number,
            severity: IssueSeverity::Info,
            code: "CONDITION_TOO_LONG".to_string(),
            message: format!(
                "Condition is very long ({} characters), consider simplifying",
                condition_length
            ),
            suggested_fix: None, // No automatic fix, would need to simplify the condition
        });
    }
}

/// Check for used modules and if they're allowed
fn check_allowed_modules(
    rule: &Rule,
    condition: &str,
    config: &Config,
    issues: &mut Vec<LintIssue>,
) {
    for module in &rule.modules {
        if !config.allowed_modules.contains(module) {
            issues.push(LintIssue {
                rule_name: rule.name.clone(),
                file_path: rule.source_file.display().to_string(),
                line: rule.line_number,
                severity: IssueSeverity::Warning,
                code: "DISALLOWED_MODULE".to_string(),
                message: format!("Rule uses disallowed module '{}'", module),
                suggested_fix: None, // No automatic fix, would need to rewrite the condition
            });
        }
    }

    // Check for unnecessary module usage (e.g., using pe module just for header check)
    let pe_members: Vec<_> = Regex::new(r"\bpe\s*\.\s*(\w+)")
        .unwrap()
        .captures_iter(condition)
        .map(|member| member.extract::<1>().1[0])
        .collect();
    let only_is_pe = !pe_members.is_empty() && pe_members.iter().all(|name| *name == "is_pe");

    if rule.modules.contains(&"pe".to_string()) && only_is_pe {
        issues.push(LintIssue {
            rule_name: rule.name.clone(),
            file_path: rule.source_file.display().to_string(),
            line: rule.line_number,
            severity: IssueSeverity::Info,
            code: "UNNECESSARY_MODULE_USE".to_string(),
            message: "The rule uses the pe module only for 'pe.is_pe'. If the 'MZ' bytes are \
                      enough, 'uint16(0) == 0x5A4D' is faster, but it also matches files that \
                      are not valid PE files"
                .to_string(),
            suggested_fix: None, // No automatic fix, would need to rewrite the condition
        });
    }
}

/// Check for modules that a file imports but none of its rules use
///
/// The rules of an included file can use the imports too, and they are not read
/// here, so a file with an `include` gets no issue.
pub fn check_unused_imports(file_path: &Path, content: &str, rules: &[Rule]) -> Vec<LintIssue> {
    let masked = mask_literals(content);
    if has_includes(&masked) {
        return Vec::new();
    }

    let conditions: Vec<_> = rules
        .iter()
        .map(|rule| mask_literals(&rule.condition))
        .collect();

    let mut seen = HashSet::new();

    find_imports(content, &masked)
        .into_iter()
        .filter(|(module, _)| {
            // YARA allows a repeated import, and one report is enough
            if !seen.insert(module.clone()) {
                return false;
            }
            // The module name and a member. The name can follow a range (`..`), but not
            // `$`, `#`, `@` or `!`, which make it a string, or the dot of another member.
            // After the name, a second dot makes it the start of a range.
            let usage = Regex::new(&format!(
                r"(?:^|\w\s|\.\.|[^\w\s.$#@!])\s*{}\s*\.\s*[a-zA-Z_]",
                regex::escape(module)
            ))
            .unwrap();
            !conditions.iter().any(|condition| usage.is_match(condition))
        })
        .map(|(module, line)| LintIssue {
            rule_name: String::new(),
            file_path: file_path.display().to_string(),
            line,
            severity: IssueSeverity::Warning,
            code: "UNUSED_IMPORT".to_string(),
            message: format!("File imports the '{}' module but no rule uses it", module),
            suggested_fix: None, // Would need to remove the import
        })
        .collect()
}
