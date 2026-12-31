use std::fs;
use std::path::Path;
use tempfile::tempdir;
use yrlint::config::Config;
use yrlint::linter::{lint_files, IssueSeverity, LintResults};

#[test]
fn test_lint_good_rule() {
    let config = Config::default();
    let path = Path::new("examples/good_rule.yar");

    // Skip test if the example file doesn't exist
    if !path.exists() {
        return;
    }

    let results = lint_files(&[path], &config, false).unwrap();

    // Good rule should have minimal issues
    let error_count = results
        .issues
        .iter()
        .filter(|i| i.severity == IssueSeverity::Error)
        .count();

    assert_eq!(error_count, 0, "Good rule should have no errors");
}

#[test]
fn test_lint_bad_rule() {
    let config = Config::default();
    let temp_dir = tempdir().unwrap();
    let file_path = temp_dir.path().join("bad_rule.yar");
    fs::write(
        &file_path,
        r#"
rule badexample {
    strings:
        $a = "a"
        $unused = "unused string"
        $bad_regex = /.*example/
    condition:
        $a
}
"#,
    )
    .unwrap();

    let results = lint_files(&[&file_path], &config, false).unwrap();

    // Bad rule should have multiple issues
    assert!(!results.issues.is_empty(), "Bad rule should have issues");

    // Check for specific issues
    let has_short_string_issue = results.issues.iter().any(|i| i.code == "SHORT_STRING");

    let has_forbidden_regex_issue = results
        .issues
        .iter()
        .any(|i| i.code == "FORBIDDEN_REGEX_PATTERN");

    let has_unused_string_issue = results.issues.iter().any(|i| i.code == "UNUSED_STRING");

    assert!(has_short_string_issue, "Should detect short string issue");
    assert!(
        has_forbidden_regex_issue,
        "Should detect forbidden regex pattern"
    );
    assert!(has_unused_string_issue, "Should detect unused string");
}

#[test]
fn test_lint_reports_missing_condition_without_dropping_other_rules() {
    let config = Config::default();
    let temp_dir = tempdir().unwrap();
    let file_path = temp_dir.path().join("missing_condition.yar");
    fs::write(
        &file_path,
        r#"
rule valid_rule {
    condition:
        true
}

rule missing_condition {
    strings:
        $text = "still parsed"
}
"#,
    )
    .unwrap();

    let results = lint_files(&[&file_path], &config, false).unwrap();

    assert_eq!(results.rules_count, 2);
    assert!(results
        .issues
        .iter()
        .any(|issue| issue.rule_name == "missing_condition" && issue.code == "MISSING_CONDITION"));
}

#[test]
fn test_lint_with_fixes() {
    let config = Config::default();
    let temp_dir = tempdir().unwrap();
    let file_path = temp_dir.path().join("fixable_rule.yar");

    // Create a rule with fixable issues
    let rule_content = r#"
rule fixable_rule {
    meta:
        desc = "This should be renamed to description"
        author = "Test Author"
    
    strings:
        $unused = "This string is not used"
        $used = "This string is used"
    
    condition:
        $used
}
"#;

    fs::write(&file_path, rule_content).unwrap();

    // Lint with fixes enabled
    let results = lint_files(&[&file_path], &config, true).unwrap();

    // Check that fixes were applied
    assert!(
        results.fixed_count > 0,
        "Should have applied at least one fix"
    );

    // Read the fixed content
    let fixed_content = fs::read_to_string(&file_path).unwrap();

    // Check if fixes were applied correctly
    assert!(
        fixed_content.contains("description ="),
        "Should rename desc to description"
    );
}

/// Lint `content` as a file and return the results and the file afterwards.
fn lint_content(content: &str, fix: bool) -> (LintResults, String) {
    let temp_dir = tempdir().unwrap();
    let file_path = temp_dir.path().join("rule.yar");
    fs::write(&file_path, content).unwrap();
    let results = lint_files(&[&file_path], &Config::default(), fix).unwrap();
    (results, fs::read_to_string(&file_path).unwrap())
}

fn messages<'a>(results: &'a LintResults, code: &str) -> Vec<&'a str> {
    results
        .issues
        .iter()
        .filter(|issue| issue.code == code)
        .map(|issue| issue.message.as_str())
        .collect()
}

/// Metadata and header for rules that only test strings and conditions.
fn rule_with(strings: &str, condition: &str) -> String {
    format!(
        "rule test_rule {{\n    meta:\n        description = \"d\"\n        author = \"a\"\n        date = \"2026-12-31\"\n    strings:\n{strings}\n    condition:\n        {condition}\n}}\n"
    )
}

#[test]
fn test_fix_makes_unused_string_private() {
    let content = rule_with(
        "        // $unused = \"old\"\n        $unused = \"unused $unused = 1\"\n        $unused2 = \"also here\"",
        "$unused2",
    );
    let (results, fixed) = lint_content(&content, true);

    assert_eq!(results.fixed_count, 1);
    assert_eq!(
        fixed,
        content.replace("        $unused = \"unused", "        $_unused = \"unused")
    );
    let (results, unchanged) = lint_content(&fixed, true);
    assert!(results.issues.is_empty(), "{:?}", results.issues);
    assert_eq!(results.fixed_count, 0);
    assert_eq!(unchanged, fixed);
}

#[test]
fn test_fix_does_not_rename_a_string_into_a_conflict() {
    // `$_a` is taken in the first rule and matched by a set in the second.
    for content in [
        rule_with(
            "        $a = \"first\"\n        $_a = \"second\"",
            "filesize > 1",
        ),
        rule_with(
            "        $a = \"first\"\n        $_b = \"second\"",
            "any of ($_*)",
        ),
    ] {
        let (results, fixed) = lint_content(&content, true);
        assert_eq!(messages(&results, "UNUSED_STRING").len(), 1);
        assert_eq!(results.fixed_count, 0);
        assert_eq!(fixed, content);
    }
}

#[test]
fn test_fix_renames_metadata_fields() {
    for (old, new) in [
        ("desc", "description"),
        ("author_name", "author"),
        ("created", "date"),
    ] {
        let content = rule_with("        $a = \"text\"", "$a")
            .replace(&format!("        {new} = "), &format!("        {old}  = "));
        let (results, fixed) = lint_content(&content, true);

        assert_eq!(results.fixed_count, 1, "{old}");
        assert_eq!(
            fixed,
            content.replace(&format!(" {old} "), &format!(" {new} "))
        );
        assert!(lint_content(&fixed, false).0.issues.is_empty());
    }
}

#[test]
fn test_fix_adds_metadata_on_its_own_line() {
    let cases = [
        // An existing section, with LF and CRLF line ends
        (
            "rule test_rule {\n    meta:\n        author = \"a\"\n        date = \"d\"\n    condition:\n        true\n}\n",
            "rule test_rule {\n    meta:\n        description = \"\"\n        author = \"a\"\n        date = \"d\"\n    condition:\n        true\n}\n",
        ),
        (
            "rule test_rule {\r\n    meta:\r\n        author = \"a\"\r\n        date = \"d\"\r\n    condition:\r\n        true\r\n}\r\n",
            "rule test_rule {\r\n    meta:\r\n        description = \"\"\r\n        author = \"a\"\r\n        date = \"d\"\r\n    condition:\r\n        true\r\n}\r\n",
        ),
        // A section and its first field on one line
        (
            "rule test_rule {\n    meta: author = \"a\" date = \"d\"\n    condition: true\n}\n",
            "rule test_rule {\n    meta:\n        description = \"\"\n        author = \"a\" date = \"d\"\n    condition: true\n}\n",
        ),
        // A section without fields, after a comment that names one
        (
            "rule test_rule { // meta: none\n    meta:\n        // to do\n    condition:\n        true\n}\n",
            "rule test_rule { // meta: none\n    meta:\n        description = \"\"\n        // to do\n    condition:\n        true\n}\n",
        ),
        // No section
        (
            "rule test_rule : tag\n{\n    condition:\n        true\n}\n",
            "rule test_rule : tag\n{\n    meta:\n        description = \"\"\n    condition:\n        true\n}\n",
        ),
        (
            "rule test_rule { condition: true }\n",
            "rule test_rule {\n    meta:\n        description = \"\"\n    condition: true }\n",
        ),
    ];

    for (content, expected) in cases {
        let (results, fixed) = lint_content(content, true);
        assert_eq!(fixed, expected);
        assert_eq!(results.fixed_count, 1);
    }
}

#[test]
fn test_fix_keeps_rules_with_the_same_name_apart() {
    let rule = |date: &str, condition: &str| {
        format!("rule same_name {{\n    meta:\n        description = \"d\"\n        author = \"a\"\n        {date} = \"2026\"\n    condition:\n        {condition}\n}}\n")
    };
    let content = rule("date", "true") + &rule("created", "false");
    let (results, fixed) = lint_content(&content, true);

    assert_eq!(results.fixed_count, 1);
    assert_eq!(fixed, rule("date", "true") + &rule("date", "false"));
}

#[test]
fn test_undefined_string() {
    for (condition, undefined) in [
        ("$a and $missing", vec!["$missing"]),
        ("$a and #missing > 2 and @missing[1] < 9", vec!["$missing"]),
        ("$a and !missing[1] != 4", vec!["$missing"]),
        ("$a and any of ($b*)", vec!["$b*"]),
        ("#a*2 > 4 and for all of ($a) : ( # > 1 and $ )", vec![]),
        ("$a // and $missing", vec![]),
        ("$a and \"$missing\" == \"#missing\"", vec![]),
        ("$a and \"x\" matches /$missing/", vec![]),
    ] {
        let (results, _) = lint_content(&rule_with("        $a = \"text\"", condition), false);
        let expected: Vec<_> = undefined
            .iter()
            .map(|id| format!("String '{id}' is used in condition but not defined"))
            .collect();
        assert_eq!(
            messages(&results, "UNDEFINED_STRING"),
            expected,
            "{condition}"
        );
        assert_eq!(results.error_count, expected.len(), "{condition}");
    }

    let (results, _) = lint_content("rule no_strings { condition: any of them }", false);
    assert_eq!(messages(&results, "UNDEFINED_STRING").len(), 1);
}

#[test]
fn test_anonymous_strings_are_defined() {
    let (results, _) = lint_content(&rule_with("        $ = \"text\"", "any of them"), false);
    assert!(results.issues.is_empty(), "{:?}", results.issues);
}

#[test]
fn test_unused_string_resolves_sets_and_whole_names() {
    let strings = "        $a = \"condition: text\"\n        $a1 = { 90 91 92 93 }\n        $b1 = /strings: [0-9]/ // $c1 = \"comment\"";
    for (condition, unused) in [
        ("any of them", vec![]),
        ("all of ($*)", vec![]),
        ("any of ($a*, $b*)", vec![]),
        ("any of ($a*)", vec!["$b1"]),
        ("#a > 1 or @a1[1] == 0 or !b1[1] == 9", vec![]),
        // `$a1` does not use `$a`, and comments and literals use nothing
        ("$a1 and $b1", vec!["$a"]),
        (
            "$a and $a1 /* them $b1 */ and \"$b1\" != \"them\"",
            vec!["$b1"],
        ),
    ] {
        let (results, _) = lint_content(&rule_with(strings, condition), false);
        let expected: Vec<_> = unused
            .iter()
            .map(|id| format!("String '{id}' is defined but not used in the condition"))
            .collect();
        assert_eq!(messages(&results, "UNUSED_STRING"), expected, "{condition}");
        assert!(
            messages(&results, "UNDEFINED_STRING").is_empty(),
            "{condition}"
        );
    }
}

#[test]
fn test_good_example_uses_all_its_strings() {
    let path = Path::new("examples/good_rule.yar");
    let results = lint_files(&[path], &Config::default(), false).unwrap();
    assert!(messages(&results, "UNUSED_STRING").is_empty());
}

#[test]
fn test_unused_import() {
    let rule = |name: &str, condition: &str| {
        rule_with("        $a = \"text\"", condition).replace("test_rule", name)
    };
    // One rule that uses the module is enough for the file.
    let used = String::from("import \"pe\"\n// import \"elf\"\n")
        + &rule("first_rule", "$a")
        + &rule("second_rule", "$a and (0..pe.number_of_sections)");
    assert!(messages(&lint_content(&used, false).0, "UNUSED_IMPORT").is_empty());

    let unused = String::from("import \"pe\"\nimport \"math\"\n")
        + &rule("first_rule", "$a and math.entropy(0, 10) > 7")
        + &rule("second_rule", "$a and \"pe.\" != \"x\" // pe.is_pe");
    let (results, _) = lint_content(&unused, false);
    let issues: Vec<_> = results
        .issues
        .iter()
        .filter(|issue| issue.code == "UNUSED_IMPORT")
        .collect();
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].line, 1);
    assert!(issues[0].message.contains("'pe'"));
}

#[test]
fn test_is_pe_advice_uses_a_two_byte_check() {
    let content =
        String::from("import \"pe\"\n") + &rule_with("        $a = \"text\"", "pe.is_pe and $a");
    let (results, _) = lint_content(&content, false);
    let advice = messages(&results, "UNNECESSARY_MODULE_USE");
    assert_eq!(advice.len(), 1);
    assert!(advice[0].contains("'uint16(0) == 0x5A4D'"), "{}", advice[0]);
}
