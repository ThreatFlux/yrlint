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
fn test_import_does_not_need_a_space() {
    let content = |import: &str, condition: &str| {
        format!(
            "{import}\n{}",
            rule_with("        $a = \"text\"", condition)
        )
    };
    for (import, line) in [
        ("import\"pe\"", 1),
        ("import\t\"pe\"", 1),
        ("import/* why */\"pe\"", 1),
        ("/* first */import\n\"pe\"", 1),
        ("// import\"elf\"\nimport\"pe\"", 2),
    ] {
        let (results, _) = lint_content(&content(import, "$a"), false);
        let lines: Vec<_> = results.issues.iter().map(|i| (&*i.code, i.line)).collect();
        assert_eq!(lines, [("UNUSED_IMPORT", line)], "{import:?}");

        let used = content(import, "$a and pe.number_of_sections > 1");
        let (results, _) = lint_content(&used, false);
        assert!(
            results.issues.is_empty(),
            "{import:?}: {:?}",
            results.issues
        );
    }

    let (results, _) = lint_content(&content("import\"other\"", "$a and other.x == 1"), false);
    assert_eq!(messages(&results, "DISALLOWED_MODULE").len(), 1);
}

#[test]
fn test_large_loop_messages() {
    for (range, steps) in [
        ("0..5000", "5000"),
        ("int8(0)..1024", "1152"),
        ("#a - @a..1024", "no limit"),
        ("0..4294967297", "4294967297"),
        ("-1..9223372036854775807", "9223372036854775808"),
    ] {
        let condition = format!("$a and for any i in ({range}) : ( i > 0 )");
        let (results, _) = lint_content(&rule_with("$a = \"text\"", &condition), false);
        assert_eq!(
            results.issues[0].message,
            format!("Loop goes over a large range: {steps} (max recommended: 1024)")
        );
    }
}

#[test]
fn test_loop_ranges_with_a_long_variable() {
    let counts = |number: usize| {
        let counts: Vec<_> = (1..=number).map(|index| format!("@a[{index}]")).collect();
        counts.join(" + ")
    };
    // The start of the inner range is the start of the outer one, so it has one step
    for (number, is_large) in [(9, false), (99, true)] {
        let start = format!("filesize + {}", counts(number));
        let condition = format!(
            "for any i in ({start}..{start} + 1) : ( for any j in ({start}..i) : ( j > 0 ) )"
        );
        let content = rule_with("        $a = \"text\"", &condition);
        let (results, _) = lint_content(&content, false);
        // A long sum is not kept, so that a rule cannot take up much time
        let found = !messages(&results, "LARGE_LOOP_RANGE").is_empty();
        assert_eq!(found, is_large, "{number} terms");
    }
}

#[test]
fn test_loop_ranges() {
    for (condition, code) in [
        (
            "$a and for any i in (0..filesize) : ( i > 1 )",
            Some("LARGE_LOOP_RANGE"),
        ),
        (
            "$a and for any i in(0..filesize-4) : ( i > 1 )",
            Some("LARGE_LOOP_RANGE"),
        ),
        (
            "$a and for all i in (0..2000) : ( i > 1 )",
            Some("LARGE_LOOP_CONSTANT"),
        ),
        (
            "$a and for 2 i in(1 .. 2KB) : ( i > 1 )",
            Some("LARGE_LOOP_CONSTANT"),
        ),
        (
            "$a and for any i in (0..0x1000) : ( i > 1 )",
            Some("LARGE_LOOP_CONSTANT"),
        ),
        (
            "$a and for any i in (0..3) : ( for any j in (0..2000) : ( i > j ) )",
            Some("LARGE_LOOP_CONSTANT"),
        ),
        ("$a and for any i in (0..1024) : ( i > 1 )", None),
        // A list of values, not a range
        ("$a and for any i in (1, filesize) : ( i > 0 )", None),
        (
            "$a and for any i in (1, 5000, filesize - 4) : ( i > 0 )",
            None,
        ),
        // Few steps, whatever the size of the file
        (
            "$a and for any i in (filesize-16 .. filesize) : ( i > 0 )",
            None,
        ),
        ("$a and for any i in (0..filesize % 16) : ( i > 0 )", None),
        (
            "$a and for any i in (0..math.min(filesize, 64)) : ( i > 0 )",
            None,
        ),
        (
            "$a and for any i in (0..uint8(filesize - 1)) : ( i > 0 )",
            None,
        ),
        ("$a and for any i in (5000 .. 5000 + 16) : ( i > 0 )", None),
        ("$a and for any i in (0..uint16(6)) : ( i > 0 )", None),
        ("$a and for any i in (0..filesize & 0xFF) : ( i > 0 )", None),
        (
            "$a and for any i in (0..(filesize % 16) % 65536) : ( i > 0 )",
            None,
        ),
        (
            "$a and for any i in (0..(filesize % 16) * (filesize % 16)) : ( i > 0 )",
            None,
        ),
        (
            "$a and for any i in (0..(filesize % 16) \\ #a) : ( i > 0 )",
            None,
        ),
        (
            "$a and for any i in (0..filesize % (filesize + 1)) : ( i > 0 )",
            Some("LARGE_LOOP_RANGE"),
        ),
        ("$a and for any i in (filesize..100) : ( i > 0 )", None),
        ("$a and for any i in (0..(filesize \\ 2) * 0) : ( i > 0 )", None),
        (
            "$a and for any i in (0..(filesize ^ filesize)) : ( i > 0 )",
            None,
        ),
        (
            "$a and for any i in (0..(filesize ^ (filesize - 1))) : ( i > 0 )",
            Some("LARGE_LOOP_RANGE"),
        ),
        // Both ends have the same unknown part
        (
            "$a and for any i in ((filesize \\ 2)..(filesize \\ 2) + 16) : ( i > 0 )",
            None,
        ),
        (
            "$a and for any i in (uint32( 4 ) + filesize \\ 2..16 + (filesize \\ 2) + uint32(4)) : ( i > 0 )",
            None,
        ),
        (
            "$a and for any i in (filesize \\ 2..filesize \\ 2 + 5000) : ( i > 0 )",
            Some("LARGE_LOOP_CONSTANT"),
        ),
        (
            "$a and for any i in (@a[1]..@a[1] + 5000) : ( i > 0 )",
            Some("LARGE_LOOP_CONSTANT"),
        ),
        // Parts that only look alike
        (
            "$a and for any i in (filesize \\ 3..filesize \\ 2 + 16) : ( i > 0 )",
            Some("LARGE_LOOP_RANGE"),
        ),
        ("$a and for any i in (@a[1]..@a[2] + 5000) : ( i > 0 )", None),
        ("$a and for any i in (#a..#for + 5000) : ( i > 0 )", None),
        (
            "$a and for any i in (math.count(1, \"a\")..math.count(1, \"b\") + 5000) : ( i > 0 )",
            None,
        ),
        // The end is constant, but the number of steps grows with the file
        (
            "$a and for any i in (-filesize..0) : ( i < 0 )",
            Some("LARGE_LOOP_RANGE"),
        ),
        (
            "$a and for any i in (10 - filesize \\ 2..10) : ( i < 0 )",
            Some("LARGE_LOOP_RANGE"),
        ),
        (
            "$a and for any i in (-(filesize % 16)..0) : ( i < 0 )",
            None,
        ),
        (
            "$a and for any i in (filesize..5000) : ( i > 0 )",
            Some("LARGE_LOOP_RANGE"),
        ),
        // The number of matches in a part of the file is one value
        (
            "$a and for any i in (0..filesize - (#a in (0..15))) : ( i > 0 )",
            Some("LARGE_LOOP_RANGE"),
        ),
        (
            "$a and for any i in (0..#a in (0..15) + filesize) : ( i > 0 )",
            Some("LARGE_LOOP_RANGE"),
        ),
        ("$a and for any i in (0..#a in (0..15)) : ( i > 0 )", None),
        ("$a and for any i in (0..#a in (0..filesize)) : ( i > 0 )", None),
        // The smallest number of steps is already large
        (
            "$a and for any i in (0..5000 + (#a in (0..15))) : ( i > 0 )",
            Some("LARGE_LOOP_CONSTANT"),
        ),
        (
            "$a and for any i in (0..uint16(6) + 1025) : ( i > 0 )",
            Some("LARGE_LOOP_CONSTANT"),
        ),
        ("$a and for any i in (0..uint16(6) + 1024) : ( i > 0 )", None),
        // A shift by 64 or more gives 0
        (
            "$a and for any i in (0..filesize + (1 >> 64)) : ( i > 0 )",
            Some("LARGE_LOOP_RANGE"),
        ),
        (
            "$a and for any i in (0..filesize + (#a << 64)) : ( i > 0 )",
            Some("LARGE_LOOP_RANGE"),
        ),
        ("$a and for any i in (0..(filesize >> 64) + 16) : ( i > 0 )", None),
        // The number of bits can differ, but it has a lowest and a highest value
        (
            "$a and for any i in (0..filesize >> (64 + uint8(0))) : ( i > 0 )",
            None,
        ),
        (
            "$a and for any i in (0..filesize << (64 + uint8(0))) : ( i > 0 )",
            None,
        ),
        (
            "$a and for any i in (0..5000 >> (64 + uint8(0))) : ( i > 0 )",
            None,
        ),
        (
            "$a and for any i in (0..5000 << (64 + #a)) : ( i > 0 )",
            None,
        ),
        // No file is so large that 63 bits leave a bit of its size, or 54 bits 1024
        (
            "$a and for any i in (0..filesize >> (63 + uint8(0))) : ( i > 0 )",
            None,
        ),
        ("$a and for any i in (0..filesize >> 54) : ( i > 0 )", None),
        ("$a and for any i in (0..filesize >> 62) : ( i > 0 )", None),
        (
            "$a and for any i in (0..(filesize >> 31) >> 31) : ( i > 0 )",
            None,
        ),
        (
            "$a and for any i in (0..((filesize >> 1) >> 30) >> 31) : ( i > 0 )",
            None,
        ),
        (
            "$a and for any i in (0..(filesize >> 31) >> 21) : ( i > 0 )",
            Some("LARGE_LOOP_RANGE"),
        ),
        // The size of the file can also be part of a number with any sign
        (
            "$a and for any i in (0..(filesize - #a) >> 62) : ( i > 0 )",
            None,
        ),
        (
            "$a and for any i in (0..((filesize - #a) >> 31) >> 31) : ( i > 0 )",
            None,
        ),
        (
            "$a and for any i in (0..(filesize - #a) \\ 0x4000000000000000) : ( i > 0 )",
            None,
        ),
        (
            "$a and for any i in (0..(filesize - #a) >> 52) : ( i > 0 )",
            Some("LARGE_LOOP_RANGE"),
        ),
        // Also if the size of the file is another part of the sum
        (
            "$a and for any i in (0..(filesize % 16) + ((#a - @a) >> 62)) : ( i > 0 )",
            None,
        ),
        (
            "$a and for any i in (0..(filesize % 16) + ((#a - @a) >> 52)) : ( i > 0 )",
            Some("LARGE_LOOP_RANGE"),
        ),
        (
            "$a and for any i in (0..(filesize % 16) + (#a - @a) \\ 0x4000000000000000) : ( i > 0 )",
            None,
        ),
        // Nothing in the text tells that the start is not far below 0
        (
            "$a and for any i in (1..#a) : ( for any j in (((i - #a) >> 1) \\ 2..100) : ( j > 0 ) )",
            Some("LARGE_LOOP_CONSTANT"),
        ),
        (
            "$a and for any i in (1..#a) : ( for any j in ((i - #a) >> 1..100) : ( j > 0 ) )",
            Some("LARGE_LOOP_CONSTANT"),
        ),
        // The start is from 4998 to 5001, or from 2952 to 7047
        ("$a and for any i in (5000 + ((#a - @a) >> 62)..5010) : ( i > 0 )", None),
        ("$a and for any i in (5000 + (#a - @a) \\ 0x4000000000000000..5010) : ( i > 0 )", None),
        ("$a and for any i in (5000 + ((#a - @a) >> 62)..5010 + #a) : ( i > 0 )", None),
        (
            "$a and for any i in (5000 + ((#a - @a) >> 52)..5010) : ( i > 0 )",
            Some("LARGE_LOOP_CONSTANT"),
        ),
        (
            "$a and for any i in (5000 + ((#a - @a) >> 62)..10000 + #a) : ( i > 0 )",
            Some("LARGE_LOOP_CONSTANT"),
        ),
        // The start is from -2 to 1, or from -2048 to 2047
        (
            "$a and for any i in (((#a - @a) >> 62)..1024) : ( i > 0 )",
            Some("LARGE_LOOP_CONSTANT"),
        ),
        ("$a and for any i in (((#a - @a) >> 62)..1022) : ( i > 0 )", None),
        (
            "$a and for any i in (((#a - @a) >> 52)..10) : ( i > 0 )",
            Some("LARGE_LOOP_CONSTANT"),
        ),
        // The start can be far below 0, or nothing limits how far
        (
            "$a and for any i in (((#a - @a) >> 16)..1024) : ( i > 0 )",
            Some("LARGE_LOOP_CONSTANT"),
        ),
        (
            "$a and for any i in ((#a - @a) \\ 1000..1024) : ( i > 0 )",
            Some("LARGE_LOOP_CONSTANT"),
        ),
        (
            "$a and for any i in (#a - @a..1024) : ( i > 0 )",
            Some("LARGE_LOOP_CONSTANT"),
        ),
        // The start is a variable of a loop around this one
        (
            "$a and for any i in (-1..1) : ( for any j in (i..1024) : ( j > 0 ) )",
            Some("LARGE_LOOP_CONSTANT"),
        ),
        ("$a and for any i in (0..1) : ( for any j in (i..1024) : ( j > 0 ) )", None),
        ("$a and for any i in (-1..1) : ( for any j in (i..1023) : ( j > 0 ) )", None),
        (
            "$a and for any i in (3, -1, 2) : ( for any j in (i..1024) : ( j > 0 ) )",
            Some("LARGE_LOOP_CONSTANT"),
        ),
        ("$a and for any i in (3, #a) : ( for any j in (i..1024) : ( j > 0 ) )", None),
        ("$a and for any i in (0..5) : ( for any j in (-i..1019) : ( j > 0 ) )", None),
        (
            "$a and for any i in (0..5) : ( for any j in (-i..1020) : ( j > 0 ) )",
            Some("LARGE_LOOP_CONSTANT"),
        ),
        (
            "$a and for any i in (int8(0)..0) : ( for any j in (0..5) : ( for any k in (i + j..1000) : ( k > 0 ) ) )",
            Some("LARGE_LOOP_CONSTANT"),
        ),
        // The nearest loop with this name counts, and none that has ended
        (
            "$a and for any i in (-1..1) : ( for any i in (0..1) : ( for any j in (i..1024) : ( j > 0 ) ) )",
            None,
        ),
        (
            "$a and for any i in (-1..1) : ( i > 0 ) and for any j in (i..1024) : ( j > 0 )",
            None,
        ),
        ("$a and for any i in (-1..1) : ( for any j in (i.x..1024) : ( j > 0 ) )", None),
        // The end is such a variable, and grows with the file or is limited
        (
            "$a and for any i in (filesize..filesize + 1) : ( for any j in (0..i) : ( j > 0 ) )",
            Some("LARGE_LOOP_RANGE"),
        ),
        (
            "$a and for any i in (3, filesize) : ( for any j in (0..i * 2) : ( j > 0 ) )",
            Some("LARGE_LOOP_RANGE"),
        ),
        (
            "$a and for any i in (filesize..filesize + 1) : ( for any j in (0..5) : ( for any k in (j..i) : ( k > 0 ) ) )",
            Some("LARGE_LOOP_RANGE"),
        ),
        (
            "$a and for any i in (0..filesize % 1025) : ( for any j in (0..i + 1) : ( j > 0 ) )",
            Some("LARGE_LOOP_RANGE"),
        ),
        (
            "$a and for any i in (0..filesize % 1025) : ( for any j in (0..i) : ( j > 0 ) )",
            None,
        ),
        (
            "$a and for any i in (filesize..filesize + 1) : ( for any j in (i..i + 1024) : ( j > 0 ) )",
            None,
        ),
        ("$a and for any i in (#a..#a + 1) : ( for any j in (0..i) : ( j > 0 ) )", None),
        // Calls that depend on the size of the file
        (
            "$a and for any i in (0..math.abs(filesize)) : ( i > 0 )",
            Some("LARGE_LOOP_RANGE"),
        ),
        (
            "$a and for any i in (0..math.abs(100 - filesize)) : ( i > 0 )",
            Some("LARGE_LOOP_RANGE"),
        ),
        (
            "$a and for any i in (0..math.abs(filesize % 1025)) : ( i > 0 )",
            None,
        ),
        (
            "$a and for any i in (0..math.abs(filesize % 1026)) : ( i > 0 )",
            Some("LARGE_LOOP_RANGE"),
        ),
        (
            "$a and for any i in (math.abs(filesize)..filesize + 1025) : ( i > 0 )",
            Some("LARGE_LOOP_CONSTANT"),
        ),
        (
            "$a and for any i in (math.abs(filesize)..filesize + 1) : ( i > 0 )",
            None,
        ),
        (
            "$a and for any i in (filesize..math.abs(filesize + 1024)) : ( i > 0 )",
            None,
        ),
        (
            "$a and for any i in (0..math.abs(filesize) - filesize + 9) : ( i > 0 )",
            None,
        ),
        (
            "$a and for any i in (0..math.count(0, 0, filesize)) : ( i > 0 )",
            Some("LARGE_LOOP_RANGE"),
        ),
        (
            "$a and for any i in (0..math.mode(0, filesize)) : ( i > 0 )",
            None,
        ),
        // For YARA, -1 is larger than each file size, and for YARA-X it is smaller
        (
            "$a and for any i in (0..filesize - math.max(-1, filesize)) : ( i > 0 )",
            Some("LARGE_LOOP_RANGE"),
        ),
        (
            "$a and for any i in (0..math.min(-1, filesize)) : ( i > 0 )",
            Some("LARGE_LOOP_RANGE"),
        ),
        (
            "$a and for any i in (0..filesize - math.max(0, filesize)) : ( i > 0 )",
            None,
        ),
        (
            "$a and for any i in (0..math.min(1, filesize)) : ( i > 0 )",
            None,
        ),
        // The distance is 0 or 4, whichever argument wins
        (
            "$a and for any i in (0..filesize - math.min(filesize - 4, filesize)) : ( i > 0 )",
            None,
        ),
        (
            "$a and for any i in (0..filesize - math.min(2 * filesize - 4, filesize)) : ( i > 0 )",
            None,
        ),
        (
            "$a and for any i in (0..math.max(filesize - 4, filesize) - filesize + 9) : ( i > 0 )",
            None,
        ),
        (
            "$a and for any i in (0..filesize - math.min(filesize - 4, filesize \\ 2)) : ( i > 0 )",
            Some("LARGE_LOOP_RANGE"),
        ),
        // The file size decides whether it is 5 or 2000
        (
            "$a and for any i in (0..filesize - math.min(filesize - 5, filesize - 2000)) : ( i > 0 )",
            Some("LARGE_LOOP_RANGE"),
        ),
        (
            "$a and for any i in (0..filesize - math.max(filesize - 5, filesize - 2000)) : ( i > 0 )",
            Some("LARGE_LOOP_RANGE"),
        ),
        (
            "$a and for any i in (0..filesize - math.min(filesize - 5, filesize - 900)) : ( i > 0 )",
            None,
        ),
        // Here the signs are the same, so the largest one is 2000 more in every file
        (
            "$a and for any i in (0..math.max(filesize + 5, filesize + 2000) - filesize) : ( i > 0 )",
            Some("LARGE_LOOP_CONSTANT"),
        ),
        (
            "$a and for any i in (0..math.min(filesize - 5000, filesize - 5000) - filesize + 5009) : ( i > 0 )",
            None,
        ),
        // A variable stays as close to the file size as the range that it comes from
        (
            "$a and for any i in (filesize..filesize + 1) : ( for any j in (filesize..i) : ( j > 0 ) )",
            None,
        ),
        (
            "$a and for any i in (filesize - 5, filesize) : ( for any j in (i..filesize) : ( j > 0 ) )",
            None,
        ),
        (
            "$a and for any i in (filesize - 9..filesize) : ( for any j in (i..i + uint8(i)) : ( for any k in (j..i) : ( k > 0 ) ) )",
            None,
        ),
        (
            "$a and for any i in (filesize..filesize + 1) : ( for any j in (0..i) : ( j > 0 ) )",
            Some("LARGE_LOOP_RANGE"),
        ),
        (
            "$a and for any i in (0..filesize) : ( for any j in (i..filesize) : ( j > 0 ) )",
            Some("LARGE_LOOP_RANGE"),
        ),
        // In YARA-X an inner variable can have the name of an outer one, with another value
        (
            "$a and for any i in (0..1) : ( for any i in (0 - uint32(i)..1 - uint32(i)) : ( for any j in (i + uint32(i)..0) : ( j > 0 ) ) )",
            Some("LARGE_LOOP_CONSTANT"),
        ),
        // The distance needs more than 64 bits
        (
            "$a and for any i in (-1..9223372036854775807) : ( i > 0 )",
            Some("LARGE_LOOP_CONSTANT"),
        ),
        (
            "$a and for any i in (-9223372036854775807..9223372036854775807) : ( i > 0 )",
            Some("LARGE_LOOP_CONSTANT"),
        ),
        ("$a and for any i in (9223372036854775807..-1) : ( i > 0 )", None),
        ("$a and for any i in (9223372036854775807..-5 - #a) : ( i > 0 )", None),
        // Numbers with a sign
        (
            "$a and for any i in (int8(0)..1024) : ( i > 0 )",
            Some("LARGE_LOOP_CONSTANT"),
        ),
        ("$a and for any i in (int8(0)..896) : ( i > 0 )", None),
        (
            "$a and for any i in (int8(0)..897) : ( i > 0 )",
            Some("LARGE_LOOP_CONSTANT"),
        ),
        (
            "$a and for any i in (int16be(0)..10) : ( i > 0 )",
            Some("LARGE_LOOP_CONSTANT"),
        ),
        (
            "$a and for any i in (int32(0)..10) : ( i > 0 )",
            Some("LARGE_LOOP_CONSTANT"),
        ),
        ("$a and for any i in (0..int8(0)) : ( i > 0 )", None),
        // Names count as 0 or more
        ("$a and for any i in (elf.entry_point..1024) : ( i > 0 )", None),
        (
            "$a and for any i in (elf.entry_point - 1..1024) : ( i > 0 )",
            Some("LARGE_LOOP_CONSTANT"),
        ),
        ("$a and for any i in (1..#a) : ( for any j in (i \\ 2..1024) : ( j > 0 ) )", None),
        // The start is less than 0 in every file
        (
            "$a and for any i in (((#a - @a) >> 62) - 5000..10) : ( i > 0 )",
            Some("LARGE_LOOP_CONSTANT"),
        ),
        // So do divisions
        (
            "$a and for any i in (0..(filesize \\ 0x80000000) \\ 0x80000000) : ( i > 0 )",
            None,
        ),
        (
            "$a and for any i in (0..(filesize \\ 0x80000000) >> 31) : ( i > 0 )",
            None,
        ),
        (
            "$a and for any i in (0..filesize \\ 0x80000000) : ( i > 0 )",
            Some("LARGE_LOOP_RANGE"),
        ),
        // These still grow with the file
        (
            "$a and for any i in (0..(filesize >> 1) * (uint8(0) + 1)) : ( i > 0 )",
            Some("LARGE_LOOP_RANGE"),
        ),
        (
            "$a and for any i in (0..(filesize >> 9) << 9) : ( i > 0 )",
            Some("LARGE_LOOP_RANGE"),
        ),
        (
            "$a and for any i in (0..filesize >> (52 + uint8(0))) : ( i > 0 )",
            Some("LARGE_LOOP_RANGE"),
        ),
        (
            "$a and for any i in (0..filesize << (63 + uint8(0))) : ( i > 0 )",
            Some("LARGE_LOOP_RANGE"),
        ),
        (
            "$a and for any i in (0..filesize >> uint8(0)) : ( i > 0 )",
            Some("LARGE_LOOP_RANGE"),
        ),
        // The fewest bits give the longest range
        (
            "$a and for any i in (0..(filesize % 65536) >> (8 + uint8(0))) : ( i > 0 )",
            None,
        ),
        (
            "$a and for any i in (0..(filesize % 65536) >> (4 + uint8(0))) : ( i > 0 )",
            Some("LARGE_LOOP_RANGE"),
        ),
        // A shift by a negative number has no value
        (
            "$a and for any i in (0..filesize >> (-1 - uint8(0))) : ( i > 0 )",
            None,
        ),
        ("$a and for any i in (0..filesize << -1) : ( i > 0 )", None),
        (
            "$a and for any i in (filesize - (#a in (0..15))..filesize) : ( i > 0 )",
            None,
        ),
        // As many steps as some file sizes give, though not for all large files
        (
            "$a and for any i in (0..filesize % 65536) : ( i > 0 )",
            Some("LARGE_LOOP_RANGE"),
        ),
        (
            "$a and for any i in (0..filesize & 0xFFFF) : ( i > 0 )",
            Some("LARGE_LOOP_RANGE"),
        ),
        (
            "$a and for any i in (0..math.min(filesize, 5000)) : ( i > 0 )",
            Some("LARGE_LOOP_RANGE"),
        ),
        (
            "$a and for any i in (0..filesize >> 4) : ( i > 0 )",
            Some("LARGE_LOOP_RANGE"),
        ),
        (
            "$a and for any i in (filesize \\ 2..filesize) : ( i > 0 )",
            Some("LARGE_LOOP_RANGE"),
        ),
        (
            "$a and for any i in (1..3) : ( for any j in (i..5000) : ( j > 0 ) )",
            Some("LARGE_LOOP_CONSTANT"),
        ),
        (
            "$a and for any i in (0..#a + 5000) : ( i > 0 )",
            Some("LARGE_LOOP_CONSTANT"),
        ),
        ("$a and for any i in (0..#a) : ( i > 0 )", None),
        (
            "$a and for any i in (0..uint8(0) + filesize) : ( i > 0 )",
            Some("LARGE_LOOP_RANGE"),
        ),
        ("$a and for any i in (0..uint32(4)) : ( i > 0 )", None),
        // Bounds that are expressions
        (
            "$a and for any i in (0..2 * 1KB) : ( i > 0 )",
            Some("LARGE_LOOP_CONSTANT"),
        ),
        (
            "$a and for any i in (filesize - 5000 .. filesize) : ( i > 0 )",
            Some("LARGE_LOOP_CONSTANT"),
        ),
        (
            "$a and for any i in (0..(filesize - @a[1]) \\ 2) : ( i > 0 )",
            Some("LARGE_LOOP_RANGE"),
        ),
        (
            "$a and for any i in (0..math.max(filesize, 64)) : ( i > 0 )",
            Some("LARGE_LOOP_RANGE"),
        ),
        (
            "$a and for any i in (1, filesize) : ( for any j in (0..filesize) : ( i > j ) )",
            Some("LARGE_LOOP_RANGE"),
        ),
        // Neither range is that of a loop
        ("for any i in (1..#a) : ( @a[i] < filesize - 4 )", None),
        (
            "for all of ($a) : ( $ in (0..2000) ) and $a in (0..filesize)",
            None,
        ),
        // Strings that are named like the keyword or the built-in
        ("$for and $a in (0..5000)", None),
        (
            "#for > 1 and @for > 1 and !for > 1 and $a in (0..5000)",
            None,
        ),
        ("$for and $a in (0..filesize)", None),
        ("$a and for any i in (1..#my_filesize) : ( i > 0 )", None),
        ("$a and for any i in (1..#filesize) : ( i > 0 )", None),
        ("$a and for any i in (1..elf.filesize) : ( i > 0 )", None),
        (
            "$for and for any i in (#filesize..filesize) : ( i > 0 )",
            Some("LARGE_LOOP_RANGE"),
        ),
        (
            "$a and for any i in (0 .. filesize) : ( i > 0 )",
            Some("LARGE_LOOP_RANGE"),
        ),
        (
            "$for and for any i in (#filesize..5000) : ( i > 0 )",
            Some("LARGE_LOOP_CONSTANT"),
        ),
    ] {
        let strings =
            "$a = \"text\" $for = \"other text\" $filesize = /third/ $my_filesize = /fourth/";
        let condition = format!("{condition} and any of them");
        let (results, _) = lint_content(&rule_with(strings, &condition), false);
        let codes: Vec<_> = results.issues.iter().map(|i| &*i.code).collect();
        assert_eq!(codes, Vec::from_iter(code), "{condition}");
    }
}

#[test]
fn test_condition_of_comments_is_missing() {
    for (condition, missing) in [
        ("", true),
        ("/* to do */", true),
        ("// to do", true),
        ("/* one */ // two\n    /* three\n    */", true),
        ("/* one */ true", false),
        ("// one\n    any of them", false),
        ("\"// text\" contains \"/*\"", false),
    ] {
        let rule = format!(
            "rule Test {{\n  strings:\n    $a = \"text\"\n  condition:\n    {condition}\n}}\n"
        );
        let (results, _) = lint_content(&rule, false);
        let found = results
            .issues
            .iter()
            .any(|issue| issue.code == "MISSING_CONDITION");
        assert_eq!(found, missing, "{condition}");
    }
}

#[test]
fn test_import_is_used_only_by_module_access() {
    for (condition, used) in [
        // The string $pe, its offset at the start of a range, count and length
        ("$pe and $a in (@pe..filesize)", false),
        ("$pe and $a in (@pe[1] .. filesize)", false),
        ("$a and for any i in (#pe..10) : ( i > 2 )", false),
        ("$a and for any i in (!pe..10) : ( i > 2 )", false),
        // A field with the name of the module
        ("$pe and $a and elf.pe.size > 1", false),
        ("$a and $pe and pe.is_pe", true),
        ("pe.is_pe and $pe and $a in (@pe..filesize)", true),
        ("$pe and $a in (0..pe.size_of_image)", true),
        ("$pe and $a in (0 .. pe.size_of_image)", true),
        ("$pe and $a and not pe . is_pe", true),
        ("$pe and $a and uint32(pe.entry_point) == 1", true),
        (
            "$pe and $a and 1<pe /* the module */ .\n number_of_sections",
            true,
        ),
        (
            "$pe and $a and for any s in pe.sections : ( s.raw_data_size > 1 )",
            true,
        ),
    ] {
        let strings = "        $pe = \"first\"\n        $a = \"second\"";
        let content = format!("import \"pe\"\n{}", rule_with(strings, condition));
        let (results, _) = lint_content(&content, false);
        let unused = !messages(&results, "UNUSED_IMPORT").is_empty();
        assert_eq!(unused, !used, "{condition}");
    }
}

#[test]
fn test_is_pe_advice_uses_a_two_byte_check() {
    let content =
        String::from("import \"pe\"\n") + &rule_with("        $a = \"text\"", "pe.is_pe and $a");
    let (results, _) = lint_content(&content, false);
    let advice = messages(&results, "UNNECESSARY_MODULE_USE");
    assert_eq!(advice.len(), 1);
    assert!(advice[0].contains("'uint16(0) == 0x5A4D'"), "{}", advice[0]);
    // The two bytes alone do not make a PE file
    assert!(
        advice[0].contains("files that are not valid PE files"),
        "{}",
        advice[0]
    );
}

#[test]
fn test_fix_leaves_a_commented_copy_of_the_rule_alone() {
    let rule = "rule test_rule { condition: true }";
    let fixed_rule =
        "rule test_rule {\n    meta:\n        description = \"\"\n    condition: true }";
    for (before, after) in [
        ("// ", "\n"),
        ("// ", "\r\n"),
        ("/* ", " */\n"),
        ("/*\n", "\n*/\n"),
        ("// é → ", " 規則\n"),
    ] {
        let comment = format!("{before}{rule}{after}");
        let trailer = format!("\n{comment}");
        let content = format!("{comment}{rule}{trailer}");
        let (results, fixed) = lint_content(&content, true);

        assert_eq!(results.fixed_count, 1, "{content}");
        assert_eq!(fixed, format!("{comment}{fixed_rule}{trailer}"));
    }

    // The copy is in a string of an earlier rule
    let first = rule_with(&format!("        $a = \"{rule}\""), "$a")
        .replace("test_rule {\n", "first_rule {\n");
    let (results, fixed) = lint_content(&format!("{first}{rule}\n"), true);
    assert_eq!(results.fixed_count, 1);
    assert_eq!(fixed, format!("{first}{fixed_rule}\n"));
}

#[test]
fn test_fix_updates_every_rule_with_the_same_text() {
    let rule = "rule test_rule {\r\n    meta:\r\n        // é\r\n        desc = \"é\"\r\n        author = \"a\"\r\n        date = \"d\"\r\n    condition:\r\n        true\r\n}\r\n";
    let (results, fixed) = lint_content(&rule.repeat(3), true);

    assert_eq!(results.fixed_count, 3);
    assert_eq!(fixed, rule.replace("desc", "description").repeat(3));
}

#[test]
fn test_fix_applies_one_fix_per_rule_and_run() {
    // Both rules need several fixes, and each fix moves the text after it
    let rule = |name: &str, meta: &str, string: &str| {
        format!("// rule {name} {{ desc = 1 }}\nprivate rule {name} {{\n    meta:\n{meta}    strings:\n        ${string} = \"text\"\n    condition:\n        true\n}}\n")
    };
    let start = "        desc = \"é\"\n        author_name = \"a\"\n        date = \"d\"\n";
    let end = start
        .replace("desc", "description")
        .replace("author_name", "author");
    let mut content = rule("first_rule", start, "a") + &rule("second_rule", start, "a");
    for _ in 0..3 {
        let (results, fixed) = lint_content(&content, true);
        assert_eq!(results.fixed_count, 2);
        content = fixed;
    }

    assert_eq!(
        content,
        rule("first_rule", &end, "_a") + &rule("second_rule", &end, "_a")
    );
    assert_eq!(lint_content(&content, true).0.fixed_count, 0);
}

#[test]
fn test_commented_metadata_does_not_count() {
    for comment in [
        "// author = \"old\"",
        "/* author = \"old\" */",
        "/*\n        author = \"old\"\n        */",
        "// é author = \"old\"\r",
    ] {
        let content = rule_with("        $a = \"text\"", "$a")
            .replace("        author = \"a\"\n", &format!("        {comment}\n"));
        let (results, fixed) = lint_content(&content, true);

        assert_eq!(
            messages(&results, "MISSING_REQUIRED_META"),
            ["Rule is missing required metadata field 'author'"],
            "{comment}"
        );
        assert_eq!(results.fixed_count, 1);
        assert!(fixed.contains("\n        author = \"\""), "{fixed}");
        assert_eq!(fixed.matches(comment).count(), 1, "{fixed}");
        assert!(messages(&lint_content(&fixed, false).0, "MISSING_REQUIRED_META").is_empty());
    }
}

/// Lint and fix `content` with `config`, and return the issue codes, the number
/// of fixes and the file afterwards.
fn fix_with(content: &str, config: &Config) -> (Vec<String>, usize, String) {
    let temp_dir = tempdir().unwrap();
    let file_path = temp_dir.path().join("rule.yar");
    fs::write(&file_path, content).unwrap();
    let results = lint_files(&[&file_path], config, true).unwrap();
    let codes = results.issues.iter().map(|i| i.code.clone()).collect();
    let fixed = fs::read_to_string(&file_path).unwrap();
    (codes, results.fixed_count, fixed)
}

/// Lint and fix `content` with the YARA-X checks on.
fn lint_yara_x(content: &str) -> (Vec<String>, usize, String) {
    let config = Config {
        enforce_yara_x: true,
        ..Config::default()
    };
    fix_with(content, &config)
}

#[test]
fn test_fix_keeps_required_metadata_names() {
    for (old, new) in [
        ("desc", "description"),
        ("author_name", "author"),
        ("created", "date"),
    ] {
        let content = format!(
            "rule test_rule {{\n    meta:\n        {old} = \"d\"\n    condition:\n        true\n}}\n"
        );
        let requiring = |names: &[&str]| Config {
            required_meta: names.iter().map(|name| name.to_string()).collect(),
            ..Config::default()
        };

        // The configured name is right, so there is nothing to report or rename
        let config = requiring(&[old]);
        let (codes, fixed_count, fixed) = fix_with(&content, &config);
        assert!(codes.is_empty(), "{old}: {codes:?}");
        assert_eq!((fixed_count, &fixed), (0, &content), "{old}");

        // With both names required, the missing one is added next to it
        let config = requiring(&[old, new]);
        let (codes, fixed_count, fixed) = fix_with(&content, &config);
        assert_eq!(codes, ["MISSING_REQUIRED_META"], "{old}");
        assert_eq!(fixed_count, 1, "{old}");
        let added = format!("    meta:\n        {new} = \"\"\n");
        assert_eq!(fixed, content.replace("    meta:\n", &added));
        let (codes, _, _) = fix_with(&fixed, &config);
        assert_eq!(codes, ["EMPTY_META_VALUE"], "{old}");
    }
}

#[test]
fn test_duplicate_modifier_fix_only_edits_code() {
    let rule = rule_with(
        "        // private private, global global\n        $a = \"private private global global\"",
        "$a",
    );
    let (codes, fixed_count, unchanged) = lint_yara_x(&rule);
    assert_eq!((codes.len(), fixed_count), (0, 0), "{codes:?}");
    assert_eq!(unchanged, rule);

    for modifier in ["private", "global"] {
        let comment = format!("// {modifier} {modifier} rule\n");
        let content = format!("{comment}{modifier} {modifier} {rule}");
        let (codes, fixed_count, fixed) = lint_yara_x(&content);
        assert_eq!(codes, ["YARA_X_DUPLICATE_MODIFIER"]);
        assert_eq!(fixed_count, 1);
        assert_eq!(fixed, format!("{comment}{modifier} {rule}"));
    }
}

#[test]
fn test_duplicate_modifiers_are_found_with_any_separator() {
    let rule =
        "rule example_rule { meta: description = \"d\" author = \"a\" date = \"d\" condition: true }\n";
    for (header, expected) in [
        ("private  private ", "private  "),
        ("private\tprivate\t", "private\t"),
        ("private\r\nprivate ", "private\r\n"),
        ("private global private ", "private global "),
        ("private /* private */ private ", "private /* private */ "),
        (
            "private // one\nprivate // two\n",
            "private // one\n// two\n",
        ),
        ("private private\tprivate ", "private "),
    ] {
        let (codes, fixed_count, fixed) = lint_yara_x(&format!("{header}{rule}"));
        assert_eq!(codes, ["YARA_X_DUPLICATE_MODIFIER"], "{header:?}");
        assert_eq!(fixed_count, 1, "{header:?}");
        assert_eq!(fixed, format!("{expected}{rule}"), "{header:?}");
    }

    for header in ["private global ", "global /* global */ private "] {
        let (codes, _, _) = lint_yara_x(&format!("{header}{rule}"));
        assert!(codes.is_empty(), "{header:?}: {codes:?}");
    }
}

#[test]
fn test_base64_length_counts_the_bytes_that_match() {
    for (value, count) in [(r"\x90\x91", 1), (r"\x90\x91\x92", 0), ("ab", 1)] {
        let content = rule_with(&format!("        $a = \"{value}\" base64"), "$a");
        let (codes, _, _) = lint_yara_x(&content);
        let found = codes
            .iter()
            .filter(|code| *code == "YARA_X_BASE64_TOO_SHORT");
        assert_eq!(found.count(), count, "{value}");
    }
}

#[test]
fn test_anonymous_strings_are_checked() {
    for (value, short) in [("ab", true), ("abc", false), (r"\x90\x91", true)] {
        for modifiers in [
            "base64",
            "wide base64",
            "base64wide",
            "base64(\"!@#$%^&*(){}[].,|ABCDEFGHIJ\\x09LMNOPQRSTUVWXYZabcdefghijklmnopqrstu\")",
        ] {
            let strings =
                format!("        $ = \"{value}\" {modifiers}\n        $ = \"long enough\"");
            let (mut codes, _, _) = lint_yara_x(&rule_with(&strings, "any of them"));
            codes.sort();
            let expected: &[&str] = if short {
                &["SHORT_STRING", "YARA_X_BASE64_TOO_SHORT"]
            } else {
                &["SHORT_STRING"]
            };
            assert_eq!(codes, expected, "{value} {modifiers}");
        }
    }
}

#[test]
fn test_anonymous_strings_stay_out_of_reference_checks() {
    for condition in [
        "any of them",
        "all of ($*)",
        "for all of them : ( $ and filesize < 100 )",
        "filesize < 100",
    ] {
        let strings = "        $ = \"first text\"\n        $ = \"second text\"";
        let (results, fixed) = lint_content(&rule_with(strings, condition), true);
        assert!(
            results.issues.is_empty(),
            "{condition}: {:?}",
            results.issues
        );
        assert_eq!(fixed, rule_with(strings, condition));
    }
}

#[test]
fn test_checks_ignore_comments_and_literals() {
    let content = rule_with(
        "        $a = \"text (\" // ( { [-1]\n        $b = /[-a-z]long\\(/\n        $c = { 90 91 92 /* ?? ?? ?? ?????????? */ 93 }",
        "// pe.is_pe ((((((((((((( $a and filesize\n        uint16(0) == 0x5A4D and /* for any i in (0..filesize) */ all of them",
    );
    let (codes, _, _) = lint_yara_x(&format!("import \"pe\"\n{content}"));
    assert_eq!(codes, ["UNUSED_IMPORT"]);
}

#[test]
fn test_rules_after_a_comment_or_indentation_are_linted_and_fixed() {
    for prefix in ["/* note */ ", "    ", "rule other { condition: true } "] {
        let content = format!(
            "import \"pe\"\nrule first {{ condition: true }}\n{prefix}private private rule second {{ condition: pe.is_pe }}\n"
        );
        let (codes, fixed_count, fixed) = lint_yara_x(&content);
        assert!(!codes.contains(&"UNUSED_IMPORT".to_string()), "{codes:?}");
        assert!(
            codes.contains(&"YARA_X_DUPLICATE_MODIFIER".to_string()),
            "{codes:?}"
        );
        // The rules without metadata get a field too.
        assert_eq!(fixed_count, prefix.matches("rule").count() + 2);
        assert!(fixed.contains(" private rule second {") && !fixed.contains("private private"));
        assert!(fixed.contains(prefix) || prefix.contains("rule"), "{fixed}");
    }
}

#[test]
fn test_unused_import_is_not_reported_with_includes() {
    let rule = rule_with("        $a = \"text\"", "$a");
    for (prefix, count) in [
        ("import \"pe\"\ninclude \"other.yar\"\n", 0),
        ("include \"./other.yar\"\nimport \"pe\"\n", 0),
        ("import \"pe\"\n// include \"other.yar\"\n", 1),
        ("import \"pe\"\n", 1),
        ("import \"pe\"\nimport \"math\"\nimport \"pe\"\n", 2),
    ] {
        let (results, _) = lint_content(&format!("{prefix}{rule}"), false);
        assert_eq!(messages(&results, "UNUSED_IMPORT").len(), count, "{prefix}");
    }
}

#[test]
fn test_text_string_checks_count_the_bytes_that_match() {
    for (value, short, repeated) in [
        (r"\x90\x91", true, false),
        (r"\n\n\n", true, true),
        (r#"a\\\""#, true, false),
        (r"\x90\x90\x90\x90", false, true),
        (r"\x4D\x5a\x90\x00", false, false),
        (r#"\"\"\"\""#, false, true),
        ("abcd", false, false),
    ] {
        let content = rule_with(&format!("        $a = \"{value}\""), "$a");
        let (results, _) = lint_content(&content, false);
        let short_found = !messages(&results, "SHORT_STRING").is_empty();
        let repeated_found = !messages(&results, "REPEATED_BYTES").is_empty();
        assert_eq!((short_found, repeated_found), (short, repeated), "{value}");
    }
}

#[test]
fn test_parse_error_is_a_file_level_issue_without_a_line() {
    let (results, _) = lint_content("rule unfinished { condition: \"no end }", false);
    let print = |format| {
        let mut output = Vec::new();
        yrlint::output::print_results_with_writer(&results, format, &mut output).unwrap();
        String::from_utf8(output).unwrap()
    };

    let text = print("text");
    let expected = "  File-level issues\n    [ERROR] Failed to parse";
    assert!(text.contains(expected), "{text}");
    assert!(text.contains(" on line 1 (PARSE_ERROR)\n"), "{text}");

    let github = print("github");
    assert!(github.contains(".yar,title=PARSE_ERROR::"), "{github}");
    assert!(github.contains(" on line 1\n"), "{github}");
}

#[test]
fn test_spaces_do_not_hide_checks() {
    let negative_index = |condition: &str| {
        let (codes, _, _) = lint_yara_x(&rule_with("        $a = \"text\"", condition));
        codes.contains(&"YARA_X_NEGATIVE_INDEX".to_string())
    };
    assert!(negative_index("$a and @a[-1] > 0"));
    assert!(negative_index("$a and @a[ - 1] > 0"));
    assert!(!negative_index("$a and @a[1] - 1 > 0"));
    // Only the whole index tells whether it is negative
    assert!(negative_index("$a and @a[1 - 2] > 0"));
    assert!(negative_index("$a and @a[(-2) * (3 - 1)] > 0"));
    assert!(negative_index("$a and !a[ -1 ] > 0"));
    assert!(negative_index("$a and @a[@a[-1]] > 0"));
    assert!(!negative_index("$a and @a[ -1 + 2] > 0"));
    // The variable of a loop
    assert!(!negative_index(
        "for any i in (-3..-2) : ( @a[-i - 1] > 0 )"
    ));
    assert!(negative_index("for any i in (-3..-2) : ( @a[i + 1] > 0 )"));
    assert!(negative_index("for any i in (1..3) : ( @a[i - 4] > 0 )"));
    assert!(!negative_index("for any i in (1..3) : ( @a[i - 3] > 0 )"));
    assert!(negative_index(
        "for any i in (1, 3) : ( for any j in (0..i) : ( @a[j - 4] > 0 ) )"
    ));
    assert!(!negative_index(
        "for any i in (1..3) : ( $a at i ) and @a[i - 4] > 0"
    ));
    // Negative whatever the byte is, or only for some
    assert!(negative_index("$a and @a[-(uint8(0) | 1)] > 0"));
    assert!(!negative_index("$a and @a[-uint8(0)] > 0"));
    assert!(!negative_index("$a and @a[-1 - (uint8(0) << 63)] > 0"));
    // The lowest value counts, also if the highest one depends on the size of the file
    for at_least_one in [
        "filesize | 1",
        "1 | filesize",
        "(uint32(0) + 1) * (uint16(4) + 1)",
        "(filesize + 8) >> (uint8(0) & 3)",
        "(uint8(0) + 1) << (uint8(1) & 3)",
        "(filesize + 256) \\ (uint8(0) + 1)",
    ] {
        assert!(
            negative_index(&format!("$a and @a[-({at_least_one})] > 0")),
            "{at_least_one}"
        );
    }
    for negative in [
        "filesize | -1",
        "filesize ^ -1",
        "(-filesize - 1) & -2",
        "-1 + (uint8(0) \\ -2)",
        "-1 + (filesize \\ -2)",
        "-1 - (filesize \\ (uint8(0) + 1))",
        "(uint8(0) + 2) \\ (-1 - (uint8(1) & 1))",
        "(uint32(0) + 1) * (-1 - uint8(4))",
        "-2 >> (uint8(0) & 3)",
        "-1 + (-5 >> 64)",
        "-1 + (-5 >> (64 + uint8(0)))",
        "-1 - (filesize << (64 + uint8(0)))",
        "((-filesize - 2) >> 62) - 1",
        "-1 - ((uint8(0) - 9) >> (4 + uint8(1))) - 1",
        "(#a in (0..15)) - 17",
    ] {
        assert!(
            negative_index(&format!("$a and @a[{negative}] > 0")),
            "{negative}"
        );
    }
    for can_be_zero in [
        "filesize",
        "filesize | uint8(0)",
        "filesize ^ 1",
        "filesize & 1",
        "(filesize + 7) >> (uint8(0) & 3)",
        "(filesize + 255) \\ (uint8(0) + 1)",
        "uint8(0) \\ -2",
        "(uint8(0) + 2) \\ (-1 - (uint8(1) & 3))",
        "filesize * (-1 - uint8(0))",
        // These can have more than 64 bits, which changes their sign
        "(filesize + 1) * (filesize + 1)",
        "(filesize + 1) * (uint8(0) + 1)",
        "math.max(uint32(0) << 32, 1) * (uint8(4) + 1)",
        "(uint32(0) + 1) * 8589934592",
        "(uint32(0) + 1) * 4294967296 + (uint32(4) + 1) * 4294967296",
        "(filesize + 1) * (filesize + (1 << 62))",
        "(filesize + (1 << 62)) * (uint8(0) + 1)",
        "(filesize * 1073741824 + 1) * (uint16(0) + 1)",
        "-2 >> uint8(0)",
        "-2 >> (63 + uint8(0))",
        "-1 - ((uint8(0) - 9) >> (3 + uint8(1)))",
        "(1 << 63) * (-1 - uint8(0))",
        "16 - (#a in (0..15))",
    ] {
        assert!(
            !negative_index(&format!("$a and @a[-({can_be_zero})] > 0")),
            "{can_be_zero}"
        );
    }
    // The lowest number has no positive counterpart
    for positive in [
        "((1 << 63) + uint8(0)) \\ -1",
        "((1 << 63) + uint8(0)) \\ (-1 - uint8(0))",
        "((1 << 63) + uint8(0)) * -1",
        "((1 << 63) + uint8(0)) << 1",
    ] {
        assert!(
            !negative_index(&format!("$a and @a[{positive}] > 0")),
            "{positive}"
        );
    }
    // Many nested or unfinished indexes take no longer than the same text without them
    let nested = |inside| {
        format!(
            "$a and {}{inside}{} > 0",
            "@a[".repeat(50_000),
            "]".repeat(50_000)
        )
    };
    assert!(negative_index(&nested("-1")));
    assert!(!negative_index(&nested("1")));
    assert!(!negative_index(&format!(
        "$a and {}-1 > 0",
        "@a[".repeat(50_000)
    )));
    // Depends on the file
    assert!(!negative_index("$a and @a[3 - filesize] > 0"));
    assert!(!negative_index("$a and @a[filesize - 3] > 0"));
    assert!(!negative_index("$a and @a[#a - 1] > 0"));
    assert!(negative_index("$a and @a[-1 - filesize] > 0"));
    assert!(!negative_index("$a and @a[-1 * -1] > 0"));
    assert!(!negative_index(
        "$a and for all i in (1..2) : ( @a[-i + 3] > 0 )"
    ));

    for (condition, found) in [
        ("$a and pe.is_pe", true),
        ("$a and pe . is_pe", true),
        ("$a and pe.is_pe_file and pe.size > 1", false),
        // The rule needs the module anyway
        ("$a and pe.is_pe and pe.number_of_sections > 1", false),
    ] {
        let content = format!(
            "import \"pe\"\n{}",
            rule_with("        $a = \"text\"", condition)
        );
        let (results, _) = lint_content(&content, false);
        let unnecessary = !messages(&results, "UNNECESSARY_MODULE_USE").is_empty();
        assert_eq!(unnecessary, found, "{condition}");
    }
}
