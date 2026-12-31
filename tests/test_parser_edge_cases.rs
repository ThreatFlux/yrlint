use std::path::Path;
use yrlint::parser::{parse_content, StringType};

#[test]
fn test_parse_empty_rule() {
    let content = r#"
rule empty_rule {
    condition:
        true
}
"#;

    let rules = parse_content(content, Path::new("test_file.yar")).unwrap();
    assert_eq!(rules.len(), 1);
    let rule = &rules[0];
    assert_eq!(rule.name, "empty_rule");
    assert!(rule.metadata.is_empty());
    assert!(rule.strings.is_empty());
    assert!(rule.condition.contains("true"));
}

#[test]
fn test_parse_rule_with_tags() {
    let content = r#"
rule tagged_rule : tag1 tag2 tag3 {
    condition:
        true
}
"#;

    let rules = parse_content(content, Path::new("test_file.yar")).unwrap();
    assert_eq!(rules.len(), 1);
    let rule = &rules[0];
    assert_eq!(rule.tags.len(), 3);
    assert!(rule.tags.contains(&"tag1".to_string()));
    assert!(rule.tags.contains(&"tag2".to_string()));
    assert!(rule.tags.contains(&"tag3".to_string()));
}

#[test]
fn test_parse_multiple_rules() {
    let content = r#"
rule rule1 {
    condition:
        true
}

rule rule2 {
    strings:
        $a = "test"
    condition:
        $a
}

rule rule3 {
    meta:
        author = "Test"
    condition:
        false
}
"#;

    let rules = parse_content(content, Path::new("test_file.yar")).unwrap();
    assert_eq!(rules.len(), 3);
    assert_eq!(rules[0].name, "rule1");
    assert_eq!(rules[1].name, "rule2");
    assert_eq!(rules[2].name, "rule3");
}

#[test]
fn test_parse_rule_with_all_string_types() {
    let content = r#"
rule string_types {
    strings:
        $text = "plain text"
        $wide = "wide text" wide
        $nocase = "nocase text" nocase
        $hex = { 90 90 90 }
        $regex = /test[0-9]+/
    condition:
        any of them
}
"#;

    let rules = parse_content(content, Path::new("test_file.yar")).unwrap();
    assert_eq!(rules.len(), 1);
    let rule = &rules[0];

    // Check that we have all 5 strings
    assert_eq!(rule.strings.len(), 5);

    // Find each string by identifier and check its type
    let text = rule
        .strings
        .iter()
        .find(|s| s.identifier == "$text")
        .unwrap();
    let wide = rule
        .strings
        .iter()
        .find(|s| s.identifier == "$wide")
        .unwrap();
    let nocase = rule
        .strings
        .iter()
        .find(|s| s.identifier == "$nocase")
        .unwrap();
    let hex = rule
        .strings
        .iter()
        .find(|s| s.identifier == "$hex")
        .unwrap();
    let regex = rule
        .strings
        .iter()
        .find(|s| s.identifier == "$regex")
        .unwrap();

    assert_eq!(text.string_type, StringType::Text);
    assert_eq!(wide.string_type, StringType::Text);
    assert!(wide.modifiers.contains(&"wide".to_string()));
    assert_eq!(nocase.string_type, StringType::Text);
    assert!(nocase.modifiers.contains(&"nocase".to_string()));
    assert_eq!(hex.string_type, StringType::Hex);
    assert_eq!(regex.string_type, StringType::Regex);
}

#[test]
fn test_parse_rule_with_complex_condition() {
    let content = r#"
rule complex_condition {
    strings:
        $a = "a"
        $b = "b"
        $c = "c"
    condition:
        $a and (
            for any i in (1..#b): (
                @a[i] < @b[i] and @b[i] < @c
            )
        ) or (
            filesize < 100 and
            not $c
        )
}
"#;

    let rules = parse_content(content, Path::new("test_file.yar")).unwrap();
    assert_eq!(rules.len(), 1);
    let rule = &rules[0];

    // Check that the condition contains the expected elements
    assert!(rule.condition.contains("@a"));
    assert!(rule.condition.contains("for any"));
    assert!(rule.condition.contains("filesize"));
}

#[test]
fn test_parse_rule_without_condition() {
    let content = r#"
rule missing_condition {
    strings:
        $text = "still parsed"
}
"#;

    let rules = parse_content(content, Path::new("test_file.yar")).unwrap();

    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].name, "missing_condition");
    assert!(rules[0].condition.is_empty());
}

#[test]
fn test_parse_rule_with_imports() {
    let content = r#"
import "pe"
import "hash"

rule with_imports {
    condition:
        pe.is_pe() and hash.md5(0, filesize) == "abcdef0123456789"
}
"#;

    let rules = parse_content(content, Path::new("test_file.yar")).unwrap();
    assert_eq!(rules.len(), 1);

    // The condition should reference the pe and hash modules
    assert!(rules[0].condition.contains("pe.is_pe"));
    assert!(rules[0].condition.contains("hash.md5"));
}

#[test]
fn test_parse_rule_with_private_strings() {
    let content = r#"
rule with_private_strings {
    strings:
        $s1 = "public"
        $_s2 = "private"  // Private string starting with _
    condition:
        any of them
}
"#;

    let rules = parse_content(content, Path::new("test_file.yar")).unwrap();
    assert_eq!(rules.len(), 1);

    let s1 = rules[0]
        .strings
        .iter()
        .find(|s| s.identifier == "$s1")
        .unwrap();
    let s2 = rules[0]
        .strings
        .iter()
        .find(|s| s.identifier == "$_s2")
        .unwrap();

    assert!(!s1.is_private);
    assert!(s2.is_private);
}

#[test]
fn test_parse_rule_without_trailing_newline() {
    let content = "rule at_eof { condition: true }";

    let rules = parse_content(content, Path::new("test_file.yar")).unwrap();

    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].name, "at_eof");
}

#[test]
fn test_parse_text_ending_in_escaped_backslash() {
    let content = r#"
rule escaped_backslash {
    strings:
        $path = "c:\\projects\\ransomware\\"
    condition:
        $path
}
"#;

    let rules = parse_content(content, Path::new("test_file.yar")).unwrap();

    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].strings[0].identifier, "$path");
}

#[test]
fn test_parse_ignores_braces_in_comments_and_regex_strings() {
    let content = r#"
rule braces_in_literals {
    strings:
        // A closing brace here must not terminate the rule: }
        $regex = /literal\}/
    condition:
        /* Nor should an opening brace in a block comment: { */
        $regex
}
"#;

    let rules = parse_content(content, Path::new("test_file.yar")).unwrap();

    assert_eq!(rules.len(), 1);
    assert!(rules[0].condition.contains("$regex"));
}

#[test]
fn test_parse_rejects_unterminated_rule_after_valid_rule() {
    let content = r#"
rule valid_rule {
    condition:
        true
}

rule unterminated_rule {
    condition:
        true
"#;

    let error = parse_content(content, Path::new("test_file.yar")).unwrap_err();

    assert!(error.to_string().contains("unterminated_rule"));
}

#[test]
fn test_parse_ignores_commented_out_code() {
    let content = r#"
// import "elf"
/*
rule commented_out { condition: true }
*/
import "pe"

rule comments_in_rule { // {
    strings:
        $hex = { 90 /* } */ 91 }
        $text = /* $old = "x" */ "text"
        // $old = "old"
    condition:
        all of them and "a" matches /"}/ and pe.is_pe
}
"#;

    let rules = parse_content(content, Path::new("test_file.yar")).unwrap();

    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].name, "comments_in_rule");
    assert_eq!(rules[0].modules, ["pe"]);
    assert_eq!(rules[0].string_refs, ["$hex", "$text"]);
    assert_eq!(rules[0].strings.len(), 2);
    assert!(rules[0].condition.ends_with("pe.is_pe"));
}

#[test]
fn test_parse_metadata_ignores_comments() {
    let content = "rule x {\r\n    meta:\r\n        // author = \"old\"\r\n        /* date = \"old\"\r\n           desc = 1 */\r\n        description = \"é \\\" owner = 5\" // owner = \"no\"\r\n        name = /* \"old\" */ \"n // o\"\r\n        count = 5\r\n    condition:\r\n        true\r\n}\r\n";
    let rules = parse_content(content, Path::new("test_file.yar")).unwrap();
    let mut metadata: Vec<_> = rules[0].metadata.clone().into_iter().collect();
    metadata.sort();

    let expected = [
        ("count", "5"),
        ("description", "é \\\" owner = 5"),
        ("name", "n // o"),
    ];
    assert_eq!(
        metadata,
        expected.map(|(key, value)| (key.to_string(), value.to_string()))
    );
}

#[test]
fn test_parse_reads_whole_string_values() {
    let content = r#"
import /* PE files */ "pe"
rule x {
    strings:
        $text = "é \" // quoted" /* ascii */ nocase // wide
        $hex = { 90 /* } */ 91 }
        $regex = /a\/bcd/ // i
    condition:
        all of them
}
"#;
    let rule = &parse_content(content, Path::new("test_file.yar")).unwrap()[0];

    assert_eq!(rule.modules, ["pe"]);
    let values: Vec<_> = rule.strings.iter().map(|s| s.value.as_str()).collect();
    assert_eq!(values, [r#"é \" // quoted"#, " 90 /* } */ 91 ", r"a\/bcd"]);
    let modifiers: Vec<_> = rule.strings.iter().map(|s| s.modifiers.concat()).collect();
    assert_eq!(modifiers, ["nocase", "", ""]);
}

#[test]
fn test_parse_line_number_and_source_start_at_the_rule() {
    let content = "// é\n// comment\n\n  private rule first { condition: true }rule second { condition: true }\n\nrule third { condition: true }\n";
    let rules = parse_content(content, Path::new("test_file.yar")).unwrap();

    let lines: Vec<_> = rules.iter().map(|rule| rule.line_number).collect();
    assert_eq!(lines, [4, 4, 6]);
    assert!(rules[0].source.starts_with("private rule first {"));
}

#[test]
fn test_rules_can_start_anywhere_on_a_line() {
    let rules = [
        "rule first_rule { condition: true }",
        "rule second_rule { condition: pe.is_pe }",
        "private rule third_rule : tag { condition: true }",
        "global private rule fourth_rule { condition: true }",
        "rule fifth_rule { condition: true }",
    ];
    let content = format!(
        "\u{feff}{}\n/* note */ {}\n    {}\n\t{} {}\n",
        rules[0], rules[1], rules[2], rules[3], rules[4]
    );

    let parsed = parse_content(&content, Path::new("test_file.yar")).unwrap();
    let sources: Vec<_> = parsed.iter().map(|rule| rule.source.as_str()).collect();
    assert_eq!(sources, rules);
    let lines: Vec<_> = parsed.iter().map(|rule| rule.line_number).collect();
    assert_eq!(lines, [1, 2, 3, 4, 4]);
    assert_eq!(parsed[2].modifiers, ["private"]);
    assert_eq!(parsed[3].modifiers, ["global", "private"]);
    assert_eq!(parsed[2].tags, ["tag"]);
}

#[test]
fn test_parse_rejects_unfinished_literals_and_comments() {
    let start = "rule test_rule { meta: description=\"d\" ";
    for unfinished in [
        r#"condition: "ok" == "unterminated }"#,
        r#"condition: "ok" == "unterminated \"}"#,
        "strings: $a = { 90 91 // }",
        "strings: $a = { 90 91 /* }",
        "strings: $a = /unterminated }",
        "condition: true } /* unterminated }",
        r#"condition: true } import "pe"#,
        // A literal ends on its line, so a delimiter in the next rule does not close it
        "condition: \"unterminated }\nrule second { condition: \"a\" == \"a\" }",
        "strings: $a = /unterminated }\nrule second { strings: $a = /a/ condition: $a }",
    ] {
        for newline in ["", "\n"] {
            let content = format!("{start}{unfinished}{newline}");
            let error = parse_content(&content, "test.yar")
                .expect_err(&content)
                .to_string();
            assert!(error.contains("line 1"), "{error}");
        }
    }

    // The comment has no end, not the hex string that it is in
    let nested = format!("{start}strings: $a = {{ 90\n91 /* }} condition: $a }}");
    let error = parse_content(&nested, "test.yar").unwrap_err().to_string();
    assert!(error.contains("line 2"), "{error}");

    // Literals and comments that end with the file are complete
    for complete in [
        r#"condition: true } import "pe""#,
        "condition: true } /* } */",
        "condition: true } // it's \"1/2",
    ] {
        let content = format!("{start}{complete}");
        assert_eq!(parse_content(&content, "test.yar").unwrap().len(), 1);
    }
}

#[test]
fn test_metadata_values_that_are_not_text() {
    let content = "rule example_rule { meta: a = true b = false c = -5 d = 0x1F e = 12 f = \"\" g=\"x\" condition: true }";
    let rule = &parse_content(content, "test.yar").unwrap()[0];
    for (key, value) in [
        ("a", "true"),
        ("b", "false"),
        ("c", "-5"),
        ("d", "0x1F"),
        ("e", "12"),
        ("f", ""),
        ("g", "x"),
    ] {
        assert_eq!(
            rule.metadata.get(key).map(String::as_str),
            Some(value),
            "{key}"
        );
    }
    assert_eq!(rule.metadata.len(), 7);
}

#[test]
fn test_string_modifiers() {
    for (definition, expected) in [
        (
            r#""text" xor(0x01-0xff) wide fullword"#,
            vec!["xor", "wide", "fullword"],
        ),
        (
            r#""text" xor ( 1 - 2 ) /* why */ ascii"#,
            vec!["xor", "ascii"],
        ),
        (r#""text"base64("a)b") wide"#, vec!["base64", "wide"]),
        (r#""text" nocase"#, vec!["nocase"]),
        (r#"/text/is nocase wide"#, vec!["i", "s", "nocase", "wide"]),
        (r#"/text/ nocase"#, vec!["nocase"]),
        ("{ 01 02 03 04 } private", vec!["private"]),
        ("{ 01 02 03 04 }", vec![]),
    ] {
        let content =
            format!("rule example_rule {{ strings: $a = {definition} $b = \"next\" condition: any of them }}");
        let rule = &parse_content(&content, "test.yar").unwrap()[0];
        assert_eq!(rule.strings[0].modifiers, expected, "{definition}");
        assert_eq!(rule.strings.len(), 2, "{definition}");
    }
}
