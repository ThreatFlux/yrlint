use anyhow::{Context, Result};
use log::debug;
use regex::Regex;
use std::collections::HashMap;
use std::fs;
use std::ops::Range;
use std::path::{Path, PathBuf};
use thiserror::Error;

/// YARA parsing errors
#[derive(Error, Debug)]
#[allow(clippy::enum_variant_names)] // Preserve the existing public variant name.
pub enum ParseError {
    #[error("Failed to read file: {0}")]
    FileReadError(#[from] std::io::Error),

    #[error("Failed to parse YARA rule: {0}")]
    ParseError(String),

    #[error("No valid rules found in file")]
    NoRulesFound,
}

/// Represents a parsed YARA rule
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct Rule {
    /// Rule name
    pub name: String,

    /// Rule tags
    pub tags: Vec<String>,

    /// Rule modifiers (e.g., private, global)
    pub modifiers: Vec<String>,

    /// Source file path
    pub source_file: PathBuf,

    /// Line number in source file
    pub line_number: usize,

    /// Metadata key-value pairs
    pub metadata: HashMap<String, String>,

    /// Defined strings
    pub strings: Vec<StringDefinition>,

    /// References to strings in the condition
    pub string_refs: Vec<String>,

    /// Raw condition text
    pub condition: String,

    /// Modules used in the rule
    pub modules: Vec<String>,

    /// Raw rule source
    pub source: String,
}

/// Represents a string definition in a YARA rule
#[derive(Debug, Clone)]
pub struct StringDefinition {
    /// String identifier, which is only `$` for an anonymous string
    pub identifier: String,

    /// String type (text, hex, regex)
    pub string_type: StringType,

    /// String value
    pub value: String,

    /// String modifiers
    pub modifiers: Vec<String>,

    /// Whether the string is marked as private (prefixed with '_')
    pub is_private: bool,
}

impl StringDefinition {
    /// Whether the string has no name, so a condition can only use it in a set
    pub fn is_anonymous(&self) -> bool {
        self.identifier == "$"
    }
}

/// Types of strings in YARA rules
#[derive(Debug, Clone, PartialEq)]
pub enum StringType {
    Text,
    Hex,
    Regex,
}

fn is_escaped(bytes: &[u8], index: usize) -> bool {
    let mut backslashes = 0;
    let mut cursor = index;

    while cursor > 0 && bytes[cursor - 1] == b'\\' {
        backslashes += 1;
        cursor -= 1;
    }

    backslashes % 2 == 1
}

/// Blank out comments, the contents of string, regex and hex literals, and
/// non-ASCII text, which YARA allows nowhere else.
///
/// The result has the same length and line breaks as `source`, so offsets into
/// one are valid in the other, and names or keywords found in it are real code.
pub(crate) fn mask_literals(source: &str) -> String {
    mask_source(source).0
}

/// Mask `source` like `mask_literals`, and return the offset of a literal or
/// comment without an end too. All text after that offset is blank.
fn mask_source(source: &str) -> (String, Option<usize>) {
    let bytes = source.as_bytes();
    let mut masked: Vec<u8> = bytes
        .iter()
        .map(|byte| if byte.is_ascii() { *byte } else { b' ' })
        .collect();
    // Last code byte, which tells a hex string from other braces
    let mut previous = 0;
    let mut index = 0;
    let mut unfinished = None;

    while index < bytes.len() {
        let start = index;
        let next = bytes.get(index + 1);
        index += 1;

        // Blank from `start` to `index`, and keep the delimiters of a literal
        let mut is_literal = true;
        let end = match bytes[start] {
            b'/' if next == Some(&b'/') => {
                is_literal = false;
                Ok(skip_line_comment(bytes, start))
            }
            b'/' if next == Some(&b'*') => {
                is_literal = false;
                skip_block_comment(bytes, start)
            }
            b'"' | b'/' => skip_literal(bytes, start),
            b'{' if previous == b'=' => skip_hex_string(bytes, start),
            byte => {
                if !byte.is_ascii_whitespace() {
                    previous = byte;
                }
                continue;
            }
        };

        let blank = match end {
            Ok(end) if is_literal => {
                previous = bytes[end - 1];
                start + 1..end - 1
            }
            Ok(end) => start..end,
            Err(offset) => {
                unfinished = Some(offset);
                start..bytes.len()
            }
        };
        index = end.unwrap_or(bytes.len());
        if let Some(range) = masked.get_mut(blank) {
            for byte in range.iter_mut().filter(|byte| **byte != b'\n') {
                *byte = b' ';
            }
        }
    }

    let masked = String::from_utf8(masked).expect("masked text is ASCII");
    (masked, unfinished)
}

/// Return the index after the string or regex at `start`, which has to end on
/// its line, or the offset of what has no end
fn skip_literal(bytes: &[u8], start: usize) -> std::result::Result<usize, usize> {
    (start + 1..bytes.len())
        .take_while(|&index| bytes[index] != b'\n')
        .find(|&index| bytes[index] == bytes[start] && !is_escaped(bytes, index))
        .map(|end| end + 1)
        .ok_or(start)
}

/// Return the index after the hex string at `start`, which can contain
/// comments, or the offset of what has no end
fn skip_hex_string(bytes: &[u8], start: usize) -> std::result::Result<usize, usize> {
    let mut index = start + 1;

    loop {
        index = match (bytes.get(index).ok_or(start)?, bytes.get(index + 1)) {
            (b'}', _) => return Ok(index + 1),
            (b'/', Some(b'/')) => skip_line_comment(bytes, index),
            (b'/', Some(b'*')) => skip_block_comment(bytes, index)?,
            _ => index + 1,
        };
    }
}

/// Return the index of the line break after `start`, which ends a line comment
fn skip_line_comment(bytes: &[u8], start: usize) -> usize {
    bytes[start..]
        .iter()
        .position(|&byte| byte == b'\n')
        .map_or(bytes.len(), |length| start + length)
}

/// Return the index after the block comment at `start`, or `start` if it has no end
fn skip_block_comment(bytes: &[u8], start: usize) -> std::result::Result<usize, usize> {
    bytes[start + 2..]
        .windows(2)
        .position(|pair| pair == b"*/")
        .map(|length| start + length + 4)
        .ok_or(start)
}

/// Find the contents of a rule section (`meta`, `strings` or `condition`),
/// from after its colon to the next section, in text from `mask_literals`
pub(crate) fn find_section(masked: &str, name: &str) -> Option<Range<usize>> {
    let header = Regex::new(r"\b(meta|strings|condition)\s*:").unwrap();
    let mut headers = header.captures_iter(masked);
    let start = headers.find(|cap| &cap[1] == name)?.get(0)?.end();
    let end = headers
        .next()
        .and_then(|cap| cap.get(0))
        .map_or(masked.len(), |m| m.start());

    Some(start..end)
}

/// Check if a reference in a condition (`$a`, `$a*` or `them`) covers a string
pub(crate) fn reference_covers(reference: &str, identifier: &str) -> bool {
    match reference.strip_suffix('*') {
        Some(prefix) => identifier.starts_with(prefix),
        None => reference == "them" || reference == identifier,
    }
}

/// List the string references in a masked condition, as `$a`, `$a*` or `them`
pub(crate) fn find_string_references(masked_condition: &str) -> Vec<String> {
    let pattern = Regex::new(r"\b(them)\b|\$([a-zA-Z0-9_]*\*)|[$#@!]([a-zA-Z0-9_]+)").unwrap();
    let mut references = Vec::new();

    for cap in pattern.captures_iter(masked_condition) {
        let reference = match (cap.get(1), cap.get(2).or_else(|| cap.get(3))) {
            (Some(them), _) => them.as_str().to_string(),
            (None, name) => format!("${}", name.map_or("", |m| m.as_str())),
        };
        if !references.contains(&reference) {
            references.push(reference);
        }
    }

    references
}

/// Return the line number of an offset
fn line_at(content: &str, offset: usize) -> usize {
    content[..offset].matches('\n').count() + 1
}

/// List the modules a file imports, with their line numbers; `masked` is its
/// content from `mask_literals`
pub(crate) fn find_imports(content: &str, masked: &str) -> Vec<(String, usize)> {
    let module_pattern = Regex::new(r#"\bimport\s*"([^"]*)""#).unwrap();

    module_pattern
        .captures_iter(masked)
        .filter_map(|cap| Some((cap.get(0)?.start(), cap.get(1)?.range())))
        .map(|(start, module)| (content[module].to_string(), line_at(content, start)))
        .collect()
}

/// Check if a file has `include` directives; `masked` is its content from
/// `mask_literals`
pub(crate) fn has_includes(masked: &str) -> bool {
    Regex::new(r#"\binclude\s*""#).unwrap().is_match(masked)
}

/// Parse a YARA rule file
pub fn parse_file<P: AsRef<Path>>(path: P) -> Result<Vec<Rule>> {
    let path = path.as_ref();
    let content = read_file(path)?;

    parse_content(&content, path)
}

/// Read a YARA rule file
pub(crate) fn read_file(path: &Path) -> Result<String> {
    fs::read_to_string(path)
        .with_context(|| format!("Failed to read YARA rule file: {}", path.display()))
}

/// Parse YARA rule content
pub fn parse_content<P: AsRef<Path>>(content: &str, path: P) -> Result<Vec<Rule>> {
    parse_with_ranges(content, path.as_ref()).map(|(rules, _)| rules)
}

/// Parse YARA rule content, and return the byte range of each rule in it too
pub(crate) fn parse_with_ranges(
    content: &str,
    path: &Path,
) -> Result<(Vec<Rule>, Vec<Range<usize>>)> {
    debug!("Parsing YARA file: {}", path.display());

    let mut rules = Vec::new();
    let mut ranges = Vec::new();

    // A rule can start anywhere on a line, for example after a comment or another rule
    let rule_regex =
        r"(?:\b(?:global|private)\s+)*\brule\s+([a-zA-Z0-9_]+)(?:\s*:\s*([a-zA-Z0-9_\s]+))?\s*\{";
    let rule_pattern = match Regex::new(rule_regex) {
        Ok(re) => re,
        Err(e) => return Err(ParseError::ParseError(format!("Invalid rule regex: {}", e)).into()),
    };
    let modifiers_pattern = match Regex::new(r"\b(global|private)\b") {
        Ok(re) => re,
        Err(e) => {
            return Err(ParseError::ParseError(format!("Invalid modifiers regex: {}", e)).into())
        }
    };

    // Extract modules (imported)
    let (masked, unfinished) = mask_source(content);
    if let Some(offset) = unfinished {
        return Err(ParseError::ParseError(format!(
            "Unterminated string or comment on line {}",
            line_at(content, offset)
        ))
        .into());
    }
    let modules: Vec<_> = find_imports(content, &masked)
        .into_iter()
        .map(|(module, _)| module)
        .collect();

    // Scan each rule using brace matching on the masked text, so that braces in
    // comments and literals do not count.
    let mut offset = 0;
    while let Some(cap) = rule_pattern.captures(&masked[offset..]) {
        let full_match = match cap.get(0) {
            Some(m) => m,
            None => break,
        };

        let name = cap.get(1).map_or("", |m| m.as_str()).to_string();

        let start = offset + full_match.start();
        let open_brace = offset + full_match.end() - 1;
        let mut index = open_brace + 1;
        let mut depth = 1;

        while index < masked.len() && depth > 0 {
            match masked.as_bytes()[index] {
                b'{' => depth += 1,
                b'}' => depth -= 1,
                _ => {}
            }
            index += 1;
        }

        if depth != 0 {
            return Err(
                ParseError::ParseError(format!("Rule '{}' has unbalanced braces", name)).into(),
            );
        }

        let close_brace = index - 1;
        let rule_text = &content[start..=close_brace];
        let rule_body = &content[open_brace + 1..close_brace];
        let tags_str = cap.get(2).map_or("", |m| m.as_str());
        let tags = tags_str
            .split_whitespace()
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .collect::<Vec<_>>();

        let modifiers = modifiers_pattern
            .captures_iter(full_match.as_str())
            .filter_map(|m| m.get(1))
            .map(|m| m.as_str().to_string())
            .collect::<Vec<_>>();

        let masked_body = &masked[open_brace + 1..close_brace];

        // Extract metadata
        let metadata = extract_metadata(rule_body, masked_body)?;

        // Extract strings
        let (strings, string_refs) = extract_strings(rule_body, masked_body)?;

        // Extract condition
        let condition = find_section(masked_body, "condition").map_or(String::new(), |section| {
            rule_body[section].trim().to_string()
        });

        rules.push(Rule {
            name,
            tags,
            modifiers,
            source_file: path.to_path_buf(),
            line_number: line_at(content, start),
            metadata,
            strings,
            string_refs,
            condition,
            modules: modules.clone(),
            source: rule_text.to_string(),
        });
        ranges.push(start..index);

        offset = close_brace + 1;
    }

    if rules.is_empty() {
        return Err(ParseError::NoRulesFound.into());
    }

    debug!(
        "Successfully parsed {} rules from {}",
        rules.len(),
        path.display()
    );
    Ok((rules, ranges))
}

/// Extract metadata from rule body
fn extract_metadata(rule_body: &str, masked_body: &str) -> Result<HashMap<String, String>> {
    let mut metadata = HashMap::new();

    if let Some(section) = find_section(masked_body, "meta") {
        let meta_content = &rule_body[section.clone()];

        // Match key = value pairs in the masked text, and read their values from
        // the same place in the source
        let kv_regex =
            r#"([a-zA-Z0-9_]+)\s*=\s*(?:"([^"]*)"|(-?\s*[0-9][a-zA-Z0-9.]*|true\b|false\b))"#;
        let kv_pattern = match Regex::new(kv_regex) {
            Ok(re) => re,
            Err(e) => {
                return Err(
                    ParseError::ParseError(format!("Invalid key-value regex: {}", e)).into(),
                )
            }
        };

        for kv_cap in kv_pattern.captures_iter(&masked_body[section]) {
            let key = kv_cap.get(1).map_or("", |m| m.as_str()).to_string();
            let value = kv_cap
                .get(2)
                .or_else(|| kv_cap.get(3))
                .map_or("", |m| &meta_content[m.range()])
                .to_string();

            if !key.is_empty() {
                metadata.insert(key, value);
            }
        }
    }

    Ok(metadata)
}

/// Extract strings and string references from rule body
///
/// The references are the identifiers of the defined strings that the condition
/// uses, with `them` and `$a*` resolved, and every reference to an undefined one.
fn extract_strings(
    rule_body: &str,
    masked_body: &str,
) -> Result<(Vec<StringDefinition>, Vec<String>)> {
    let mut strings = Vec::new();

    if let Some(section) = find_section(masked_body, "strings") {
        let strings_content = &rule_body[section.clone()];
        let masked_content = &masked_body[section];
        let compile = |pattern: &str| {
            Regex::new(pattern)
                .map_err(|e| ParseError::ParseError(format!("Invalid string regex: {}", e)))
        };

        // The start of a definition: $id = and the opening delimiter of its value
        let definition_pattern = compile(r#"\$([a-zA-Z0-9_]*)\s*=\s*(["/{])"#)?;
        // Text strings: "text"
        let text_pattern = compile(r#"^"([^"]*)""#)?;
        // Hex strings: { bytes }
        let hex_pattern = compile(r"^\{([^}]*)\}")?;
        // Regex strings: /regex/ and its flags
        let regex_pattern = compile(r"^/([^/]*)/([a-z]*)")?;
        // The next modifier after a value, with its arguments: xor(0x01-0xff)
        let modifier_pattern = compile(r"^\s*([a-z0-9]+)(?:\s*\([^)]*\))?")?;

        for definition in definition_pattern.captures_iter(masked_content) {
            let Some(delimiter) = definition.get(2) else {
                continue;
            };
            let (string_type, value_pattern) = match delimiter.as_str() {
                "\"" => (StringType::Text, &text_pattern),
                "{" => (StringType::Hex, &hex_pattern),
                _ => (StringType::Regex, &regex_pattern),
            };

            let identifier = format!("${}", &definition[1]);
            let is_private = identifier.starts_with("$_");
            // Match the masked text, where only the delimiters of the value are left
            let source = &strings_content[delimiter.start()..];
            let masked_value = &masked_content[delimiter.start()..];
            let value_cap = value_pattern.captures(masked_value);
            let group = |index| {
                value_cap
                    .as_ref()
                    .and_then(|cap| cap.get(index))
                    .map_or(0..0, |m| m.range())
            };
            // Each flag of a regex is a modifier of its own
            let mut modifiers: Vec<_> = masked_value[group(2)].chars().map(String::from).collect();
            let mut rest = &masked_value[group(0).end..];
            while let Some(modifier) = modifier_pattern.captures(rest) {
                modifiers.push(modifier[1].to_string());
                rest = &rest[modifier[0].len()..];
            }

            strings.push(StringDefinition {
                identifier,
                string_type,
                value: source[group(1)].to_string(),
                modifiers,
                is_private,
            });
        }
    }

    let mut string_refs: Vec<String> = Vec::new();
    let condition = find_section(masked_body, "condition").map_or("", |s| &masked_body[s]);

    for reference in find_string_references(condition) {
        let covered: Vec<_> = strings
            .iter()
            .filter(|string| reference_covers(&reference, &string.identifier))
            .collect();

        if covered.is_empty() {
            string_refs.push(reference);
            continue;
        }
        for string in covered {
            if !string.is_anonymous() && !string_refs.contains(&string.identifier) {
                string_refs.push(string.identifier.clone());
            }
        }
    }

    Ok((strings, string_refs))
}
