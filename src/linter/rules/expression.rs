//! Evaluates the integer expressions of a condition, as far as the text shows them

use regex::Regex;
use std::sync::LazyLock;

/// Stands for `filesize`, which is large compared with any constant that a rule uses
const FILE_SIZE: i64 = 1 << 40;

/// A difference of two values with `filesize` that is this large grows with the file
pub const FILESIZE_PART: i64 = FILE_SIZE >> 20;

/// How deep brackets and signs may be nested, so that no input uses up the stack
const MAX_DEPTH: usize = 50;

/// A number, or a name: a built-in, a loop variable, a string or a module member
static OPERAND: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:[0-9]\w*|[$#@!]\w*|[A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*)*)").unwrap()
});

/// The value of an integer expression, and what it depends on
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Value {
    pub number: i64,
    /// The expression uses `filesize`
    pub filesize: bool,
    /// Every part of the expression is known. A part that only a scan can tell, such as
    /// `#a` or `uint32(0)`, counts as 1.
    pub known: bool,
}

/// Evaluate an expression without comments and literals. `None` means that it is not a
/// complete integer expression, or has no value.
pub fn evaluate(text: &str) -> Option<Value> {
    Parser {
        rest: text,
        depth: 0,
    }
    .complete()
}

/// The text before the bracket that closes the one before `text`, or `None` if it is
/// not closed
pub fn until_closed(text: &str) -> Option<&str> {
    split_top_level(text, |rest| rest.starts_with([')', ']', '}'])).map(|(before, _)| before)
}

/// The bounds of a range such as `0..filesize`
pub fn range_bounds(text: &str) -> Option<(&str, &str)> {
    let (lower, rest) = split_top_level(text, |rest| rest.starts_with(".."))?;
    Some((lower, &rest[2..]))
}

/// Split before the first place outside of nested brackets that `found` accepts
fn split_top_level(text: &str, found: impl Fn(&str) -> bool) -> Option<(&str, &str)> {
    let mut depth = 0;
    for (index, character) in text.char_indices() {
        if depth == 0 && found(&text[index..]) {
            return Some(text.split_at(index));
        }
        match character {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            _ => {}
        }
    }
    None
}

/// The binary operators, from those that bind the least to those that bind the most
const OPERATORS: [&[&str]; 6] = [
    &["|"],
    &["^"],
    &["&"],
    &["<<", ">>"],
    &["+", "-"],
    &["*", "\\", "%"],
];

struct Parser<'a> {
    rest: &'a str,
    depth: usize,
}

impl<'a> Parser<'a> {
    /// The value of all the text
    fn complete(mut self) -> Option<Value> {
        let value = self.binary(0)?;
        self.rest.trim_start().is_empty().then_some(value)
    }

    /// The value of an expression inside of this one
    fn nested(&self, text: &str) -> Option<Value> {
        let depth = self.depth + 1;
        (depth < MAX_DEPTH).then(|| Parser { rest: text, depth }.complete())?
    }

    /// Take one of the tokens if it comes next
    fn take(&mut self, tokens: &[&'static str]) -> Option<&'static str> {
        let rest = self.rest.trim_start();
        let token = tokens.iter().find(|token| rest.starts_with(**token))?;
        self.rest = &rest[token.len()..];
        Some(token)
    }

    /// Take the text of a group whose opening bracket was taken
    fn group(&mut self) -> Option<&'a str> {
        let inside = until_closed(self.rest)?;
        self.rest = &self.rest[inside.len() + 1..];
        Some(inside)
    }

    fn binary(&mut self, level: usize) -> Option<Value> {
        let Some(operators) = OPERATORS.get(level) else {
            return self.unary();
        };
        let mut left = self.binary(level + 1)?;
        while let Some(operator) = self.take(operators) {
            let right = self.binary(level + 1)?;
            let (a, b) = (left.number, right.number);
            let number = match operator {
                "|" => a | b,
                "^" => a ^ b,
                "&" => a & b,
                "<<" => a.checked_shl(b.try_into().ok()?)?,
                ">>" => a.checked_shr(b.try_into().ok()?)?,
                "+" => a.checked_add(b)?,
                "-" => a.checked_sub(b)?,
                "*" => a.checked_mul(b)?,
                "\\" => a.checked_div(b)?,
                _ => a.checked_rem(b)?,
            };
            left = combine(number, &[left, right]);
        }
        Some(left)
    }

    fn unary(&mut self) -> Option<Value> {
        let mut signs = Vec::new();
        while let Some(sign) = self.take(&["-", "~"]) {
            signs.push(sign);
        }
        let mut value = self.primary()?;
        for sign in signs.iter().rev() {
            value.number = match *sign {
                "-" => value.number.checked_neg()?,
                _ => !value.number,
            };
        }
        Some(value)
    }

    fn primary(&mut self) -> Option<Value> {
        if self.take(&["("]).is_some() {
            let inside = self.group()?;
            return self.nested(inside);
        }
        let rest = self.rest.trim_start();
        let token = OPERAND.find(rest)?.as_str();
        self.rest = &rest[token.len()..];
        if token.starts_with(|first: char| first.is_ascii_digit()) {
            return Some(Value {
                number: number(token)?,
                filesize: false,
                known: true,
            });
        }
        if token == "filesize" {
            return Some(Value {
                number: FILE_SIZE,
                filesize: true,
                known: true,
            });
        }

        let mut value = Value {
            number: 1,
            filesize: false,
            known: false,
        };
        // The arguments of a call, the index of an item and the members of the result
        loop {
            if self.take(&["("]).is_some() {
                let name: String = token.split_whitespace().collect();
                let arguments = self.group()?;
                value = self.call(&name, arguments).unwrap_or(value);
            } else if self.take(&["["]).is_some() {
                self.group()?;
            } else if !self.rest.trim_start().starts_with("..") && self.take(&["."]).is_some() {
                let rest = self.rest.trim_start();
                let member = OPERAND.find(rest)?;
                self.rest = &rest[member.end()..];
            } else {
                return Some(value);
            }
        }
    }

    /// The value of a call that chooses one of its two arguments
    fn call(&self, name: &str, arguments: &str) -> Option<Value> {
        let (first, second) = split_top_level(arguments, |rest| rest.starts_with(','))?;
        let values = [self.nested(first)?, self.nested(&second[1..])?];
        let numbers = values.map(|value| value.number);
        match name {
            "math.min" => Some(combine(numbers[0].min(numbers[1]), &values)),
            "math.max" => Some(combine(numbers[0].max(numbers[1]), &values)),
            _ => None,
        }
    }
}

fn combine(number: i64, parts: &[Value]) -> Value {
    Value {
        number,
        filesize: parts.iter().any(|part| part.filesize),
        known: parts.iter().all(|part| part.known),
    }
}

/// The value of an integer literal, such as `10`, `0x1F`, `0o17` or `2MB`
fn number(literal: &str) -> Option<i64> {
    if let Some(digits) = literal.strip_prefix("0x") {
        return i64::from_str_radix(digits, 16).ok();
    }
    if let Some(digits) = literal.strip_prefix("0o") {
        return i64::from_str_radix(digits, 8).ok();
    }
    let (digits, unit) = if let Some(digits) = literal.strip_suffix("KB") {
        (digits, 1 << 10)
    } else if let Some(digits) = literal.strip_suffix("MB") {
        (digits, 1 << 20)
    } else {
        (literal, 1)
    };
    digits.parse::<i64>().ok()?.checked_mul(unit)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_evaluate() {
        for (text, expected) in [
            ("7", Some(7)),
            (" -1 + 2", Some(1)),
            ("- (1 + 2) * 3", Some(-9)),
            ("10 - 4 - 3", Some(3)),
            ("1 + 2 * 3 << 1", Some(14)),
            ("6 | 1 ^ 3 & 2", Some(7)),
            ("17 \\ 5 % 2", Some(1)),
            ("~0 & 0xfF", Some(255)),
            ("0o17", Some(15)),
            ("2KB + 1MB", Some(2048 + 1048576)),
            ("math.min(filesize, 100)", Some(100)),
            ("math . max(3, math.min(4, 5))", Some(4)),
            // Not a complete integer expression, or without a value
            ("", None),
            ("1 +", None),
            ("(1", None),
            ("1.5", None),
            ("1 \\ 0", None),
            ("1 % 0", None),
            ("1 << -1", None),
            ("9223372036854775807 + 1", None),
            ("1..2", None),
            ("1, 2", None),
        ] {
            let value = evaluate(text);
            assert_eq!(value.map(|value| value.number), expected, "{text}");
            assert!(value.is_none_or(|value| value.known), "{text}");
        }
        for text in [
            "i",
            "#a",
            "@a[1] + 2",
            "!a[ i + 1 ] - 3",
            "uint32(0x3c)",
            "pe.sections[0].raw_data_size",
            "math.min(#a, 5)",
            "math.abs(-1)",
        ] {
            assert!(evaluate(text).is_some_and(|value| !value.known), "{text}");
        }
        for (text, filesize) in [
            ("filesize - 4", true),
            ("elf.filesize", false),
            ("#filesize", false),
            ("uint32(filesize - 4)", false),
        ] {
            assert_eq!(evaluate(text).unwrap().filesize, filesize, "{text}");
        }
        let nested = |depth| format!("{}1{}", "(".repeat(depth), ")".repeat(depth));
        assert_eq!(evaluate(&nested(10)).unwrap().number, 1);
        assert_eq!(evaluate(&nested(10_000)), None);
        assert_eq!(
            evaluate(&format!("{}1", "-".repeat(10_000)))
                .unwrap()
                .number,
            1
        );
    }
}
