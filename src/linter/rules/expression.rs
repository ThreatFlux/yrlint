//! Evaluates the integer expressions of a condition, as far as the text shows them

use regex::Regex;
use std::sync::LazyLock;

/// How deep brackets and signs may be nested, so that no input uses up the stack
const MAX_DEPTH: usize = 50;

/// A number, or a name: a built-in, a loop variable, a string or a module member
static OPERAND: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:[0-9]\w*|[$#@!]\w*|[A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*)*)").unwrap()
});

/// What the text tells about the value of an integer expression: it is `size` times
/// `filesize`, plus a number from `low` to `high`. A missing limit is not known.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Value {
    size: i64,
    low: Option<i64>,
    high: Option<i64>,
    /// The number from `low` to `high` depends on `filesize`, as in `filesize % 10`
    depends_on_filesize: bool,
}

impl Value {
    fn between(low: Option<i64>, high: Option<i64>) -> Self {
        Value {
            size: 0,
            low,
            high,
            depends_on_filesize: false,
        }
    }

    fn number(number: i64) -> Self {
        Self::between(Some(number), Some(number))
    }

    /// A value that only a scan can tell
    fn unknown() -> Self {
        Self::between(None, None)
    }

    /// The value, if it is the same for every file
    pub fn constant(self) -> Option<i64> {
        self.low.filter(|_| self.size == 0 && self.low == self.high)
    }

    /// The lowest value that it can have in any file
    pub fn lowest(self) -> Option<i64> {
        self.low.filter(|_| self.size >= 0)
    }

    /// The highest value that it can have in any file
    pub fn highest(self) -> Option<i64> {
        self.high.filter(|_| self.size <= 0)
    }

    pub fn uses_filesize(self) -> bool {
        self.size != 0 || self.depends_on_filesize
    }

    fn times(self, factor: i64) -> Option<Self> {
        let [first, second] = [self.low, self.high].map(|limit| limit?.checked_mul(factor));
        let (low, high) = if factor < 0 {
            (second, first)
        } else {
            (first, second)
        };
        Some(Value {
            size: self.size.checked_mul(factor)?,
            low,
            high,
            ..self
        })
    }

    fn plus(self, other: Self) -> Option<Self> {
        Some(Value {
            size: self.size.checked_add(other.size)?,
            low: add(self.low, other.low),
            high: add(self.high, other.high),
            depends_on_filesize: self.depends_on_filesize || other.depends_on_filesize,
        })
    }

    /// The number of steps from the value `lower` to this one
    pub fn steps_from(self, lower: Self) -> Option<Self> {
        // Files have no negative offsets, so a start of which nothing is known is 0 or more
        let low = lower.low.or((lower == Self::unknown()).then_some(0));
        self.plus(Value { low, ..lower }.times(-1)?)
    }
}

fn add(first: Option<i64>, second: Option<i64>) -> Option<i64> {
    first?.checked_add(second?)
}

/// The value of an operation. `None` means that it has none, as after a division by 0.
fn operate(operator: &str, left: Value, right: Value) -> Option<Value> {
    if let (Some(a), Some(b)) = (left.constant(), right.constant()) {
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
        return Some(Value::number(number));
    }

    let positive = |value: Value| value.lowest().is_some_and(|low| low >= 0);
    let zero_if_positive = (positive(left) && positive(right)).then_some(0);
    let limits = |value: Value| value.lowest().zip(value.highest());
    let largest_size =
        |value| limits(value).map(|(low, high)| low.saturating_abs().max(high.saturating_abs()));
    let (low, high) = match (operator, left.constant(), right.constant()) {
        ("+", ..) => return left.plus(right),
        ("-", ..) => return left.plus(right.times(-1)?),
        ("*", Some(factor), _) => return right.times(factor),
        ("*", _, Some(factor)) => return left.times(factor),
        ("<<", _, Some(bits @ 0..62)) => return left.times(1 << bits),
        (">>", _, Some(bits @ 0..64)) => {
            let shift = |limit: i64| limit >> bits;
            (left.lowest().map(shift), left.highest().map(shift))
        }
        ("\\" | "%", _, Some(0)) => return None,
        ("\\", _, Some(divisor @ 1..)) => {
            let divide = |limit: i64| limit / divisor;
            (left.lowest().map(divide), left.highest().map(divide))
        }
        ("\\", ..) => {
            // The size of the result is at most that of the dividend
            let size = largest_size(left);
            (zero_if_positive.or(size.map(|size| -size)), size)
        }
        ("%", ..) => {
            // The size of the result is less than that of the divisor and at most that of
            // the dividend, whose sign it has
            let largest = largest_size(right).map(|size| size.saturating_sub(1).max(0));
            let high = left.highest().map(|high| high.max(0));
            let low = left.lowest().map(|low| low.min(0));
            (
                low.into_iter().chain(largest.map(|size| -size)).max(),
                high.into_iter().chain(largest).min(),
            )
        }
        ("*", ..) => match (limits(left), limits(right)) {
            (Some((a, b)), Some((c, d))) => {
                let mut products = Vec::new();
                for (first, second) in [(a, c), (a, d), (b, c), (b, d)] {
                    products.push(first.checked_mul(second)?);
                }
                (
                    products.iter().min().copied(),
                    products.iter().max().copied(),
                )
            }
            _ => (zero_if_positive, None),
        },
        (">>", ..) if positive(left) => (Some(0), left.highest()),
        ("<<", ..) if positive(left) => {
            let factor = right.highest().filter(|bits| (0..62).contains(bits));
            let high = factor.and_then(|bits| left.highest()?.checked_mul(1 << bits));
            (Some(0), high)
        }
        ("&" | "|" | "^", ..) => {
            let highest = [left, right].map(|value| value.highest().filter(|_| positive(value)));
            match (operator, highest) {
                ("&", [Some(a), Some(b)]) => (Some(0), Some(a.min(b))),
                ("&", [Some(mask), None] | [None, Some(mask)]) => (Some(0), Some(mask)),
                // No bit above the highest one of both
                ("|" | "^", [Some(a), Some(b)]) => {
                    let bits = i64::BITS - (a | b).leading_zeros();
                    (Some(0), Some(((1i128 << bits) - 1) as i64))
                }
                _ => (None, None),
            }
        }
        _ => (None, None),
    };
    Some(Value {
        depends_on_filesize: left.uses_filesize() || right.uses_filesize(),
        ..Value::between(low, high)
    })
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
            left = operate(operator, left, right)?;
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
            value = value.times(-1)?;
            if *sign == "~" {
                value = value.plus(Value::number(-1))?;
            }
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
            return Some(Value::number(number(token)?));
        }
        if token == "filesize" {
            return Some(Value {
                size: 1,
                ..Value::number(0)
            });
        }

        let mut value = if token.starts_with(['#', '@', '!']) {
            Value::between(Some(0), None)
        } else {
            Value::unknown()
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

    /// The value of a call, as far as its name and arguments tell
    fn call(&self, name: &str, arguments: &str) -> Option<Value> {
        match name {
            "uint8" => return Some(Value::between(Some(0), Some(0xFF))),
            "uint16" | "uint16be" => return Some(Value::between(Some(0), Some(0xFFFF))),
            "uint32" | "uint32be" => return Some(Value::between(Some(0), Some(0xFFFF_FFFF))),
            _ => {}
        }
        let (first, second) = split_top_level(arguments, |rest| rest.starts_with(','))?;
        let values = [self.nested(first)?, self.nested(&second[1..])?];
        let lowest = values.map(Value::lowest);
        let highest = values.map(Value::highest);
        let both = |limits: [Option<i64>; 2]| Some((limits[0]?, limits[1]?));
        let known = |limits: [Option<i64>; 2]| limits.into_iter().flatten();
        let (low, high) = match name {
            "math.min" => (both(lowest).map(|(a, b)| a.min(b)), known(highest).min()),
            "math.max" => (known(lowest).max(), both(highest).map(|(a, b)| a.max(b))),
            _ => return None,
        };
        Some(Value {
            depends_on_filesize: values.iter().any(|value| value.uses_filesize()),
            ..Value::between(low, high)
        })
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
    fn test_constants() {
        for (text, expected) in [
            ("7", 7),
            (" -1 + 2", 1),
            ("- (1 + 2) * 3", -9),
            ("10 - 4 - 3", 3),
            ("1 + 2 * 3 << 1", 14),
            ("6 | 1 ^ 3 & 2", 7),
            ("17 \\ 5 % 2", 1),
            ("~0 & 0xfF", 255),
            ("0o17", 15),
            ("2KB + 1MB", 2048 + 1048576),
            ("math . max(3, math.min(4, 5))", 4),
            ("filesize - 4 - (filesize - 20)", 16),
        ] {
            assert_eq!(evaluate(text).unwrap().constant(), Some(expected), "{text}");
        }
        // Not a complete integer expression, or without a value
        for text in [
            "",
            "1 +",
            "(1",
            "1.5",
            "1 \\ 0",
            "#a % 0",
            "1 << -1",
            "9223372036854775807 + 1",
            "1..2",
            "1, 2",
        ] {
            assert_eq!(evaluate(text), None, "{text}");
        }
    }

    #[test]
    fn test_limits() {
        for (text, low, high, uses_filesize) in [
            ("filesize", Some(0), None, true),
            ("3 - filesize", None, Some(3), true),
            ("filesize * 2 + 1", Some(1), None, true),
            ("filesize * -2", None, Some(0), true),
            ("filesize \\ 4", Some(0), None, true),
            ("filesize >> 4", Some(0), None, true),
            ("(filesize + 8) >> 2", Some(2), None, true),
            ("filesize << 1", Some(0), None, true),
            ("filesize % 10", Some(0), Some(9), true),
            ("(filesize - 1) % 10", Some(-1), Some(9), true),
            ("-1 - filesize % 10", Some(-10), Some(-1), true),
            ("filesize & 0xF0", Some(0), Some(0xF0), true),
            ("filesize & 5 | 8", Some(0), Some(15), true),
            ("filesize | 1", None, None, true),
            ("~filesize", None, Some(-1), true),
            ("math.min(filesize, 100)", Some(0), Some(100), true),
            ("math.max(filesize, 100)", Some(100), None, true),
            ("math.min(#a, 5)", Some(0), Some(5), false),
            ("math.max(i, 5)", Some(5), None, false),
            ("#a - 1", Some(-1), None, false),
            ("@a[1] + 2", Some(2), None, false),
            ("!a[ i + 1 ] - 3", Some(-3), None, false),
            ("uint8(filesize - 4)", Some(0), Some(255), false),
            ("uint16be(0) * 2", Some(0), Some(131070), false),
            ("i", None, None, false),
            ("#a * #a", Some(0), None, false),
            ("10 % #a", Some(0), Some(10), false),
            ("(filesize % 16) % 65536", Some(0), Some(15), true),
            ("65536 % (filesize % 16)", Some(0), Some(14), true),
            ("(5 - filesize % 16) % 8", Some(-7), Some(5), true),
            ("(5 - filesize) % 8", Some(-7), Some(5), true),
            ("filesize % (filesize + 1)", Some(0), None, true),
            ("filesize % #a", Some(0), None, true),
            ("#a % (i + 1)", Some(0), None, false),
            ("(filesize % 16) \\ #a", Some(0), Some(15), true),
            ("(filesize % 16) \\ -2", Some(-15), Some(15), true),
            ("filesize \\ #a", Some(0), None, true),
            (
                "(3 - filesize % 16) * uint8(0)",
                Some(-3060),
                Some(765),
                true,
            ),
            ("(filesize % 4) << (filesize % 4)", Some(0), Some(24), true),
            ("(filesize % 16) >> #a", Some(0), Some(15), true),
            ("1 << #a", Some(0), None, false),
            ("elf.filesize", None, None, false),
            ("pe.sections[0].raw_data_size", None, None, false),
            ("math.abs(-1)", None, None, false),
        ] {
            let value = evaluate(text).unwrap();
            assert_eq!(value.constant(), None, "{text}");
            assert_eq!((value.lowest(), value.highest()), (low, high), "{text}");
            assert_eq!(value.uses_filesize(), uses_filesize, "{text}");
        }
    }

    #[test]
    fn test_deep_nesting() {
        let nested = |depth| format!("{}1{}", "(".repeat(depth), ")".repeat(depth));
        assert_eq!(evaluate(&nested(10)).unwrap().constant(), Some(1));
        assert_eq!(evaluate(&nested(10_000)), None);
        let signs = format!("{}1", "-".repeat(10_000));
        assert_eq!(evaluate(&signs).unwrap().constant(), Some(1));
    }
}
