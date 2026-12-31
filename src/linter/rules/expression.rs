//! Evaluates the integer expressions of a condition, as far as the text shows them

use regex::Regex;
use std::collections::btree_map::{BTreeMap, Entry};
use std::collections::HashMap;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::LazyLock;

/// How many terms the value of a variable may have, because each use of it copies them
const MAX_VARIABLE_TERMS: usize = 16;

/// How deep brackets and signs may be nested, so that no input uses up the stack
const MAX_DEPTH: usize = 50;

/// A number, or a name: a built-in, a loop variable, a string or a module member
static OPERAND: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:[0-9]\w*|[$#@!]\w*|[A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*)*)").unwrap()
});

/// A part of a value that only a scan can tell
#[derive(Clone, Debug, Hash, PartialEq)]
struct Term {
    /// How many times it counts
    factor: i64,
    /// The lowest and highest value that it can have, as far as known
    low: Option<i64>,
    high: Option<i64>,
    uses_filesize: bool,
}

/// What the text tells about the value of an integer expression: the sum of a number and
/// of unknown terms. A term has the same key wherever it has the same value, so that it
/// cancels out in a difference.
#[derive(Clone, Debug, Hash, PartialEq)]
pub struct Value {
    terms: BTreeMap<u64, Term>,
    number: i64,
}

impl Value {
    fn number(number: i64) -> Self {
        Value {
            terms: BTreeMap::new(),
            number,
        }
    }

    /// A value from `low` to `high`
    pub fn unknown(key: u64, low: Option<i64>, high: Option<i64>, uses_filesize: bool) -> Self {
        if let Some(number) = low.filter(|_| low == high) {
            return Self::number(number);
        }
        let term = Term {
            factor: 1,
            low,
            high,
            uses_filesize,
        };
        Value {
            terms: BTreeMap::from([(key, term)]),
            number: 0,
        }
    }

    /// The value, if it is the same for every file
    pub fn constant(&self) -> Option<i64> {
        self.terms.is_empty().then_some(self.number)
    }

    /// The lowest value that it can have in any file
    pub fn lowest(&self) -> Option<i64> {
        self.limits().0
    }

    /// The highest value that it can have in any file
    pub fn highest(&self) -> Option<i64> {
        self.limits().1
    }

    fn limits(&self) -> Limits {
        let terms = self.terms.values().map(|term| (term.factor.into(), term));
        let (low, high) = wide_limits(self.number.into(), terms);
        let narrow = |limit: Option<i128>| limit.map(i64::try_from).transpose();
        // More than 64 bits can have any sign
        narrow(low)
            .and_then(|low| Ok((low, narrow(high)?)))
            .unwrap_or_default()
    }

    /// Whether the sum can have more than 64 bits, so that it can have any sign
    fn can_overflow(&self) -> bool {
        let terms = self.terms.values().map(|term| (term.factor.into(), term));
        let (low, high) = wide_limits(self.number.into(), terms);
        [low, high]
            .into_iter()
            .flatten()
            .any(|limit| i64::try_from(limit).is_err())
    }

    pub fn uses_filesize(&self) -> bool {
        self.terms.values().any(|term| term.uses_filesize)
    }

    fn times(mut self, factor: i64) -> Option<Self> {
        if factor == 0 {
            return Some(Self::number(0));
        }
        self.number = self.number.checked_mul(factor)?;
        for term in self.terms.values_mut() {
            term.factor = term.factor.checked_mul(factor)?;
        }
        Some(self)
    }

    fn plus(mut self, other: Self) -> Option<Self> {
        self.number = self.number.checked_add(other.number)?;
        for (key, term) in other.terms {
            match self.terms.entry(key) {
                Entry::Vacant(entry) => {
                    entry.insert(term);
                }
                Entry::Occupied(mut entry) => {
                    let factor = entry.get().factor.checked_add(term.factor)?;
                    if factor == 0 {
                        entry.remove();
                    } else {
                        entry.get_mut().factor = factor;
                    }
                }
            }
        }
        Some(self)
    }

    /// The terms that both values have
    fn shared_with(&self, other: &Self) -> Self {
        let mut terms = BTreeMap::new();
        for (key, term) in &self.terms {
            let Some(other) = other.terms.get(key) else {
                continue;
            };
            if term.factor.signum() == other.factor.signum() {
                let fewer = term.factor.unsigned_abs() < other.factor.unsigned_abs();
                terms.insert(*key, if fewer { term } else { other }.clone());
            }
        }
        Value { terms, number: 0 }
    }

    /// One value for some values, such as the smallest or any of them. `limits_of` gives
    /// its limits, given those of the values. What the values share stays apart, so that
    /// it still cancels out in a difference. `by_filesize` says whether the file size decides
    /// which value it is, also where the rest of each value does not depend on it.
    pub fn one_of(
        values: &[Self],
        key: u64,
        by_filesize: bool,
        limits_of: impl FnOnce(&[Limits]) -> Limits,
    ) -> Option<Self> {
        let uses_filesize = values.iter().any(Self::uses_filesize);
        if values.iter().any(Self::can_overflow) {
            return Some(Self::unknown(key, None, None, uses_filesize));
        }
        let (first, others) = values.split_first()?;
        let shared = others
            .iter()
            .fold(first.clone(), |shared, value| shared.shared_with(value));
        let shared = Value {
            number: 0,
            ..shared
        };
        let without_shared = shared.clone().times(-1)?;
        let rest: Option<Vec<_>> = values
            .iter()
            .map(|value| value.clone().plus(without_shared.clone()))
            .collect();
        let rest = rest?;
        let (low, high) = limits_of(&rest.iter().map(Self::limits).collect::<Vec<_>>());
        let uses_filesize = by_filesize || rest.iter().any(Self::uses_filesize);
        shared.plus(Self::unknown(key, low, high, uses_filesize))
    }

    /// The value of a variable. If it has too many terms, only its limits are left.
    pub fn for_variable(self, key: u64) -> Self {
        if self.terms.len() <= MAX_VARIABLE_TERMS {
            return self;
        }
        let (low, high) = self.limits();
        Self::unknown(key, low, high, self.uses_filesize())
    }

    /// The number of steps from the value `lower` to this one
    pub fn steps_from(&self, lower: &Self) -> Steps {
        let mut terms: BTreeMap<u64, (i128, &Term)> = BTreeMap::new();
        for (value, sign) in [(self, 1), (lower, -1)] {
            for (key, term) in &value.terms {
                terms.entry(*key).or_insert((0, term)).0 += sign * i128::from(term.factor);
            }
        }
        terms.retain(|_, (factor, _)| *factor != 0);
        let uses_filesize = terms.values().any(|(_, term)| term.uses_filesize);
        let (lowest, highest) =
            if !terms.is_empty() && (self.can_overflow() || lower.can_overflow()) {
                (None, None)
            } else {
                let number = i128::from(self.number) - i128::from(lower.number);
                wide_limits(number, terms.into_values())
            };
        Steps {
            lowest,
            highest,
            uses_filesize,
        }
    }
}

/// The distance between two values, which can need more than 64 bits
pub struct Steps {
    /// The lowest and the highest distance in any file, if there is one
    pub lowest: Option<i128>,
    pub highest: Option<i128>,
    pub uses_filesize: bool,
}

/// The limits of a sum of a number and of terms with their factors
fn wide_limits<'a>(
    number: i128,
    terms: impl Iterator<Item = (i128, &'a Term)>,
) -> (Option<i128>, Option<i128>) {
    let mut sum = (Some(number), Some(number));
    for (factor, term) in terms {
        let ends = if factor < 0 {
            (term.high, term.low)
        } else {
            (term.low, term.high)
        };
        let add = |sum: Option<i128>, end: Option<i64>| {
            Some(sum?.saturating_add(factor.saturating_mul(end?.into())))
        };
        sum = (add(sum.0, ends.0), add(sum.1, ends.1));
    }
    sum
}

pub fn key_of(part: impl Hash) -> u64 {
    let mut hasher = DefaultHasher::new();
    part.hash(&mut hasher);
    hasher.finish()
}

/// The key of a name with its arguments and indexes. The same text can have another value
/// where a name in it has one.
fn key_of_text(text: &str, names: &Names) -> u64 {
    static TOKEN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\w+|[^\w\s]").unwrap());
    let tokens: Vec<_> = TOKEN.find_iter(text).map(|token| token.as_str()).collect();
    let values: Vec<_> = tokens.iter().filter_map(|token| names.get(token)).collect();
    // The contents of literals are left out, so two that look the same can differ
    let place = text.contains(['"', '/']).then_some(text.as_ptr() as usize);
    key_of((&tokens, &values, place))
}

pub type Limits = (Option<i64>, Option<i64>);

/// The limits of any of some values
pub fn widest(limits: &[Limits]) -> Limits {
    let lowest: Option<Vec<_>> = limits.iter().map(|(low, _)| *low).collect();
    let highest: Option<Vec<_>> = limits.iter().map(|(_, high)| *high).collect();
    let low = lowest.and_then(|lowest| lowest.into_iter().min());
    let high = highest.and_then(|highest| highest.into_iter().max());
    (low, high)
}

/// The limits of the number without its sign, and whether it is negative, if it has the
/// same sign in every file
fn size_limits(value: &Value) -> Option<(i64, Option<i64>, bool)> {
    match (value.lowest(), value.highest()) {
        (Some(low @ 0..), high) => Some((low, high, false)),
        (low, Some(high @ ..=0)) => {
            Some((high.checked_neg()?, low.and_then(i64::checked_neg), true))
        }
        _ => None,
    }
}

fn with_sign((low, high): Limits, negative: bool) -> Limits {
    if negative {
        (
            high.and_then(i64::checked_neg),
            low.and_then(i64::checked_neg),
        )
    } else {
        (low, high)
    }
}

/// The limits of a value that gets smaller, where those of all numbers are useful ones
fn limits_to_reduce(value: &Value) -> Limits {
    let (low, high) = value.limits();
    (low.or(Some(i64::MIN)), high.or(Some(i64::MAX)))
}

/// The lowest and the highest result of `\`, which rounds towards 0
fn quotient_limits(left: &Value, right: &Value) -> Limits {
    let size = |value| {
        let (low, high) = Option::zip(Value::lowest(value), value.highest())?;
        Some(low.saturating_abs().max(high.saturating_abs()))
    };
    let Some((nearest, farthest, minus)) = size_limits(right) else {
        // The size of the result is at most that of the dividend
        return (size(left).map(|size| -size), size(left));
    };
    // Nothing is divided by 0
    let nearest = nearest.max(1);
    let divide = |limit: i64, away_from_0: bool| {
        if away_from_0 {
            limit / nearest
        } else {
            farthest.map_or(0, |farthest| limit / farthest)
        }
    };
    let (low, high) = if nearest > 1 {
        limits_to_reduce(left)
    } else {
        (left.lowest(), left.highest())
    };
    let low = low.map(|low| divide(low, low < 0));
    let high = high.map(|high| divide(high, high > 0));
    with_sign((low, high), minus)
}

/// The lowest and the highest result of `&`, `|` or `^`
fn bitwise_limits(operator: &str, left: &Value, right: &Value) -> Limits {
    let sides = [left, right];
    let [lowest, highest] = [sides.map(Value::lowest), sides.map(Value::highest)];
    let positive = lowest.map(|low| low.is_some_and(|low| low >= 0));
    let negative = highest.map(|high| high.is_some_and(|high| high < 0));
    // `&` clears bits, so it only lowers a value, unless it clears the sign. `|` sets bits,
    // so it only raises a value, unless it sets the sign.
    let of_those = |limits: [Option<i64>; 2], signs: [bool; 2]| {
        let of_side = |side: usize| limits[side].filter(|_| signs[side]);
        [of_side(0), of_side(1)].into_iter().flatten()
    };
    // No bit above the highest one of both
    let all_bits = || {
        let bits = i64::BITS - (highest[0]? | highest[1]?).leading_zeros();
        Some(((1i128 << bits) - 1) as i64)
    };
    match (operator, positive, negative) {
        ("&", [true, _] | [_, true], _) => (Some(0), of_those(highest, positive).min()),
        ("&", _, [true, true]) => (None, of_those(highest, negative).min()),
        ("|", [true, true], _) => (of_those(lowest, positive).max(), all_bits()),
        ("|", _, [true, _] | [_, true]) => (of_those(lowest, negative).max(), Some(-1)),
        ("^", [true, true], _) => (Some(0), all_bits()),
        ("^", _, [true, true]) => (Some(0), None),
        ("^", [true, _], [_, true]) | ("^", [_, true], [true, _]) => (None, Some(-1)),
        _ => (None, None),
    }
}

/// The lowest and the highest result of `>>` by less than 64 bits in some files
fn right_shift_limits(left: &Value, right: &Value) -> Limits {
    let fewest = right.lowest().unwrap_or(0).max(0);
    let most = right.highest().filter(|bits| *bits < 64);
    let (low, high) = if fewest > 0 {
        limits_to_reduce(left)
    } else {
        (left.lowest(), left.highest())
    };
    // The fewest bits leave the most of a number, and 64 or more leave 0
    let nearest_0 = |limit: i64| most.map_or(0, |most| limit >> most);
    (
        low.map(|low| {
            if low < 0 {
                low >> fewest
            } else {
                nearest_0(low)
            }
        }),
        high.map(|high| {
            if high < 0 {
                nearest_0(high)
            } else {
                high >> fewest
            }
        }),
    )
}

/// Whether no limit of the value gets too large to shift it by so many bits
fn keeps_all_bits(value: &Value, bits: i64) -> bool {
    let mut limits = [value.lowest(), value.highest()].into_iter().flatten();
    limits.all(|limit| limit.checked_mul(1 << bits).is_some())
}

/// Whether the value is from 0 to below `end` in every file
fn is_in_range(value: &Value, end: &Value) -> bool {
    let below = value
        .highest()
        .zip(end.lowest())
        .is_some_and(|(high, end)| high < end);
    below && value.lowest().is_some_and(|low| low >= 0)
}

/// The value of an operation. `None` means that it has none, as after a division by 0.
fn operate(operator: &str, left: Value, right: Value) -> Option<Value> {
    if matches!(operator, "<<" | ">>") {
        if right.highest().is_some_and(|bits| bits < 0) {
            return None;
        }
        if right.lowest().is_some_and(|bits| bits >= 64) {
            return Some(Value::number(0));
        }
    }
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
    match (operator, left.constant(), right.constant()) {
        ("+", ..) => return left.plus(right),
        ("-", ..) => return left.plus(right.times(-1)?),
        ("*", Some(factor), _) => return right.times(factor),
        ("*", _, Some(factor)) => return left.times(factor),
        // A longer shift can drop bits of a file size
        ("<<", _, Some(bits @ 0..32)) if keeps_all_bits(&left, bits) => {
            return left.times(1 << bits);
        }
        ("|" | "^" | ">>", _, Some(0)) | ("\\", _, Some(1)) => return Some(left),
        ("|" | "^", Some(0), _) => return Some(right),
        ("|" | "&", ..) if left == right => return Some(left),
        ("^" | "%", ..) if left == right => return Some(Value::number(0)),
        ("\\", ..) if left == right => return Some(Value::number(1)),
        ("%", ..) if is_in_range(&left, &right) => return Some(left),
        _ => {}
    }

    let (left, right) = (&left, &right);
    let positive = |value: &Value| value.lowest().is_some_and(|low| low >= 0);
    let limits = |value: &Value| value.lowest().zip(value.highest());
    let largest_size =
        |value| limits(value).map(|(low, high)| low.saturating_abs().max(high.saturating_abs()));
    let (low, high) = match (operator, left.constant(), right.constant()) {
        ("\\" | "%", _, Some(0)) => return None,
        ("\\", ..) => quotient_limits(left, right),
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
        ("*", ..) => limits(left)
            .zip(limits(right))
            .and_then(|((a, b), (c, d))| {
                let ends = [(a, c), (a, d), (b, c), (b, d)];
                let products: Option<Vec<_>> =
                    ends.iter().map(|(a, b)| a.checked_mul(*b)).collect();
                let products = products?;
                Some((
                    products.iter().min().copied(),
                    products.iter().max().copied(),
                ))
            })
            // A product of more than 64 bits can have any sign
            .unwrap_or_default(),
        (">>", ..) => right_shift_limits(left, right),
        ("<<", ..) if positive(left) => {
            let factor = right.highest().filter(|bits| (0..62).contains(bits));
            let high = factor.and_then(|bits| left.highest()?.checked_mul(1 << bits));
            // Without a limit, it can shift a bit into the sign
            let bits = right.lowest().unwrap_or(0).max(0);
            (high.and_then(|_| Some(left.lowest()? << bits)), high)
        }
        ("&" | "|" | "^", ..) => bitwise_limits(operator, left, right),
        _ => (None, None),
    };
    let mut sides = [key_of(left), key_of(right)];
    if matches!(operator, "*" | "&" | "|" | "^") {
        // The order makes no difference
        sides.sort_unstable();
    }
    let uses_filesize = left.uses_filesize() || right.uses_filesize();
    let key = key_of((operator, sides));
    Some(Value::unknown(key, low, high, uses_filesize))
}

/// Evaluate an expression without comments and literals, where something is known about
/// some names. `None` means that it is not a complete integer expression, or has no value.
pub fn evaluate_with(text: &str, names: &Names) -> Option<Value> {
    Parser {
        rest: text,
        depth: 0,
        names,
    }
    .complete()
}

/// The text before the bracket that closes the one before `text`, or `None` if it is
/// not closed
fn until_closed(text: &str) -> Option<&str> {
    split_top_level(text, |rest| rest.starts_with([')', ']', '}'])).map(|(before, _)| before)
}

/// The text in each pair of brackets, by the offset where it starts. This leaves out text
/// in which brackets are nested too deep to evaluate, so that no byte is in more than
/// `MAX_DEPTH` of them.
pub fn groups(text: &str) -> HashMap<usize, &str> {
    let mut groups = HashMap::new();
    // The start of each open pair, and how deep brackets are nested in it so far
    let mut open: Vec<(usize, usize)> = Vec::new();
    for (index, character) in text.char_indices() {
        match character {
            '(' | '[' | '{' => open.push((index + 1, 0)),
            ')' | ']' | '}' => {
                let Some((start, depth)) = open.pop() else {
                    continue;
                };
                if depth < MAX_DEPTH {
                    groups.insert(start, &text[start..index]);
                }
                if let Some((_, outer)) = open.last_mut() {
                    *outer = (depth + 1).max(*outer);
                }
            }
            _ => {}
        }
    }
    groups
}

/// The bounds of a range such as `0..filesize`
pub fn range_bounds(text: &str) -> Option<(&str, &str)> {
    let (lower, rest) = split_top_level(text, |rest| rest.starts_with(".."))?;
    Some((lower, &rest[2..]))
}

/// The items of a list such as `1, #a, 5`
pub fn split_list(mut list: &str) -> Vec<&str> {
    let mut items = Vec::new();
    while let Some((item, rest)) = split_top_level(list, |rest| rest.starts_with(',')) {
        items.push(item);
        list = &rest[1..];
    }
    items.push(list);
    items
}

/// Split before the first place outside of nested brackets that `found` accepts
pub fn split_top_level(text: &str, found: impl Fn(&str) -> bool) -> Option<(&str, &str)> {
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

/// The values of names, as far as known
pub type Names<'a> = HashMap<&'a str, Value>;

struct Parser<'a> {
    rest: &'a str,
    depth: usize,
    names: &'a Names<'a>,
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
        let names = self.names;
        let parser = Parser {
            rest: text,
            depth,
            names,
        };
        (depth < MAX_DEPTH).then(|| parser.complete())?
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

    /// Take the `in (` of a number of matches in a part of the file, as in `#a in (0..100)`
    fn take_in(&mut self) -> bool {
        let range = self.rest.trim_start().strip_prefix("in");
        let inside = range.and_then(|range| range.trim_start().strip_prefix('('));
        self.rest = inside.unwrap_or(self.rest);
        inside.is_some()
    }

    /// The number of offsets in a range, if it is limited
    fn most_matches(&self, range: &str) -> Option<i64> {
        let (lower, upper) = range_bounds(range)?;
        let steps = self.nested(upper)?.steps_from(&self.nested(lower)?);
        i64::try_from(steps.highest?.checked_add(1)?.max(0)).ok()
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
        // The signs give `factor` times the value, plus `number`. `~x` is `-x - 1`.
        let (mut factor, mut number) = (1, 0);
        while let Some(sign) = self.take(&["-", "~"]) {
            if sign == "~" {
                number -= factor;
            }
            factor = -factor;
        }
        self.primary()?.times(factor)?.plus(Value::number(number))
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
            return Some(Value::unknown(key_of(token), Some(0), None, true));
        }

        // Counts, offsets and lengths are 0 or more. So is a name, as far as the text tells:
        // most are offsets and sizes that a module gives.
        let low = Some(0);
        let mut limits = (low, None);
        let after_token = self.rest;
        // The arguments of a call, the index of an item and the members of the result
        loop {
            if token.starts_with('#') && self.take_in() {
                let range = self.group()?;
                limits = (low, self.most_matches(range));
            } else if self.take(&["("]).is_some() {
                let name: String = token.split_whitespace().collect();
                let arguments = self.group()?;
                let key = key_of_text(&rest[..rest.len() - self.rest.len()], self.names);
                if let Some(value) = self.call(&name, arguments, key) {
                    return Some(value);
                }
            } else if self.take(&["["]).is_some() {
                self.group()?;
            } else if !self.rest.trim_start().starts_with("..") && self.take(&["."]).is_some() {
                let rest = self.rest.trim_start();
                let member = OPERAND.find(rest)?;
                self.rest = &rest[member.end()..];
            } else {
                if let Some(variable) = self.names.get(token) {
                    if self.rest.len() == after_token.len() {
                        return Some(variable.clone());
                    }
                }
                let key = key_of_text(&rest[..rest.len() - self.rest.len()], self.names);
                return Some(Value::unknown(key, limits.0, limits.1, false));
            }
        }
    }

    /// The value of a call, if its name and arguments tell more than that it is 0 or more
    fn call(&self, name: &str, arguments: &str, key: u64) -> Option<Value> {
        if let Some((low, high)) = limits_of_function(name) {
            return Some(Value::unknown(key, low, high, false));
        }
        let evaluate = |text: &&str| self.nested(text);
        match (name, split_list(arguments).as_slice()) {
            // The number of bytes from the first to the second argument
            ("math.count", [_, _, size]) => {
                let size = evaluate(size)?;
                let uses_filesize = size.uses_filesize();
                Some(Value::unknown(key, Some(0), size.highest(), uses_filesize))
            }
            ("math.abs", [value]) => absolute(evaluate(value)?, key),
            ("math.min", [a, b]) => smaller(evaluate(a)?, evaluate(b)?, key),
            ("math.max", [a, b]) => larger(evaluate(a)?, evaluate(b)?, key),
            _ => None,
        }
    }
}

/// The value without its sign. If the sign is known, it cancels out against the value.
fn absolute(value: Value, key: u64) -> Option<Value> {
    let (low, high) = value.limits();
    if low.is_some_and(|low| low >= 0) {
        return Some(value);
    }
    if high.is_some_and(|high| high <= 0) {
        return value.times(-1);
    }
    let ends = low.and_then(i64::checked_neg).zip(high);
    let high = ends.map(|(low, high)| low.max(high));
    Some(Value::unknown(key, Some(0), high, value.uses_filesize()))
}

/// The smaller value: one of the two, if the text tells which
fn smaller(a: Value, b: Value, key: u64) -> Option<Value> {
    if can_differ_in_sign(&a, &b) {
        return either(a, b, key);
    }
    let steps = b.steps_from(&a);
    if steps.lowest.is_some_and(|steps| steps >= 0) {
        return Some(a);
    }
    if steps.highest.is_some_and(|steps| steps <= 0) {
        return Some(b);
    }
    Value::one_of(&[a, b], key, false, |limits| {
        let high = limits.iter().filter_map(|(_, high)| *high).min();
        (widest(limits).0, high)
    })
}

/// The larger value: one of the two, if the text tells which
fn larger(a: Value, b: Value, key: u64) -> Option<Value> {
    if can_differ_in_sign(&a, &b) {
        return either(a, b, key);
    }
    let steps = b.steps_from(&a);
    if steps.lowest.is_some_and(|steps| steps >= 0) {
        return Some(b);
    }
    if steps.highest.is_some_and(|steps| steps <= 0) {
        return Some(a);
    }
    Value::one_of(&[a, b], key, false, |limits| {
        let low = limits.iter().filter_map(|(low, _)| *low).max();
        (low, widest(limits).1)
    })
}

/// Whether one value can be below 0 where the other is not. Then the engines do not agree
/// which one is smaller: YARA compares the bits without a sign, so that -1 is the largest
/// number, and YARA-X compares the numbers.
fn can_differ_in_sign(a: &Value, b: &Value) -> bool {
    let both = |test: fn(&Value) -> bool| test(a) && test(b);
    !both(|value| value.lowest().is_some_and(|low| low >= 0))
        && !both(|value| value.highest().is_some_and(|high| high < 0))
}

/// One of two values, where their signs decide which. The part that they share can change
/// the signs, so the choice depends on all of both values.
fn either(a: Value, b: Value, key: u64) -> Option<Value> {
    let by_filesize = a.uses_filesize() || b.uses_filesize();
    Value::one_of(&[a, b], key, by_filesize, widest)
}

/// The lowest and highest value of a function, whatever its arguments are
fn limits_of_function(name: &str) -> Option<Limits> {
    let (low, high) = match name {
        "uint8" | "math.mode" => (0, 0xFF),
        "uint16" | "uint16be" => (0, 0xFFFF),
        "uint32" | "uint32be" => (0, 0xFFFF_FFFF),
        "int8" => (i8::MIN.into(), i8::MAX.into()),
        "int16" | "int16be" => (i16::MIN.into(), i16::MAX.into()),
        "int32" | "int32be" => (i32::MIN.into(), i32::MAX.into()),
        "math.to_number" => (0, 1),
        "string.to_int" => return Some((None, None)),
        _ => return None,
    };
    Some((Some(low), Some(high)))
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

    fn evaluate(text: &str) -> Option<Value> {
        evaluate_with(text, &Names::new())
    }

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
            ("(1 << 64) + (-1 >> 64) + (#a >> 100)", 0),
            ("0o17", 15),
            ("2KB + 1MB", 2048 + 1048576),
            ("math . max(3, math.min(4, 5))", 4),
            ("math.abs(-3) + math.abs(4)", 7),
            // One of the arguments, whatever the file size is
            ("math.abs(filesize) + 1 - filesize", 1),
            ("math.abs(-filesize - 1) - filesize", 1),
            ("math.max(filesize, filesize + 4) - filesize", 4),
            ("filesize - math.min(filesize + 4, filesize)", 0),
            ("math.max(-1, -filesize - 2)", -1),
            ("math.min(-1, -filesize - 2) + filesize", -2),
            ("(filesize % 16) % 16 - filesize % 16", 0),
            ("filesize - 4 - (filesize - 20)", 16),
            ("(filesize \\ 2) * 0", 0),
            ("0 * #a", 0),
            ("filesize & 0", 0),
            ("filesize % 1", 0),
            ("(filesize \\ 2) + 16 - filesize \\ 2", 16),
            ("#a * 3 - #a - 2 * #a", 0),
            ("filesize ^ filesize", 0),
            ("(filesize + #a) ^ (#a + filesize)", 0),
            ("filesize % filesize", 0),
            ("filesize \\ filesize", 1),
            ("(#a & #a) - #a", 0),
            ("(#a | #a) - #a", 0),
            ("(#a ^ 0) + (0 | #a) + (#a >> 0) + #a \\ 1 - 4 * #a", 0),
            ("@a[ i+1 ] - @a[i + 1]", 0),
            ("#a * filesize - filesize * #a", 0),
            ("(1 + filesize) % #a - (filesize + 1) % #a", 0),
            ("math.min(i, 5) - math . min( i,5 ) + 1", 1),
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
            ("filesize \\ 4", Some(0), Some(i64::MAX / 4), true),
            ("filesize >> 4", Some(0), Some(i64::MAX >> 4), true),
            ("(filesize + 8) >> 2", Some(2), Some(i64::MAX >> 2), true),
            ("filesize << 1", Some(0), None, true),
            ("filesize % 10", Some(0), Some(9), true),
            ("(filesize - 1) % 10", Some(-1), Some(9), true),
            ("-1 - filesize % 10", Some(-10), Some(-1), true),
            // The engines do not agree which one is smaller if the signs differ
            ("math.max(-1, filesize)", Some(-1), None, true),
            ("math.min(-1, filesize)", Some(-1), None, true),
            ("math.min(-1, 5)", Some(-1), Some(5), false),
            ("math.max(int8(0), 5)", Some(-128), Some(127), false),
            ("math.min(filesize - 4, 9)", Some(-4), None, true),
            ("filesize & 0xF0", Some(0), Some(0xF0), true),
            ("filesize & 5 | 8", Some(8), Some(15), true),
            ("filesize | 1", Some(1), None, true),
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
            ("i", Some(0), None, false),
            ("i >> 1", Some(0), Some(i64::MAX >> 1), false),
            ("int8(0)", Some(-128), Some(127), false),
            ("int16be(0)", Some(-32768), Some(32767), false),
            ("int32(0) >> 31", Some(-1), Some(0), false),
            ("string.to_int(\"  \")", None, None, false),
            ("#a * uint16(0)", None, None, false),
            ("#a * #a", None, None, false),
            ("10 % #a", Some(0), Some(10), false),
            ("(filesize % 16) % 65536", Some(0), Some(15), true),
            ("65536 % (filesize % 16)", Some(0), Some(14), true),
            ("(5 - filesize % 16) % 8", Some(-7), Some(5), true),
            ("(5 - filesize) % 8", Some(-7), Some(5), true),
            ("filesize % (filesize + 1)", Some(0), None, true),
            ("filesize % #a", Some(0), None, true),
            ("#a % (i + 1)", Some(0), None, false),
            ("(filesize % 16) \\ #a", Some(0), Some(15), true),
            ("(filesize % 16) \\ -2", Some(-7), Some(0), true),
            ("filesize \\ #a", Some(0), None, true),
            (
                "(3 - filesize % 16) * uint8(0)",
                Some(-3060),
                Some(765),
                true,
            ),
            ("(filesize % 4) << (filesize % 4)", Some(0), Some(24), true),
            ("(filesize % 16) >> #a", Some(0), Some(15), true),
            ("1 << #a", None, None, false),
            ("uint8(0) << 63", None, None, false),
            ("uint8(0) << 40", Some(0), Some(0xFF << 40), false),
            ("uint8(0) | 1", Some(1), Some(0xFF), false),
            ("1 + uint8(0) | 2 + uint8(1)", Some(2), Some(0x1FF), false),
            (
                "filesize \\ 2 - filesize \\ 3",
                Some(-(i64::MAX / 3)),
                Some(i64::MAX / 2),
                true,
            ),
            (
                "(filesize - 4) \\ 2 - filesize \\ 2",
                Some(-2 - i64::MAX / 2),
                Some(i64::MAX / 2),
                true,
            ),
            ("(i ^ 1) - (i ^ 2)", None, None, false),
            ("#a - #b", None, None, false),
            ("@a[1] - @a[11]", None, None, false),
            (
                "math.count(1, \"  \") - math.count(1, \"  \")",
                None,
                None,
                false,
            ),
            ("elf.filesize", Some(0), None, false),
            ("pe.sections[0].raw_data_size", Some(0), None, false),
            ("math.abs(filesize)", Some(0), None, true),
            ("math.abs(3 - filesize)", Some(0), None, true),
            ("math.abs(-3 - filesize)", Some(3), None, true),
            ("math.abs(filesize % 10 + 2)", Some(2), Some(11), true),
            ("math.abs(5 - filesize % 16)", Some(0), Some(10), true),
            ("math.abs(int8(0))", Some(0), Some(128), false),
            ("math.abs(-1 - uint8(0))", Some(1), Some(256), false),
            ("math.abs((-1 << 63) + #a)", Some(0), None, false),
            ("math.count(1, 0, filesize)", Some(0), None, true),
            ("math.count(1, 0, filesize % 10)", Some(0), Some(9), true),
            ("math.count(1, filesize - 9, 9)", Some(0), Some(9), false),
            ("math.count(1)", Some(0), None, false),
            ("math.mode(0, filesize)", Some(0), Some(255), false),
            ("math.to_number(filesize > 5)", Some(0), Some(1), false),
            ("math.entropy(0, filesize)", Some(0), None, false),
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
