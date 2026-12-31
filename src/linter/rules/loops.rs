//! Finds the loops of a condition and works out how many steps their ranges have

use super::expression::{
    evaluate_with, groups, range_bounds, split_top_level, Known, Names, Steps,
};
use regex::Regex;
use std::ops::Range;
use std::sync::LazyLock;

/// What a loop goes over: `for any i in (`. No colon comes before it, so a range after `in`
/// in the body of a loop does not count.
static LOOP_START: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bfor\b[^:]*?(?:\b(?<name>[A-Za-z_]\w*)\s+)?\bin\s*\(").unwrap());

/// The range of a loop
pub struct LoopRange {
    pub steps: Steps,
    /// The end is the same in every file
    pub has_fixed_end: bool,
}

/// The variable of a loop and what is known about its values in the body
struct Variable<'a> {
    name: &'a str,
    known: Known,
    body: Range<usize>,
}

/// The loops of a rule or condition without comments and literals
pub struct Loops<'a> {
    /// The ranges. This leaves out loops over a list of values.
    pub ranges: Vec<LoopRange>,
    variables: Vec<Variable<'a>>,
}

impl<'a> Loops<'a> {
    /// The variables of the loops around a place in the text
    pub fn names_at(&self, index: usize) -> Names<'a> {
        let around = self.variables.iter();
        let around = around.filter(|variable| variable.body.contains(&index));
        around.map(|item| (item.name, item.known)).collect()
    }
}

/// Find the loops in a text without comments and literals
pub fn find_loops(text: &str) -> Loops<'_> {
    let groups = groups(text);
    let mut loops = Loops {
        ranges: Vec::new(),
        variables: Vec::new(),
    };
    for start in LOOP_START.captures_iter(text) {
        let whole = start.get(0).unwrap();
        let Some(values) = groups.get(&whole.end()) else {
            continue;
        };
        let names = loops.names_at(whole.start());

        let known = if let Some((lower, upper)) = range_bounds(values) {
            let ends = evaluate_with(lower, &names).zip(evaluate_with(upper, &names));
            if let Some((lower, upper)) = &ends {
                loops.ranges.push(LoopRange {
                    steps: upper.steps_from(lower),
                    has_fixed_end: upper.constant().is_some(),
                });
            }
            ends.map(|(lower, upper)| {
                let uses_filesize = lower.uses_filesize() || upper.uses_filesize();
                (lower.lowest(), upper.highest(), uses_filesize)
            })
        } else {
            known_of_list(values, &names)
        };

        let after_values = whole.end() + values.len() + 1;
        let colon = text[after_values..].trim_start().strip_prefix(':');
        let body = colon.and_then(|rest| rest.trim_start().strip_prefix('('));
        if let (Some(name), Some(known), Some(body)) = (start.name("name"), known, body) {
            let body_start = text.len() - body.len();
            if let Some(body) = groups.get(&body_start) {
                loops.variables.push(Variable {
                    name: name.as_str(),
                    known,
                    body: body_start..body_start + body.len(),
                });
            }
        }
    }
    loops
}

/// What is known about the values in a list such as `1, #a, 5`
fn known_of_list(mut list: &str, names: &Names) -> Option<Known> {
    let (mut lowest, mut highest) = (Vec::new(), Vec::new());
    let mut uses_filesize = false;
    loop {
        let split = split_top_level(list, |rest| rest.starts_with(','));
        let (item, rest) = split.unwrap_or((list, ""));
        let value = evaluate_with(item, names)?;
        lowest.push(value.lowest());
        highest.push(value.highest());
        uses_filesize |= value.uses_filesize();
        if rest.is_empty() {
            break;
        }
        list = &rest[1..];
    }
    let all = |limits: Vec<Option<i64>>| limits.into_iter().collect::<Option<Vec<_>>>();
    let low = all(lowest).and_then(|limits| limits.into_iter().min());
    let high = all(highest).and_then(|limits| limits.into_iter().max());
    Some((low, high, uses_filesize))
}
