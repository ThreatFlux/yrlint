//! Finds the loops of a condition and works out how many steps their ranges have

use super::expression::{
    evaluate_with, groups, range_bounds, split_top_level, Limits, Names, Steps,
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

/// The variable of a loop, which has a value from `limits` in the body
struct Variable<'a> {
    name: &'a str,
    limits: Limits,
    body: Range<usize>,
}

/// The ranges of the loops in a condition without comments and literals. This leaves out
/// loops over a list of values.
pub fn loop_ranges(condition: &str) -> Vec<LoopRange> {
    let groups = groups(condition);
    let mut ranges = Vec::new();
    // Those of the loops around the current one, from the outside to the inside
    let mut variables: Vec<Variable> = Vec::new();
    for start in LOOP_START.captures_iter(condition) {
        let whole = start.get(0).unwrap();
        let Some(values) = groups.get(&whole.end()) else {
            continue;
        };
        variables.retain(|variable| variable.body.contains(&whole.start()));
        let names = variables.iter().map(|item| (item.name, item.limits));
        let names: Names = names.collect();

        let limits = if let Some((lower, upper)) = range_bounds(values) {
            let ends = evaluate_with(lower, &names).zip(evaluate_with(upper, &names));
            if let Some((lower, upper)) = &ends {
                ranges.push(LoopRange {
                    steps: upper.steps_from(lower),
                    has_fixed_end: upper.constant().is_some(),
                });
            }
            ends.map(|(lower, upper)| (lower.lowest(), upper.highest()))
        } else {
            limits_of_list(values, &names)
        };

        let after_values = whole.end() + values.len() + 1;
        let colon = condition[after_values..].trim_start().strip_prefix(':');
        let body = colon.and_then(|rest| rest.trim_start().strip_prefix('('));
        if let (Some(name), Some(limits), Some(body)) = (start.name("name"), limits, body) {
            let body_start = condition.len() - body.len();
            if let Some(body) = groups.get(&body_start) {
                variables.push(Variable {
                    name: name.as_str(),
                    limits,
                    body: body_start..body_start + body.len(),
                });
            }
        }
    }
    ranges
}

/// The limits of the values in a list such as `1, #a, 5`
fn limits_of_list(mut list: &str, names: &Names) -> Option<Limits> {
    let (mut lowest, mut highest) = (Vec::new(), Vec::new());
    loop {
        let split = split_top_level(list, |rest| rest.starts_with(','));
        let (item, rest) = split.unwrap_or((list, ""));
        let value = evaluate_with(item, names)?;
        lowest.push(value.lowest());
        highest.push(value.highest());
        if rest.is_empty() {
            break;
        }
        list = &rest[1..];
    }
    let all = |limits: Vec<Option<i64>>| limits.into_iter().collect::<Option<Vec<_>>>();
    let low = all(lowest).and_then(|limits| limits.into_iter().min());
    Some((
        low,
        all(highest).and_then(|limits| limits.into_iter().max()),
    ))
}
