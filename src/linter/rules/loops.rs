//! Finds the loops of a condition and works out how many steps their ranges have

use super::expression::{
    evaluate_with, groups, key_of, range_bounds, split_list, widest, Names, Steps, Value,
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

/// The variable of a loop and its value in the body
struct Variable<'a> {
    name: &'a str,
    value: Value,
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
        around.map(|item| (item.name, item.value.clone())).collect()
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

        let key = key_of(("loop", whole.start()));
        let value = if let Some((lower, upper)) = range_bounds(values) {
            let ends = evaluate_with(lower, &names).zip(evaluate_with(upper, &names));
            if let Some((lower, upper)) = &ends {
                loops.ranges.push(LoopRange {
                    steps: upper.steps_from(lower),
                    has_fixed_end: upper.constant().is_some(),
                });
            }
            ends.and_then(|(lower, upper)| {
                Value::one_of(&[lower, upper], key, false, |limits| {
                    (limits[0].0, limits[1].1)
                })
            })
        } else {
            let items = split_list(values).into_iter();
            let values: Option<Vec<_>> = items.map(|item| evaluate_with(item, &names)).collect();
            values.and_then(|values| Value::one_of(&values, key, false, widest))
        };

        let after_values = whole.end() + values.len() + 1;
        let colon = text[after_values..].trim_start().strip_prefix(':');
        let body = colon.and_then(|rest| rest.trim_start().strip_prefix('('));
        if let (Some(name), Some(body)) = (start.name("name"), body) {
            let value = value.unwrap_or_else(|| Value::unknown(key, Some(0), None, false));
            let body_start = text.len() - body.len();
            if let Some(body) = groups.get(&body_start) {
                loops.variables.push(Variable {
                    name: name.as_str(),
                    value: value.for_variable(key),
                    body: body_start..body_start + body.len(),
                });
            }
        }
    }
    loops
}
