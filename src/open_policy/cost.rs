//! What reading a pattern costs, told from its syntax alone.
//!
//! A pattern is written out before it is compiled: each class becomes the list of its characters'
//! ranges, and under `(?i)` a class is gone through one character at a time to add the other case of
//! each. A few bytes ask for either, `\p{any}` for the whole of Unicode, so neither the length of a
//! pattern nor the ceiling its program is compiled under bounds the time and the memory reading it
//! takes. The syntax is parsed in a time its length bounds, and says how many classes there are and
//! how wide.

use regex_syntax::ast::{
    self, Ast, ClassPerlKind, ClassSetBinaryOp, ClassSetItem, Flag, GroupKind,
};

/// Every character there is, the width of a class whose own is not known here.
const ALL: u64 = 0x11_0000;

/// The characters of `\w` that have another case, near enough: the only ones gone through.
const WORD: u64 = 1 << 15;

/// What the ranges of `\w` or of a Unicode property cost to write out, in characters gone through.
const TABLE: u64 = 1 << 16;

/// What reading `pattern` costs, in characters gone through, about 10 ns each.
pub(super) fn of(pattern: &Ast) -> u64 {
    match ast::visit(pattern, Cost::default()) {
        Ok(cost) => cost,
        Err(never) => match never {},
    }
}

/// The classes met so far.
#[derive(Default)]
struct Cost {
    /// The width of each bracketed class being visited, and of each operand of a set operation in one,
    /// the outermost first.
    open: Vec<u64>,
    tables: u64,
    /// The characters gone through if the pattern ignores case.
    folded: u64,
    /// Whether `(?i)` stands anywhere in the pattern, which is taken to hold for all of it.
    folds: bool,
}

impl Cost {
    /// Ends the innermost class, which is gone through. The one around it holds what it matches.
    fn close(&mut self, negated: bool) {
        let width = self.open.pop().unwrap_or_default().min(ALL);
        self.folded += width;
        self.hold(if negated { ALL } else { width });
    }

    /// Adds `width` characters to the innermost class.
    fn hold(&mut self, width: u64) {
        if let Some(open) = self.open.last_mut() {
            *open += width;
        }
    }
}

impl ast::Visitor for Cost {
    type Output = u64;
    type Err = std::convert::Infallible;

    fn finish(self) -> Result<u64, Self::Err> {
        Ok(self.tables + if self.folds { self.folded } else { 0 })
    }

    fn visit_pre(&mut self, ast: &Ast) -> Result<(), Self::Err> {
        let flags = match ast {
            Ast::Flags(set) => Some(&set.flags),
            Ast::Group(group) => match &group.kind {
                GroupKind::NonCapturing(flags) => Some(flags),
                _ => None,
            },
            _ => None,
        };
        self.folds |= flags.is_some_and(|f| f.flag_state(Flag::CaseInsensitive) == Some(true));
        match ast {
            // Written out from a table that holds both cases.
            Ast::ClassPerl(class) if class.kind == ClassPerlKind::Word => self.tables += TABLE,
            Ast::ClassUnicode(_) => {
                self.tables += TABLE;
                self.folded += ALL;
            }
            Ast::ClassBracketed(_) => self.open.push(0),
            _ => {}
        }
        Ok(())
    }

    fn visit_post(&mut self, ast: &Ast) -> Result<(), Self::Err> {
        if let Ast::ClassBracketed(class) = ast {
            self.close(class.negated);
        }
        Ok(())
    }

    fn visit_class_set_item_pre(&mut self, item: &ClassSetItem) -> Result<(), Self::Err> {
        let width = match item {
            ClassSetItem::Bracketed(_) => {
                self.open.push(0);
                return Ok(());
            }
            ClassSetItem::Empty(_) | ClassSetItem::Union(_) => 0,
            ClassSetItem::Literal(_) => 1,
            ClassSetItem::Range(range) => {
                1 + u64::from(u32::from(range.end.c)) - u64::from(u32::from(range.start.c))
            }
            ClassSetItem::Ascii(class) if class.negated => ALL,
            ClassSetItem::Ascii(_) => 128,
            ClassSetItem::Perl(class) => {
                let word = class.kind == ClassPerlKind::Word;
                self.tables += if word { TABLE } else { 0 };
                match (class.negated, word) {
                    (true, _) => ALL,
                    (false, true) => WORD,
                    // `\d` and `\s` hold no character that has another case.
                    (false, false) => 1,
                }
            }
            ClassSetItem::Unicode(_) => {
                self.tables += TABLE;
                ALL
            }
        };
        self.hold(width);
        Ok(())
    }

    fn visit_class_set_item_post(&mut self, item: &ClassSetItem) -> Result<(), Self::Err> {
        if let ClassSetItem::Bracketed(class) = item {
            self.close(class.negated);
        }
        Ok(())
    }

    // Each operand of `&&`, `--` and `~~` is gone through before the two are put together, and what
    // they come to is taken for as wide as both.
    fn visit_class_set_binary_op_pre(&mut self, _: &ClassSetBinaryOp) -> Result<(), Self::Err> {
        self.open.push(0);
        Ok(())
    }

    fn visit_class_set_binary_op_in(&mut self, _: &ClassSetBinaryOp) -> Result<(), Self::Err> {
        self.close(false);
        self.open.push(0);
        Ok(())
    }

    fn visit_class_set_binary_op_post(&mut self, _: &ClassSetBinaryOp) -> Result<(), Self::Err> {
        self.close(false);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cost(pattern: &str) -> u64 {
        of(&ast::parse::Parser::new().parse(pattern).expect(pattern))
    }

    /// A class counts for the characters it is gone through for, whatever the bytes it is written in,
    /// and only where case is ignored; the ones written out from a table count for it in both cases.
    #[test]
    fn a_class_costs_what_it_covers() {
        for (pattern, plain, folded) in [
            ("sk-[a-z]{20}", 0, 26),
            ("[^a]", 0, 1),
            (r"[a-z\d\s]", 0, 28),
            ("[[:alpha:]]", 0, 128),
            ("[[:^alpha:]]", 0, ALL),
            (r"\s\S.", 0, 0),
            (r"[\s\S]", 0, ALL),
            (r"\w\W", 2 * TABLE, 2 * TABLE),
            (r"[\w.-]", TABLE, TABLE + WORD + 2),
            (r"\p{any}", TABLE, TABLE + ALL),
            (r"[\p{any}!]", TABLE, TABLE + ALL),
            ("[!-\u{10fffd}]", 0, 0x10_ffdd),
            // Each bracket around one is gone through again, and a negated one matches the rest.
            ("[[[!-\u{10fffd}]a]b]", 0, 3 * 0x10_ffdd + 3),
            ("[[^a]b]", 0, 1 + ALL),
            (r"[a-c&&[b-d]]", 0, 3 + 2 * 3 + 6),
            (r"[\S&&\S&&\S]", 0, 5 * ALL),
        ] {
            assert_eq!(cost(pattern), plain, "{pattern}");
            for ignoring in [
                format!("(?i){pattern}"),
                format!("(?i:{pattern})"),
                format!("(?:{pattern})(?s)(?i)"),
            ] {
                assert_eq!(cost(&ignoring), folded, "{ignoring}");
            }
            assert_eq!(cost(&format!("(?-i){pattern}")), plain, "{pattern}");
        }
    }
}
