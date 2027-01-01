//! What a program changed of the terminal and did not change back.
//!
//! A program that draws on the whole screen asks the terminal for a mode of its own: another screen,
//! a hidden cursor, the mouse told as text, keys written another way. It asks for the usual ones as
//! it leaves, and one that is killed does not: the terminal then types the mouse on the prompt, or
//! shows no cursor, and the shell behind it cannot tell. The relay reads what it passes on, and puts
//! back what was left ([`Modes::put_back`]).
//!
//! Only what the output changed is put back, so a session that changed nothing writes nothing, and
//! only modes: colours, margins and titles are left as they are.

use std::collections::BTreeSet;

use crate::escapes::{Act, Parser, Sequence};

/// The private modes a terminal starts without. The keys and the keypad of applications, reverse
/// video, the mouse and the ways it is written, the focus, what changes in the terminal itself told
/// as text, a paste between brackets, and drawing held back.
const OFF: [u16; 17] = [
    1, 5, 9, 66, 1000, 1001, 1002, 1003, 1004, 1005, 1006, 1015, 1016, 2004, 2026, 2031, 2048,
];

/// The ones it starts with: lines that wrap, and a cursor that shows.
const ON: [u16; 2] = [7, 25];

/// The ones that show the other screen, which has no past and is left to come back.
const OTHER_SCREEN: [u16; 3] = [47, 1047, 1049];

/// The reader of what goes to a terminal, and what it left changed there.
#[derive(Default)]
pub(super) struct Modes {
    parser: Parser,
    left: Left,
}

/// What is not as the terminal starts. A soft reset is not followed: asking again for what it put
/// back changes nothing.
#[derive(Default)]
struct Left {
    /// The modes of [`OFF`] that are on and those of [`ON`] that are off.
    modes: BTreeSet<u16>,
    /// The mode the other screen was asked by, while it shows.
    other_screen: Option<u16>,
    /// The keypad of applications, asked by its own sequence.
    keypad: bool,
    /// Keys written with their modifiers (`modifyOtherKeys`).
    modified: bool,
    /// The keyboard of each screen, the usual one and then the other: they are told apart.
    keyboards: [Keyboard; 2],
}

/// The flags of the kitty keyboard protocol on one screen.
#[derive(Default)]
struct Keyboard {
    /// How many were pushed over the ones the terminal had.
    pushed: u16,
    /// Whether the ones the terminal had were changed in place.
    changed: bool,
}

impl Modes {
    /// Read `bytes`, which the terminal was just given.
    pub(super) fn read(&mut self, bytes: &[u8]) {
        self.parser.read(bytes, &mut self.left);
    }

    /// What puts back all that was left changed, empty when nothing was, and forget it.
    pub(super) fn put_back(&mut self) -> Vec<u8> {
        let mut left = std::mem::take(self).left;
        let mut out = Vec::new();
        // The keyboard is the one of the screen that shows, so the other one's comes before it goes.
        if let Some(mode) = left.other_screen.take() {
            left.keyboards[1].put_back(&mut out);
            out.extend(format!("\x1b[?{mode}l").bytes());
        }
        left.keyboards[0].put_back(&mut out);
        for mode in &left.modes {
            let usual = if ON.contains(mode) { 'h' } else { 'l' };
            out.extend(format!("\x1b[?{mode}{usual}").bytes());
        }
        if left.keypad {
            out.extend(b"\x1b>");
        }
        if left.modified {
            out.extend(b"\x1b[>4m");
        }
        out
    }
}

impl Keyboard {
    fn put_back(&self, out: &mut Vec<u8>) {
        if self.pushed > 0 {
            out.extend(format!("\x1b[<{}u", self.pushed).bytes());
        }
        if self.changed {
            out.extend(b"\x1b[=0u");
        }
    }
}

impl Left {
    /// The private mode `mode` was asked for, or its end.
    fn mode(&mut self, mode: u16, on: bool) {
        if OTHER_SCREEN.contains(&mode) {
            self.other_screen = on.then_some(mode);
        } else if OFF.contains(&mode) && on || ON.contains(&mode) && !on {
            self.modes.insert(mode);
        } else {
            self.modes.remove(&mode);
        }
    }
}

impl Act for Left {
    fn print(&mut self, _: char) {}
    fn control(&mut self, _: u8) {}
    fn command(&mut self, _: &str) {}

    fn escape(&mut self, between: Option<u8>, last: u8) {
        match (between, last) {
            (None, b'=') => self.keypad = true,
            (None, b'>') => self.keypad = false,
            // The terminal is as it starts.
            (None, b'c') => *self = Left::default(),
            _ => {}
        }
    }

    fn sequence(&mut self, of: &Sequence) {
        let keyboard = &mut self.keyboards[usize::from(self.other_screen.is_some())];
        let count = u16::try_from(of.count(0)).unwrap_or(u16::MAX);
        match (of.mark, of.between, of.last) {
            (Some(b'?'), None, last @ (b'h' | b'l')) => {
                for &(mode, _) in &of.numbers {
                    self.mode(mode, last == b'h');
                }
            }
            (Some(b'>'), None, b'm') if of.numbers.is_empty() => self.modified = false,
            (Some(b'>'), None, b'm') if of.number(0) == 4 => self.modified = of.number(1) != 0,
            (Some(b'>'), None, b'u') => keyboard.pushed = keyboard.pushed.saturating_add(1),
            (Some(b'<'), None, b'u') => {
                // One popped past the first takes the flags the terminal had with it.
                keyboard.changed &= count <= keyboard.pushed;
                keyboard.pushed = keyboard.pushed.saturating_sub(count);
            }
            (Some(b'='), None, b'u') if keyboard.pushed == 0 => {
                // `1` sets these alone, `2` adds them and `3` takes them away.
                keyboard.changed = match (of.number(0), of.count(1)) {
                    (flags, 1) => flags != 0,
                    (0, _) | (_, 3) => keyboard.changed,
                    _ => true,
                };
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What is written to put back what `output` left, whatever parts it came in.
    fn after(output: &str) -> String {
        let mut whole = Modes::default();
        whole.read(output.as_bytes());
        let mut parts = Modes::default();
        for byte in output.as_bytes() {
            parts.read(&[*byte]);
        }
        let back = whole.put_back();
        assert_eq!(back, parts.put_back(), "{output:?}");
        assert_eq!(whole.put_back(), b"", "it is put back once: {output:?}");
        String::from_utf8(back).unwrap()
    }

    /// What a program changed is put back, and nothing is written for one that changed nothing, put
    /// all back itself, or asked for what the terminal has.
    #[test]
    fn what_a_program_left_changed_is_put_back_and_nothing_else() {
        for (output, back) in [
            ("text \x1b[31mred\x1b[2J\x1b]0;title\x07", ""),
            ("\x1b[?25l\x1b[?2004h\x1b[?2004l\x1b[?25h", ""),
            ("\x1b[?25h\x1b[?7h\x1b[?1000l\x1b[?1049l\x1b>", ""),
            ("\x1b[?12h\x1b[?1048h\x1b[4h", ""),
            ("\x1b[?25l", "\x1b[?25h"),
            ("\x1b[?7l\x1b[?1h\x1b=", "\x1b[?1l\x1b[?7h\x1b>"),
            ("\x1b[?1000;1002;1006h\x1b[?1000l", "\x1b[?1002l\x1b[?1006l"),
            ("\x1b[>4;2m", "\x1b[>4m"),
            ("\x1b[>4;2m\x1b[>4;0m", ""),
            ("\x1b[>4;2m\x1b[>m", ""),
            ("\x1b[?1049h\x1b[?25l\x1b[?2004h\x1bc", ""),
            // An answer asked for is no change, and a sequence cut short changed nothing yet.
            ("\x1b[?2026$p\x1b[?u\x1b[?25", ""),
        ] {
            assert_eq!(after(output), back, "{output:?}");
        }
    }

    /// Each mode a terminal starts without is ended when it was left on, and each it starts with is
    /// asked for when it was left off. The numbers are written here and not read from the tables,
    /// so one lost from them is missed.
    #[test]
    fn every_mode_a_program_may_leave_changed_is_put_back() {
        for mode in [
            1, 5, 9, 66, 1000, 1001, 1002, 1003, 1004, 1005, 1006, 1015, 1016, 2004, 2026, 2031,
            2048,
        ] {
            let left_on = format!("\x1b[?{mode}h");
            assert_eq!(after(&left_on), format!("\x1b[?{mode}l"));
        }
        for mode in [7, 25] {
            let left_off = format!("\x1b[?{mode}l");
            assert_eq!(after(&left_off), format!("\x1b[?{mode}h"));
        }
    }

    /// The other screen goes by the mode it was asked by, and the keyboard of each screen is put
    /// back while that screen shows.
    #[test]
    fn each_screen_gets_its_keyboard_back() {
        for (output, back) in [
            ("\x1b[?1049h", "\x1b[?1049l"),
            ("\x1b[?47h", "\x1b[?47l"),
            ("\x1b[?1047h", "\x1b[?1047l"),
            ("\x1b[?1049h\x1b[?1047l", ""),
            ("\x1b[>1u", "\x1b[<1u"),
            ("\x1b[>1u\x1b[>5u\x1b[<u", "\x1b[<1u"),
            ("\x1b[>1u\x1b[<9u", ""),
            ("\x1b[=5u", "\x1b[=0u"),
            ("\x1b[=5u\x1b[=0u", ""),
            ("\x1b[=5;2u\x1b[=1;3u", "\x1b[=0u"),
            ("\x1b[>1u\x1b[=5u", "\x1b[<1u"),
            (
                "\x1b[>1u\x1b[?1049h\x1b[>5u\x1b[>7u",
                "\x1b[<2u\x1b[?1049l\x1b[<1u",
            ),
            ("\x1b[?1049h\x1b[>5u\x1b[?1049l", ""),
        ] {
            assert_eq!(after(output), back, "{output:?}");
        }
    }
}
