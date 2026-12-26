//! What a program writes to a terminal, taken apart: characters, controls, and the sequences that
//! begin with an escape. It follows the states of the VT500 series, as every terminal of today does.
//! The console draws a screen from it, and the relay of a session follows what it changes of the
//! terminal it runs on.
//!
//! The bytes come from a sandbox. Whatever they are, they are held to a bounded room, and a sequence
//! that is not known is passed over whole rather than told.

/// The most numbers a sequence is read with; the ones past them are passed over.
const NUMBERS_MAX: usize = 32;

/// The most bytes kept of a string addressed to the terminal, such as a title.
const STRING_MAX: usize = 1024;

/// What a terminal does with what is written to it.
pub(crate) trait Act {
    /// Show `c` where the cursor is.
    fn print(&mut self, c: char);
    /// Obey the control `byte`: a line feed, a backspace.
    fn control(&mut self, byte: u8);
    /// Obey `ESC`, what stands `between`, and `last`.
    fn escape(&mut self, between: Option<u8>, last: u8);
    /// Obey a control sequence.
    fn sequence(&mut self, of: &Sequence);
    /// Obey an operating system command: a title to take, a colour to tell.
    fn command(&mut self, text: &str);
}

/// A control sequence: `ESC [`, a mark, numbers, what stands between them and the last byte.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct Sequence {
    /// The `?`, `>`, `<` or `=` a private one begins with.
    pub(crate) mark: Option<u8>,
    /// Each number, and whether a colon ties it to the one before.
    pub(crate) numbers: Vec<(u16, bool)>,
    pub(crate) between: Option<u8>,
    pub(crate) last: u8,
    /// Whether it holds more than is read, and so is not obeyed.
    odd: bool,
}

impl Sequence {
    /// The number at `at`, or `least` where it is missing or zero, which most take for one.
    pub(crate) fn count(&self, at: usize) -> usize {
        match self.numbers.get(at) {
            Some(&(n, _)) if n > 0 => n.into(),
            _ => 1,
        }
    }

    /// The number at `at`, zero when it is missing.
    pub(crate) fn number(&self, at: usize) -> u16 {
        self.numbers.get(at).map_or(0, |&(n, _)| n)
    }
}

/// Where in a sequence the last byte left off.
#[derive(Debug, Default)]
enum State {
    #[default]
    Text,
    /// After `ESC`, and the byte between it and the last one when there is one.
    Escape(Option<u8>),
    Sequence(Sequence),
    /// In a command to the terminal, with what it says so far.
    Command(Vec<u8>),
    /// In a string for something this terminal is not: a printer, a font, a picture.
    Passed,
}

/// The reader of what is written, which comes in parts that may end anywhere.
#[derive(Debug, Default)]
pub(crate) struct Parser {
    state: State,
    /// The bytes of a character that has not all come.
    partial: Vec<u8>,
    /// Whether the string under way was just told an `ESC`, which ends it with the `\` that follows.
    ending: bool,
}

impl Parser {
    /// Read `bytes`, and have `on` do what they say.
    pub(crate) fn read(&mut self, bytes: &[u8], on: &mut impl Act) {
        for &byte in bytes {
            self.take(byte, on);
        }
    }

    fn take(&mut self, byte: u8, on: &mut impl Act) {
        match &mut self.state {
            State::Command(_) | State::Passed => return self.in_string(byte, on),
            State::Text => {}
            // In a sequence, a control is obeyed at once and the sequence goes on.
            _ if byte < 0x20 && !matches!(byte, 0x18 | 0x1a | 0x1b) => return on.control(byte),
            // It is dropped by these two, begun again by the third, and holds nothing above ASCII.
            _ if !(0x20..=0x7e).contains(&byte) => self.state = State::Text,
            State::Escape(between) => {
                let between = *between;
                return self.escaped(between, byte, on);
            }
            State::Sequence(so_far) => {
                if so_far.take(byte) {
                    let done = std::mem::take(so_far);
                    self.state = State::Text;
                    if !done.odd {
                        on.sequence(&done);
                    }
                }
                return;
            }
        }
        match byte {
            0x1b => {
                self.broken(on);
                self.state = State::Escape(None);
            }
            0x18 | 0x1a | 0x7f => self.broken(on),
            0x00..0x20 => {
                self.broken(on);
                on.control(byte);
            }
            _ => self.character(byte, on),
        }
    }

    /// Take a byte of text, and show the character it completes.
    fn character(&mut self, byte: u8, on: &mut impl Act) {
        if byte < 0x80 {
            self.broken(on);
            return on.print(byte.into());
        }
        if byte >= 0xc0 {
            self.broken(on);
        }
        self.partial.push(byte);
        match std::str::from_utf8(&self.partial) {
            Ok(whole) => {
                // The controls of the 8-bit terminals: a byte each there, nothing to show here.
                for c in whole.chars().filter(|c| !c.is_control()) {
                    on.print(c);
                }
                self.partial.clear();
            }
            Err(e) if e.error_len().is_some() => self.broken(on),
            Err(_) => {}
        }
    }

    /// Show that a character began and did not come whole.
    fn broken(&mut self, on: &mut impl Act) {
        if !self.partial.is_empty() {
            self.partial.clear();
            on.print(char::REPLACEMENT_CHARACTER);
        }
    }

    fn escaped(&mut self, between: Option<u8>, byte: u8, on: &mut impl Act) {
        self.state = match (between, byte) {
            (_, 0x20..=0x2f) => State::Escape(Some(byte)),
            (None, b'[') => State::Sequence(Sequence::default()),
            (None, b']') => State::Command(Vec::new()),
            (None, b'P' | b'X' | b'^' | b'_') => State::Passed,
            _ => {
                on.escape(between, byte);
                State::Text
            }
        };
        self.ending = false;
    }

    /// Take a byte of a string, which a bell or `ESC \` ends.
    fn in_string(&mut self, byte: u8, on: &mut impl Act) {
        let ended = std::mem::take(&mut self.ending);
        if byte == 0x07 || (ended && byte == b'\\') {
            if let State::Command(text) = std::mem::take(&mut self.state) {
                on.command(&String::from_utf8_lossy(&text));
            }
            return;
        }
        if ended {
            // The string was cut short by another sequence, which begins with that `ESC`.
            self.state = State::Escape(None);
            return self.take(byte, on);
        }
        match (byte, &mut self.state) {
            (0x18 | 0x1a, _) => self.state = State::Text,
            (0x1b, _) => self.ending = true,
            (_, State::Command(text)) if text.len() < STRING_MAX => text.push(byte),
            // A string longer than any this terminal obeys is not obeyed in part.
            (_, State::Command(_)) => self.state = State::Passed,
            _ => {}
        }
    }
}

impl Sequence {
    /// Take the next byte of the sequence: whether it is the last one.
    fn take(&mut self, byte: u8) -> bool {
        match byte {
            b'0'..=b'9' if self.between.is_none() => {
                if self.numbers.is_empty() {
                    self.numbers.push((0, false));
                }
                if let Some((n, _)) = self.numbers.last_mut() {
                    *n = n.saturating_mul(10).saturating_add((byte - b'0').into());
                }
            }
            b':' | b';' if self.between.is_none() => {
                if self.numbers.is_empty() {
                    self.numbers.push((0, false));
                }
                if self.numbers.len() < NUMBERS_MAX {
                    self.numbers.push((0, byte == b':'));
                } else {
                    self.odd = true;
                }
            }
            b'<'..=b'?' if self.numbers.is_empty() && self.mark.is_none() => {
                self.mark = Some(byte);
            }
            0x20..=0x2f => {
                self.odd |= self.between.is_some();
                self.between = Some(byte);
            }
            0x40..=0x7e => {
                self.last = byte;
                return true;
            }
            _ => self.odd = true,
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What was done, in words.
    #[derive(Default)]
    struct Told(Vec<String>);

    impl Act for Told {
        fn print(&mut self, c: char) {
            self.0.push(c.into());
        }
        fn control(&mut self, byte: u8) {
            self.0.push(format!("^{byte}"));
        }
        fn escape(&mut self, between: Option<u8>, last: u8) {
            let between = between.map(char::from);
            self.0.push(format!("esc {between:?} {}", char::from(last)));
        }
        fn sequence(&mut self, of: &Sequence) {
            let mark = of
                .mark
                .map(char::from)
                .map(String::from)
                .unwrap_or_default();
            let numbers = of
                .numbers
                .iter()
                .map(|(n, tied)| format!("{}{n}", if *tied { ":" } else { " " }));
            let between = of
                .between
                .map(char::from)
                .map(String::from)
                .unwrap_or_default();
            let numbers: String = numbers.collect();
            self.0.push(format!(
                "csi {mark}{numbers} {between}{}",
                char::from(of.last)
            ));
        }
        fn command(&mut self, text: &str) {
            self.0.push(format!("osc {text}"));
        }
    }

    fn told(bytes: &[u8]) -> Vec<String> {
        let mut whole = Told::default();
        Parser::default().read(bytes, &mut whole);
        // The parts it comes in change nothing.
        let mut parts = Told::default();
        let mut parser = Parser::default();
        for byte in bytes {
            parser.read(&[*byte], &mut parts);
        }
        assert_eq!(whole.0, parts.0);
        whole.0
    }

    #[test]
    fn text_controls_and_sequences_are_told_apart() {
        assert_eq!(told(b"a\r\x1b[1;2Hb"), ["a", "^13", "csi  1 2 H", "b"]);
        assert_eq!(
            told(b"\x1b[m\x1b[?25l\x1b[;5H"),
            ["csi  m", "csi ? 25 l", "csi  0 5 H"]
        );
        assert_eq!(told(b"\x1b[38:2::1:2:3m"), ["csi  38:2:0:1:2:3 m"]);
        assert_eq!(
            told(b"\x1b[2 q\x1b[?2026$p"),
            ["csi  2  q", "csi ? 2026 $p"]
        );
        assert_eq!(
            told(b"\x1b7\x1b(B\x1bM"),
            ["esc None 7", "esc Some('(') B", "esc None M"]
        );
    }

    #[test]
    fn a_string_for_the_terminal_is_told_whole_or_not_at_all() {
        assert_eq!(told(b"\x1b]0;a title\x07b"), ["osc 0;a title", "b"]);
        assert_eq!(told(b"\x1b]0;a title\x1b\\b"), ["osc 0;a title", "b"]);
        assert_eq!(told(b"\x1b]0;cut\x1b[mb"), ["csi  m", "b"]);
        assert_eq!(told(b"\x1bPq#0\x1b\\\x1b_Gi=1\x1b\\\x1b^x\x07b"), ["b"]);
        let long = [b"\x1b]0;", vec![b'x'; STRING_MAX].as_slice(), b"\x07b"].concat();
        assert_eq!(told(&long), ["b"]);
    }

    #[test]
    fn a_character_comes_in_parts_and_a_broken_one_is_shown_as_such() {
        assert_eq!(told("é日😀".as_bytes()), ["é", "日", "😀"]);
        assert_eq!(told(b"\xe6\x97a\xffb"), ["\u{fffd}", "a", "\u{fffd}", "b"]);
        assert_eq!(
            told(b"\xe6\x97\x1b[mc\x80"),
            ["\u{fffd}", "csi  m", "c", "\u{fffd}"]
        );
        // A control of the 8-bit terminals, written as a character.
        assert_eq!(told("a\u{9b}b".as_bytes()), ["a", "b"]);
    }

    #[test]
    fn a_sequence_that_is_cut_or_odd_is_passed_over() {
        assert_eq!(told(b"\x1b[12\x18a\x1b[3\x1b[4mb"), ["a", "csi  4 m", "b"]);
        assert_eq!(told(b"\x1b[1\r2Ha"), ["^13", "csi  12 H", "a"]);
        assert_eq!(told(b"\x1b[1?2ha\x1b[1 !hb"), ["a", "b"]);
        let many = format!("\x1b[{}ma", "1;".repeat(40));
        assert_eq!(told(many.as_bytes()), ["a"]);
        assert_eq!(told(b"\x1b[99999999999C"), ["csi  65535 C"]);
    }
}
