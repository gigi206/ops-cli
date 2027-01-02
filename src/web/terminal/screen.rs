//! The screen of a terminal: what a program wrote to it, as rows of cells, and what went off its top.
//!
//! It is what `xterm` describes, less what a page has no use for. What a program asks of it is
//! answered in fixed words and numbers ([`Screen::replies`]): nothing the program wrote is ever given
//! back to it, since an answer is read as if a person had typed it.

use std::collections::VecDeque;
use std::ops::Range;
use std::time::{Duration, Instant};

use serde_json::{Value as Json, json};

use super::width::columns;
use crate::escapes::{Act, Parser, Sequence};

/// The most columns, and the most rows, a screen may have.
pub(super) const COLUMNS_MAX: usize = 500;
pub(super) const ROWS_MAX: usize = 300;

/// The most lines kept of what went off the top, and the most bytes they may take.
const PAST_LINES_MAX: usize = 5_000;
const PAST_BYTES_MAX: usize = 16 * 1024 * 1024;

/// The most characters a cell holds past its own: the accents of a letter.
const MARKS_MAX: usize = 8;

/// The most characters of a title.
const TITLE_MAX: usize = 200;

/// How long a program may have what it draws held back until it is whole.
pub(super) const DRAWS_WITHIN: Duration = Duration::from_millis(150);

/// The colours of the screen, told to a program that asks so that it writes in ones that show. They
/// are the ones of the page (`--stone-ink` and `--stone` of its light theme).
const TEXT: [u8; 3] = [0xe6, 0xdd, 0xd1];
const GROUND: [u8; 3] = [0x22, 0x1e, 0x19];

/// A colour a program asked for, or none, which is the one the page draws in.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Colour {
    #[default]
    Unset,
    /// One of the 256 every terminal has.
    Of(u8),
    Rgb(u8, u8, u8),
}

/// How a character is drawn, a bit each, as the page is told it.
const BOLD: u8 = 1;
const FAINT: u8 = 2;
const ITALIC: u8 = 4;
const UNDERLINED: u8 = 8;
const REVERSED: u8 = 16;
const HIDDEN: u8 = 32;
const STRUCK: u8 = 64;

/// How a character is drawn: its colour, the one behind it, and its marks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Style {
    text: Colour,
    ground: Colour,
    marks: u8,
}

/// The place of one character, or half of the place of a wide one.
#[derive(Clone, Debug, PartialEq)]
struct Cell {
    c: char,
    /// The marks written on `c`.
    more: Option<Box<str>>,
    takes: Takes,
    style: Style,
}

/// How many columns a character takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Takes {
    One,
    Two,
    /// The second half of the wide character before.
    Rest,
}

impl Cell {
    /// A cell erased while the ground is the one of `style`.
    fn blank(style: Style) -> Self {
        let style = Style {
            ground: style.ground,
            ..Style::default()
        };
        Cell {
            c: ' ',
            more: None,
            takes: Takes::One,
            style,
        }
    }
}

/// A line of the screen.
#[derive(Clone, Debug)]
struct Row {
    /// As many as the screen has columns, or more once it was made narrower: they show again when
    /// it widens.
    cells: Vec<Cell>,
    /// When it last changed, by the [`Screen::clock`].
    changed: u64,
}

/// A part of a line drawn in one style, for the page.
#[derive(Clone, Debug, PartialEq)]
struct Run {
    text: String,
    style: Style,
    /// The columns the page has to give it, for characters its own font may not have.
    pinned: Option<usize>,
}

impl Run {
    fn json(&self) -> Json {
        let colour = |of| match of {
            Colour::Unset => Json::Null,
            Colour::Of(n) => json!(n),
            Colour::Rgb(r, g, b) => json!(format!("#{r:02x}{g:02x}{b:02x}")),
        };
        let Style {
            text,
            ground,
            marks,
        } = self.style;
        let style = match self.style == Style::default() {
            true => Json::Null,
            false => json!([colour(text), colour(ground), marks]),
        };
        match self.pinned {
            Some(columns) => json!([self.text, style, columns]),
            None => json!([self.text, style]),
        }
    }
}

/// Where the cursor is and how it writes, which a program may save and take back.
#[derive(Clone, Copy, Debug, Default)]
struct Cursor {
    row: usize,
    column: usize,
    /// Whether the last column was written: the next character goes to the next line.
    past_end: bool,
    style: Style,
    /// Whether the character set in use draws lines, for each of the two there are.
    draws: [bool; 2],
    set: usize,
}

/// What a program turned on or off.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Modes {
    wraps: bool,
    inserts: bool,
    /// Whether rows are counted from the top of the region that scrolls.
    from_region: bool,
    cursor_shown: bool,
    /// Whether the arrows are sent as an application asks for them.
    arrows: bool,
    /// Whether what is pasted is marked as such.
    paste: bool,
    /// Which moves of the mouse are told: none, or 1000, 1002 or 1003.
    mouse: u16,
    /// Whether they are told in decimal.
    mouse_decimal: bool,
    /// Whether the program is told when the terminal has the keyboard.
    focus: bool,
}

impl Default for Modes {
    fn default() -> Self {
        Modes {
            wraps: true,
            inserts: false,
            from_region: false,
            cursor_shown: true,
            arrows: false,
            paste: false,
            mouse: 0,
            mouse_decimal: false,
            focus: false,
        }
    }
}

/// The lines that went off the top, as the page draws them.
#[derive(Debug, Default)]
struct Past {
    lines: VecDeque<Vec<Run>>,
    bytes: usize,
    /// How many ever went.
    gone: u64,
}

impl Past {
    fn weight(line: &[Run]) -> usize {
        line.iter()
            .map(|run| size_of::<Run>() + run.text.len())
            .sum()
    }

    fn push(&mut self, line: Vec<Run>) {
        self.bytes += Self::weight(&line);
        self.lines.push_back(line);
        self.gone += 1;
        while self.lines.len() > PAST_LINES_MAX || self.bytes > PAST_BYTES_MAX {
            let Some(oldest) = self.lines.pop_front() else {
                break;
            };
            self.bytes -= Self::weight(&oldest);
        }
    }

    fn clear(&mut self) {
        self.lines.clear();
        self.bytes = 0;
    }
}

/// What the page has of a screen.
#[derive(Clone, Copy, Debug, Default, PartialEq, serde::Deserialize)]
pub(super) struct Had {
    /// The clock of the last answer.
    #[serde(default)]
    pub(super) seen: u64,
    /// How many of the lines that went off the top it was given, or passed by.
    #[serde(default)]
    pub(super) past: u64,
}

/// A terminal, but for the program in it.
pub(super) struct Screen {
    parser: Parser,
    sheet: Sheet,
}

/// The screen itself, as the parser acts on it.
struct Sheet {
    columns: usize,
    rows: Vec<Row>,
    /// The rows of the main screen and its cursor, while a program has the other one.
    main: Option<(Vec<Row>, Cursor)>,
    past: Past,
    cursor: Cursor,
    saved: Cursor,
    /// The rows that scroll.
    region: Range<usize>,
    stops: Vec<bool>,
    modes: Modes,
    title: String,
    bells: u64,
    /// Since when the program is drawing something it asked not to have shown before it is whole.
    draws_since: Option<Instant>,
    /// The character just shown, for a program that asks for more of it.
    last: Option<char>,
    clock: u64,
    replies: Vec<u8>,
}

impl Screen {
    pub(super) fn new(columns: usize, rows: usize) -> Self {
        let (columns, rows) = fitting(columns, rows);
        Screen {
            parser: Parser::default(),
            sheet: Sheet {
                columns,
                rows: blank_rows(rows, columns, 1),
                main: None,
                past: Past::default(),
                cursor: Cursor::default(),
                saved: Cursor::default(),
                region: 0..rows,
                stops: (0..COLUMNS_MAX).map(|at| at % 8 == 0).collect(),
                modes: Modes::default(),
                title: String::new(),
                bells: 0,
                draws_since: None,
                last: None,
                clock: 1,
                replies: Vec::new(),
            },
        }
    }

    /// Take what the program wrote.
    pub(super) fn write(&mut self, bytes: &[u8]) {
        self.sheet.clock += 1;
        self.parser.read(bytes, &mut self.sheet);
    }

    /// What is to be told to the program, which asked for it.
    pub(super) fn replies(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.sheet.replies)
    }

    /// Give the screen another size: what it ends up with, which is told to the program.
    pub(super) fn resize(&mut self, columns: usize, rows: usize) -> (usize, usize) {
        let (columns, rows) = fitting(columns, rows);
        self.sheet.clock += 1;
        self.sheet.resize(columns, rows);
        (columns, rows)
    }

    pub(super) fn size(&self) -> (usize, usize) {
        (self.sheet.columns, self.sheet.rows.len())
    }

    /// The number that grows with each change.
    pub(super) fn clock(&self) -> u64 {
        self.sheet.clock
    }

    pub(super) fn title(&self) -> &str {
        &self.sheet.title
    }

    /// How long what is drawn is still to be held back, if it is.
    pub(super) fn held_for(&self) -> Option<Duration> {
        let since = self.sheet.draws_since?;
        DRAWS_WITHIN
            .checked_sub(since.elapsed())
            .filter(|left| !left.is_zero())
    }

    /// What changed since what the page `had`.
    pub(super) fn since(&self, had: Had) -> Json {
        let sheet = &self.sheet;
        // A page that was given more than there is was given it by another terminal.
        let seen = if had.seen > sheet.clock { 0 } else { had.seen };
        let rows: Vec<Json> = (sheet.rows.iter().enumerate())
            .filter(|(_, row)| row.changed > seen)
            .map(|(at, row)| json!([at, drawn(&runs(&row.cells[..sheet.columns]))]))
            .collect();
        let past = &sheet.past;
        let first = past.gone - past.lines.len() as u64;
        let from = had.past.clamp(first, past.gone);
        let lines = past.lines.iter().skip((from - first) as usize);
        let Modes {
            cursor_shown,
            arrows,
            paste,
            mouse,
            mouse_decimal,
            focus,
            ..
        } = sheet.modes;
        json!({
            "seen": sheet.clock,
            "columns": sheet.columns,
            "height": sheet.rows.len(),
            "rows": rows,
            "past": {
                "first": first,
                "from": from,
                "next": past.gone,
                "lines": lines.map(|line| drawn(line)).collect::<Vec<_>>(),
            },
            "cursor": cursor_shown.then_some([sheet.cursor.row, sheet.cursor.column]),
            "whole": sheet.main.is_some(),
            "arrows": arrows,
            "paste": paste,
            "mouse": if mouse_decimal || mouse == 0 { mouse } else { 0 },
            "focus": focus,
            "title": sheet.title,
            "bells": sheet.bells,
        })
    }
}

/// A line as the page is told it.
fn drawn(line: &[Run]) -> Vec<Json> {
    line.iter().map(Run::json).collect()
}

/// The size nearest to `columns` by `rows` a screen may have.
fn fitting(columns: usize, rows: usize) -> (usize, usize) {
    // A wide character has to fit.
    (columns.clamp(2, COLUMNS_MAX), rows.clamp(1, ROWS_MAX))
}

/// Lines nothing was written on, which last changed at `changed`.
fn blank_rows(rows: usize, columns: usize, changed: u64) -> Vec<Row> {
    let row = Row {
        cells: vec![Cell::blank(Style::default()); columns],
        changed,
    };
    vec![row; rows]
}

/// What a font for text has, and draws one column wide: the letters the page's own holds.
fn is_plain(c: char) -> bool {
    matches!(c, ' '..='~' | '\u{a0}'..='\u{ac}' | '\u{ae}'..='\u{ff}')
}

/// The lines, corners and blocks frames are made of, which run on from one another.
fn is_frame(c: char) -> bool {
    matches!(c, '\u{2500}'..='\u{259f}')
}

/// `cells` as the page draws them, less the blanks at the end.
fn runs(cells: &[Cell]) -> Vec<Run> {
    let blank = Cell::blank(Style::default());
    let end = cells.iter().rposition(|cell| *cell != blank);
    let cells = &cells[..end.map_or(0, |at| at + 1)];
    let mut runs: Vec<Run> = Vec::new();
    let mut frame = false;
    for cell in cells.iter().filter(|cell| cell.takes != Takes::Rest) {
        let plain = is_plain(cell.c) && cell.more.is_none();
        let framed = is_frame(cell.c) && cell.more.is_none();
        let goes_on = |run: &&mut Run| {
            run.style == cell.style && (plain && run.pinned.is_none() || framed && frame)
        };
        if let Some(run) = runs.last_mut().filter(goes_on) {
            run.text.push(cell.c);
            run.pinned = run.pinned.map(|columns| columns + 1);
        } else {
            let mut text = String::from(cell.c);
            text.push_str(cell.more.as_deref().unwrap_or_default());
            runs.push(Run {
                text,
                style: cell.style,
                pinned: (!plain).then_some(1 + usize::from(cell.takes == Takes::Two)),
            });
        }
        frame = framed;
    }
    runs
}

impl Sheet {
    fn last_row(&self) -> usize {
        self.rows.len() - 1
    }

    /// The row the cursor is on, marked as changed.
    fn row(&mut self) -> &mut Row {
        self.row_at(self.cursor.row)
    }

    fn row_at(&mut self, at: usize) -> &mut Row {
        let row = &mut self.rows[at];
        row.changed = self.clock;
        row
    }

    fn touch(&mut self, rows: Range<usize>) {
        for row in &mut self.rows[rows] {
            row.changed = self.clock;
        }
    }

    /// Put the cursor on a row and a column, or on the nearest there are.
    fn goes_to(&mut self, row: usize, column: usize) {
        self.cursor.row = row.min(self.last_row());
        self.cursor.column = column.min(self.columns - 1);
        self.cursor.past_end = false;
    }

    /// Put the cursor on the row a program calls `row`, counted from zero.
    fn goes_to_row(&mut self, row: usize, column: usize) {
        let row = match self.modes.from_region {
            true => (self.region.start + row).min(self.region.end - 1),
            false => row,
        };
        self.goes_to(row, column);
    }

    /// Erase `columns` of the row `at`. Half of a wide character that is left is erased with it.
    fn erase(&mut self, at: usize, columns: Range<usize>) {
        let blank = Cell::blank(self.cursor.style);
        let to_the_end = columns.end >= self.columns;
        self.split(at, columns.start);
        self.split(at, columns.end);
        let cells = &mut self.row_at(at).cells;
        // What a narrower screen hides goes with the end of its line.
        let end = if to_the_end { cells.len() } else { columns.end };
        cells[columns.start..end].fill(blank);
    }

    fn erase_rows(&mut self, rows: Range<usize>) {
        for at in rows {
            self.erase(at, 0..self.columns);
        }
    }

    /// Erase the wide character of the row `at` that has its halves on both sides of `column`.
    fn split(&mut self, at: usize, column: usize) {
        let cells = &mut self.rows[at].cells;
        if column > 0 && cells.get(column).is_some_and(|c| c.takes == Takes::Rest) {
            for cell in &mut cells[column - 1..=column] {
                *cell = Cell::blank(cell.style);
            }
            self.rows[at].changed = self.clock;
        }
    }

    /// Move the rows of `region` up by `count`: the ones that leave the top of the main screen are
    /// kept.
    fn scroll_up(&mut self, region: Range<usize>, count: usize) {
        let count = count.min(region.len());
        if region.start == 0 && self.main.is_none() {
            for row in &self.rows[..count] {
                self.past.push(runs(&row.cells[..self.columns]));
            }
        }
        self.rows[region.clone()].rotate_left(count);
        self.erase_rows(region.end - count..region.end);
        self.touch(region);
    }

    fn scroll_down(&mut self, region: Range<usize>, count: usize) {
        let count = count.min(region.len());
        self.rows[region.clone()].rotate_right(count);
        self.erase_rows(region.start..region.start + count);
        self.touch(region);
    }

    /// Go down a line, and have the region scroll at its end.
    fn line_feed(&mut self) {
        self.cursor.past_end = false;
        if self.cursor.row + 1 == self.region.end {
            self.scroll_up(self.region.clone(), 1);
        } else if self.cursor.row < self.last_row() {
            self.cursor.row += 1;
        }
    }

    fn line_back(&mut self) {
        self.cursor.past_end = false;
        if self.cursor.row == self.region.start {
            self.scroll_down(self.region.clone(), 1);
        } else {
            self.cursor.row = self.cursor.row.saturating_sub(1);
        }
    }

    /// Move what is right of the cursor by `count` columns, to the right or to the left.
    fn shift(&mut self, count: usize, right: bool) {
        let (at, column, end) = (self.cursor.row, self.cursor.column, self.columns);
        let count = count.min(end - column);
        let blank = Cell::blank(self.cursor.style);
        self.split(at, column);
        self.split(at, if right { end - count } else { column + count });
        // A wide character cut by the edge of a screen made narrower is no more whole here.
        self.split(at, end);
        let cells = &mut self.row_at(at).cells[column..end];
        if right {
            cells.rotate_right(count);
            cells[..count].fill(blank);
        } else {
            cells.rotate_left(count);
            let kept = cells.len() - count;
            cells[kept..].fill(blank);
        }
        self.cursor.past_end = false;
    }

    /// Write `mark` on the character before the cursor.
    fn mark(&mut self, mark: char) {
        let Cursor {
            row,
            column,
            past_end,
            ..
        } = self.cursor;
        let Some(mut at) = (if past_end {
            Some(column)
        } else {
            column.checked_sub(1)
        }) else {
            return;
        };
        if self.rows[row].cells[at].takes == Takes::Rest {
            at -= 1;
        }
        let cell = &mut self.row().cells[at];
        let mut more = cell.more.take().unwrap_or_default().into_string();
        if more.chars().count() < MARKS_MAX {
            more.push(mark);
        }
        cell.more = Some(more.into());
    }

    /// Have the cursor be as it was saved.
    fn take_back(&mut self) {
        self.cursor = self.saved;
        self.goes_to(self.cursor.row, self.cursor.column);
    }

    fn next_stop(&self, from: usize) -> usize {
        let stops = &self.stops[..self.columns];
        let next = stops.iter().skip(from + 1).position(|stop| *stop);
        next.map_or(self.columns - 1, |past| from + 1 + past)
    }

    fn stop_before(&self, from: usize) -> usize {
        self.stops[..from].iter().rposition(|s| *s).unwrap_or(0)
    }

    /// Have the other screen, which a program draws on whole, or go back to the main one.
    fn turn(&mut self, to_other: bool) {
        if to_other == self.main.is_some() {
            return;
        }
        let rows = self.rows.len();
        match self.main.take() {
            None => {
                let blank = blank_rows(rows, self.columns, self.clock);
                let main = std::mem::replace(&mut self.rows, blank);
                self.main = Some((main, self.saved));
            }
            Some((main, saved)) => {
                self.rows = main;
                self.saved = saved;
                self.touch(0..rows);
            }
        }
        self.region = 0..rows;
    }

    fn resize(&mut self, columns: usize, rows: usize) {
        let was = self.rows.len();
        self.columns = columns;
        if let Some((main, mut saved)) = self.main.take() {
            let other = std::mem::replace(&mut self.rows, main);
            saved.row -= self.fit(rows, saved.row, true);
            let main = std::mem::replace(&mut self.rows, other);
            self.cursor.row -= self.fit(rows, self.cursor.row, false);
            self.main = Some((main, saved));
        } else {
            self.cursor.row -= self.fit(rows, self.cursor.row, true);
        }
        self.goes_to(self.cursor.row, self.cursor.column);
        if was != rows || self.region.end > rows {
            self.region = 0..rows;
        }
        self.touch(0..rows);
    }

    /// Have as many rows as `rows`, wide enough. Of the ones there is no room for, the blank ones
    /// under the one the cursor is `on` go first, and then the first ones, which are `kept` with what
    /// went off the top: how many rows the cursor goes up.
    fn fit(&mut self, rows: usize, on: usize, kept: bool) -> usize {
        let blank = Cell::blank(Style::default());
        for row in &mut self.rows {
            if row.cells.len() < self.columns {
                row.cells.resize(self.columns, blank.clone());
            }
        }
        while self.rows.len() > rows.max(on + 1)
            && (self.rows.last()).is_some_and(|row| row.cells.iter().all(|cell| *cell == blank))
        {
            self.rows.pop();
        }
        let over = self.rows.len().saturating_sub(rows);
        for row in self.rows.drain(..over) {
            if kept {
                self.past.push(runs(&row.cells[..self.columns]));
            }
        }
        let more = rows - self.rows.len();
        (self.rows).extend(blank_rows(more, self.columns, self.clock));
        over.min(on)
    }

    fn reset(&mut self) {
        self.turn(false);
        self.modes = Modes::default();
        self.cursor = Cursor::default();
        self.saved = Cursor::default();
        self.region = 0..self.rows.len();
        self.draws_since = None;
        for (at, stop) in self.stops.iter_mut().enumerate() {
            *stop = at % 8 == 0;
        }
        self.erase_rows(0..self.rows.len());
    }

    /// Turn the mode `number` of a private sequence on or off.
    fn private_mode(&mut self, number: u16, on: bool) {
        let modes = &mut self.modes;
        match number {
            1 => modes.arrows = on,
            6 => {
                modes.from_region = on;
                self.goes_to_row(0, 0);
            }
            7 => modes.wraps = on,
            25 => modes.cursor_shown = on,
            1000 | 1002 | 1003 => modes.mouse = if on { number } else { 0 },
            1004 => modes.focus = on,
            1006 => modes.mouse_decimal = on,
            2004 => modes.paste = on,
            // Asked again before it is whole, it is still the same drawing.
            2026 => self.draws_since = on.then(|| self.draws_since.unwrap_or_else(Instant::now)),
            47 | 1047 => self.turn(on),
            1048 if on => self.saved = self.cursor,
            1048 => self.take_back(),
            1049 if on => {
                self.saved = self.cursor;
                self.turn(true);
            }
            1049 => {
                self.turn(false);
                self.take_back();
            }
            _ => {}
        }
    }

    /// Whether the private mode `number` is on, for the ones this terminal has.
    fn has_mode(&self, number: u16) -> Option<bool> {
        let modes = &self.modes;
        Some(match number {
            1 => modes.arrows,
            6 => modes.from_region,
            7 => modes.wraps,
            25 => modes.cursor_shown,
            47 | 1047 | 1049 => self.main.is_some(),
            1000 | 1002 | 1003 => modes.mouse == number,
            1004 => modes.focus,
            1006 => modes.mouse_decimal,
            2004 => modes.paste,
            2026 => self.draws_since.is_some(),
            _ => return None,
        })
    }

    fn restyle(&mut self, of: &Sequence) {
        let numbers = if of.numbers.is_empty() {
            &[(0, false)][..]
        } else {
            &of.numbers
        };
        let mut at = 0;
        while let Some(&(number, _)) = numbers.get(at) {
            at += 1;
            // What a colon ties to this number, which says more of it.
            let tied = numbers[at..].iter().take_while(|(_, tied)| *tied).count();
            let own = &numbers[at..at + tied];
            let style = &mut self.cursor.style;
            let mut set = |mark: u8, on: bool| match on {
                true => style.marks |= mark,
                false => style.marks &= !mark,
            };
            match number {
                0 => *style = Style::default(),
                1 => set(BOLD, true),
                2 => set(FAINT, true),
                3 => set(ITALIC, true),
                4 => set(UNDERLINED, own.first().is_none_or(|(n, _)| *n != 0)),
                7 => set(REVERSED, true),
                8 => set(HIDDEN, true),
                9 => set(STRUCK, true),
                21 => set(UNDERLINED, true),
                22 => set(BOLD | FAINT, false),
                23 => set(ITALIC, false),
                24 => set(UNDERLINED, false),
                27 => set(REVERSED, false),
                28 => set(HIDDEN, false),
                29 => set(STRUCK, false),
                30..=37 => style.text = Colour::Of(number as u8 - 30),
                39 => style.text = Colour::Unset,
                40..=47 => style.ground = Colour::Of(number as u8 - 40),
                49 => style.ground = Colour::Unset,
                90..=97 => style.text = Colour::Of(number as u8 - 90 + 8),
                100..=107 => style.ground = Colour::Of(number as u8 - 100 + 8),
                38 | 48 | 58 => {
                    let (colour, took) = if tied > 0 {
                        (tied_colour(own), 0)
                    } else {
                        loose_colour(&numbers[at..])
                    };
                    at += took;
                    match (number, colour) {
                        (38, Some(colour)) => style.text = colour,
                        (48, Some(colour)) => style.ground = colour,
                        _ => {}
                    }
                }
                _ => {}
            }
            at += tied;
        }
    }

    /// Answer what the program asked of the terminal.
    fn reply(&mut self, words: &str) {
        self.replies.extend_from_slice(words.as_bytes());
    }
}

/// A number of a sequence, when it is one a colour can hold.
fn byte(of: Option<&(u16, bool)>) -> Option<u8> {
    u8::try_from(of?.0).ok()
}

/// The colour in `5:n` or `2::r:g:b`, all of whose numbers belong to it.
fn tied_colour(own: &[(u16, bool)]) -> Option<Colour> {
    match (own.first()?.0, own.len()) {
        (5, _) => byte(own.get(1)).map(Colour::Of),
        // The space of the colour may be left out with its place.
        (2, 4) => rgb(&own[1..]),
        (2, 5..) => rgb(&own[2..]),
        _ => None,
    }
}

/// The colour in `5;n` or `2;r;g;b`, and how many numbers it took.
fn loose_colour(rest: &[(u16, bool)]) -> (Option<Colour>, usize) {
    match rest.first() {
        Some((5, _)) => (byte(rest.get(1)).map(Colour::Of), 2),
        Some((2, _)) => (rgb(rest.get(1..).unwrap_or_default()), 4),
        _ => (None, 0),
    }
}

/// The colour three numbers of a sequence make.
fn rgb(of: &[(u16, bool)]) -> Option<Colour> {
    let [r, g, b] = [byte(of.first())?, byte(of.get(1))?, byte(of.get(2))?];
    Some(Colour::Rgb(r, g, b))
}

/// What `c` draws in the character set made for frames.
fn frame_of(c: char) -> char {
    const DRAWS: [char; 31] = [
        '◆', '▒', '␉', '␌', '␍', '␊', '°', '±', '␤', '␋', '┘', '┐', '┌', '└', '┼', '⎺', '⎻', '─',
        '⎼', '⎽', '├', '┤', '┴', '┬', '│', '≤', '≥', 'π', '≠', '£', '·',
    ];
    match c {
        '`'..='~' => DRAWS[c as usize - '`' as usize],
        _ => c,
    }
}

impl Act for Sheet {
    fn print(&mut self, c: char) {
        let c = match self.cursor.draws[self.cursor.set] {
            true => frame_of(c),
            false => c,
        };
        let takes = columns(c);
        if takes == 0 {
            return self.mark(c);
        }
        let fits = self.cursor.column + takes <= self.columns;
        if (self.cursor.past_end || !fits) && self.modes.wraps {
            if !self.cursor.past_end {
                // The column a wide character has no room in is left blank.
                self.erase(self.cursor.row, self.cursor.column..self.columns);
            }
            self.cursor.column = 0;
            self.line_feed();
        } else if !fits {
            self.cursor.column = self.columns - takes;
        }
        if self.modes.inserts {
            self.shift(takes, true);
        }
        let Cursor {
            row, column, style, ..
        } = self.cursor;
        self.split(row, column);
        self.split(row, column + takes);
        let cells = &mut self.row().cells;
        cells[column] = Cell {
            c,
            more: None,
            takes: if takes == 2 { Takes::Two } else { Takes::One },
            style,
        };
        if takes == 2 {
            cells[column + 1] = Cell {
                takes: Takes::Rest,
                style,
                ..Cell::blank(style)
            };
        }
        self.last = Some(c);
        self.cursor.past_end = column + takes == self.columns;
        self.cursor.column = (column + takes).min(self.columns - 1);
    }

    fn control(&mut self, byte: u8) {
        self.last = None;
        match byte {
            0x07 => self.bells += 1,
            0x08 => {
                self.cursor.column = self.cursor.column.saturating_sub(1);
                self.cursor.past_end = false;
            }
            b'\t' => self.cursor.column = self.next_stop(self.cursor.column),
            b'\n' | 0x0b | 0x0c => self.line_feed(),
            b'\r' => self.goes_to(self.cursor.row, 0),
            0x0e => self.cursor.set = 1,
            0x0f => self.cursor.set = 0,
            _ => {}
        }
    }

    fn escape(&mut self, between: Option<u8>, last: u8) {
        self.last = None;
        match (between, last) {
            (None, b'7') => self.saved = self.cursor,
            (None, b'8') => {
                self.take_back();
            }
            (None, b'D') => self.line_feed(),
            (None, b'E') => {
                self.line_feed();
                self.cursor.column = 0;
            }
            (None, b'M') => self.line_back(),
            (None, b'H') => self.stops[self.cursor.column] = true,
            (None, b'c') => self.reset(),
            (Some(b'('), set) => self.cursor.draws[0] = set == b'0',
            (Some(b')'), set) => self.cursor.draws[1] = set == b'0',
            (Some(b'#'), b'8') => {
                for at in 0..self.rows.len() {
                    let columns = self.columns;
                    let cell = Cell {
                        c: 'E',
                        ..Cell::blank(Style::default())
                    };
                    // A wide character the edge of the screen cuts has its other half past it.
                    self.split(at, columns);
                    self.row_at(at).cells[..columns].fill(cell);
                }
            }
            _ => {}
        }
    }

    fn sequence(&mut self, of: &Sequence) {
        let (row, column) = (self.cursor.row, self.cursor.column);
        // Once the last column is written, what is from the cursor on is past it.
        let from = column + usize::from(self.cursor.past_end);
        let last = self.last.take();
        let count = of.count(0);
        let height = self.rows.len();
        // The region holds a cursor that moves up or down in it.
        let up = match row >= self.region.start {
            true => row.saturating_sub(count).max(self.region.start),
            false => row.saturating_sub(count),
        };
        let down = match row < self.region.end {
            true => (row + count).min(self.region.end - 1),
            false => row + count,
        };
        match (of.mark, of.between, of.last) {
            (None, None, b'A') => self.goes_to(up, column),
            (None, None, b'B') => self.goes_to(down, column),
            (None, None, b'e') => self.goes_to(row + count, column),
            (None, None, b'C' | b'a') => self.goes_to(row, column + count),
            (None, None, b'D') => self.goes_to(row, column.saturating_sub(count)),
            (None, None, b'E') => self.goes_to(down, 0),
            (None, None, b'F') => self.goes_to(up, 0),
            (None, None, b'G' | b'`') => self.goes_to(row, count - 1),
            (None, None, b'd') => self.goes_to_row(count - 1, column),
            (None, None, b'H' | b'f') => self.goes_to_row(count - 1, of.count(1) - 1),
            (None, None, b'I') if !self.cursor.past_end => {
                let to = (0..count.min(self.columns)).fold(column, |at, _| self.next_stop(at));
                self.goes_to(row, to);
            }
            (None, None, b'Z') if !self.cursor.past_end => {
                let to = (0..count.min(self.columns)).fold(column, |at, _| self.stop_before(at));
                self.goes_to(row, to);
            }
            (None | Some(b'?'), None, b'J') => match of.number(0) {
                0 => {
                    self.erase(row, from..self.columns);
                    self.erase_rows(row + 1..height);
                }
                1 => {
                    self.erase_rows(0..row);
                    self.erase(row, 0..column + 1);
                }
                2 => self.erase_rows(0..height),
                3 => self.past.clear(),
                _ => {}
            },
            (None | Some(b'?'), None, b'K') => match of.number(0) {
                0 => self.erase(row, from..self.columns),
                1 => self.erase(row, 0..column + 1),
                2 => self.erase(row, 0..self.columns),
                _ => {}
            },
            (None, None, b'X') => {
                self.erase(row, column..(column + count).min(self.columns));
                self.cursor.past_end = false;
            }
            (None, None, b'@') => self.shift(count, true),
            (None, None, b'P') => self.shift(count, false),
            (None, None, b'L' | b'M') => {
                self.cursor.past_end = false;
                if self.region.contains(&row) {
                    let from_here = row..self.region.end;
                    match of.last {
                        b'L' => self.scroll_down(from_here, count),
                        _ => self.delete_rows(from_here, count),
                    }
                    self.goes_to(row, 0);
                }
            }
            (None, None, b'S') => self.delete_rows(self.region.clone(), count),
            (None, None, b'T') => self.scroll_down(self.region.clone(), count),
            (None, None, b'b') => {
                // To the end of the line at most, which is what it is asked for.
                if let Some(c) = last {
                    let fit = (self.columns - from) / columns(c).max(1);
                    for _ in 0..count.min(fit) {
                        self.print(c);
                    }
                }
            }
            (None, None, b'g') => match of.number(0) {
                0 => self.stops[column] = false,
                3 => self.stops.fill(false),
                _ => {}
            },
            (None, None, b'm') => self.restyle(of),
            (None, None, b'r') => {
                let end = match of.number(1) {
                    0 => height,
                    end => usize::from(end).min(height),
                };
                if count < end {
                    self.region = count - 1..end;
                    self.goes_to_row(0, 0);
                }
            }
            (None, None, b's') => self.saved = self.cursor,
            (None, None, b'u') => {
                self.take_back();
            }
            (None, None, b'h' | b'l') if of.number(0) == 4 => self.modes.inserts = of.last == b'h',
            (Some(b'?'), None, b'h' | b'l') => {
                for &(number, _) in &of.numbers {
                    self.private_mode(number, of.last == b'h');
                }
            }
            (None, Some(b'!'), b'p') => {
                self.modes = Modes::default();
                self.region = 0..height;
                self.cursor.style = Style::default();
                self.cursor.draws = [false; 2];
            }
            // What this terminal is: one of the VT200 series, with colours.
            (None, None, b'c') if of.number(0) == 0 => self.reply("\x1b[?62;22c"),
            (Some(b'>'), None, b'c') if of.number(0) == 0 => self.reply("\x1b[>1;0;0c"),
            (None, None, b'n') => match of.number(0) {
                5 => self.reply("\x1b[0n"),
                6 => {
                    let top = if self.modes.from_region {
                        self.region.start
                    } else {
                        0
                    };
                    self.reply(&format!("\x1b[{};{}R", row - top.min(row) + 1, column + 1));
                }
                _ => {}
            },
            (Some(b'?'), Some(b'$'), b'p') => {
                let number = of.number(0);
                let is = match self.has_mode(number) {
                    Some(true) => 1,
                    Some(false) => 2,
                    None => 0,
                };
                self.reply(&format!("\x1b[?{number};{is}$y"));
            }
            (None, None, b't') if of.number(0) == 18 => {
                self.reply(&format!("\x1b[8;{height};{}t", self.columns));
            }
            _ => {}
        }
    }

    fn command(&mut self, text: &str) {
        let (number, rest) = text.split_once(';').unwrap_or((text, ""));
        let mut tell = |[r, g, b]: [u8; 3]| {
            self.replies.extend_from_slice(
                format!("\x1b]{number};rgb:{r:02x}{r:02x}/{g:02x}{g:02x}/{b:02x}{b:02x}\x1b\\")
                    .as_bytes(),
            );
        };
        match (number, rest) {
            ("0" | "2", title) => {
                let shown = title.chars().filter(|c| !c.is_control());
                self.title = shown.take(TITLE_MAX).collect();
            }
            ("10" | "12", "?") => tell(TEXT),
            ("11", "?") => tell(GROUND),
            _ => {}
        }
    }
}

impl Sheet {
    /// Take `count` rows out of `region`, for the ones under them. They are erased, and not kept as
    /// the ones that scroll off the top are.
    fn delete_rows(&mut self, region: Range<usize>, count: usize) {
        let count = count.min(region.len());
        self.rows[region.clone()].rotate_left(count);
        self.erase_rows(region.end - count..region.end);
        self.touch(region);
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn screen(columns: usize, rows: usize, written: &str) -> Screen {
        let mut screen = Screen::new(columns, rows);
        screen.write(written.as_bytes());
        screen
    }

    impl Screen {
        /// The rows as they read, less the blanks at their end.
        fn text(&self) -> Vec<String> {
            let rows = self.sheet.rows.iter();
            rows.map(|row| read(&runs(&row.cells[..self.sheet.columns])))
                .collect()
        }

        fn past(&self) -> Vec<String> {
            self.sheet
                .past
                .lines
                .iter()
                .map(|line| read(line))
                .collect()
        }

        fn at(&self) -> (usize, usize) {
            (self.sheet.cursor.row, self.sheet.cursor.column)
        }
    }

    fn read(line: &[Run]) -> String {
        let text: String = line.iter().map(|run| run.text.as_str()).collect();
        text.trim_end().into()
    }

    #[test]
    fn what_is_written_wraps_and_goes_off_the_top_to_be_kept() {
        let of = screen(5, 2, "one\r\ntwo\r\n1234567");
        assert_eq!(of.text(), ["12345", "67"]);
        assert_eq!(of.past(), ["one", "two"]);
        assert_eq!(of.at(), (1, 2));
        // The last column is written before the line is left, and what is erased from there is past it.
        let of = screen(5, 2, "12345\x1b[K");
        assert_eq!(
            (of.text(), of.at()),
            (vec!["12345".into(), "".into()], (0, 4))
        );
        // Without wrapping, the last column is written over.
        assert_eq!(screen(5, 2, "\x1b[?7l1234567").text(), ["12347", ""]);
    }

    #[test]
    fn a_program_draws_where_it_says() {
        let of = screen(8, 4, "\x1b[2;3Hab\x1b[1Gc\x1b[4;8Hd\x1b[3dx\x1b[A\x1b[2Dy");
        assert_eq!(of.text(), ["", "c ab y", "       x", "       d"]);
        let erased = screen(6, 3, "aaaaaa\r\nbbbbbb\r\ncccccc\x1b[2;3H\x1b[1K\x1b[J");
        assert_eq!(erased.text(), ["aaaaaa", "", ""]);
        assert_eq!(screen(6, 1, "abcdef\x1b[3G\x1b[2P").text(), ["abef"]);
        assert_eq!(screen(6, 1, "abcdef\x1b[3G\x1b[2@").text(), ["ab  cd"]);
        assert_eq!(screen(6, 1, "abcdef\x1b[3G\x1b[2X").text(), ["ab  ef"]);
        assert_eq!(screen(6, 1, "ab\x1b[3b").text(), ["abbbb"]);
        // A repeated character ends with its line.
        assert_eq!(screen(4, 2, "ab\x1b[9b").text(), ["abbb", ""]);
        assert_eq!(screen(4, 2, "abcd\x1b[9b").text(), ["abcd", ""]);
        assert_eq!(
            screen(5, 2, "\u{4e2d}\x1b[9b").text(),
            ["\u{4e2d}\u{4e2d}", ""]
        );
        assert_eq!(screen(20, 1, "a\tb\x1b[Zc").text(), ["a       c"]);
        // The set that draws frames, which `tput` asks for.
        assert_eq!(screen(6, 1, "\x1b(0lqk\x1b(Bq").text(), ["┌─┐q"]);
    }

    #[test]
    fn a_region_scrolls_alone_and_what_leaves_the_top_of_the_screen_is_kept() {
        let four = "a\r\nb\r\nc\r\nd";
        let of = screen(4, 4, &format!("{four}\x1b[1;3r\x1b[3;1H\ne"));
        assert_eq!(
            (of.text(), of.past()),
            (
                ["b", "c", "e", "d"].map(String::from).into(),
                vec!["a".into()]
            )
        );
        let of = screen(4, 4, &format!("{four}\x1b[2;3r\x1b[3;1H\ne"));
        assert_eq!(
            (of.text(), of.past().len()),
            (["a", "c", "e", "d"].map(String::from).into(), 0)
        );
        let of = screen(4, 4, &format!("{four}\x1b[2;4r\x1b[2;1H\x1bMe"));
        assert_eq!(of.text(), ["a", "e", "b", "c"]);
        let of = screen(4, 4, &format!("{four}\x1b[2;1H\x1b[L\x1b[3;1H\x1b[M"));
        assert_eq!(of.text(), ["a", "", "c", ""]);
    }

    #[test]
    fn the_other_screen_leaves_the_main_one_as_it_was() {
        let mut of = screen(6, 2, "one\r\ntwo\x1b[?1049h\x1b[Hfull\r\n\n\nscreen");
        assert_eq!(of.text(), ["", "screen"]);
        assert!(of.past().is_empty() && of.since(Had::default())["whole"] == true);
        of.write(b"\x1b[?1049l!");
        assert_eq!(of.text(), ["one", "two!"]);
    }

    #[test]
    fn a_wide_character_is_whole_or_gone() {
        assert_eq!(screen(5, 2, "日本語").text(), ["日本", "語"]);
        assert_eq!(screen(6, 1, "日本語\x1b[2Gx").text(), [" x本語"]);
        assert_eq!(screen(6, 1, "日本語\x1b[3G\x1b[K").text(), ["日"]);
        assert_eq!(screen(6, 1, "日本語\x1b[2G\x1b[P").text(), [" 本語"]);
        // One the edge of a narrower screen cuts is gone once the screen is filled, and what comes
        // back with the width is blank.
        let mut of = screen(6, 1, "日本語");
        of.resize(5, 1);
        of.write(b"\x1b#8");
        of.resize(6, 1);
        assert_eq!(of.text(), ["EEEEE"]);
        of.write(b"\x1b[6Gx");
        assert_eq!(of.text(), ["EEEEEx"]);
        // An accent is written on the letter before it, wherever the cursor went from there.
        assert_eq!(screen(3, 1, "abe\u{301}").text(), ["abe\u{301}"]);
        assert_eq!(
            screen(4, 1, "日\u{301}\u{fe0f}").text(),
            ["日\u{301}\u{fe0f}"]
        );
        let marked = screen(4, 1, &format!("e{}", "\u{301}".repeat(100)));
        assert_eq!(marked.text()[0].chars().count(), 1 + MARKS_MAX);
    }

    #[test]
    fn a_program_is_answered_in_words_of_the_terminal_alone() {
        let replies = |asked: &str| {
            let mut of = screen(80, 24, asked);
            String::from_utf8(of.replies()).unwrap()
        };
        assert_eq!(replies("\x1b[c"), "\x1b[?62;22c");
        assert_eq!(replies("\x1b[3;5H\x1b[6n\x1b[5n"), "\x1b[3;5R\x1b[0n");
        assert_eq!(
            replies("\x1b[?2026$p\x1b[?12345$p"),
            "\x1b[?2026;2$y\x1b[?12345;0$y"
        );
        assert_eq!(replies("\x1b]11;?\x07"), "\x1b]11;rgb:2222/1e1e/1919\x1b\\");
        // Asked for the title, for what was copied or for what it sent, it says nothing: the answer
        // would be read as if a person had typed it.
        let said =
            "\x1b]2;rm -rf ~\r\x07\x1b[21t\x1b[20t\x1b]52;c;?\x07\x1bP$qm\x1b\\\x1b[?u\x05\x1b[>q";
        assert_eq!(replies(said), "");
    }

    /// A title is chosen by the program, for the one line a tab has: it holds no control character,
    /// and no more than its length.
    #[test]
    fn a_title_is_one_line_of_a_bounded_length() {
        let title = |of: &str| {
            let screen = screen(4, 1, &format!("\x1b]2;{of}\x1b\\"));
            screen.title().to_string()
        };
        assert_eq!(title("one\u{85}two\u{9b}2J"), "onetwo2J");
        assert_eq!(title(&"é".repeat(TITLE_MAX)), "é".repeat(TITLE_MAX));
        assert_eq!(title(&"é".repeat(TITLE_MAX + 50)), "é".repeat(TITLE_MAX));
    }

    /// The page paints the ground a program is told of.
    #[test]
    fn the_colours_told_are_the_ones_of_the_page() {
        let css = include_str!("../assets/app.css");
        let hex = |[r, g, b]: [u8; 3]| format!("#{r:02x}{g:02x}{b:02x};");
        for (name, colour) in [("--stone:", GROUND), ("--stone-ink:", TEXT)] {
            let (_, rest) = css.split_once(name).unwrap();
            assert!(rest.trim_start().starts_with(&hex(colour)), "{name}");
        }
    }

    #[test]
    fn the_page_is_told_what_changed_since_it_last_asked() {
        let mut of = screen(10, 3, "a\r\nb\r\n\x1b[1;31mc\x1b[0m");
        let first = of.since(Had::default());
        assert_eq!(
            first["rows"],
            json!([
                [0, [["a", null]]],
                [1, [["b", null]]],
                [2, [["c", [1, null, 1]]]]
            ]),
        );
        assert_eq!(first["cursor"], json!([2, 1]));
        let had = Had {
            seen: first["seen"].as_u64().unwrap(),
            past: 0,
        };
        assert_eq!(of.since(had)["rows"], json!([]));

        of.write(b"\x1b[2;1Hx");
        assert_eq!(of.since(had)["rows"], json!([[1, [["x", null]]]]));
        of.write(b"\x1b[3;1H\n");
        let next = of.since(had);
        assert_eq!(next["rows"].as_array().unwrap().len(), 3);
        let past = json!({ "first": 0, "from": 0, "next": 1, "lines": [[["a", null]]] });
        assert_eq!(next["past"], past);
        // A page that had another terminal, or one from before the console was started again.
        let strange = Had {
            seen: 1_000_000,
            past: 1_000_000,
        };
        assert_eq!(of.since(strange)["rows"].as_array().unwrap().len(), 3);
        of.write(b"\x1b[3J");
        assert_eq!(of.since(had)["past"]["first"], 1);
    }

    #[test]
    fn what_the_font_of_the_page_may_not_have_is_held_to_its_columns() {
        let of = screen(20, 1, "a──┐é日\x1b[48;2;1;2;3m✓\x1b[38;5;200;49mz");
        let drawn = of.since(Had::default())["rows"][0][1].clone();
        assert_eq!(
            drawn,
            json!([
                ["a", null],
                ["──┐", null, 3],
                ["é", null],
                ["日", null, 2],
                ["✓", [null, "#010203", 0], 1],
                ["z", [200, null, 0]],
            ]),
        );
    }

    #[test]
    fn colours_come_in_every_form_they_are_written_in() {
        let style = |of: &str| screen(4, 1, &format!("\x1b[{of}mx")).sheet.rows[0].cells[0].style;
        assert_eq!(style("38;5;9").text, Colour::Of(9));
        assert_eq!(style("38:5:9").text, Colour::Of(9));
        assert_eq!(style("38;2;1;2;3;48;5;4").ground, Colour::Of(4));
        assert_eq!(style("38:2::1:2:3").text, Colour::Rgb(1, 2, 3));
        assert_eq!(style("38:2:1:2:3").text, Colour::Rgb(1, 2, 3));
        assert_eq!(style("58;5;1;93").text, Colour::Of(11));
        assert_eq!(style("38;5;999").text, Colour::Unset);
        assert_eq!(style("1;4;9").marks, BOLD | UNDERLINED | STRUCK);
        assert_eq!(style("1;4;9;22;4:0").marks, STRUCK);
    }

    #[test]
    fn a_new_size_keeps_what_is_written() {
        let mut of = screen(6, 4, "one\r\ntwo\r\nthree\r\n>");
        of.resize(3, 2);
        assert_eq!(
            (of.text(), of.past(), of.at()),
            (
                ["thr", ">"].map(String::from).into(),
                vec!["one".into(), "two".into()],
                (1, 1)
            )
        );
        // What the narrower screen hid is there when it widens.
        of.resize(6, 3);
        assert_eq!(
            (of.text(), of.at()),
            (["three", ">", ""].map(String::from).into(), (1, 1))
        );
        // The blank rows under the cursor go before what is written.
        let mut of = screen(6, 4, "one\r\n>");
        of.resize(6, 2);
        assert_eq!(
            (of.text(), of.past().len()),
            (["one", ">"].map(String::from).into(), 0)
        );

        let mut of = screen(6, 4, "one\r\ntwo\x1b[?1049h\x1b[4;1Hx");
        of.resize(6, 1);
        of.write(b"\x1b[?1049l!");
        assert_eq!(
            (of.text(), of.past()),
            (["two!"].map(String::from).into(), vec!["one".into()])
        );
    }

    #[test]
    fn what_is_drawn_at_once_is_held_back_for_a_while() {
        let mut of = screen(6, 2, "\x1b[?2026h1");
        assert!(of.held_for().is_some());
        of.write(b"2\x1b[?2026l");
        assert!(of.held_for().is_none());
        // One that never says it is done is shown all the same.
        of.write(b"\x1b[?2026h");
        of.sheet.draws_since = Instant::now().checked_sub(DRAWS_WITHIN);
        assert!(of.held_for().is_none());
        // Nor does it hold the page back by saying again that it begins.
        of.write(b"\x1b[?2026h");
        assert!(of.held_for().is_none());
        of.write(b"\x1b[?2026l\x1b[?2026h");
        assert!(of.held_for().is_some());
    }

    #[test]
    fn what_is_kept_is_bounded() {
        let mut of = Screen::new(COLUMNS_MAX * 2, 0);
        assert_eq!(of.size(), (COLUMNS_MAX, 1));
        for _ in 0..PAST_LINES_MAX + 10 {
            of.write(b"x\r\n");
        }
        assert_eq!(of.past().len(), PAST_LINES_MAX);
        assert_eq!(of.sheet.past.gone, PAST_LINES_MAX as u64 + 10);
        // A line of cells all unlike one another is the heaviest there is.
        let line: String = (0..COLUMNS_MAX)
            .map(|n| format!("\x1b[3{}mx", n % 8))
            .collect();
        for _ in 0..PAST_LINES_MAX {
            of.write(line.as_bytes());
            of.write(b"\r\n");
        }
        assert!(of.sheet.past.bytes <= PAST_BYTES_MAX);
        assert!(of.past().len() < PAST_LINES_MAX);
        let weighed: usize = of
            .sheet
            .past
            .lines
            .iter()
            .map(|line| Past::weight(line))
            .sum();
        assert_eq!(of.sheet.past.bytes, weighed);
    }

    /// What a program may write: text, controls and the sequences this terminal obeys, with numbers
    /// on both sides of the edges of a small screen, among bytes that mean nothing.
    fn written() -> impl Strategy<Value = Vec<u8>> {
        let sequence = (
            prop::sample::select(vec!["", "?", ">"]),
            prop::collection::vec(0u16..12, 0..3),
            prop::sample::select(b"ABCDEFGHIJKLMPSTXZ@`abcdefghlmnrsu".to_vec()),
        )
            .prop_map(|(mark, numbers, last)| {
                let numbers: Vec<_> = numbers.iter().map(u16::to_string).collect();
                format!("\x1b[{mark}{}{}", numbers.join(";"), char::from(last)).into_bytes()
            });
        let modes = prop::sample::select(vec![
            "\x1b[?1049h",
            "\x1b[?1049l",
            "\x1b[?6h",
            "\x1b[?7l",
            "\x1b[4h",
            "\x1b7",
            "\x1b8",
            "\x1bM",
            "\x1bc",
            "\x1b#8",
            "\x1b[99999b",
        ])
        .prop_map(|of| of.as_bytes().to_vec());
        let text = "[a-z日本\u{301}\r\n\t\u{8}]{0,12}".prop_map(String::into_bytes);
        let bytes = prop::collection::vec(any::<u8>(), 0..6);
        let part = prop_oneof![4 => sequence, 1 => modes, 3 => text, 1 => bytes];
        prop::collection::vec(part, 0..40).prop_map(|parts| parts.concat())
    }

    proptest! {
        /// Nothing a sandbox writes ends the console, or leaves half of a wide character, whatever
        /// size the page is given meanwhile.
        #[test]
        fn whatever_is_written_the_screen_holds_together(
            (columns, rows) in (2usize..12, 1usize..8),
            (between, also) in (2usize..12, 1usize..8),
            (first, second, third) in (written(), written(), written()),
            (wider, taller) in (2usize..12, 1usize..8),
        ) {
            let mut of = Screen::new(columns, rows);
            of.write(&first);
            of.resize(between, also);
            of.write(&second);
            of.resize(wider, taller);
            of.write(&third);
            let sheet = &of.sheet;
            prop_assert_eq!(of.size(), (wider, taller));
            prop_assert!(sheet.cursor.row < taller && sheet.cursor.column < wider);
            prop_assert!(sheet.region.start < sheet.region.end && sheet.region.end <= taller);
            for row in &sheet.rows {
                prop_assert!(row.cells.len() >= wider);
                for (at, cell) in row.cells[..wider].iter().enumerate() {
                    if cell.takes == Takes::Rest {
                        prop_assert!(at > 0 && row.cells[at - 1].takes == Takes::Two);
                    }
                    // The other half may be past the edge, where a wider screen finds it.
                    if cell.takes == Takes::Two {
                        let rest = row.cells.get(at + 1);
                        prop_assert!(rest.is_some_and(|cell| cell.takes == Takes::Rest));
                    }
                }
            }
            of.since(Had::default());

            // The parts it comes in change nothing.
            let (mut whole, mut parts) = (Screen::new(columns, rows), Screen::new(columns, rows));
            whole.write(&first);
            first.iter().for_each(|byte| parts.write(&[*byte]));
            prop_assert_eq!(whole.text(), parts.text());
            prop_assert_eq!(whole.replies(), parts.replies());
        }
    }
}
