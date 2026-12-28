//! Everything dcert writes to stdout and stderr goes through here.
//!
//! `println!` panics when the reader of a pipe has gone (`dcert ... | head`),
//! and `colored` decides on colour from stdout alone. The [`outln!`],
//! [`errln!`] and [`warnln!`] macros solve both: a closed stdout is
//! remembered and later output is dropped, so the command still finishes its
//! work and returns its own exit code, and each stream gets colour only when
//! it wants it.

use std::cell::RefCell;
use std::fmt::Arguments;
use std::io::{IsTerminal, Write};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

/// `--color`.
#[derive(clap::ValueEnum, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ColorChoice {
    /// Colour a stream when it is a terminal
    #[default]
    Auto,
    /// Colour both streams, also in a file or a pipe
    Always,
    /// No colour
    Never,
}

/// The reader of stdout has gone.
static STDOUT_CLOSED: AtomicBool = AtomicBool::new(false);
/// `--quiet`: drop notes and warnings.
static QUIET: AtomicBool = AtomicBool::new(false);
/// Whether stdout and stderr take colour. Unset in library use, where
/// `colored` decides.
static COLOUR: OnceLock<(bool, bool)> = OnceLock::new();

thread_local! {
    /// Where this thread's stderr text goes while [`capture_stderr`] runs.
    static CAPTURE: RefCell<Option<String>> = const { RefCell::new(None) };
}

/// The environment variables that decide on colour in `auto` mode.
#[derive(Debug, Clone, Copy, Default)]
struct ColourEnv {
    force: bool,
    disabled: bool,
}

impl ColourEnv {
    fn read() -> Self {
        let is = |name: &str, value: &str| std::env::var_os(name).is_some_and(|v| v == value);
        Self {
            force: std::env::var_os("CLICOLOR_FORCE").is_some_and(|v| v != "0"),
            disabled: std::env::var_os("NO_COLOR").is_some() || is("CLICOLOR", "0") || is("TERM", "dumb"),
        }
    }
}

fn wants_colour(choice: ColorChoice, terminal: bool, env: ColourEnv) -> bool {
    match choice {
        ColorChoice::Always => true,
        ColorChoice::Never => false,
        ColorChoice::Auto => env.force || (terminal && !env.disabled),
    }
}

/// Apply `--color` and `--quiet`. Call once, before any output.
pub fn init(choice: ColorChoice, quiet: bool) {
    QUIET.store(quiet, Ordering::SeqCst);
    let env = ColourEnv::read();
    let streams = (
        wants_colour(choice, std::io::stdout().is_terminal(), env),
        wants_colour(choice, std::io::stderr().is_terminal(), env),
    );
    let streams = *COLOUR.get_or_init(|| streams);
    // One switch for both streams: the text is coloured when either wants it,
    // and the writer below removes the codes for the other.
    colored::control::set_override(streams.0 || streams.1);
}

/// Whether the reader of stdout has gone, so a loop can stop.
pub fn stdout_closed() -> bool {
    STDOUT_CLOSED.load(Ordering::SeqCst)
}

/// `text` without colour codes (`ESC [ ... m`). Text from a peer never holds
/// one: it is escaped with `display_safe` first.
fn strip_colour(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find("\u{1b}[") {
        out.push_str(&rest[..start]);
        let code = &rest[start + 2..];
        let end = code
            .find(|c: char| !(c.is_ascii_digit() || c == ';'))
            .unwrap_or(code.len());
        rest = if code[end..].starts_with('m') {
            &code[end + 1..]
        } else {
            out.push_str("\u{1b}[");
            code
        };
    }
    out.push_str(rest);
    out
}

fn render(args: Arguments<'_>, newline: bool, colour: Option<bool>) -> String {
    let mut text = args.to_string();
    if colour == Some(false) {
        text = strip_colour(&text);
    }
    if newline {
        text.push('\n');
    }
    text
}

/// Write to stdout. Use [`outln!`] or [`out!`].
pub fn write_out(args: Arguments<'_>, newline: bool) {
    if stdout_closed() {
        return;
    }
    let text = render(args, newline, COLOUR.get().map(|c| c.0));
    let mut stdout = std::io::stdout().lock();
    let result = stdout
        .write_all(text.as_bytes())
        .and_then(|()| if newline { Ok(()) } else { stdout.flush() });
    if let Err(e) = result {
        if e.kind() == std::io::ErrorKind::BrokenPipe {
            STDOUT_CLOSED.store(true, Ordering::SeqCst);
        } else {
            // A full disk: the output is incomplete, so the run has failed.
            write_err(format_args!("Error: cannot write to stdout: {e}"), true);
            std::process::exit(crate::cli::exit_code::ERROR);
        }
    }
}

/// Write to stderr, or to the capture of this thread. Use [`errln!`].
pub fn write_err(args: Arguments<'_>, newline: bool) {
    let text = render(args, newline, COLOUR.get().map(|c| c.1));
    let captured = CAPTURE.with_borrow_mut(|buffer| match buffer {
        Some(buffer) => {
            buffer.push_str(&text);
            true
        }
        None => false,
    });
    if !captured {
        // Nobody is left to tell when stderr is closed.
        let _ = std::io::stderr().lock().write_all(text.as_bytes());
    }
}

/// Write a note or a warning to stderr, unless `--quiet`. Use [`warnln!`].
pub fn write_warning(args: Arguments<'_>) {
    if !QUIET.load(Ordering::SeqCst) {
        write_err(args, true);
    }
}

/// Run `f` and return what this thread wrote to stderr meanwhile, so that
/// targets probed in parallel do not mix their lines.
pub fn capture_stderr<T>(f: impl FnOnce() -> T) -> (T, String) {
    let outer = CAPTURE.replace(Some(String::new()));
    let value = f();
    let text = CAPTURE.replace(outer).unwrap_or_default();
    (value, text)
}

/// `println!` that survives a closed pipe.
#[macro_export]
macro_rules! outln {
    () => { $crate::term::write_out(format_args!(""), true) };
    ($($arg:tt)*) => { $crate::term::write_out(format_args!($($arg)*), true) };
}

/// `print!` that survives a closed pipe.
#[macro_export]
macro_rules! out {
    ($($arg:tt)*) => { $crate::term::write_out(format_args!($($arg)*), false) };
}

/// `eprintln!` for errors, prompts and debug output.
#[macro_export]
macro_rules! errln {
    () => { $crate::term::write_err(format_args!(""), true) };
    ($($arg:tt)*) => { $crate::term::write_err(format_args!($($arg)*), true) };
}

/// `eprint!` for prompts.
#[macro_export]
macro_rules! err {
    ($($arg:tt)*) => { $crate::term::write_err(format_args!($($arg)*), false) };
}

/// `eprintln!` for notes and warnings, which `--quiet` silences.
#[macro_export]
macro_rules! warnln {
    ($($arg:tt)*) => { $crate::term::write_warning(format_args!($($arg)*)) };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn colour_codes_are_removed_and_other_text_is_kept() {
        assert_eq!(strip_colour("\u{1b}[1;31mred\u{1b}[0m plain"), "red plain");
        assert_eq!(strip_colour("no codes"), "no codes");
        assert_eq!(strip_colour("\u{1b}[2Jkept"), "\u{1b}[2Jkept");
        assert_eq!(strip_colour("cut \u{1b}[1"), "cut \u{1b}[1");
    }

    #[test]
    fn each_stream_decides_on_its_own_terminal() {
        let env = ColourEnv::default();
        assert!(wants_colour(ColorChoice::Auto, true, env));
        assert!(!wants_colour(ColorChoice::Auto, false, env));
        assert!(wants_colour(ColorChoice::Always, false, env));
        assert!(!wants_colour(ColorChoice::Never, true, env));
    }

    #[test]
    fn the_environment_switches_colour_off_or_on() {
        let off = ColourEnv {
            disabled: true,
            force: false,
        };
        assert!(!wants_colour(ColorChoice::Auto, true, off));
        assert!(wants_colour(ColorChoice::Always, true, off));
        let forced = ColourEnv {
            disabled: true,
            force: true,
        };
        assert!(wants_colour(ColorChoice::Auto, false, forced));
    }

    #[test]
    fn captured_stderr_stays_with_its_thread() {
        let ((), text) = capture_stderr(|| {
            errln!("mine {}", 1);
            std::thread::spawn(|| assert!(CAPTURE.with_borrow(Option::is_none)))
                .join()
                .unwrap();
        });
        assert_eq!(text, "mine 1\n");
    }
}
