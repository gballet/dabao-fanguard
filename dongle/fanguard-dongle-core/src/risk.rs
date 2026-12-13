//! Which requests get a warning, going by the requests before them.
//!
//! Two fixed rules, about what the dongle sees for itself, the paths and
//! when they are asked for:
//!
//! - [`Warning::ManyFiles`]: at least `MANY_FILES` different files were asked
//!   for back to back, as a program does that collects credentials. Back to
//!   back means that each request came within `RUN_GAP_MS` of the end of the
//!   one before, so the time the user takes to answer does not matter.
//! - [`Warning::DeniedBefore`]: the user denied this file with the button less
//!   than `DENIED_MS` ago.
//!
//! A warning only ever makes it harder to approve: the button must be held
//! for longer. The absence of one says nothing: a program that waits between
//! files is not noticed, and the paths are the daemon's word.

/// This many different files in one run get a warning.
pub const MANY_FILES: usize = 3;
/// A pause of this long between two requests ends a run.
pub const RUN_GAP_MS: u64 = 10_000;
/// A denial with the button is remembered for this long.
pub const DENIED_MS: u64 = 60_000;
/// At most this many denied files are remembered, the latest ones.
const MAX_DENIED: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Warning {
    ManyFiles,
    DeniedBefore,
}

/// What is remembered of earlier requests; nothing survives a power cycle.
#[derive(Default)]
pub struct History {
    /// The different files of the current run, at most `MANY_FILES`.
    run: Vec<Vec<u8>>,
    /// When the last request ended.
    ended_ms: u64,
    /// The files denied with the button, the latest last, and when.
    denied: Vec<(Vec<u8>, u64)>,
}

impl History {
    /// Takes note of a new request for `path`, and says what to warn of. A
    /// request without a path (enrolling makes those) is left out.
    pub fn asked(&mut self, path: &[u8], now_ms: u64) -> Option<Warning> {
        if path.is_empty() {
            return None;
        }
        if now_ms.saturating_sub(self.ended_ms) >= RUN_GAP_MS {
            self.run.clear();
        }
        if self.run.len() < MANY_FILES && !self.run.iter().any(|p| p == path) {
            self.run.push(path.to_vec());
        }
        self.denied.retain(|&(_, at_ms)| now_ms.saturating_sub(at_ms) < DENIED_MS);
        if self.denied.iter().any(|(p, _)| p == path) {
            Some(Warning::DeniedBefore)
        } else if self.run.len() >= MANY_FILES {
            Some(Warning::ManyFiles)
        } else {
            None
        }
    }

    /// The request that was waiting has ended, one way or another.
    pub fn ended(&mut self, now_ms: u64) { self.ended_ms = now_ms; }

    /// The user denied `path` with the button.
    pub fn denied(&mut self, path: &[u8], now_ms: u64) {
        if path.is_empty() {
            return;
        }
        self.denied.retain(|(p, _)| p != path);
        if self.denied.len() == MAX_DENIED {
            self.denied.remove(0);
        }
        self.denied.push((path.to_vec(), now_ms));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_third_different_file_of_a_run_gets_a_warning_and_so_do_those_after_it() {
        let mut h = History::default();
        let mut t = 0;
        for (path, want) in [
            ("/a", None),
            ("/b", None),
            ("/a", None), // not a new one
            ("/c", Some(Warning::ManyFiles)),
            ("/a", Some(Warning::ManyFiles)),
            ("/d", Some(Warning::ManyFiles)),
        ] {
            assert_eq!(h.asked(path.as_bytes(), t), want, "{path}");
            // however long the user takes to answer
            t += 100_000;
            h.ended(t);
            t += RUN_GAP_MS - 1;
        }
        // a pause ends the run
        assert_eq!(h.asked(b"/e", t + 1), None);
    }

    #[test]
    fn a_denied_file_gets_a_warning_for_a_while() {
        let mut h = History::default();
        h.asked(b"/a", 0);
        h.ended(100);
        h.denied(b"/a", 100);
        assert_eq!(h.asked(b"/b", 200), None);
        assert_eq!(h.asked(b"/a", 100 + DENIED_MS - 1), Some(Warning::DeniedBefore));
        assert_eq!(h.asked(b"/a", 100 + DENIED_MS), None);
    }

    #[test]
    fn only_so_many_denials_are_remembered() {
        let mut h = History::default();
        for i in 0..=MAX_DENIED {
            h.denied(format!("/{i}").as_bytes(), 0);
        }
        assert_eq!(h.denied.len(), MAX_DENIED);
        assert_eq!(h.asked(b"/0", 1), None);
        assert_eq!(h.asked(format!("/{MAX_DENIED}").as_bytes(), 1), Some(Warning::DeniedBefore));
    }

    #[test]
    fn requests_without_a_path_are_left_out() {
        let mut h = History::default();
        h.denied(b"", 0);
        for t in 0..10 {
            assert_eq!(h.asked(b"", t), None);
        }
        assert!(h.run.is_empty() && h.denied.is_empty());
    }
}
