//! The request model: judges whether a request looks unlike normal use, so
//! that the dongle can warn and ask for a longer press. It never approves
//! or denies by itself.
//!
//! - `features`: the request text and the dongle's memory -> a window of integers;
//! - `net`: the 8-bit network over that window -> a score.
//!
//! Both are integer only and match the Python reference in `model/` bit for bit.

pub mod features;
pub mod net;

#[cfg(test)]
mod tests;
