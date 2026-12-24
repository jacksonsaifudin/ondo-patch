//! ONDO Patch: compile one human correction into a deterministic,
//! executable rule at the tool-call boundary.
//!
//! A correction such as "bank-account changes from email need a
//! callback to the number already on file" becomes a small JSON rule
//! that is checked, the same way every time, before a tool call runs.
//! The rule is data a person can read, diff, approve, expire, and
//! revoke, and it is enforced identically on every call.

pub mod compile;
pub mod demo;
pub mod document;
pub mod eval;
pub mod hash;
pub mod io;
pub mod json;
pub mod time;
