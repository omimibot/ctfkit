//! Byte-oriented CTF utilities.
//! ```
//! assert_eq!(ctfkit::decode::chain("b64d", b"SGk").unwrap(), b"Hi");
//! ```
#![forbid(unsafe_code)]
#![deny(missing_docs)]
pub mod decode;
pub mod hash;
pub mod hex;
pub mod magic;
pub mod strings;
