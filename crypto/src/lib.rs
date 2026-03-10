//! # Arena Crypto
//!
//! WASI host capability for secp256k1 cryptographic operations.
//!
//! Private keys never leave the host — the guest (and any AI agent calling
//! into it) can only reference keys by opaque ID.

#![forbid(unsafe_code)]

#[cfg(target_arch = "wasm32")]
mod guest;
#[cfg(target_arch = "wasm32")]
pub use guest::*;

#[cfg(not(target_arch = "wasm32"))]
mod host;
#[cfg(not(target_arch = "wasm32"))]
pub use host::*;
