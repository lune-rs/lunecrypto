//! lunecrypto-core — the contract every lunecrypto backend and facade builds on.
//!
//! Owns the error type, secret containers, the randomness trait, typed keys, the
//! algorithm-family traits and the wire formats. It depends on no other lunecrypto
//! crate and names no vendor cryptography crate.
//!
//! Status: skeleton. The contract lands in the next step.
#![no_std]
extern crate alloc;
