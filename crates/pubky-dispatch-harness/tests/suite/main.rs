//! Integration tests for `pubky-dispatch-harness`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[macro_use]
mod common;

mod admission_wait;
mod delivery_inventory;
mod input_completion;
mod invitation_delivery;
mod long_away;
mod record_current;
mod record_heads;
mod record_lifetime;
mod replay_clock;
mod service;
mod strict_zero;
mod trusted_time;
