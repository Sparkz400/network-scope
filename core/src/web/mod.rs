// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! The web application plane (PLAN.md W6).
//!
//! The engine already parses HTTP responses and detects services. This module is the part that
//! *acts* on a web application: a client that fetches, a jar that keeps a session, URL handling that
//! follows redirects without leaving scope, and — in the increments that follow — a spider, a
//! discovery pass and the vulnerability oracles.
//!
//! Every request goes through the same authority path as the scanner's other senders: the client
//! takes a [`crate::authority::Permit`] of the `Observe` class and writes through
//! [`crate::wire::write_all`], so a crawler cannot send anything the policy did not allow and the
//! sent log records what it did.
pub mod client;
pub mod cookies;
pub mod discover;
pub mod h2;
pub mod mutate;
pub mod spider;
pub mod url;

pub use client::{Client, Options, Request, Response};
pub use cookies::Jar;
pub use spider::{Config as SpiderConfig, Crawl};
pub use url::{Scheme, Url};
