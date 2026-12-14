// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! Kerberos (PLAN.md W8): what a domain controller answers before anyone authenticates.
//!
//! The useful question for a red teamer and a blue teamer is the same one: **which accounts does the
//! KDC answer without pre-authentication?** Those are the AS-REP-roastable ones — an attacker asks
//! for a ticket and gets a blob encrypted with the user's password-derived key, offline-crackable.
//! This module asks the question and **never keeps the answer's encrypted part**: the AS-REP is
//! detected by its presence, not decrypted (D6). Capturing a hash is a separate, opt-in path that
//! belongs to the vault, and nothing here can produce one.
//!
//! # What is sent
//!
//! One `AS-REQ` with no `PA-DATA` (no pre-authentication), for one candidate principal. Over UDP by
//! default with a TCP fallback when the KDC says the answer is too big. It is an `Elicit` action:
//! a guess that the KDC answers, not a mutation, and the sent log records it as `auth-bind` with
//! the principal.
//!
//! # Reading the answers
//!
//! | Answer | Meaning |
//! | --- | --- |
//! | `AS-REP` (application 11) | the account exists **and** has pre-authentication disabled — roastable |
//! | `KRB-ERROR 25` (`PREAUTH_REQUIRED`) | the account exists; pre-authentication is on |
//! | `KRB-ERROR 6` (`C_PRINCIPAL_UNKNOWN`) | no such principal |
//!
//! The middle answer is an **account-existence oracle** as much as the first is a finding, and the
//! report says so: an operator running this against a production domain is generating logon events
//! that a defender can see.
pub mod adcs;
pub mod asreq;
pub mod capture;
pub mod directory;

pub use adcs::{Report as AdcsReport, Template};
pub use asreq::{Verdict, exchange_asreq, kerberos_time};
pub use capture::{Capture, Report as CaptureReport};
pub use directory::{Account, Roast};
