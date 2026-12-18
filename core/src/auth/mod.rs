// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! Authenticated checks (PLAN.md W5) and the lockout preflight (D7).
//!
//! An authenticated check is a single bind: it proves whether one credential works, and it is
//! `Elicit` — a guess that a server answers. A **spray** is different: many guesses against many
//! accounts, and it is the thing that locks an organisation out of its own domain.
//!
//! So the spray path is gated by a preflight that will not run without knowing the lockout policy
//! of the domain being tested. The rule is deliberately blunt:
//!
//! - **unknown policy → refuse**, with the flag that asserts one;
//! - **known threshold `n` → at most `n - 1` attempts per account**, because a policy that locks at
//!   `n` must never be reached by this tool;
//! - **lockout disabled → allowed**, but still bounded by the total budget the operator set.
//!
//! The preflight is a pure function over numbers, so the arithmetic that keeps an organisation
//! online is unit-tested rather than trusted.
pub mod ldap;
pub mod ntlm;
pub mod smb;

use std::collections::BTreeMap;

use crate::policy::{Denial, Effective, Technique};

/// Where the lockout numbers came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// Read from the domain itself (an anonymous LDAP policy read).
    DomainPolicy,
    /// The operator asserted the numbers on the command line.
    OperatorAsserted,
}

impl Source {
    pub const fn id(self) -> &'static str {
        match self {
            Self::DomainPolicy => "domain-policy",
            Self::OperatorAsserted => "operator-asserted",
        }
    }
}

/// What the domain does to an account after failed attempts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lockout {
    /// Failed attempts that trigger a lockout, or `None` when lockout is disabled (threshold 0).
    pub threshold: Option<u32>,
    /// The observation window in minutes, when the policy pairs a window with the threshold.
    pub window_minutes: Option<u32>,
    pub source: Source,
}

impl Lockout {
    /// The policy a domain has when it is configured the way Windows does by default: lock after
    /// some attempts. Callers state this explicitly; the preflight never assumes it.
    pub fn asserted(threshold: Option<u32>, window_minutes: Option<u32>) -> Self {
        Self {
            threshold,
            window_minutes,
            source: Source::OperatorAsserted,
        }
    }
    /// How many attempts this tool may make against one account: one less than the threshold, and
    /// never zero (a threshold of 1 means the tool may not try at all).
    pub fn safe_attempts_per_account(&self) -> u32 {
        match self.threshold {
            Some(n) => n.saturating_sub(1),
            None => u32::MAX,
        }
    }
    /// A one-line description for the report.
    pub fn describe(&self) -> String {
        match self.threshold {
            Some(n) => format!(
                "lockout after {n} attempt(s){}, {}",
                self.window_minutes
                    .map_or_else(String::new, |w| format!(" in {w} minute(s)")),
                self.source.id()
            ),
            None => format!("lockout disabled ({})", self.source.id()),
        }
    }
}

/// What the operator asks a spray to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SprayOptions {
    /// Attempts per account the operator allows (lowered further by the lockout policy).
    pub per_account: u32,
    /// Total attempts across the whole spray.
    pub total: u32,
}

impl Default for SprayOptions {
    fn default() -> Self {
        // A spray that does not say how hard to push gets one attempt per account: enough to tell
        // whether a default password is in use, never enough to lock an account out.
        Self {
            per_account: 1,
            total: 32,
        }
    }
}

/// Why a spray was refused before it started.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub reason: String,
    /// The change that would allow it, named as a flag.
    pub fix: String,
}

impl Refusal {
    pub fn explain(&self) -> String {
        format!("The spray was not started: {} ({}).", self.reason, self.fix)
    }
}

/// An approved spray: the numbers the runtime must not exceed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    pub accounts: usize,
    pub per_account: u32,
    pub total: u32,
    pub lockout: Lockout,
}

impl Plan {
    /// The text a report or a dry run shows before the first attempt.
    pub fn describe(&self) -> String {
        format!(
            "{} account(s), at most {} attempt(s) per account and {} in total; {}",
            self.accounts,
            self.per_account,
            self.total,
            self.lockout.describe()
        )
    }
    /// A runtime ledger of what the plan has already spent, so the plan is enforced as traffic is
    /// sent rather than only computed once.
    pub fn ledger(&self) -> Ledger {
        Ledger {
            plan: self.clone(),
            per_account: BTreeMap::new(),
            total: 0,
        }
    }
}

/// Enforces a [`Plan`] while attempts are made.
#[derive(Clone, Debug)]
pub struct Ledger {
    plan: Plan,
    per_account: BTreeMap<String, u32>,
    total: u32,
}

impl Ledger {
    /// Counts one attempt against `account`; refuses when the plan would be exceeded.
    pub fn record(&mut self, account: &str) -> Result<u32, Refusal> {
        let spent = self.per_account.get(account).copied().unwrap_or(0);
        if spent >= self.plan.per_account {
            return Err(Refusal {
                reason: format!("{account} already has {spent} attempt(s) in this spray"),
                fix: "stop spraying that account; it is the lockout risk".into(),
            });
        }
        if self.total >= self.plan.total {
            return Err(Refusal {
                reason: format!("the spray already sent {} attempt(s)", self.total),
                fix: "raise --attempts only with the lockout policy in hand".into(),
            });
        }
        *self.per_account.entry(account.to_string()).or_insert(0) += 1;
        self.total += 1;
        Ok(self.total)
    }
    pub fn total(&self) -> u32 {
        self.total
    }
    pub fn spent_on(&self, account: &str) -> u32 {
        self.per_account.get(account).copied().unwrap_or(0)
    }
}

/// The preflight: decides, before any packet, whether a spray may run at all and how hard.
///
/// `lockout` is `None` when the policy is unknown, which is the common case for an operator who has
/// not read it yet. That is a refusal, not a default.
pub fn preflight(
    lockout: Option<Lockout>,
    accounts: usize,
    options: SprayOptions,
) -> Result<Plan, Refusal> {
    if accounts == 0 {
        return Err(Refusal {
            reason: "there are no accounts to try".into(),
            fix: "give at least one credential".into(),
        });
    }
    let Some(lockout) = lockout else {
        return Err(Refusal {
            reason: "the domain's lockout policy is unknown".into(),
            fix: "read it first, then assert it with --lockout-threshold N (or --lockout-threshold 0 \
                  when the domain disables lockout)"
                .into(),
        });
    };
    let cap = lockout.safe_attempts_per_account();
    if cap == 0 {
        return Err(Refusal {
            reason: format!(
                "the lockout threshold is {}: a single attempt can lock an account",
                lockout.threshold.unwrap_or(0)
            ),
            fix: "do not spray this domain; use one known credential instead".into(),
        });
    }
    let per_account = options.per_account.min(cap).max(1);
    let total = options.total.max(1);
    Ok(Plan {
        accounts,
        per_account,
        total,
        lockout,
    })
}

/// Reads the lockout assertion shared by every credentialed command.
///
/// The threshold is the one flag that turns an unknown policy into a known one; the window only
/// qualifies it. `None` means the operator asserted nothing, which the preflight refuses.
pub fn lockout_from(
    threshold: Option<&str>,
    window: Option<&str>,
) -> Result<Option<Lockout>, String> {
    let Some(threshold) = threshold else {
        return Ok(None);
    };
    let threshold: u32 = threshold.trim().parse().map_err(|_| {
        "Invalid --lockout-threshold (a number; 0 means the domain disables lockout)".to_string()
    })?;
    let window: u32 = match window {
        Some(text) => text.trim().parse().map_err(|_| {
            "Invalid --lockout-window (a whole number of minutes; omit it when the policy has none)"
                .to_string()
        })?,
        None => 0,
    };
    Ok(Some(Lockout::asserted(
        (threshold != 0).then_some(threshold),
        (window != 0).then_some(window),
    )))
}

/// The one preflight a credentialed command runs.
///
/// The policy dial is checked first: a technique the run may not use is refused regardless of the
/// numbers. Then the D7 arithmetic decides how many attempts the domain tolerates. Both `auth-check`
/// and the credentialed `kerberos directory`/`adcs` paths go through this, so the two cannot drift.
pub fn preflight_credentialed(
    lockout: Option<Lockout>,
    technique: Technique,
    effective: &Effective,
    accounts: usize,
    options: SprayOptions,
) -> Result<Plan, String> {
    effective
        .allows(technique)
        .map_err(|denial: Denial| denial.explain(technique, effective.ceiling))?;
    preflight(lockout, accounts, options).map_err(|refusal| refusal.explain())
}

/// Refuses more than one attempt per account when the asserted policy has no observation window.
///
/// A threshold and its window are one policy, and this program does not track the window across
/// invocations: spreading attempts over an untracked period is not fewer attempts. One attempt per
/// account stays available without the flag, because that is the documented single-check path.
pub fn require_window_for_repeats(
    lockout: Option<&Lockout>,
    per_account: u32,
) -> Result<(), String> {
    if per_account > 1 && lockout.is_some_and(|policy| policy.window_minutes.is_none()) {
        return Err(
            "more than one attempt per account needs --lockout-window: the lockout threshold and \
             its observation window are one policy, and this run does not track the window between \
             invocations"
                .into(),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unknown_policy_refuses_and_names_the_flag() {
        let refusal = preflight(None, 3, SprayOptions::default()).unwrap_err();
        assert!(refusal.reason.contains("unknown"), "{}", refusal.reason);
        assert!(
            refusal.fix.contains("--lockout-threshold"),
            "{}",
            refusal.fix
        );
        assert!(refusal.explain().contains("not started"));
    }

    #[test]
    fn a_threshold_of_one_refuses_any_spray() {
        let refusal = preflight(
            Some(Lockout::asserted(Some(1), Some(30))),
            1,
            SprayOptions::default(),
        )
        .unwrap_err();
        assert!(
            refusal.reason.contains("single attempt"),
            "{}",
            refusal.reason
        );
        assert!(refusal.fix.contains("one known credential"));
    }

    #[test]
    fn the_per_account_cap_is_one_below_the_threshold() {
        let plan = preflight(
            Some(Lockout::asserted(Some(5), Some(30))),
            4,
            SprayOptions {
                per_account: 9,
                total: 100,
            },
        )
        .unwrap();
        assert_eq!(plan.per_account, 4, "5 - 1 attempts per account");
        assert_eq!(plan.accounts, 4);
        assert!(plan.describe().contains("lockout after 5"));
    }

    #[test]
    fn the_operator_can_ask_for_fewer_than_the_cap() {
        let plan = preflight(
            Some(Lockout::asserted(Some(10), None)),
            2,
            SprayOptions {
                per_account: 2,
                total: 4,
            },
        )
        .unwrap();
        assert_eq!(plan.per_account, 2);
    }

    #[test]
    fn a_disabled_lockout_is_allowed_but_still_bounded() {
        let plan = preflight(
            Some(Lockout::asserted(None, None)),
            10,
            SprayOptions {
                per_account: 50,
                total: 7,
            },
        )
        .unwrap();
        assert_eq!(plan.per_account, 50);
        assert_eq!(plan.total, 7);
        assert!(plan.describe().contains("lockout disabled"));
    }

    #[test]
    fn the_ledger_enforces_both_limits() {
        let plan = preflight(
            Some(Lockout::asserted(Some(3), None)),
            2,
            SprayOptions {
                per_account: 5,
                total: 3,
            },
        )
        .unwrap();
        assert_eq!(plan.per_account, 2, "threshold 3 means at most 2");
        let mut ledger = plan.ledger();
        assert_eq!(ledger.record("a").unwrap(), 1);
        assert_eq!(ledger.record("a").unwrap(), 2);
        let refused = ledger.record("a").unwrap_err();
        assert!(
            refused.reason.contains("already has 2"),
            "{}",
            refused.reason
        );
        assert_eq!(ledger.record("b").unwrap(), 3);
        // The total cap is reached before b's per-account cap.
        let refused = ledger.record("b").unwrap_err();
        assert!(refused.reason.contains("attempt(s)"), "{}", refused.reason);
        assert_eq!(ledger.spent_on("a"), 2);
        assert_eq!(ledger.total(), 3);
    }

    #[test]
    fn no_accounts_is_refused_before_the_policy_is_considered() {
        let refusal = preflight(None, 0, SprayOptions::default()).unwrap_err();
        assert!(refusal.reason.contains("no accounts"));
    }

    #[test]
    fn the_default_options_are_the_gentlest_ones() {
        let options = SprayOptions::default();
        assert_eq!(options.per_account, 1);
        let plan = preflight(Some(Lockout::asserted(Some(5), None)), 3, options).unwrap();
        assert_eq!(plan.per_account, 1);
    }

    #[test]
    fn the_lockout_flags_are_read_the_same_way_everywhere() {
        assert_eq!(lockout_from(None, None).unwrap(), None);
        let asserted = lockout_from(Some("5"), Some("30")).unwrap().unwrap();
        assert_eq!(asserted.threshold, Some(5));
        assert_eq!(asserted.window_minutes, Some(30));
        // 0 means "disabled" for the threshold and "none" for the window.
        let disabled = lockout_from(Some("0"), None).unwrap().unwrap();
        assert_eq!(disabled.threshold, None);
        assert_eq!(disabled.window_minutes, None);
        for (threshold, window) in [(Some("many"), None), (Some("5"), Some("soon"))] {
            let error = lockout_from(threshold, window).unwrap_err();
            assert!(error.contains("--lockout-"), "{error}");
        }
    }

    #[test]
    fn the_credentialed_preflight_checks_the_policy_before_the_numbers() {
        let effective = crate::policy::Policy {
            credentials: Some(false),
            ..Default::default()
        }
        .resolve();
        let error = preflight_credentialed(
            Some(Lockout::asserted(Some(5), Some(30))),
            Technique::LdapBind,
            &effective,
            1,
            SprayOptions::default(),
        )
        .unwrap_err();
        assert!(error.contains("needs credentials"), "{error}");
        // With credentials allowed, the numbers decide.
        let effective = Effective::default();
        assert!(
            preflight_credentialed(
                None,
                Technique::LdapBind,
                &effective,
                1,
                SprayOptions::default()
            )
            .unwrap_err()
            .contains("unknown")
        );
        let plan = preflight_credentialed(
            Some(Lockout::asserted(Some(3), Some(30))),
            Technique::LdapBind,
            &effective,
            1,
            SprayOptions::default(),
        )
        .unwrap();
        assert_eq!(plan.per_account, 1, "one bind, and the cap allows it");
    }

    #[test]
    fn repeated_attempts_need_a_window_and_a_single_attempt_does_not() {
        let no_window = Lockout::asserted(Some(5), None);
        let with_window = Lockout::asserted(Some(5), Some(30));
        assert!(require_window_for_repeats(Some(&no_window), 1).is_ok());
        let error = require_window_for_repeats(Some(&no_window), 2).unwrap_err();
        assert!(error.contains("--lockout-window"), "{error}");
        assert!(require_window_for_repeats(Some(&with_window), 2).is_ok());
        // An unknown policy is the preflight's refusal, not this one.
        assert!(require_window_for_repeats(None, 2).is_ok());
    }
}
