// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! The authority kernel (PLAN.md W2, P1): a permit that must exist before bytes reach a socket.
//!
//! The invariant is "every emitted byte passes plan → permit → ledger". This module is the
//! *permit* half: [`Permit`] has no public constructor, is minted only by [`Cx::authorize`],
//! carries the hazard class of the technique it authorises, and cannot be cloned, cached or
//! outlive the session that made it. A sender that insists on a permit therefore cannot be called
//! with a forged or absent one.
//!
//! The flow is short: build a lease from the run's policy, open a session, and mint one permit per
//! send. A sender that takes `&Permit<C>` cannot be called without one.
//!
//! ```
//! use network_scope_core::authority::{Cx, Lease, Observe};
//! use network_scope_core::core::Gate;
//! use network_scope_core::policy::{Policy, Technique};
//!
//! let gate = Gate::unlimited();
//! let effective = Policy::default().resolve();
//! let mut cx = Cx::new(&gate, Lease::unbounded(&effective));
//! let permit = cx.authorize::<Observe>(Technique::TcpConnect).unwrap();
//! assert_eq!(permit.seq(), 1);
//! ```
//!
//! ```compile_fail
//! use network_scope_core::authority::{Observe, Permit};
//! use network_scope_core::policy::Technique;
//! // The fields are private and there is no public constructor: a permit cannot be invented.
//! let _: Permit<'_, Observe> = Permit {
//!     _brand: Default::default(),
//!     _class: Default::default(),
//!     technique: Technique::TcpConnect,
//!     seq: 1,
//! };
//! ```
//!
//! ```compile_fail
//! use network_scope_core::authority::{Observe, Permit};
//! fn duplicate<'a>(p: &Permit<'a, Observe>) -> Permit<'a, Observe> {
//!     // `Permit` is not `Clone`: authority cannot be copied and kept.
//!     (*p).clone()
//! }
//! ```
//!
//! # Classes
//!
//! A class is a type, not a field: [`Observe`], [`Elicit`], [`Traverse`], [`Mutate`] and
//! [`OtRead`]. [`Cx::authorize`] refuses a technique whose [`crate::policy::Hazard`] is not the
//! class the caller asked for, so a call site that promises "this is read-only" gets a compile-time
//! type and a run-time check instead of a comment.
//!
//! # The lease
//!
//! A [`Lease`] is where the ceiling and the budget come from. The default lease is derived from
//! the run's policy and is unbounded in packets, because P2 says the default path must not add
//! ceremony. An attended engagement can hand in a [`Lease`] with a packet budget, and every permit
//! past it is refused with [`Denial::BudgetExhausted`].
use crate::policy::{Effective, Hazard, Technique};
use crate::sendlog::PacketKind;
use std::collections::BTreeSet;
use std::marker::PhantomData;

mod sealed {
    pub trait Sealed {}
}

/// The hazard class of a technique. Sealed: only the five types below implement it.
pub trait Class: sealed::Sealed {
    /// The hazard this class authorises.
    const HAZARD: Hazard;
}

/// Read-only, no state change.
#[derive(Clone, Copy, Debug)]
pub struct Observe;
/// May make the target act or log, no durable change.
#[derive(Clone, Copy, Debug)]
pub struct Elicit;
/// Reaches a network through a foothold or proxy.
#[derive(Clone, Copy, Debug)]
pub struct Traverse;
/// A durable change to the target application.
#[derive(Clone, Copy, Debug)]
pub struct Mutate;
/// A read-only industrial request.
#[derive(Clone, Copy, Debug)]
pub struct OtRead;

impl sealed::Sealed for Observe {}
impl sealed::Sealed for Elicit {}
impl sealed::Sealed for Traverse {}
impl sealed::Sealed for Mutate {}
impl sealed::Sealed for OtRead {}

impl Class for Observe {
    const HAZARD: Hazard = Hazard::Observe;
}
impl Class for Elicit {
    const HAZARD: Hazard = Hazard::Elicit;
}
impl Class for Traverse {
    const HAZARD: Hazard = Hazard::Traverse;
}
impl Class for Mutate {
    const HAZARD: Hazard = Hazard::Mutate;
}
impl Class for OtRead {
    const HAZARD: Hazard = Hazard::OtRead;
}

/// Why a permit was refused. Every variant is a value, so a refusal can be logged and reported.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    /// The technique ranks above the lease's ceiling.
    AboveCeiling {
        technique: Technique,
        ceiling: Hazard,
    },
    /// `--skip` named the technique.
    Skipped { technique: Technique },
    /// `--only` did not name the technique.
    NotSelected { technique: Technique },
    /// The technique needs a credential and the run's policy forbids credentials.
    CredentialsRequired { technique: Technique },
    /// The caller asked for a class the technique does not have.
    WrongClass {
        technique: Technique,
        asked: Hazard,
        is: Hazard,
    },
    /// The lease's packet budget is spent.
    BudgetExhausted { budget: u64 },
    /// The lease has expired.
    Expired,
}

impl Denial {
    pub const fn id(self) -> &'static str {
        match self {
            Self::AboveCeiling { .. } => "above-ceiling",
            Self::Skipped { .. } => "skipped",
            Self::NotSelected { .. } => "not-selected",
            Self::CredentialsRequired { .. } => "credentials-required",
            Self::WrongClass { .. } => "wrong-class",
            Self::BudgetExhausted { .. } => "budget-exhausted",
            Self::Expired => "lease-expired",
        }
    }
    /// A one-line explanation naming the dial that would change the answer.
    pub fn explain(self) -> String {
        match self {
            Self::AboveCeiling { technique, ceiling } => format!(
                "{} is {}, above the {} ceiling; raise it with --max-hazard {}",
                technique.id(),
                technique.hazard().id(),
                ceiling.id(),
                technique.hazard().id()
            ),
            Self::Skipped { technique } => {
                format!("{} is listed in --skip", technique.id())
            }
            Self::NotSelected { technique } => {
                format!("{} is not listed in --only", technique.id())
            }
            Self::CredentialsRequired { technique } => format!(
                "{} sends a credential and --no-credentials is in force; allow them with \
                 --credentials (or a preset that does)",
                technique.id()
            ),
            Self::WrongClass {
                technique,
                asked,
                is,
            } => format!(
                "{} is {}, not {}; the request asked for the wrong class",
                technique.id(),
                is.id(),
                asked.id()
            ),
            Self::BudgetExhausted { budget } => {
                format!("the lease allowed {budget} packets and they are spent")
            }
            Self::Expired => "the lease has expired; start a new run with a current lease".into(),
        }
    }
}

impl std::fmt::Display for Denial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.explain())
    }
}

impl std::error::Error for Denial {}

/// The policy selection a lease carries: the run's `--only`/`--skip` and the credential dial.
///
/// The ceiling alone is not the policy. Without this, a permit minted under `--skip http` looked
/// exactly like one minted under the default, so a sender could emit a technique the operator had
/// switched off. Every constructor that receives an [`Effective`] fills this in, so the mint
/// refuses a skipped, unselected or credential-bearing technique before any bytes move.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Selection {
    pub only: BTreeSet<Technique>,
    pub skip: BTreeSet<Technique>,
    pub credentials: bool,
}

impl Selection {
    /// The selection the resolved policy states.
    pub fn of(effective: &Effective) -> Self {
        Self {
            only: effective.only.clone(),
            skip: effective.skip.clone(),
            credentials: effective.credentials,
        }
    }
    /// Whether one technique may be minted from a lease carrying this selection.
    pub fn allows(&self, technique: Technique) -> Result<(), Denial> {
        if self.skip.contains(&technique) {
            return Err(Denial::Skipped { technique });
        }
        if !self.only.is_empty() && !self.only.contains(&technique) {
            return Err(Denial::NotSelected { technique });
        }
        if technique.needs_credentials() && !self.credentials {
            return Err(Denial::CredentialsRequired { technique });
        }
        Ok(())
    }
}

/// What a session may do: a ceiling, a packet budget, and a label for the record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lease {
    /// The hazard ceiling, taken from the run's policy unless the caller sets one.
    pub ceiling: Hazard,
    /// How many permits this lease may mint. `u64::MAX` for the default (unbounded) path.
    pub packets: u64,
    /// A short description for the ledger and the report.
    pub label: String,
    /// The technique selection the run's policy states. `None` allows every technique and is only
    /// for the internal helpers that have no policy of their own (an explicit one-shot send).
    pub selection: Option<Selection>,
}

impl Lease {
    /// The lease of a normal run: the policy's ceiling and no packet budget. This is what keeps
    /// P2 honest — the default path gains no new step and no limit.
    pub fn unbounded(effective: &Effective) -> Self {
        Self {
            ceiling: effective.ceiling,
            packets: u64::MAX,
            label: format!("policy {}", effective.preset.id()),
            selection: Some(Selection::of(effective)),
        }
    }
    /// A lease with a hard packet budget (an attended engagement).
    pub fn limited(effective: &Effective, packets: u64) -> Self {
        Self {
            ceiling: effective.ceiling,
            packets,
            label: format!("policy {}, {packets} packets", effective.preset.id()),
            selection: Some(Selection::of(effective)),
        }
    }
    /// An unbounded lease for exactly one explicitly named technique, with no policy attached. Used
    /// where the caller has no [`Effective`] (an internal helper such as `passive::start`).
    pub fn explicit(technique: Technique) -> Self {
        Self {
            ceiling: technique.hazard(),
            packets: u64::MAX,
            label: format!("explicit {}", technique.id()),
            selection: None,
        }
    }
    /// The lease of a command the user typed (`wol`, `dcp`, `ot-read`). The ceiling is raised to
    /// the technique's own class, because naming the command is the consent — the same rule
    /// [`Effective::allows_explicit`] states for the scan-level dials. The budget stays unbounded;
    /// nothing about an explicit command becomes a workflow.
    pub fn for_explicit(effective: &Effective, technique: Technique) -> Self {
        let hazard = technique.hazard();
        let mut lease = Self::explicit(technique);
        if effective.ceiling.rank() > hazard.rank() {
            lease.ceiling = effective.ceiling;
        }
        // An explicit command is its own consent for the ceiling and for the credential dial; a
        // deliberate `--skip` still refuses, because the operator contradicted themselves and the
        // answer has to be visible instead of silent.
        lease.selection = Some(Selection {
            only: BTreeSet::new(),
            skip: effective.skip.clone(),
            credentials: true,
        });
        lease
    }
}

/// The mint. One per session; holds the lease and the count of permits issued.
pub struct Cx<'a> {
    gate: &'a crate::core::Gate,
    lease: Lease,
    issued: u64,
}

impl<'a> Cx<'a> {
    pub fn new(gate: &'a crate::core::Gate, lease: Lease) -> Self {
        Self {
            gate,
            lease,
            issued: 0,
        }
    }
    pub fn lease(&self) -> &Lease {
        &self.lease
    }
    /// The gate the session writes through; a sender that also needs a rate token takes it here.
    pub fn gate(&self) -> &'a crate::core::Gate {
        self.gate
    }
    /// Authorises one use of `technique` as class `C`, or explains why not.
    ///
    /// The class check is what stops a caller from dressing a mutation as an observation: the
    /// permit type is `Permit<C>`, and `C` must match the technique's own hazard.
    pub fn authorize<C: Class>(&mut self, technique: Technique) -> Result<Permit<'a, C>, Denial> {
        let hazard = technique.hazard();
        if hazard != C::HAZARD {
            return Err(Denial::WrongClass {
                technique,
                asked: C::HAZARD,
                is: hazard,
            });
        }
        if let Some(selection) = &self.lease.selection {
            selection.allows(technique)?;
        }
        if hazard.rank() > self.lease.ceiling.rank() {
            return Err(Denial::AboveCeiling {
                technique,
                ceiling: self.lease.ceiling,
            });
        }
        if self.issued >= self.lease.packets {
            return Err(Denial::BudgetExhausted {
                budget: self.lease.packets,
            });
        }
        self.issued += 1;
        Ok(Permit {
            _brand: PhantomData,
            _class: PhantomData,
            technique,
            seq: self.issued,
        })
    }
}

/// Authority to perform one send of class `C`. No public constructor, not `Clone`, tied to the
/// session's lifetime, and carrying the technique so the ledger can record what was authorised.
pub struct Permit<'a, C: Class> {
    _brand: PhantomData<&'a mut ()>,
    _class: PhantomData<C>,
    technique: Technique,
    seq: u64,
}

/// Proof that the policy allowed one technique, without a borrow (see [`Permit::allowed`]).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Allowed(Technique);

impl Allowed {
    /// The decision for a technique under `policy`, for the low-level senders that have a policy
    /// at hand but no `Cx` of their own (a blocking thread, a captured closure).
    #[allow(dead_code)] // used where a policy is at hand; today the plan decides first
    pub(crate) fn from_policy(
        policy: &crate::policy::Policy,
        technique: Technique,
    ) -> Result<Self, String> {
        let gate = crate::core::Gate::unlimited();
        let effective = policy.resolve();
        let mut cx = Cx::new(&gate, Lease::unbounded(&effective));
        cx.authorize::<crate::authority::Observe>(technique)
            .map(|permit| permit.allowed())
            .map_err(|denial| denial.explain())
    }
    /// The decision an explicit command carries: the operator asked for this technique by name.
    pub(crate) fn explicit(technique: Technique) -> Self {
        Self(technique)
    }
    pub fn technique(self) -> Technique {
        self.0
    }
    pub fn id(self) -> &'static str {
        self.0.id()
    }
}

impl std::fmt::Debug for Allowed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Allowed({})", self.0.id())
    }
}

#[cfg(test)]
impl Allowed {
    /// A token for tests that drive a low-level sender directly.
    pub(crate) fn for_test(technique: Technique) -> Self {
        Self(technique)
    }
}

impl<C: Class> std::fmt::Debug for Permit<'_, C> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Permit({} as {}, seq {})",
            self.technique.id(),
            C::HAZARD.id(),
            self.seq
        )
    }
}

impl<C: Class> Permit<'_, C> {
    /// Minted by [`Cx::authorize`] or [`crate::core::Gate::authorize`]; never by a caller.
    pub(crate) fn issue(technique: Technique, seq: u64) -> Self {
        Self {
            _brand: PhantomData,
            _class: PhantomData,
            technique,
            seq,
        }
    }
    /// The technique this permit authorises.
    /// The policy decision this permit carries, in a form that can cross into a blocking closure.
    ///
    /// A [`Permit`] borrows the `Cx` that minted it, so it cannot be moved into `spawn_blocking`.
    /// `Allowed` is the same decision without the borrow: it proves which technique the policy
    /// allowed and nothing else (the rate limit and the sent-log record stay with the `Gate` at the
    /// call site). It is `Copy` and it cannot be constructed outside this module.
    pub fn allowed(&self) -> Allowed {
        Allowed(self.technique)
    }

    pub fn technique(&self) -> Technique {
        self.technique
    }
    /// The hazard class it was minted for.
    pub fn class(&self) -> Hazard {
        C::HAZARD
    }
    /// Its position in the session (1-based), for the ledger.
    pub fn seq(&self) -> u64 {
        self.seq
    }
}

/// The permit classes that may drive the raw capture sink (`Capture::send`): observations and
/// read-only industrial frames. A raw frame is a hand-built packet, so the set is deliberately
/// narrow — an `Elicit` or `Mutate` technique goes out through a normal socket, where the
/// request is a value of an allow-listed type rather than bytes.
///
/// This is a sealed trait implemented for two permit types and nothing else: a caller cannot
/// implement it for a fabricated type, and `Capture::send` accepts `&impl RawClass`.
pub trait RawClass: raw_sealed::Sealed {}

mod raw_sealed {
    pub trait Sealed {}
}

impl raw_sealed::Sealed for Permit<'_, Observe> {}
impl raw_sealed::Sealed for Permit<'_, OtRead> {}
impl RawClass for Permit<'_, Observe> {}
impl RawClass for Permit<'_, OtRead> {}

/// The packet kind a technique puts on the wire, for a sender that wants to record under the same
/// name the plan uses. `None` for a technique that composes other packets instead of emitting its
/// own (a script, OS inference, JARM and favicon are extras on a connection the scan already
/// makes).
pub fn packet_kind(technique: Technique) -> Option<PacketKind> {
    // One technique shares a packet kind with another: a Modbus content read is the same
    // `ot-request` on the wire as identification, and only the detail differs.
    if technique == Technique::OtContentRead {
        return Some(PacketKind::OtRequest);
    }
    PacketKind::ALL
        .into_iter()
        .find(|k| Technique::of_packet(*k) == technique)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{Policy, PolicyPreset};

    fn cx<'a>(gate: &'a crate::core::Gate, preset: PolicyPreset) -> Cx<'a> {
        let effective = Policy {
            preset,
            ..Default::default()
        }
        .resolve();
        Cx::new(gate, Lease::unbounded(&effective))
    }

    #[test]
    fn an_observe_technique_gets_an_observe_permit_and_a_mutation_is_refused() {
        let gate = crate::core::Gate::unlimited();
        let mut cx = cx(&gate, PolicyPreset::Strict);
        assert!(cx.authorize::<Observe>(Technique::TcpConnect).is_ok());
        // A mutation under an observe ceiling is refused by the ceiling, not by the class.
        let denial = cx.authorize::<Mutate>(Technique::Wol).unwrap_err();
        assert!(matches!(denial, Denial::AboveCeiling { .. }), "{denial:?}");
        assert!(denial.explain().contains("--max-hazard mutate"));
        // The class check refuses a caller who asks for the wrong class.
        let denial = cx.authorize::<Mutate>(Technique::TcpConnect).unwrap_err();
        assert_eq!(
            denial,
            Denial::WrongClass {
                technique: Technique::TcpConnect,
                asked: Hazard::Mutate,
                is: Hazard::Observe
            }
        );
    }

    #[test]
    fn an_ot_read_needs_the_ot_class_and_ranks_with_observe() {
        let gate = crate::core::Gate::unlimited();
        let mut cx = cx(&gate, PolicyPreset::Strict);
        assert!(
            cx.authorize::<Observe>(Technique::OtContentRead).is_err(),
            "an OT read is not an Observe class request"
        );
        assert!(cx.authorize::<OtRead>(Technique::OtContentRead).is_ok());
        assert_eq!(Denial::Expired.id(), "lease-expired");
    }

    #[test]
    fn an_explicit_command_gets_a_lease_that_allows_its_own_technique() {
        let effective = Policy {
            preset: PolicyPreset::Strict,
            ..Default::default()
        }
        .resolve();
        // Wake-on-LAN is a mutation, above a strict ceiling, but typing the command is consent.
        let lease = Lease::for_explicit(&effective, Technique::Wol);
        assert_eq!(lease.ceiling, Hazard::Mutate);
        assert_eq!(lease.label, "explicit wol");
        // A technique below the ceiling does not lower it.
        let lease = Lease::for_explicit(&effective, Technique::TcpConnect);
        assert_eq!(lease.ceiling, Hazard::Observe);
    }

    #[test]
    fn a_limited_lease_runs_out_after_its_budget() {
        let gate = crate::core::Gate::unlimited();
        let effective = Policy::default().resolve();
        let mut cx = Cx::new(&gate, Lease::limited(&effective, 2));
        assert!(cx.authorize::<Observe>(Technique::TcpConnect).is_ok());
        assert!(cx.authorize::<Observe>(Technique::IcmpEcho).is_ok());
        let denial = cx.authorize::<Observe>(Technique::Dns).unwrap_err();
        assert_eq!(denial, Denial::BudgetExhausted { budget: 2 });
        assert!(denial.explain().contains("2 packets"));
    }

    #[test]
    fn the_default_lease_is_unbounded_and_names_the_policy() {
        let effective = Policy::default().resolve();
        let lease = Lease::unbounded(&effective);
        assert_eq!(lease.packets, u64::MAX);
        assert_eq!(lease.ceiling, Hazard::Elicit);
        assert_eq!(lease.label, "policy standard");
        assert_eq!(
            Lease::limited(&effective, 10).label,
            "policy standard, 10 packets"
        );
    }

    #[test]
    fn permits_are_numbered_per_session() {
        let gate = crate::core::Gate::unlimited();
        let mut cx = cx(&gate, PolicyPreset::Standard);
        let a = cx.authorize::<Observe>(Technique::TcpConnect).unwrap();
        let b = cx.authorize::<Observe>(Technique::Dns).unwrap();
        assert_eq!((a.seq(), b.seq()), (1, 2));
        assert_eq!(a.technique(), Technique::TcpConnect);
        assert_eq!(b.class(), Hazard::Observe);
    }

    #[test]
    fn a_technique_maps_to_the_packet_kind_the_plan_uses() {
        assert_eq!(
            packet_kind(Technique::TcpConnect),
            Some(PacketKind::TcpConnect)
        );
        assert_eq!(
            packet_kind(Technique::OtContentRead),
            Some(PacketKind::OtRequest)
        );
        assert_eq!(packet_kind(Technique::Script), None);
    }

    #[test]
    fn a_skipped_technique_cannot_be_minted() {
        let gate = crate::core::Gate::unlimited();
        let effective = Policy {
            skip: vec![Technique::Http],
            ..Default::default()
        }
        .resolve();
        let mut cx = Cx::new(&gate, Lease::unbounded(&effective));
        assert_eq!(
            cx.authorize::<Observe>(Technique::Http).err(),
            Some(Denial::Skipped {
                technique: Technique::Http
            })
        );
        // A skip also refuses an explicit command: `wol --skip wol` is a contradiction, not a
        // silent success.
        let explicit = Policy {
            skip: vec![Technique::Wol],
            ..Default::default()
        }
        .resolve();
        let lease = Lease::for_explicit(&explicit, Technique::Wol);
        let mut cx = Cx::new(&gate, lease);
        let denial = cx.authorize::<Mutate>(Technique::Wol).unwrap_err();
        assert!(denial.explain().contains("--skip"), "{denial:?}");
    }

    #[test]
    fn only_refuses_the_techniques_it_does_not_name() {
        let gate = crate::core::Gate::unlimited();
        let effective = Policy {
            only: vec![Technique::Http],
            ..Default::default()
        }
        .resolve();
        let mut cx = Cx::new(&gate, Lease::unbounded(&effective));
        assert!(cx.authorize::<Observe>(Technique::Http).is_ok());
        assert_eq!(
            cx.authorize::<Observe>(Technique::Tls).err(),
            Some(Denial::NotSelected {
                technique: Technique::Tls
            })
        );
    }

    #[test]
    fn the_credential_dial_is_checked_at_the_mint() {
        let gate = crate::core::Gate::unlimited();
        let effective = Policy {
            credentials: Some(false),
            ..Default::default()
        }
        .resolve();
        let mut cx = Cx::new(&gate, Lease::unbounded(&effective));
        let denial = cx.authorize::<Elicit>(Technique::LdapBind).unwrap_err();
        assert_eq!(
            denial,
            Denial::CredentialsRequired {
                technique: Technique::LdapBind
            }
        );
        assert!(denial.explain().contains("--credentials"));
        // A non-credentialed technique is unaffected.
        assert!(cx.authorize::<Observe>(Technique::TcpConnect).is_ok());
    }
}
