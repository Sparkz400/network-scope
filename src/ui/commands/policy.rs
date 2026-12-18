// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! `policy list` and `policy show`: the technique registry (PLAN.md W1) and what the policy on
//! the command line would allow.
//!
//! `list` is what the error messages point at: every technique id, its category, its hazard and
//! whether only an explicit command sends it. `show` resolves the same dials a scan would
//! (`--policy`, `--max-hazard`, `--only`, `--skip`, `--credentials`, `--oob`, `--cleanup`) and
//! prints, per technique, on or off with the reason and the flag that would change it.
use crate::{
    policy,
    ui::{Ctx, args::policy_from_options, output},
};

pub(super) fn run(ctx: &mut Ctx) -> Result<(), String> {
    match ctx.pos.first().map(String::as_str).unwrap_or("show") {
        "list" => output(&list(), &ctx.opts),
        "show" => output(&show(&ctx.opts)?, &ctx.opts),
        other => Err(format!(
            "policy: unknown subcommand {other}; use `policy list` or `policy show`"
        )),
    }
}

/// Every technique, one line each: id, category, hazard, and whether it is standalone.
pub(super) fn list() -> String {
    let mut out =
        String::from("ID               CATEGORY        HAZARD    SEND BY     DESCRIPTION\n");
    for t in policy::Technique::ALL {
        out.push_str(&format!(
            "{:<16} {:<15} {:<9} {:<11} {}\n",
            t.id(),
            t.category().id(),
            t.hazard().id(),
            if t.standalone() { "command" } else { "scan" },
            t.description()
        ));
    }
    out
}

/// The resolved policy and every technique's verdict.
fn show(opts: &std::collections::BTreeMap<String, String>) -> Result<String, String> {
    let p = policy_from_options(opts)?;
    let e = p.resolve();
    let mut out = format!(
        "policy {} — {}; ceiling {}; credentials {}; out-of-band {}; cleanup {}\n",
        e.preset.id(),
        e.preset.describe(),
        e.ceiling.id(),
        if e.credentials { "allowed" } else { "off" },
        if e.oob { "allowed" } else { "off" },
        e.cleanup.id()
    );
    if e.forces_safe_mode() {
        out.push_str("Safe Mode: forced on by the observe ceiling\n");
    }
    out.push_str("\nID               VERDICT  WHY\n");
    for (t, verdict) in e.explain() {
        match verdict {
            Ok(()) => out.push_str(&format!("{:<16} on\n", t.id())),
            Err(why) => out.push_str(&format!("{:<16} off      {why}\n", t.id())),
        }
    }
    Ok(out.trim_end().to_string())
}

#[cfg(test)]
mod tests {
    use crate::ui::{ExitCode, run, testutil::args};

    #[test]
    fn list_names_every_technique_with_a_category_and_a_hazard() {
        let text = super::list();
        for t in crate::policy::Technique::ALL {
            assert!(
                text.lines().any(|l| l.starts_with(t.id())),
                "{} missing from `policy list`",
                t.id()
            );
        }
        assert!(text.contains("ot-identify") && text.contains("ot-read"));
    }

    #[test]
    fn show_reports_the_resolved_dials_and_a_reason_per_refusal() {
        let dir = std::env::temp_dir().join(format!("ns-policy-cli-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("policy.txt");
        let status = run(&args(&[
            "policy",
            "show",
            "--policy",
            "strict",
            "--only",
            "tcp-connect,http",
            "--skip",
            "http",
            "--output",
            out.to_str().unwrap(),
        ]))
        .unwrap();
        assert_eq!(status, ExitCode::Success);
        let text = std::fs::read_to_string(&out).unwrap();
        assert!(text.contains("policy strict"), "{text}");
        assert!(text.contains("Safe Mode: forced on"), "{text}");
        assert!(
            text.contains("http             off      http is listed in --skip"),
            "{text}"
        );
        assert!(
            text.contains("wol              off      wol is not listed in --only"),
            "{text}"
        );
        assert!(text.contains("tcp-connect      on"), "{text}");

        // Without --only, the strict ceiling is what refuses Wake-on-LAN, and the reason names
        // the flag that would allow it.
        let strict = dir.join("strict.txt");
        run(&args(&[
            "policy",
            "show",
            "--policy",
            "strict",
            "--output",
            strict.to_str().unwrap(),
        ]))
        .unwrap();
        let strict = std::fs::read_to_string(&strict).unwrap();
        assert!(
            strict.contains("wol              off") && strict.contains("--max-hazard mutate"),
            "{strict}"
        );
        // OT reads rank with observe, so a strict policy still allows them.
        assert!(strict.contains("ot-identify      on"), "{strict}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_unknown_policy_value_fails_with_the_valid_ones() {
        let e = run(&args(&["policy", "show", "--policy", "turbo"])).unwrap_err();
        assert!(e.contains("strict, standard, lab or yolo"), "{e}");
    }
}
