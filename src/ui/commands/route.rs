// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! `route parse|check` (PLAN.md W4): inspecting and testing a pivoting route.
//!
//! A pivot is a traversal of a trust boundary, so the hazard class is `Traverse` and the policy
//! ceiling applies: under `--policy strict` a route check is refused, and the refusal names the
//! flag that would allow it. `route parse` sends nothing and is always allowed.
use crate::{
    authority,
    policy::{self, Hazard, Technique},
    transport::{self, Route},
    ui::{
        Ctx,
        args::{number, policy_from_options},
        guard, output,
    },
};

pub(super) fn run(ctx: &mut Ctx) -> Result<(), String> {
    match ctx.pos.first().map(String::as_str) {
        Some("parse") => parse(ctx),
        Some("check") => check(ctx),
        Some(other) => Err(format!("Unknown route action {other}; use parse or check")),
        None => Err("route needs an action: parse or check".into()),
    }
}

fn spec(ctx: &Ctx) -> Result<String, String> {
    // The route is positional or `--route`, so a request reads the same either way.
    if let Some(spec) = ctx.opts.get("route") {
        return Ok(spec.clone());
    }
    ctx.pos
        .get(1)
        .cloned()
        .ok_or("route needs a route: socks5://HOST:PORT[,socks5://HOST:PORT]".into())
}

fn parse(ctx: &mut Ctx) -> Result<(), String> {
    let route = Route::parse(&spec(ctx)?)?;
    let text = if route.is_direct() {
        "direct: no proxy".to_string()
    } else {
        let hops = route
            .hops()
            .iter()
            .enumerate()
            .map(|(i, hop)| format!("  {}. {}", i + 1, hop.addr))
            .collect::<Vec<_>>()
            .join("\n");
        format!(
            "{} hop(s) - {}\n{hops}",
            route.hops().len(),
            route.describe()
        )
    };
    output(&text, &ctx.opts)
}

fn check(ctx: &mut Ctx) -> Result<(), String> {
    let spec = spec(ctx)?;
    let route = Route::parse(&spec)?;
    let target = ctx
        .opts
        .get("target")
        .cloned()
        .ok_or("route check needs --target HOST:PORT")?;
    let effective = policy_from_options(&ctx.opts)?.resolve();
    // A pivot is a traversal, above the default ceiling. Typing `route check` is the operator
    // asking for this one traversal, so an explicit command carries its own consent (like `wol`);
    // a deliberate `--skip`/`--only`, a `--no-credentials` dial or an explicit lower ceiling is
    // still a refusal, because those are the operator narrowing the run on purpose.
    if let Err(denial) = effective.allows_explicit(Technique::SocksPivot) {
        return Err(denial.explain(Technique::SocksPivot, effective.ceiling));
    }
    let policy = crate::ui::args::policy_from_options(&ctx.opts)?;
    let ceiling_refuses = match policy.max_hazard {
        Some(h) => h.rank() < Hazard::Traverse.rank(),
        None => effective.preset == policy::PolicyPreset::Strict,
    };
    if ceiling_refuses {
        return Err(format!(
            "route check traverses a pivot ({}), above the {} ceiling; raise it with \
             --max-hazard {} or use --policy standard",
            Hazard::Traverse.id(),
            effective.ceiling.id(),
            Hazard::Traverse.id()
        ));
    }
    // The scope guard runs before the first connection: a proxy is a target too.
    let host = target.rsplit_once(':').map_or(target.as_str(), |(h, _)| h);
    if !guard::enforce_hosts(ctx, &[host.to_string()])? {
        return Ok(());
    }
    let timeout = std::time::Duration::from_millis(
        number(&ctx.opts, "timeout", 5_000u64)?.clamp(100, 120_000),
    );
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("the runtime could not start: {e}"))?;
    let gate = crate::core::Gate::unlimited();
    let mut cx = authority::Cx::new(
        &gate,
        authority::Lease::for_explicit(&effective, Technique::SocksPivot),
    );
    let permit = cx
        .authorize::<authority::Traverse>(Technique::SocksPivot)
        .map_err(|d| d.explain())?;
    let check = runtime
        .block_on(transport::check(&route, &target, timeout, &permit))
        .map_err(|e| format!("the route did not reach {target}: {e}"))?;
    let text = format!(
        "Route works: {} -> {} in {} ms\n  {}\n  hops: {}\n  hazard: {} - the policy ceiling in \
         force is {}",
        check.route,
        check.target,
        check.millis,
        route.describe(),
        check.hops,
        Hazard::Traverse.id(),
        effective.ceiling.id()
    );
    output(&text, &ctx.opts)
}

#[cfg(test)]
mod tests {
    use crate::ui::{run, testutil::args};

    #[test]
    fn a_route_parses_and_is_described() {
        let dir = std::env::temp_dir().join(format!("ns-route-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("route.txt");
        run(&args(&[
            "route",
            "parse",
            "socks5://10.0.0.5:1080,socks5://10.0.0.9:9050",
            "--output",
            out.to_str().unwrap(),
        ]))
        .unwrap();
        let text = std::fs::read_to_string(&out).unwrap();
        assert!(text.contains("2 hop(s)"), "{text}");
        assert!(text.contains("10.0.0.5:1080"), "{text}");
        assert!(text.contains("10.0.0.9:9050"), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_direct_route_says_so() {
        let dir = std::env::temp_dir().join(format!("ns-route2-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("route.txt");
        run(&args(&[
            "route",
            "parse",
            "",
            "--output",
            out.to_str().unwrap(),
        ]))
        .unwrap();
        assert!(
            std::fs::read_to_string(&out)
                .unwrap()
                .contains("direct: no proxy")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_bad_route_or_action_is_refused_before_any_connection() {
        assert!(run(&args(&["route", "parse", "http://proxy:8080"])).is_err());
        assert!(run(&args(&["route", "nope"])).is_err());
        assert!(run(&args(&["route"])).is_err());
        // A check needs a target.
        assert!(
            run(&args(&["route", "check", "socks5://127.0.0.1:1"]))
                .unwrap_err()
                .contains("--target")
        );
    }

    #[test]
    fn the_strict_policy_refuses_a_pivot_and_names_the_flag() {
        let err = run(&args(&[
            "route",
            "check",
            "socks5://127.0.0.1:1",
            "--target",
            "10.0.0.5:80",
            "--policy",
            "strict",
        ]))
        .unwrap_err();
        assert!(err.contains("observe ceiling"), "{err}");
        assert!(
            err.contains("--max-hazard") || err.contains("--only"),
            "the refusal should name the way out: {err}"
        );
    }

    #[test]
    fn a_scan_can_take_a_route_and_the_dry_run_shows_it() {
        let dir = std::env::temp_dir().join(format!("ns-route3-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("plan.txt");
        run(&args(&[
            "scan",
            "127.0.0.1",
            "--ports",
            "80",
            "--route",
            "socks5://10.0.0.5:1080",
            "--dry-run",
            "--output",
            out.to_str().unwrap(),
        ]))
        .unwrap();
        let text = std::fs::read_to_string(&out).unwrap();
        assert!(
            text.contains("route: every TCP connection goes through socks5://10.0.0.5:1080"),
            "{text:.400}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_route_conflicting_with_the_policy_or_malformed_is_refused_before_the_scan() {
        // Malformed specs never reach the dry run.
        assert!(
            run(&args(&[
                "scan",
                "127.0.0.1",
                "--ports",
                "80",
                "--route",
                "http://proxy:8080",
                "--dry-run",
            ]))
            .is_err()
        );
        // Strict is observe-only: no traversal.
        let err = run(&args(&[
            "scan",
            "127.0.0.1",
            "--ports",
            "80",
            "--route",
            "socks5://10.0.0.5:1080",
            "--policy",
            "strict",
            "--dry-run",
        ]))
        .unwrap_err();
        assert!(err.contains("observe-only"), "{err}");
        // An explicit ceiling below traverse cannot carry a route.
        let err = run(&args(&[
            "scan",
            "127.0.0.1",
            "--ports",
            "80",
            "--route",
            "socks5://10.0.0.5:1080",
            "--max-hazard",
            "observe",
            "--dry-run",
        ]))
        .unwrap_err();
        assert!(err.contains("traverse"), "{err}");
    }

    #[test]
    fn an_unreachable_proxy_is_an_error_not_a_panic() {
        let err = run(&args(&[
            "route",
            "check",
            "socks5://127.0.0.1:1",
            "--target",
            "10.0.0.5:80",
            "--timeout",
            "500",
        ]))
        .unwrap_err();
        assert!(err.contains("127.0.0.1:1"), "{err}");
    }
}
