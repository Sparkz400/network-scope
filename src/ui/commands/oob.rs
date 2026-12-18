// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! `oob listen` (PLAN.md W7): the out-of-band listener.
//!
//! It binds loopback by default. A non-loopback bind is a deliberate act — the listener answers
//! whatever reaches it — so it needs `--allow-non-loopback` and the command says what that means.
use crate::{
    oob::{self, Config},
    ui::{Ctx, args::number, output},
};
use std::net::IpAddr;

pub(super) fn run(ctx: &mut Ctx) -> Result<(), String> {
    match ctx.pos.first().map(String::as_str) {
        Some("listen") => listen(ctx),
        Some("url") => url(ctx),
        Some(other) => Err(format!("Unknown oob action {other}; use listen or url")),
        None => Err("oob needs an action: listen or url".into()),
    }
}

/// `oob url --payload ID [--token T] [--bind IP] [--port N]`: the callback URL to inject for one
/// payload, so a hit can be attributed to the probe that caused it.
fn url(ctx: &mut Ctx) -> Result<(), String> {
    let payload = ctx
        .opts
        .get("payload")
        .ok_or("oob url needs --payload ID (the label that should come back with the hit)")?;
    let token = match ctx.opts.get("token") {
        Some(token) => token.clone(),
        None => oob::new_token()?,
    };
    let bind: IpAddr = match ctx.opts.get("bind") {
        Some(text) => text
            .parse()
            .map_err(|_| format!("--bind {text} is not an IP address"))?,
        None => IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
    };
    let port = number(&ctx.opts, "port", 8080u16)?;
    let base = format!("http://{bind}:{port}/{token}");
    let mut text = format!("token: {token}\npayload: {payload}\n");
    text.push_str(&format!(
        "http callback: {}\n",
        oob::callback_for(&base, payload)
    ));
    text.push_str(&format!(
        "dns callback:  {}.{}.callback.test\n",
        token,
        payload
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .take(48)
            .collect::<String>()
    ));
    text.push_str(
        "Inject the callback; when a host fetches it, the listener's report names this payload.\n",
    );
    output(&text, &ctx.opts)
}

fn listen(ctx: &mut Ctx) -> Result<(), String> {
    let bind: IpAddr = match ctx.opts.get("bind") {
        Some(text) => text
            .parse()
            .map_err(|_| format!("--bind {text} is not an IP address"))?,
        None => IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
    };
    let mut config = Config::new(
        number(&ctx.opts, "port", 8080u16)?,
        number(&ctx.opts, "seconds", 30u64)?,
    )?;
    config.bind = bind;
    config.max_hits = number(&ctx.opts, "max-hits", 50usize)?.clamp(1, 10_000);
    config.seconds = config.seconds.clamp(1, 3600);
    if let Some(token) = ctx.opts.get("token") {
        let token = token.trim();
        if token.len() < 8 || token.len() > 64 || !token.chars().all(|c| c.is_ascii_alphanumeric())
        {
            return Err(
                "--token must be 8 to 64 letters or digits; leave it out to have one generated"
                    .into(),
            );
        }
        config.token = token.to_string();
    }
    if ctx.opts.contains_key("dns-port") {
        config.dns_port = Some(number(&ctx.opts, "dns-port", 5353u16)?);
    }
    if !config.is_loopback() && !ctx.opts.contains_key("allow-non-loopback") {
        return Err(format!(
            "{} is not a loopback address: a listener there is reachable by the network. Pass \
             --allow-non-loopback if that is intended",
            config.bind
        ));
    }
    // The policy's out-of-band dial is the operator's standing answer; a listener that ignores it
    // would be a hole in exactly the plane this flag belongs to. The URL helper is not gated:
    // printing a callback URL sends nothing.
    let effective = crate::ui::args::policy_from_options(&ctx.opts)?.resolve();
    if !effective.oob {
        return Err(
            "The out-of-band listener is disabled by the current policy. Enable it with --oob \
             (or run under --policy lab or --policy yolo)"
                .into(),
        );
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("the runtime could not start: {e}"))?;
    let report = runtime.block_on(oob::run(config))?;
    output(&report.text(), &ctx.opts)
}

#[cfg(test)]
mod tests {
    use crate::ui::{run, testutil::args};

    #[test]
    fn a_non_loopback_bind_needs_the_explicit_flag() {
        let err = run(&args(&[
            "oob",
            "listen",
            "--bind",
            "0.0.0.0",
            "--port",
            "0",
            "--seconds",
            "1",
        ]))
        .unwrap_err();
        assert!(err.contains("--allow-non-loopback"), "{err}");
    }

    #[test]
    fn a_bad_token_or_bind_is_refused() {
        assert!(
            run(&args(&["oob", "listen", "--token", "x", "--seconds", "1"]))
                .unwrap_err()
                .contains("--token")
        );
        assert!(
            run(&args(&["oob", "listen", "--bind", "not-an-ip"]))
                .unwrap_err()
                .contains("--bind")
        );
        assert!(run(&args(&["oob", "nope"])).is_err());
        assert!(run(&args(&["oob"])).is_err());
    }

    #[test]
    fn a_short_listen_reports_its_token_and_that_nothing_called_back() {
        let dir = std::env::temp_dir().join(format!("ns-oob-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("oob.txt");
        run(&args(&[
            "oob",
            "listen",
            "--oob",
            "--port",
            "0",
            "--seconds",
            "1",
            "--output",
            out.to_str().unwrap(),
        ]))
        .unwrap();
        let text = std::fs::read_to_string(&out).unwrap();
        assert!(text.contains("Out-of-band listener on token"), "{text}");
        assert!(text.contains("nothing called back"), "{text}");
        assert!(text.contains("callbacks: http://127.0.0.1:"), "{text}");
        // The generated token is 128 bits; the report carries it so a payload can use it.
        let token = text.lines().next().unwrap().rsplit(' ').next().unwrap();
        assert_eq!(token.len(), 32, "{text}");
        assert!(token.chars().all(|c| c.is_ascii_hexdigit()), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_listener_refuses_without_the_policy_dial() {
        // The default policy has the out-of-band plane off, so the listener never binds.
        let err = run(&args(&["oob", "listen", "--port", "0", "--seconds", "1"])).unwrap_err();
        assert!(err.contains("--oob"), "{err}");
        let err = run(&args(&[
            "oob",
            "listen",
            "--no-oob",
            "--port",
            "0",
            "--seconds",
            "1",
        ]))
        .unwrap_err();
        assert!(err.contains("--oob"), "{err}");
    }

    #[test]
    fn a_payload_url_carries_both_the_token_and_the_payload() {
        let out = std::env::temp_dir().join(format!("ns-oob-url-{}.txt", std::process::id()));
        run(&args(&[
            "oob",
            "url",
            "--payload",
            "sqli:10.0.0.5:8080",
            "--token",
            "8f3a2c1d4b5e6f70",
            "--port",
            "9000",
            "--output",
            out.to_str().unwrap(),
        ]))
        .unwrap();
        let text = std::fs::read_to_string(&out).unwrap();
        assert!(
            text.contains("http://127.0.0.1:9000/8f3a2c1d4b5e6f70/sqli:10.0.0.5:8080"),
            "{text}"
        );
        assert!(text.contains("names this payload"), "{text}");
        let _ = std::fs::remove_file(&out);
    }
}
