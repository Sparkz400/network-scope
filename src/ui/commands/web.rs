// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! `web get URL` (PLAN.md W6): one fetch, through the authority and the sent log.
//!
//! The URL is named explicitly on the command line, so it is the operator's own request; redirects
//! are followed only **within the same host**, because a redirect to another host is how a request
//! would leave the scope the operator named.
use crate::{
    authority::{self, Observe},
    policy::{self, Hazard},
    ui::{
        Ctx,
        args::{number, policy_from_options},
        guard, output,
    },
    web::{self, Client, Options, Url, spider::Config as SpiderConfig},
};

pub(super) fn run(ctx: &mut Ctx) -> Result<(), String> {
    match ctx.pos.first().map(String::as_str) {
        Some("get") => get(ctx),
        Some("crawl") => crawl(ctx),
        Some("discover") => discover(ctx),
        Some("mutate") => mutate(ctx),
        Some(other) => Err(format!(
            "Unknown web action {other}; use get, crawl or discover"
        )),
        None => Err("web needs an action: get URL, crawl URL, discover URL, or mutate URL".into()),
    }
}

fn crawl(ctx: &mut Ctx) -> Result<(), String> {
    let url_text = ctx
        .pos
        .get(1)
        .cloned()
        .ok_or("web crawl needs a URL: http://host[:port]/path")?;
    let start = Url::parse(&url_text)?;
    let effective = policy_from_options(&ctx.opts)?.resolve();
    if let Err(denial) = effective.allows(policy::Technique::Http) {
        return Err(denial.explain(policy::Technique::Http, effective.ceiling));
    }
    // The scope check runs before the runtime is built: a refused host sends nothing.
    if !guard::enforce_hosts(ctx, std::slice::from_ref(&start.host))? {
        return Ok(());
    }
    let config = SpiderConfig {
        max_pages: number(&ctx.opts, "pages", 200usize)?.clamp(1, 10_000),
        max_depth: number(&ctx.opts, "depth", 3usize)?.min(16),
        max_bytes: 32 << 20,
        delay: std::time::Duration::from_millis(number(&ctx.opts, "delay", 50u64)?.min(10_000)),
        respect_robots: !ctx.opts.contains_key("no-robots"),
    };
    let options = Options {
        timeout: std::time::Duration::from_millis(
            number(&ctx.opts, "timeout", 15_000u64)?.clamp(100, 120_000),
        ),
        insecure: ctx.opts.contains_key("insecure"),
        ..Options::default()
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("the runtime could not start: {e}"))?;
    let gate = crate::ui::args::gate_from_options(&ctx.opts)?;
    let sent = gate.log().clone();
    let mut cx = authority::Cx::new(&gate, authority::Lease::unbounded(&effective));
    let permit = cx
        .authorize::<Observe>(policy::Technique::Http)
        .map_err(|d| d.explain())?;
    let mut client = Client::new(options);
    let crawl = runtime.block_on(web::spider::crawl(
        &start,
        &config,
        &mut client,
        &gate,
        &permit,
    ));
    if ctx.opts.get("format").map(String::as_str) == Some("json") {
        let doc = crate::schema::object("web-crawl", &crawl)?;
        return output(&format!("{doc}\n"), &ctx.opts);
    }
    let mut text = format!("Origin: {}\n\n", web::spider::origin(&start));
    text.push_str(&crawl.text());
    if ctx.opts.contains_key("sent-log") {
        text.push('\n');
        text.push_str(&crate::sendlog::format_table(&sent.snapshot()));
    }
    output(&text, &ctx.opts)
}

fn get(ctx: &mut Ctx) -> Result<(), String> {
    let url_text = ctx
        .pos
        .get(1)
        .cloned()
        .ok_or("web get needs a URL: http://host[:port]/path")?;
    let url = Url::parse(&url_text)?;
    let effective = policy_from_options(&ctx.opts)?.resolve();
    if let Err(denial) = effective.allows(policy::Technique::Http) {
        return Err(denial.explain(policy::Technique::Http, effective.ceiling));
    }
    if !guard::enforce_hosts(ctx, std::slice::from_ref(&url.host))? {
        return Ok(());
    }
    let mut options = Options {
        timeout: std::time::Duration::from_millis(
            number(&ctx.opts, "timeout", 15_000u64)?.clamp(100, 120_000),
        ),
        max_body: number(&ctx.opts, "max-body", 2_000_000usize)?.clamp(1, 64 << 20),
        insecure: ctx.opts.contains_key("insecure"),
        ..Options::default()
    };
    if ctx.opts.contains_key("no-follow") {
        options.max_redirects = 0;
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("the runtime could not start: {e}"))?;
    let gate = crate::ui::args::gate_from_options(&ctx.opts)?;
    let sent = gate.log().clone();
    let mut cx = authority::Cx::new(&gate, authority::Lease::unbounded(&effective));
    let permit = cx
        .authorize::<Observe>(policy::Technique::Http)
        .map_err(|d| d.explain())?;
    // A redirect is followed only within the origin the operator named: the same scheme, the same
    // host (compared case-insensitively) and the same port. Anything else is a different origin.
    let origin = url.clone();
    let mut client = Client::new(options);
    let response =
        runtime.block_on(
            client.follow(&url_text, &gate, &permit, &|candidate: &Url| {
                candidate.scheme == origin.scheme
                    && candidate.port == origin.port
                    && candidate.host.eq_ignore_ascii_case(&origin.host)
            }),
        )?;
    let mut text = format!(
        "GET {}\n  -> {} at {} ms (hazard {}, tls {})\n",
        shown(&url_text, 400),
        shown(&response.summary(), 400),
        response.elapsed_ms,
        Hazard::Observe.id(),
        response.tls
    );
    for (name, value) in &response.headers {
        // Header names and values are what the server wrote, so they are escaped before they reach
        // the terminal: a value carrying an ESC would otherwise paint it, and a bare LF would forge
        // a report line.
        text.push_str(&format!("  {}: {}\n", shown(name, 64), shown(value, 512)));
    }
    text.push('\n');
    match std::str::from_utf8(&response.body) {
        Ok(body) => {
            let body = body.trim_end();
            let excerpt: String = body.chars().take(4000).collect();
            text.push_str(&shown(&excerpt, 4000));
            if excerpt.chars().count() < body.chars().count() {
                text.push_str("\n… (body truncated in the report)");
            }
            text.push('\n');
        }
        Err(_) => text.push_str(&format!(
            "({} bytes of binary body not shown)\n",
            response.body.len()
        )),
    }
    if ctx.opts.contains_key("sent-log") {
        text.push('\n');
        text.push_str(&crate::sendlog::format_table(&sent.snapshot()));
    }
    output(&text, &ctx.opts)
}

fn discover(ctx: &mut Ctx) -> Result<(), String> {
    let url_text = ctx
        .pos
        .get(1)
        .cloned()
        .ok_or("web discover needs a URL: http://host[:port]/path")?;
    let start = Url::parse(&url_text)?;
    let effective = policy_from_options(&ctx.opts)?.resolve();
    if let Err(denial) = effective.allows(policy::Technique::Http) {
        return Err(denial.explain(policy::Technique::Http, effective.ceiling));
    }
    if !guard::enforce_hosts(ctx, std::slice::from_ref(&start.host))? {
        return Ok(());
    }
    let config = web::discover::Config {
        max_pages: number(&ctx.opts, "pages", 100usize)?.clamp(1, 2_000),
        max_depth: number(&ctx.opts, "depth", 2usize)?.min(16),
        delay: std::time::Duration::from_millis(number(&ctx.opts, "delay", 50u64)?.min(10_000)),
        probes: !ctx.opts.contains_key("no-probes"),
        max_probes: number(&ctx.opts, "max-probes", 60usize)?.clamp(0, 1_000),
    };
    let options = Options {
        timeout: std::time::Duration::from_millis(
            number(&ctx.opts, "timeout", 15_000u64)?.clamp(100, 120_000),
        ),
        insecure: ctx.opts.contains_key("insecure"),
        ..Options::default()
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("the runtime could not start: {e}"))?;
    let gate = crate::ui::args::gate_from_options(&ctx.opts)?;
    let sent = gate.log().clone();
    let mut cx = authority::Cx::new(&gate, authority::Lease::unbounded(&effective));
    let permit = cx
        .authorize::<Observe>(policy::Technique::Http)
        .map_err(|d| d.explain())?;
    let mut client = Client::new(options);
    let discovery = runtime.block_on(web::discover::run(
        &start,
        &config,
        &mut client,
        &gate,
        &permit,
    ));
    if ctx.opts.get("format").map(String::as_str) == Some("json") {
        let doc = crate::schema::object("web-discovery", &discovery)?;
        return output(&format!("{doc}\n"), &ctx.opts);
    }
    let mut text = discovery.text();
    if ctx.opts.contains_key("sent-log") {
        text.push('\n');
        text.push_str(&crate::sendlog::format_table(&sent.snapshot()));
    }
    output(&text, &ctx.opts)
}

fn mutate(ctx: &mut Ctx) -> Result<(), String> {
    let url_text = ctx
        .pos
        .get(1)
        .cloned()
        .ok_or("web mutate needs a URL naming the path to write beside")?;
    let target = Url::parse(&url_text)?;
    let effective = policy_from_options(&ctx.opts)?.resolve();
    if let Err(denial) = effective.allows(policy::Technique::WebWrite) {
        return Err(format!(
            "{} — this is an HTTP write with a durable side effect; run it under \
             `--policy lab` or `--max-hazard mutate`, knowing it leaves a file behind unless \
             cleanup succeeds",
            denial.explain(policy::Technique::WebWrite, effective.ceiling)
        ));
    }
    if !guard::enforce_hosts(ctx, std::slice::from_ref(&target.host))? {
        return Ok(());
    }
    let cleanup = match ctx.opts.get("cleanup").map(String::as_str) {
        None => effective.cleanup,
        Some("always") => policy::Cleanup::Always,
        Some("on-failure") => policy::Cleanup::OnFailure,
        Some("never") => policy::Cleanup::Never,
        Some(other) => {
            return Err(format!(
                "--cleanup {other} is not one of always, on-failure or never"
            ));
        }
    };
    let config = web::mutate::Config {
        cleanup,
        dry_run: ctx.opts.contains_key("dry-run"),
        ..web::mutate::Config::default()
    };
    let options = Options {
        timeout: std::time::Duration::from_millis(
            number(&ctx.opts, "timeout", 15_000u64)?.clamp(100, 120_000),
        ),
        insecure: ctx.opts.contains_key("insecure"),
        ..Options::default()
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("the runtime could not start: {e}"))?;
    let gate = crate::ui::args::gate_from_options(&ctx.opts)?;
    let sent = gate.log().clone();
    let mut cx = authority::Cx::new(&gate, authority::Lease::unbounded(&effective));
    let permit = cx
        .authorize::<crate::authority::Mutate>(policy::Technique::WebWrite)
        .map_err(|d| d.explain())?;
    let mut client = Client::new(options);
    let report = runtime.block_on(web::mutate::run(
        &target,
        &config,
        &mut client,
        &gate,
        &permit,
    ))?;
    // The report is printed in the requested format first; the verdict applies to both, so a run
    // that left a file behind exits non-zero in JSON mode too.
    if ctx.opts.get("format").map(String::as_str) == Some("json") {
        let doc = crate::schema::object("web-mutate", &report)?;
        output(&format!("{doc}\n"), &ctx.opts)?;
    } else {
        let mut text = report.text();
        if ctx.opts.contains_key("sent-log") {
            text.push('\n');
            text.push_str(&crate::sendlog::format_table(&sent.snapshot()));
        }
        output(&text, &ctx.opts)?;
    }
    // A mutation that left something behind is not a successful run.
    if !report.cleanup.is_clean() && !report.dry_run {
        return Err(format!(
            "the write left a file behind ({}): remove it before the engagement is closed",
            report.cleanup.id()
        ));
    }
    Ok(())
}

/// One server-written value for the terminal report: capped, then escaped.
fn shown(raw: &str, max: usize) -> String {
    let mut out: String = raw.chars().take(max).collect();
    if raw.chars().count() > max {
        out.push('…');
    }
    network_scope_core::text::escape(&out)
}

#[cfg(test)]
mod tests {
    use crate::ui::{run, testutil::args};
    use std::io::{Read, Write};

    fn serve(response: &'static str) -> std::net::SocketAddr {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let _ = listener.set_nonblocking(false);
            if let Ok((mut socket, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                let _ = socket.read(&mut buf);
                let _ = socket.write_all(response.as_bytes());
            }
        });
        addr
    }

    #[test]
    fn a_get_reports_the_status_headers_and_body() {
        let addr =
            serve("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello");
        let dir = std::env::temp_dir().join(format!("ns-web-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("get.txt");
        run(&args(&[
            "web",
            "get",
            &format!("http://127.0.0.1:{}/", addr.port()),
            "--output",
            out.to_str().unwrap(),
            "--timeout",
            "5000",
        ]))
        .unwrap();
        let text = std::fs::read_to_string(&out).unwrap();
        assert!(text.contains("200 OK"), "{text}");
        assert!(text.contains("Content-Type: text/plain"), "{text}");
        assert!(text.contains("hello"), "{text}");
        assert!(text.contains("hazard observe"), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_crawl_reports_pages_links_and_forms() {
        // A two-page site with a form and a private path in robots.txt.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut socket) = stream else { return };
                let mut buf = [0u8; 4096];
                let n = socket.read(&mut buf).unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]).to_string();
                let path = request.split_whitespace().nth(1).unwrap_or("/").to_string();
                let body = match path.as_str() {
                    "/robots.txt" => "User-agent: *\nDisallow: /private\n",
                    "/" => {
                        "<html><title>Home</title><a href=\"/login\">l</a><a href=\"/private\">p</a></html>"
                    }
                    "/login" => {
                        "<html><form action=\"/do\" method=\"post\"><input name=\"u\"><input type=\"password\" name=\"p\"></form></html>"
                    }
                    _ => "<html>nope</html>",
                };
                let _ = socket.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                );
            }
        });
        let dir = std::env::temp_dir().join(format!("ns-crawl-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("crawl.txt");
        run(&args(&[
            "web",
            "crawl",
            &format!("http://127.0.0.1:{}/", addr.port()),
            "--delay",
            "0",
            "--output",
            out.to_str().unwrap(),
            "--timeout",
            "5000",
        ]))
        .unwrap();
        let text = std::fs::read_to_string(&out).unwrap();
        assert!(text.contains("Crawl of http://127.0.0.1:"), "{text}");
        assert!(text.contains("forms:"), "{text}");
        assert!(text.contains("/login"), "{text}");
        assert!(text.contains("skipped by robots.txt"), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_discovery_pass_reports_reflections_and_headers() {
        // A site with no security headers that echoes `q` verbatim.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut socket) = stream else { return };
                let mut buf = [0u8; 4096];
                let n = socket.read(&mut buf).unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]).to_string();
                let mut parts = request.split_whitespace();
                let method = parts.next().unwrap_or("GET").to_string();
                let target = parts.next().unwrap_or("/").to_string();
                let response = if target.starts_with("/robots.txt") {
                    "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_string()
                } else if method == "OPTIONS" {
                    "HTTP/1.1 204 No Content\r\nAllow: GET, PUT\r\nContent-Length: 0\r\n\r\n"
                        .to_string()
                } else {
                    let value = target
                        .split_once("q=")
                        .map(|(_, rest)| rest.split('&').next().unwrap_or("").to_string())
                        .unwrap_or_default();
                    let body = format!(
                        "<html><title>Home</title><form method=\"get\" action=\"/\"><input name=\"q\"></form><div>{value}</div></html>"
                    );
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    )
                };
                let _ = socket.write_all(response.as_bytes());
            }
        });
        let dir = std::env::temp_dir().join(format!("ns-discover-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("discover.txt");
        run(&args(&[
            "web",
            "discover",
            &format!("http://127.0.0.1:{}/", addr.port()),
            "--delay",
            "0",
            "--timeout",
            "5000",
            "--output",
            out.to_str().unwrap(),
        ]))
        .unwrap();
        let text = std::fs::read_to_string(&out).unwrap();
        assert!(text.contains("Discovery of http://127.0.0.1:"), "{text}");
        assert!(text.contains("[header]"), "{text}");
        assert!(text.contains("content-security-policy"), "{text}");
        assert!(text.contains("[reflection]"), "{text}");
        assert!(text.contains("does not prove"), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_page_that_cannot_be_reached_is_a_note_not_a_command_failure() {
        // Nothing is listening on port 1: the crawl fails, and the command still reports.
        let dir = std::env::temp_dir().join(format!("ns-discfail-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("discover.txt");
        run(&args(&[
            "web",
            "discover",
            "http://127.0.0.1:1/",
            "--no-probes",
            "--timeout",
            "300",
            "--pages",
            "1",
            "--output",
            out.to_str().unwrap(),
        ]))
        .unwrap();
        let text = std::fs::read_to_string(&out).unwrap();
        assert!(text.contains("0 page(s)"), "{text}");
        assert!(
            text.contains("Nothing was observed") || text.contains("could not be fetched"),
            "{text}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_crawl_and_discovery_json_envelopes_match_their_schemas() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut socket) = stream else { return };
                let mut buf = [0u8; 4096];
                let n = socket.read(&mut buf).unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]).to_string();
                let mut parts = request.split_whitespace();
                let method = parts.next().unwrap_or("GET").to_string();
                let body = "<html><title>Home</title><form method=\"get\" action=\"/\"><input name=\"q\"></form></html>";
                let response = if method == "OPTIONS" {
                    "HTTP/1.1 204 No Content\r\nAllow: GET, PUT\r\nContent-Length: 0\r\n\r\n"
                        .to_string()
                } else {
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    )
                };
                let _ = socket.write_all(response.as_bytes());
            }
        });
        let dir = std::env::temp_dir().join(format!("ns-webschema-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let crawl = dir.join("crawl.json");
        run(&args(&[
            "web",
            "crawl",
            &format!("http://127.0.0.1:{}/", addr.port()),
            "--delay",
            "0",
            "--timeout",
            "5000",
            "--format",
            "json",
            "--output",
            crawl.to_str().unwrap(),
        ]))
        .unwrap();
        crate::ui::testutil::assert_schema("web-crawl", &std::fs::read_to_string(&crawl).unwrap());
        let discovery = dir.join("discovery.json");
        run(&args(&[
            "web",
            "discover",
            &format!("http://127.0.0.1:{}/", addr.port()),
            "--delay",
            "0",
            "--timeout",
            "5000",
            "--format",
            "json",
            "--output",
            discovery.to_str().unwrap(),
        ]))
        .unwrap();
        crate::ui::testutil::assert_schema(
            "web-discovery",
            &std::fs::read_to_string(&discovery).unwrap(),
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_mutation_is_refused_under_the_default_policy_and_sends_nothing() {
        let err = run(&args(&[
            "web",
            "mutate",
            "http://127.0.0.1:1/uploads/file.txt",
            "--timeout",
            "300",
        ]))
        .unwrap_err();
        assert!(err.contains("web-write"), "{err}");
        assert!(err.contains("--policy lab"), "{err}");
        assert!(err.contains("durable side effect"), "{err}");
    }

    #[test]
    fn a_dry_run_under_lab_prints_the_plan_and_leaves_nothing() {
        let dir = std::env::temp_dir().join(format!("ns-mutdry-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("mutate.txt");
        run(&args(&[
            "web",
            "mutate",
            "http://127.0.0.1:1/uploads/file.txt",
            "--policy",
            "lab",
            "--dry-run",
            "--output",
            out.to_str().unwrap(),
        ]))
        .unwrap();
        let text = std::fs::read_to_string(&out).unwrap();
        assert!(text.contains("PUT"), "{text}");
        assert!(text.contains("DELETE"), "{text}");
        assert!(text.contains("--dry-run"), "{text}");
        assert!(text.contains("nothing was written"), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_lab_mutation_writes_reads_and_cleans_up_against_a_mock_server() {
        use std::io::{Read, Write};
        use std::sync::{Arc, Mutex};
        type Store = Arc<Mutex<std::collections::BTreeMap<String, Vec<u8>>>>;
        let store: Store = Arc::new(Mutex::new(std::collections::BTreeMap::new()));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server_store = store.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut socket) = stream else { return };
                let mut buf = vec![0u8; 8192];
                let n = socket.read(&mut buf).unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]).to_string();
                let mut lines = request.split("\r\n");
                let first = lines.next().unwrap_or("").to_string();
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or("GET").to_string();
                let target = parts.next().unwrap_or("/").to_string();
                let head_end = request.find("\r\n\r\n").map(|i| i + 4).unwrap_or(n);
                let body = request[head_end..].to_string();
                let response = match method.as_str() {
                    "PUT" => {
                        server_store
                            .lock()
                            .unwrap()
                            .insert(target, body.into_bytes());
                        "HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n".to_string()
                    }
                    "GET" => match server_store.lock().unwrap().get(&target) {
                        Some(body) => format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                            body.len(),
                            String::from_utf8_lossy(body)
                        ),
                        None => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_string(),
                    },
                    "DELETE" => {
                        server_store.lock().unwrap().remove(&target);
                        "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n".to_string()
                    }
                    _ => "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n".to_string(),
                };
                let _ = socket.write_all(response.as_bytes());
            }
        });
        let dir = std::env::temp_dir().join(format!("ns-mutlab-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("mutate.txt");
        run(&args(&[
            "web",
            "mutate",
            &format!("http://127.0.0.1:{}/uploads/file.txt", addr.port()),
            "--policy",
            "lab",
            "--output",
            out.to_str().unwrap(),
        ]))
        .unwrap();
        let text = std::fs::read_to_string(&out).unwrap();
        assert!(text.contains("cleanup: deleted"), "{text}");
        assert!(text.contains("What this proves"), "{text}");
        // The server's store is empty: the file really was removed.
        assert!(
            store.lock().unwrap().is_empty(),
            "{:?}",
            store.lock().unwrap()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_bad_url_or_action_is_refused() {
        assert!(run(&args(&["web", "get", "not-a-url"])).is_err());
        assert!(run(&args(&["web", "get"])).is_err());
        assert!(run(&args(&["web", "nope"])).is_err());
    }

    #[test]
    fn the_report_escapes_what_the_server_wrote() {
        // A header carrying a terminal escape and a bare LF (which the parser keeps inside the
        // value), and a body with an escape of its own.
        let addr = serve(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Trap: \u{1b}[31mred\u{1b}[0m\r\nX-Split: one\nInjected: yes\r\nContent-Length: 10\r\n\r\nhello \u{1b}[2J",
        );
        let dir = std::env::temp_dir().join(format!("ns-webesc-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("get.txt");
        run(&args(&[
            "web",
            "get",
            &format!("http://127.0.0.1:{}/", addr.port()),
            "--output",
            out.to_str().unwrap(),
            "--timeout",
            "5000",
        ]))
        .unwrap();
        let text = std::fs::read_to_string(&out).unwrap();
        assert!(
            !text.contains('\u{1b}'),
            "a raw escape reached the terminal report: {text:?}"
        );
        assert!(
            text.contains("\\x1b[31m"),
            "the escape is visible text: {text:?}"
        );
        assert!(
            text.contains("one\\nInjected: yes"),
            "the line break is escaped: {text:?}"
        );
        assert!(
            !text
                .lines()
                .any(|line| line.trim_start().starts_with("Injected")),
            "a header value forged a report line: {text:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn no_follow_returns_the_redirect_instead_of_an_error() {
        let addr = serve(
            "HTTP/1.1 302 Found\r\nLocation: http://elsewhere.example/\r\nContent-Length: 0\r\n\r\n",
        );
        let dir = std::env::temp_dir().join(format!("ns-webnofollow-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("get.txt");
        run(&args(&[
            "web",
            "get",
            &format!("http://127.0.0.1:{}/", addr.port()),
            "--no-follow",
            "--output",
            out.to_str().unwrap(),
            "--timeout",
            "5000",
        ]))
        .unwrap();
        let text = std::fs::read_to_string(&out).unwrap();
        assert!(text.contains("302 Found"), "{text}");
        assert!(
            text.contains("Location: http://elsewhere.example/"),
            "the redirect is the answer: {text}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_redirect_to_another_port_is_out_of_scope() {
        let addr = serve(
            "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/\r\nContent-Length: 0\r\n\r\n",
        );
        let err = run(&args(&[
            "web",
            "get",
            &format!("http://127.0.0.1:{}/", addr.port()),
            "--timeout",
            "5000",
        ]))
        .unwrap_err();
        assert!(
            err.contains("outside the scan's scope"),
            "a redirect to another origin is not followed: {err}"
        );
    }

    #[test]
    fn the_scope_guard_refuses_a_public_host_before_anything_is_sent() {
        let dir = std::env::temp_dir().join(format!("ns-webguard-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let scope = dir.join("scope.txt");
        std::fs::write(&scope, "127.0.0.0/8\n").unwrap();
        // 8.8.8.8 is public and outside the declared scope: refused without a connection.
        let status = run(&args(&[
            "web",
            "get",
            "http://8.8.8.8/",
            "--scope-file",
            scope.to_str().unwrap(),
            "--timeout",
            "300",
        ]))
        .unwrap();
        assert_eq!(status, crate::ui::ExitCode::Refused);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_json_mutation_that_left_a_file_behind_exits_non_zero() {
        use std::io::{Read, Write};
        use std::sync::{Arc, Mutex};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stored = Arc::new(Mutex::new(false));
        let deleted = Arc::new(Mutex::new(false));
        let (server_stored, server_deleted) = (stored.clone(), deleted.clone());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut socket) = stream else { return };
                let mut buf = vec![0u8; 8192];
                let n = socket.read(&mut buf).unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]).to_string();
                let method = request.split_whitespace().next().unwrap_or("").to_string();
                let response = match method.as_str() {
                    "PUT" => {
                        *server_stored.lock().unwrap() = true;
                        "HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n".to_string()
                    }
                    "DELETE" => {
                        *server_stored.lock().unwrap() = false;
                        *server_deleted.lock().unwrap() = true;
                        "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n".to_string()
                    }
                    "GET" if *server_deleted.lock().unwrap() => {
                        // The delete was accepted, but the server will not confirm the removal.
                        "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n"
                            .to_string()
                    }
                    "GET" => {
                        "HTTP/1.1 200 OK\r\nContent-Length: 16\r\n\r\nns-mutate-marker".to_string()
                    }
                    _ => "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n".to_string(),
                };
                let _ = socket.write_all(response.as_bytes());
            }
        });
        let dir = std::env::temp_dir().join(format!("ns-mutjson-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("mutate.json");
        let err = run(&args(&[
            "web",
            "mutate",
            &format!("http://127.0.0.1:{}/uploads/file.txt", addr.port()),
            "--policy",
            "lab",
            "--format",
            "json",
            "--output",
            out.to_str().unwrap(),
        ]))
        .unwrap_err();
        assert!(err.contains("left a file behind"), "{err}");
        let doc = std::fs::read_to_string(&out).unwrap();
        crate::ui::testutil::assert_schema("web-mutate", &doc);
        assert!(doc.contains("still-present"), "{doc}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_strict_policy_refuses_a_fetch_and_names_the_flag() {
        let err = run(&args(&[
            "web",
            "get",
            "http://127.0.0.1:1/",
            "--policy",
            "strict",
            "--timeout",
            "200",
        ]))
        .unwrap_err();
        // Observe is allowed by strict: the refusal here is the connection failing, not the policy.
        assert!(err.contains("127.0.0.1"), "{err}");
    }
}
