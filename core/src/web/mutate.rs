// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! A `Mutate` action with a real side effect and a real cleanup (PLAN.md W5, D5).
//!
//! The permit kernel has had a `Mutate` class since W2 and `lab`/`yolo` have permitted it; this is
//! the first action that uses it. The lifecycle is deliberately a *round trip* rather than a blind
//! write, because a write that cannot be verified is indistinguishable from one that failed:
//!
//! 1. **write** — `PUT` a random marker file beside the target path,
//! 2. **read back** — `GET` it and check the marker is what was written,
//! 3. **clean up** — `DELETE` it, then `GET` again to confirm it is gone.
//!
//! # D5: cleanup is part of the action, not an afterthought
//!
//! The preset decides: `standard` and `lab` clean up (`Always`), `yolo` records the intent and does
//! not run it (`Never`). `OnFailure` cleans up only when a step failed. Whichever runs, the
//! **cleanup outcome is its own verdict** in the report — `deleted`, `still present`, `refused`,
//! `not attempted` — because "I wrote something and I am not sure what happened to it" is the one
//! outcome this must never report as success.
//!
//! # What it refuses
//!
//! Under `standard` the effective ceiling is `Elicit`, so `web mutate` is refused before it connects,
//! with the flag that would allow it. `--dry-run` prints the exact plan and sends nothing.
use super::{
    client::{Client, Request, Response},
    url::Url,
};
use crate::authority::{Mutate, Permit};
use crate::core::Gate;
use crate::policy::Cleanup;

/// The marker prefix written to the target path.
pub const FILE_PREFIX: &str = "ns-mutate-";

/// One step of the lifecycle.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Step {
    pub action: String,
    pub url: String,
    pub status: Option<u16>,
    pub ok: bool,
    pub detail: String,
}

/// What happened to the file this action wrote.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum CleanupOutcome {
    /// The file was deleted and the follow-up read confirmed it.
    Deleted,
    /// The delete was refused or the file is still there.
    StillPresent,
    /// The cleanup policy says not to run it (recorded, not hidden).
    NotAttempted,
    /// Nothing was written, so there is nothing to clean up.
    NotNeeded,
}

impl CleanupOutcome {
    pub const fn id(&self) -> &'static str {
        match self {
            Self::Deleted => "deleted",
            Self::StillPresent => "still-present",
            Self::NotAttempted => "not-attempted",
            Self::NotNeeded => "not-needed",
        }
    }
    /// True only when nothing of ours remains on the target.
    pub const fn is_clean(&self) -> bool {
        matches!(self, Self::Deleted | Self::NotNeeded)
    }
    pub const fn sentence(&self) -> &'static str {
        match self {
            Self::Deleted => "the file was deleted and the follow-up read confirmed it is gone",
            Self::StillPresent => {
                "THE FILE IS STILL THERE: it was written and not removed — remove it by hand"
            }
            Self::NotAttempted => {
                "cleanup was not attempted (policy): the file is still there, by instruction"
            }
            Self::NotNeeded => "nothing was written, so there was nothing to clean up",
        }
    }
}

/// How a run is configured.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub cleanup: Cleanup,
    pub dry_run: bool,
    /// The marker body written to the target.
    pub marker: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            cleanup: Cleanup::Always,
            dry_run: false,
            marker: format!("{}marker", FILE_PREFIX),
        }
    }
}

/// What a run did.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Report {
    pub target: String,
    pub file: String,
    pub steps: Vec<Step>,
    pub cleanup: CleanupOutcome,
    pub dry_run: bool,
    /// True when write and read-back both worked: the strongest thing this action can say.
    pub round_trip: bool,
}

impl Report {
    /// The text report.
    pub fn text(&self) -> String {
        let mut out = format!(
            "HTTP write against {} (file {})\n\n",
            shown(&self.target, 400),
            shown(&self.file, 400)
        );
        for step in &self.steps {
            out.push_str(&format!(
                "  {} {} -> {}{}\n    {}\n",
                shown(&step.action, 32),
                shown(&step.url, 400),
                step.status
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| "no answer".into()),
                if step.ok { "" } else { " (failed)" },
                shown(&step.detail, 400)
            ));
        }
        out.push_str(&format!(
            "\ncleanup: {}\n  {}\n",
            self.cleanup.id(),
            self.cleanup.sentence()
        ));
        if self.round_trip {
            out.push_str(
                "\nWhat this proves: the path accepts a write and serves it back. What it does not \
                 prove: that the write is reachable by another user, that it persists, or that any \
                 content placed there is executed.\n",
            );
        }
        out
    }
}

/// One value for the text report: capped, then escaped.
///
/// The step details carry a status line the server wrote (`reason`) and error text built from what it
/// sent, so they are device text: escaped, they cannot paint the terminal or forge a report line.
fn shown(raw: &str, max: usize) -> String {
    let mut out: String = raw.chars().take(max).collect();
    if raw.chars().count() > max {
        out.push('…');
    }
    crate::text::escape(&out)
}

/// The URL a generated file is written to, beside the target.
pub fn file_url(target: &Url, token: &str) -> Url {
    let mut file = target.clone();
    let base = match target.path.rfind('/') {
        Some(at) => &target.path[..=at],
        None => "/",
    };
    file.path = format!("{base}{FILE_PREFIX}{token}.txt");
    file.query = String::new();
    file
}

/// A fresh marker token, or an error when the system randomness is unavailable.
///
/// A guessable name would let a third party pre-create the file (so the read-back "proves" nothing)
/// or find it before cleanup; a predictable fallback is worse than refusing the write.
fn token() -> Result<String, String> {
    use ring::rand::SecureRandom;
    let mut bytes = [0u8; 8];
    if ring::rand::SystemRandom::new().fill(&mut bytes).is_err() {
        return Err(
            "the system randomness is unavailable, so the write cannot use an \
                    unpredictable file name; nothing was sent"
                .into(),
        );
    }
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// Runs the write, read-back and cleanup lifecycle.
pub async fn run(
    target: &Url,
    config: &Config,
    client: &mut Client,
    gate: &Gate,
    permit: &Permit<'_, Mutate>,
) -> Result<Report, String> {
    let file = file_url(target, &token()?);
    let mut report = Report {
        target: target.to_string(),
        file: file.to_string(),
        steps: vec![],
        cleanup: CleanupOutcome::NotNeeded,
        dry_run: config.dry_run,
        round_trip: false,
    };
    if config.dry_run {
        for (action, url) in [
            ("PUT", file.to_string()),
            ("GET", file.to_string()),
            ("DELETE", file.to_string()),
        ] {
            report.steps.push(Step {
                action: action.into(),
                url,
                status: None,
                ok: false,
                detail: "planned, not sent (--dry-run)".into(),
            });
        }
        return Ok(report);
    }
    // 1. Write.
    let mut put = Request::get(file.clone());
    put.method = "PUT".into();
    put.body = Some(config.marker.clone().into_bytes());
    put.headers
        .push(("Content-Type".into(), "text/plain".into()));
    let written = match client.fetch(&put, gate, permit).await {
        Ok(response) => response,
        Err(e) => {
            report.steps.push(Step {
                action: "PUT".into(),
                url: file.to_string(),
                status: None,
                ok: false,
                detail: format!("the request failed: {e}; whether the file was created is unknown"),
            });
            // The write may or may not have happened, so "nothing was written" is not something this
            // run can say: clean up unless the policy forbids it, and report what the cleanup saw.
            report.cleanup = match config.cleanup {
                Cleanup::Never => CleanupOutcome::NotAttempted,
                _ => cleanup(&file, client, gate, permit, &mut report).await,
            };
            return Ok(report);
        }
    };
    let write_ok = matches!(written.status, 200..=299);
    report
        .steps
        .push(step("PUT", &file, &written, write_ok, "write"));
    if !write_ok {
        // A refused write created nothing, so there is nothing to clean up.
        return Ok(report);
    }
    // 2. Read back.
    // The write already succeeded: a read-back that *errors* does not undo it, and it must not skip
    // the cleanup below.
    let read_ok = match client
        .fetch(&Request::get(file.clone()), gate, permit)
        .await
    {
        Ok(read) => {
            let read_ok =
                read.is_success() && String::from_utf8_lossy(&read.body).contains(&config.marker);
            report
                .steps
                .push(step("GET", &file, &read, read_ok, "read-back"));
            read_ok
        }
        Err(e) => {
            report.steps.push(Step {
                action: "GET".into(),
                url: file.to_string(),
                status: None,
                ok: false,
                detail: format!("the read-back failed: {e}"),
            });
            false
        }
    };
    report.round_trip = read_ok;
    // 3. Clean up, unless the policy says not to. `OnFailure` only cleans up after a failure, and
    // the write succeeded here.
    let should_clean = match config.cleanup {
        Cleanup::Always => true,
        Cleanup::OnFailure => !read_ok,
        Cleanup::Never => false,
    };
    if !should_clean {
        report.cleanup = CleanupOutcome::NotAttempted;
        return Ok(report);
    }
    report.cleanup = cleanup(&file, client, gate, permit, &mut report).await;
    Ok(report)
}

/// Deletes the file written above and verifies the removal.
///
/// `Deleted` needs the follow-up read to say 404 or 410; any other answer is *inconclusive*, not
/// "gone" — a 401, a 403, a 500 or a redirect do not confirm that this run's file was removed.
async fn cleanup(
    file: &Url,
    client: &mut Client,
    gate: &Gate,
    permit: &Permit<'_, Mutate>,
    report: &mut Report,
) -> CleanupOutcome {
    let mut delete = Request::get(file.clone());
    delete.method = "DELETE".into();
    match client.fetch(&delete, gate, permit).await {
        Ok(response) => {
            let deleted = matches!(response.status, 200..=299);
            // 404/410 mean there is nothing there to remove, which is the state cleanup wants; the
            // follow-up read below still has to confirm it.
            let removed = deleted || matches!(response.status, 404 | 410);
            report
                .steps
                .push(step("DELETE", file, &response, removed, "cleanup"));
            if !removed {
                return CleanupOutcome::StillPresent;
            }
        }
        Err(e) => {
            report.steps.push(Step {
                action: "DELETE".into(),
                url: file.to_string(),
                status: None,
                ok: false,
                detail: format!("the cleanup request failed: {e}"),
            });
            return CleanupOutcome::StillPresent;
        }
    }
    // 4. Confirm it is gone.
    match client
        .fetch(&Request::get(file.clone()), gate, permit)
        .await
    {
        Ok(response) => {
            // Only a 404 (or 410) says "this path does not serve the file any more". A 401, 403, 500
            // or 3xx is the server refusing to answer the question, which proves nothing.
            let gone = matches!(response.status, 404 | 410);
            report.steps.push(Step {
                action: "GET".into(),
                url: file.to_string(),
                status: Some(response.status),
                ok: gone,
                detail: if gone {
                    "follow-up read after the delete: the file is gone".into()
                } else {
                    format!(
                        "follow-up read after the delete answered {}: the check is inconclusive, \
                         so the delete is not confirmed",
                        response.status
                    )
                },
            });
            if gone {
                CleanupOutcome::Deleted
            } else {
                CleanupOutcome::StillPresent
            }
        }
        Err(e) => {
            report.steps.push(Step {
                action: "GET".into(),
                url: file.to_string(),
                status: None,
                ok: false,
                detail: format!("the follow-up read failed: {e}"),
            });
            // The delete was accepted but cannot be confirmed; saying "deleted" would be a guess.
            CleanupOutcome::StillPresent
        }
    }
}

fn step(action: &str, file: &Url, response: &Response, ok: bool, detail: &str) -> Step {
    Step {
        action: action.into(),
        url: file.to_string(),
        status: Some(response.status),
        ok,
        detail: format!("{detail}: {}", response.summary()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authority::{Cx, Lease};
    use crate::policy::Technique;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    /// A tiny WebDAV-ish server: PUT stores, GET serves, DELETE removes.
    async fn dav(counter: Arc<AtomicUsize>) -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let mut stored: std::collections::BTreeMap<String, Vec<u8>> =
                std::collections::BTreeMap::new();
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                counter.fetch_add(1, Ordering::SeqCst);
                let mut buffer = vec![0u8; 8192];
                let n = socket.read(&mut buffer).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buffer[..n]).to_string();
                let mut lines = request.split("\r\n");
                let first = lines.next().unwrap_or("").to_string();
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or("GET").to_string();
                let target = parts.next().unwrap_or("/").to_string();
                let head_end = request.find("\r\n\r\n").map(|i| i + 4).unwrap_or(n);
                let body = request[head_end..].to_string();
                let response = match method.as_str() {
                    "PUT" => {
                        stored.insert(target, body.into_bytes());
                        "HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n".to_string()
                    }
                    "GET" => match stored.get(&target) {
                        Some(body) => format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                            body.len(),
                            String::from_utf8_lossy(body)
                        ),
                        None => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_string(),
                    },
                    "DELETE" => {
                        stored.remove(&target);
                        "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n".to_string()
                    }
                    _ => "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n".to_string(),
                };
                use tokio::io::AsyncWriteExt;
                let _ = socket.write_all(response.as_bytes()).await;
            }
        });
        addr
    }

    fn gate() -> Gate {
        Gate::unlimited()
    }

    /// The policy a mutation runs under: `lab` permits `Mutate` (D5).
    fn lab() -> crate::policy::Policy {
        crate::policy::Policy {
            preset: crate::policy::PolicyPreset::Lab,
            ..crate::policy::Policy::default()
        }
    }

    async fn client() -> Client {
        Client::new(super::super::client::Options::default())
    }

    fn permit<'a>(cx: &'a mut Cx<'_>) -> Permit<'a, Mutate> {
        cx.authorize::<Mutate>(Technique::WebWrite)
            .expect("a mutate lease covers a write")
    }

    fn target(addr: std::net::SocketAddr) -> Url {
        Url::parse(&format!(
            "http://127.0.0.1:{}/uploads/file.txt",
            addr.port()
        ))
        .unwrap()
    }

    #[tokio::test]
    async fn the_lifecycle_writes_reads_back_and_cleans_up() {
        let counter = Arc::new(AtomicUsize::new(0));
        let addr = dav(counter.clone()).await;
        let gate = gate();
        let policy = lab();
        let mut cx = Cx::new(&gate, Lease::unbounded(&policy.resolve()));
        let config = Config::default();
        let report = run(
            &target(addr),
            &config,
            &mut client().await,
            &gate,
            &permit(&mut cx),
        )
        .await
        .unwrap();
        assert!(report.round_trip, "{report:?}");
        assert_eq!(report.cleanup, CleanupOutcome::Deleted, "{report:?}");
        assert!(report.cleanup.is_clean());
        let actions: Vec<&str> = report.steps.iter().map(|s| s.action.as_str()).collect();
        assert_eq!(actions, vec!["PUT", "GET", "DELETE", "GET"], "{actions:?}");
        assert!(
            report.text().contains("What this proves"),
            "{}",
            report.text()
        );
        assert!(
            report.text().contains("cleanup: deleted"),
            "{}",
            report.text()
        );
        // Four requests went over the wire.
        assert_eq!(counter.load(Ordering::SeqCst), 4);
    }

    #[tokio::test]
    async fn a_refused_write_is_reported_and_nothing_is_cleaned_up() {
        // A server that refuses PUT.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let mut buffer = [0u8; 4096];
                let _ = socket.read(&mut buffer).await;
                use tokio::io::AsyncWriteExt;
                let _ = socket
                    .write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
                    .await;
            }
        });
        let gate = gate();
        let policy = lab();
        let mut cx = Cx::new(&gate, Lease::unbounded(&policy.resolve()));
        let report = run(
            &target(addr),
            &Config::default(),
            &mut client().await,
            &gate,
            &permit(&mut cx),
        )
        .await
        .unwrap();
        assert!(!report.round_trip);
        assert_eq!(report.cleanup, CleanupOutcome::NotNeeded);
        assert_eq!(report.steps.len(), 1, "{:?}", report.steps);
        assert!(report.text().contains("(failed)"), "{}", report.text());
    }

    #[tokio::test]
    async fn cleanup_never_leaves_the_file_and_says_so() {
        let counter = Arc::new(AtomicUsize::new(0));
        let addr = dav(counter.clone()).await;
        let gate = gate();
        let policy = lab();
        let mut cx = Cx::new(&gate, Lease::unbounded(&policy.resolve()));
        let config = Config {
            cleanup: Cleanup::Never,
            ..Config::default()
        };
        let report = run(
            &target(addr),
            &config,
            &mut client().await,
            &gate,
            &permit(&mut cx),
        )
        .await
        .unwrap();
        assert!(report.round_trip);
        assert_eq!(report.cleanup, CleanupOutcome::NotAttempted);
        assert!(!report.cleanup.is_clean());
        assert!(
            report
                .text()
                .contains("the file is still there, by instruction")
        );
        // Only the write and the read-back were sent.
        assert_eq!(counter.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_dry_run_prints_the_plan_and_sends_nothing() {
        let counter = Arc::new(AtomicUsize::new(0));
        let addr = dav(counter.clone()).await;
        let gate = gate();
        let policy = lab();
        let mut cx = Cx::new(&gate, Lease::unbounded(&policy.resolve()));
        let config = Config {
            dry_run: true,
            ..Config::default()
        };
        let report = run(
            &target(addr),
            &config,
            &mut client().await,
            &gate,
            &permit(&mut cx),
        )
        .await
        .unwrap();
        assert!(report.steps.iter().all(|s| s.status.is_none()));
        assert!(report.steps.iter().all(|s| s.detail.contains("--dry-run")));
        assert_eq!(counter.load(Ordering::SeqCst), 0);
        assert_eq!(report.cleanup, CleanupOutcome::NotNeeded);
    }

    /// A scripted server: one answer per connection, in order. An empty answer drops the connection
    /// without replying, which is a transport error for the client.
    async fn script(
        responses: Vec<&'static str>,
        accepted: Arc<AtomicUsize>,
    ) -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let mut remaining = std::collections::VecDeque::from(responses);
            while let Ok((mut socket, _)) = listener.accept().await {
                accepted.fetch_add(1, Ordering::SeqCst);
                let Some(response) = remaining.pop_front() else {
                    return;
                };
                let mut buffer = vec![0u8; 8192];
                let _ = socket.read(&mut buffer).await;
                if !response.is_empty() {
                    use tokio::io::AsyncWriteExt;
                    let _ = socket.write_all(response.as_bytes()).await;
                }
            }
        });
        addr
    }

    /// A server that accepts the write and the delete, but whose follow-up read answers `status`.
    async fn undeletable(status: &'static str) -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            let mut gets = 0;
            while let Ok((mut socket, _)) = listener.accept().await {
                let mut buffer = vec![0u8; 8192];
                let n = socket.read(&mut buffer).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buffer[..n]).to_string();
                let method = request.split_whitespace().next().unwrap_or("").to_string();
                let response = match method.as_str() {
                    "PUT" => "HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n".to_string(),
                    "DELETE" => "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n".to_string(),
                    "GET" => {
                        gets += 1;
                        if gets == 1 {
                            // The read-back: the marker is there.
                            "HTTP/1.1 200 OK\r\nContent-Length: 16\r\n\r\nns-mutate-marker"
                                .to_string()
                        } else {
                            // The follow-up read: the server will not say it is gone.
                            format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n")
                        }
                    }
                    _ => "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n".to_string(),
                };
                let _ = socket.write_all(response.as_bytes()).await;
            }
        });
        addr
    }

    #[tokio::test]
    async fn a_failed_read_back_still_cleans_up() {
        let counter = Arc::new(AtomicUsize::new(0));
        let addr = script(
            vec![
                "HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n",
                // The read-back connection dies without an answer.
                "",
                "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n",
                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n",
            ],
            counter.clone(),
        )
        .await;
        let gate = gate();
        let policy = lab();
        let mut cx = Cx::new(&gate, Lease::unbounded(&policy.resolve()));
        let report = run(
            &target(addr),
            &Config::default(),
            &mut client().await,
            &gate,
            &permit(&mut cx),
        )
        .await
        .unwrap();
        assert!(!report.round_trip);
        assert_eq!(
            report.cleanup,
            CleanupOutcome::Deleted,
            "a write that succeeded is cleaned up even when the read-back failed: {report:?}"
        );
        assert!(report.cleanup.is_clean());
        let actions: Vec<&str> = report.steps.iter().map(|s| s.action.as_str()).collect();
        assert_eq!(actions, vec!["PUT", "GET", "DELETE", "GET"], "{actions:?}");
        assert!(
            report.steps[1].detail.contains("read-back failed"),
            "the failure is reported, not hidden: {:?}",
            report.steps[1]
        );
        assert_eq!(counter.load(Ordering::SeqCst), 4);
    }

    #[tokio::test]
    async fn a_follow_up_read_that_is_not_gone_does_not_confirm_the_delete() {
        for status in [
            "401 Unauthorized",
            "403 Forbidden",
            "500 Internal Server Error",
            "302 Found",
        ] {
            let addr = undeletable(status).await;
            let gate = gate();
            let policy = lab();
            let mut cx = Cx::new(&gate, Lease::unbounded(&policy.resolve()));
            let report = run(
                &target(addr),
                &Config::default(),
                &mut client().await,
                &gate,
                &permit(&mut cx),
            )
            .await
            .unwrap();
            assert!(report.round_trip, "{status}: {report:?}");
            assert_eq!(
                report.cleanup,
                CleanupOutcome::StillPresent,
                "{status} is not proof that the file is gone: {report:?}"
            );
            assert!(!report.cleanup.is_clean());
            let last = report.steps.last().unwrap();
            assert_eq!(last.action, "GET");
            assert!(!last.ok, "{last:?}");
            assert!(
                last.detail.contains("inconclusive"),
                "{status}: the detail must say the check was inconclusive: {last:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_write_that_dies_on_the_wire_is_cleaned_up_and_reported_as_unknown() {
        let counter = Arc::new(AtomicUsize::new(0));
        let addr = script(
            vec![
                // The PUT connection dies before answering: the write may or may not have happened.
                "",
                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n",
                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n",
            ],
            counter.clone(),
        )
        .await;
        let gate = gate();
        let policy = lab();
        let mut cx = Cx::new(&gate, Lease::unbounded(&policy.resolve()));
        let report = run(
            &target(addr),
            &Config::default(),
            &mut client().await,
            &gate,
            &permit(&mut cx),
        )
        .await
        .unwrap();
        assert!(!report.round_trip);
        assert!(
            report.steps[0].detail.contains("unknown"),
            "the report must not claim nothing was written: {:?}",
            report.steps[0]
        );
        assert_eq!(
            report.cleanup,
            CleanupOutcome::Deleted,
            "the cleanup ran and found nothing there: {report:?}"
        );
        let actions: Vec<&str> = report.steps.iter().map(|s| s.action.as_str()).collect();
        assert_eq!(actions, vec!["PUT", "DELETE", "GET"], "{actions:?}");
        assert_eq!(counter.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn the_file_url_sits_beside_the_target() {
        let target = Url::parse("http://h.example/uploads/file.txt").unwrap();
        let file = file_url(&target, "abc");
        assert_eq!(file.path, "/uploads/ns-mutate-abc.txt");
        assert_eq!(file.query, "");
        let root = Url::parse("http://h.example").unwrap();
        assert_eq!(file_url(&root, "abc").path, "/ns-mutate-abc.txt");
    }
}
