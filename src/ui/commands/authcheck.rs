// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! `auth-check` (PLAN.md W5): one authenticated bind, after a lockout preflight.
//!
//! This is the single-credential check, not a spray: it proves whether one credential works. The
//! preflight still runs, because even one attempt has to know how many attempts the domain tolerates
//! before locking an account — and because the same preflight is what will bound a spray later.
//!
//! Passwords never come from the command line: `--password-env` names the variable, and a
//! credential file is read from disk. The report names principals only.
use crate::{
    auth::{self, Lockout, SprayOptions, ldap},
    authority::{self, Elicit},
    core::Gate,
    creds::{Credential, Creds, Secret},
    policy::{self, Hazard},
    ui::{
        Ctx,
        args::{number, policy_from_options},
        output,
    },
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Protocol {
    Ldap,
    Smb,
}

impl Protocol {
    fn parse(text: Option<&str>) -> Result<Self, String> {
        match text.unwrap_or("ldap") {
            "ldap" => Ok(Self::Ldap),
            "smb" => Ok(Self::Smb),
            other => Err(format!(
                "Unknown --protocol {other}; use ldap (simple bind) or smb (NTLMv2 login)"
            )),
        }
    }
    const fn technique(self) -> policy::Technique {
        match self {
            Self::Ldap => policy::Technique::LdapBind,
            Self::Smb => policy::Technique::SmbLogin,
        }
    }
    const fn describe(self) -> &'static str {
        match self {
            Self::Ldap => "LDAP simple bind",
            Self::Smb => "SMB NTLMv2 login",
        }
    }
}

pub(super) fn run(ctx: &mut Ctx) -> Result<(), String> {
    let protocol = Protocol::parse(ctx.opts.get("protocol").map(String::as_str))?;
    let target_text = ctx
        .opts
        .get("target")
        .map(String::as_str)
        .or_else(|| ctx.pos.first().map(String::as_str))
        .ok_or("auth-check needs --target HOST[:389] (LDAP) or HOST[:445] (SMB)")?;
    let ldap_target = ldap::Target::parse(target_text)?;
    let smb_target = auth::smb::Target::parse(target_text)?;
    let target_address = match protocol {
        Protocol::Ldap => ldap_target.address(),
        Protocol::Smb => smb_target.address(),
    };
    let creds = load_credentials(ctx)?;
    let lockout = lockout_from_options(ctx)?;
    // `--attempts` is per account; the total budget is what the whole list may spend, capped so a
    // mistake cannot turn into a campaign.
    let per_account = number(&ctx.opts, "attempts", 1u32)?.max(1);
    let options = SprayOptions {
        per_account,
        total: per_account
            .saturating_mul(creds.len() as u32)
            .clamp(1, 10_000),
    };
    let plan = auth::preflight(lockout, creds.len(), options).map_err(|r| r.explain())?;

    let effective = policy_from_options(&ctx.opts)?.resolve();
    if let Err(denial) = effective.allows(protocol.technique()) {
        return Err(denial.explain(protocol.technique(), effective.ceiling));
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("the runtime could not start: {e}"))?;
    let gate = Gate::unlimited();
    let sent = gate.log().clone();

    let mut lines = vec![format!(
        "Auth check against {} ({}, hazard {})\n  plan: {}\n  policy ceiling: {}",
        target_address,
        protocol.describe(),
        Hazard::Elicit.id(),
        plan.describe(),
        effective.ceiling.id()
    )];
    let spray = ctx.opts.contains_key("spray");
    if !spray && creds.len() > 1 {
        return Err(format!(
            "auth-check takes one credential; this list has {} (add --spray to try them under the lockout plan)",
            creds.len()
        ));
    }
    let stop_on_success = !ctx.opts.contains_key("spray-all");
    let mut ledger = plan.ledger();
    let mut valid = 0;
    let mut last_valid = String::new();
    for credential in creds.items() {
        if spray && valid > 0 && stop_on_success {
            lines.push(format!(
                "  stopped: {last_valid} is valid; the remaining credentials were not tried (--spray-all tries them anyway)"
            ));
            break;
        }
        if let Err(refusal) = ledger.record(&credential.account_key()) {
            lines.push(format!(
                "  {}: not attempted ({})",
                credential.principal(),
                refusal.reason
            ));
            continue;
        }
        let mut cx = authority::Cx::new(&gate, authority::Lease::unbounded(&effective));
        let permit = cx
            .authorize::<Elicit>(protocol.technique())
            .map_err(|d| d.explain())?;
        let secret = credential.password.clone();
        let timeout = std::time::Duration::from_millis(
            number(&ctx.opts, "timeout", 5_000u64)?.clamp(100, 120_000),
        );
        let (outcome, conclusive, description) = match protocol {
            Protocol::Ldap => {
                let name = ldap_name(credential);
                let bind = runtime.block_on(ldap::bind(
                    &ldap_target,
                    &name,
                    &secret,
                    timeout,
                    &gate,
                    &permit,
                ));
                (
                    matches!(bind, ldap::Bind::Success),
                    bind.is_conclusive(),
                    bind.describe(),
                )
            }
            Protocol::Smb => {
                let domain = credential.domain.clone().unwrap_or_default();
                let login = runtime.block_on(auth::smb::login(
                    &smb_target,
                    &credential.user,
                    &domain,
                    &secret,
                    timeout,
                    &gate,
                    &permit,
                ));
                (
                    matches!(login, auth::smb::Login::Success),
                    login.is_conclusive(),
                    login.describe(),
                )
            }
        };
        if outcome {
            valid += 1;
            last_valid = credential.principal();
        }
        lines.push(format!(
            "  {}: {} (attempt {} of {})",
            credential.principal(),
            description,
            ledger.total(),
            plan.total
        ));
        // An inconclusive answer says something about the network, not the credential: a spray
        // that kept going would spend its budget learning nothing, so it stops and says why.
        if spray && !conclusive {
            lines.push(
                "  stopped: the last attempt was inconclusive (no credential verdict), so the \
                 remaining attempts would tell us nothing"
                    .to_string(),
            );
            break;
        }
    }
    lines.push(format!(
        "\n{} of {} credential(s) valid; {} attempt(s) sent, {} account(s) touched",
        valid,
        creds.len(),
        ledger.total(),
        creds.accounts().len()
    ));
    // The attempt itself is a detection event, so the sent log is shown when it was asked for.
    if ctx.opts.contains_key("sent-log") {
        lines.push(String::new());
        lines.push(crate::sendlog::format_table(&sent.snapshot()));
    }
    output(&lines.join("\n"), &ctx.opts)
}

fn load_credentials(ctx: &Ctx) -> Result<Creds, String> {
    if let Some(path) = ctx.opts.get("creds") {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
        let creds = Creds::parse(&text)?;
        if creds.is_empty() {
            return Err(format!("{path} contains no credentials"));
        }
        return Ok(creds);
    }
    let user = ctx
        .opts
        .get("user")
        .ok_or("auth-check needs --user USER or --creds FILE")?;
    let env_name = ctx
        .opts
        .get("password-env")
        .map(String::as_str)
        .unwrap_or("NETWORK_SCOPE_PASSWORD");
    let password = std::env::var(env_name).map_err(|_| {
        format!("The password must be in the environment variable {env_name} (never on the command line)")
    })?;
    let (domain, account) = match user.split_once('\\') {
        Some((domain, account)) if !domain.is_empty() && !account.is_empty() => {
            (Some(domain.to_string()), account.to_string())
        }
        _ => (None, user.clone()),
    };
    Ok(Creds::new(vec![Credential {
        user: account,
        domain,
        password: Secret::new(&password),
    }]))
}

fn lockout_from_options(ctx: &Ctx) -> Result<Option<Lockout>, String> {
    // D7: an unknown lockout policy means no attempts. The operator asserts the numbers, and the
    // absence of the flag is a refusal, not a default.
    let Some(threshold) = ctx.opts.get("lockout-threshold") else {
        return Ok(None);
    };
    let threshold: u32 = threshold.parse().map_err(
        |_| "Invalid --lockout-threshold (a number; 0 means the domain disables lockout)",
    )?;
    let window = number(&ctx.opts, "lockout-window", 0u32)?;
    Ok(Some(Lockout::asserted(
        (threshold != 0).then_some(threshold),
        (window != 0).then_some(window),
    )))
}

/// The name an LDAP bind uses: a full DN is passed through, `DOMAIN\user` becomes `user@DOMAIN`,
/// and a bare user name stays as typed.
fn ldap_name(credential: &Credential) -> String {
    if credential.user.contains('=') && credential.user.contains(',') {
        return credential.user.clone();
    }
    match &credential.domain {
        Some(domain) if !domain.is_empty() => format!("{}@{}", credential.user, domain),
        _ => credential.user.clone(),
    }
}

#[cfg(test)]
mod tests {
    use crate::ui::{run, testutil::args};

    #[test]
    fn an_unknown_lockout_policy_refuses_before_any_traffic() {
        // SAFETY: sets a process-wide variable; the test is the only reader of this name.
        unsafe { std::env::set_var("NS_TEST_AUTH_PW", "hunter2") };
        let err = run(&args(&[
            "auth-check",
            "--target",
            "127.0.0.1:389",
            "--user",
            "alice",
            "--password-env",
            "NS_TEST_AUTH_PW",
        ]))
        .unwrap_err();
        assert!(err.contains("unknown"), "{err}");
        assert!(err.contains("--lockout-threshold"), "{err}");
    }

    #[test]
    fn a_threshold_of_one_refuses_the_check_too() {
        unsafe { std::env::set_var("NS_TEST_AUTH_PW", "hunter2") };
        let err = run(&args(&[
            "auth-check",
            "--target",
            "127.0.0.1:389",
            "--user",
            "alice",
            "--password-env",
            "NS_TEST_AUTH_PW",
            "--lockout-threshold",
            "1",
        ]))
        .unwrap_err();
        assert!(err.contains("single attempt"), "{err}");
    }

    #[test]
    fn missing_pieces_are_named() {
        assert!(
            run(&args(&["auth-check"]))
                .unwrap_err()
                .contains("--target")
        );
        assert!(
            run(&args(&["auth-check", "--target", "127.0.0.1"]))
                .unwrap_err()
                .contains("--user")
        );
    }

    #[test]
    fn an_unknown_protocol_is_refused() {
        let err = run(&args(&[
            "auth-check",
            "--protocol",
            "ssh",
            "--target",
            "127.0.0.1:1",
            "--user",
            "alice",
        ]))
        .unwrap_err();
        assert!(err.contains("--protocol"), "{err}");
    }

    #[test]
    fn the_smb_protocol_defaults_to_port_445() {
        unsafe { std::env::set_var("NS_TEST_AUTH_PW", "x") };
        let dir = std::env::temp_dir().join(format!("ns-smb-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("smb.txt");
        // 127.0.0.1:445 is almost certainly closed in a test environment and, even if it is not,
        // the report still names the address the protocol chose.
        run(&args(&[
            "auth-check",
            "--protocol",
            "smb",
            "--target",
            "127.0.0.1",
            "--user",
            "alice",
            "--password-env",
            "NS_TEST_AUTH_PW",
            "--lockout-threshold",
            "5",
            "--timeout",
            "200",
            "--output",
            out.to_str().unwrap(),
        ]))
        .unwrap();
        let text = std::fs::read_to_string(&out).unwrap();
        assert!(text.contains("127.0.0.1:445"), "{text}");
        assert!(text.contains("SMB NTLMv2 login"), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_valid_credential_is_reported_as_valid_against_a_mock_server() {
        // A mock LDAP server that accepts any bind, on its own runtime.
        let (addr, stop) = mock_ldap(|_name, _password| 0);
        unsafe { std::env::set_var("NS_TEST_AUTH_PW", "correct") };
        let dir = std::env::temp_dir().join(format!("ns-auth-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("auth.txt");
        crate::ui::run(&args(&[
            "auth-check",
            "--target",
            &format!("127.0.0.1:{}", addr.port()),
            "--user",
            "alice",
            "--password-env",
            "NS_TEST_AUTH_PW",
            "--lockout-threshold",
            "5",
            "--output",
            out.to_str().unwrap(),
        ]))
        .unwrap();
        let text = std::fs::read_to_string(&out).unwrap();
        assert!(text.contains("valid"), "{text}");
        assert!(text.contains("1 attempt(s) sent"), "{text}");
        assert!(
            !text.contains("correct"),
            "the password never appears in the report"
        );
        let _ = stop.send(());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Parses the name and password out of an LDAP simple-bind request.
    fn parse_bind(buf: &[u8]) -> Option<(String, String)> {
        let at = buf.windows(3).position(|w| w == [0x02, 0x01, 0x03])?;
        let mut i = at + 3;
        // name: OCTET STRING
        if buf.get(i) != Some(&0x04) {
            return None;
        }
        i += 1;
        let name_len = usize::from(*buf.get(i)?);
        i += 1;
        let name = String::from_utf8_lossy(buf.get(i..i + name_len)?).to_string();
        i += name_len;
        // simple auth: [0] primitive
        if buf.get(i) != Some(&0x80) {
            return None;
        }
        i += 1;
        let pw_len = usize::from(*buf.get(i)?);
        i += 1;
        let password = String::from_utf8_lossy(buf.get(i..i + pw_len)?).to_string();
        Some((name, password))
    }

    /// Starts a mock LDAP server in a background thread that answers via `decide(name, password)`.
    fn mock_ldap(
        decide: impl Fn(&str, &str) -> u8 + Send + 'static,
    ) -> (std::net::SocketAddr, std::sync::mpsc::Sender<()>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        std::thread::spawn(move || {
            listener.set_nonblocking(true).unwrap();
            let started = std::time::Instant::now();
            let mut handled = 0usize;
            while started.elapsed() < std::time::Duration::from_secs(15) {
                if rx.try_recv().is_ok() {
                    return;
                }
                match listener.accept() {
                    Ok((mut socket, _)) => {
                        socket
                            .set_read_timeout(Some(std::time::Duration::from_secs(2)))
                            .unwrap();
                        let mut buf = [0u8; 1024];
                        let n = socket.read(&mut buf).unwrap_or(0);
                        let code = parse_bind(&buf[..n])
                            .map_or(49, |(name, password)| decide(&name, &password));
                        let response = vec![
                            0x30, 0x0c, 0x02, 0x01, 0x01, 0x61, 0x07, 0x0a, 0x01, code, 0x04, 0x00,
                            0x04, 0x00,
                        ];
                        let _ = socket.write_all(&response);
                        handled += 1;
                        // Keep serving while a spray is in progress; stop when it goes quiet.
                        if handled > 64 {
                            return;
                        }
                    }
                    Err(_) => std::thread::sleep(std::time::Duration::from_millis(5)),
                }
            }
        });
        (addr, tx)
    }

    fn write_creds(dir: &std::path::Path, lines: &str) -> std::path::PathBuf {
        let path = dir.join("creds.txt");
        std::fs::write(&path, lines).unwrap();
        path
    }

    #[test]
    fn a_spray_tries_each_credential_and_reports_the_valid_one() {
        let (addr, stop) = mock_ldap(|_name, password| if password == "right" { 0 } else { 49 });
        let dir = std::env::temp_dir().join(format!("ns-spray-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let creds = write_creds(&dir, "alice:wrong\nbob:right\n");
        let out = dir.join("spray.txt");
        run(&args(&[
            "auth-check",
            "--target",
            &format!("127.0.0.1:{}", addr.port()),
            "--creds",
            creds.to_str().unwrap(),
            "--spray",
            "--lockout-threshold",
            "5",
            "--output",
            out.to_str().unwrap(),
        ]))
        .unwrap();
        let text = std::fs::read_to_string(&out).unwrap();
        assert!(text.contains("alice: the server rejected"), "{text}");
        assert!(text.contains("bob: the credential is valid"), "{text}");
        assert!(text.contains("1 of 2 credential(s) valid"), "{text}");
        assert!(text.contains("2 attempt(s) sent"), "{text}");
        let _ = stop.send(());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_spray_stops_at_the_first_success_unless_spray_all() {
        let (addr, stop) = mock_ldap(|_name, password| if password == "right" { 0 } else { 49 });
        let dir = std::env::temp_dir().join(format!("ns-spray2-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let creds = write_creds(&dir, "alice:right\nbob:right\n");
        let out = dir.join("spray.txt");
        run(&args(&[
            "auth-check",
            "--target",
            &format!("127.0.0.1:{}", addr.port()),
            "--creds",
            creds.to_str().unwrap(),
            "--spray",
            "--lockout-threshold",
            "5",
            "--output",
            out.to_str().unwrap(),
        ]))
        .unwrap();
        let text = std::fs::read_to_string(&out).unwrap();
        assert!(text.contains("stopped: alice is valid"), "{text}");
        assert!(text.contains("1 attempt(s) sent"), "{text}");
        let _ = stop.send(());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_list_without_spray_is_refused_rather_than_tried_silently() {
        let dir = std::env::temp_dir().join(format!("ns-spray3-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let creds = write_creds(&dir, "alice:a\nbob:b\n");
        let err = run(&args(&[
            "auth-check",
            "--target",
            "127.0.0.1:1",
            "--creds",
            creds.to_str().unwrap(),
            "--lockout-threshold",
            "5",
        ]))
        .unwrap_err();
        assert!(err.contains("--spray"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
