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
    auth::{self, SprayOptions, ldap},
    authority::{self, Elicit},
    creds::{Credential, Creds, Secret},
    policy::{self, Hazard},
    ui::{
        Ctx,
        args::{number, policy_from_options},
        guard, output,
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
    let target_host = match protocol {
        Protocol::Ldap => ldap_target.host.clone(),
        Protocol::Smb => smb_target.host.clone(),
    };
    let creds = load_credentials(ctx)?;
    let lockout = auth::lockout_from(
        ctx.opts.get("lockout-threshold").map(String::as_str),
        ctx.opts.get("lockout-window").map(String::as_str),
    )?;
    // `--attempts` is per account; the total budget is what the whole list may spend, capped so a
    // mistake cannot turn into a campaign.
    let per_account = number(&ctx.opts, "attempts", 1u32)?.max(1);
    // Repeated attempts against one account are only safe when the lockout window is known: this
    // program does not track the window across runs, so it refuses to spread attempts through one it
    // was not told about. A single attempt stays available without the flag.
    auth::require_window_for_repeats(lockout.as_ref(), per_account)?;
    let options = SprayOptions {
        per_account,
        total: per_account
            .saturating_mul(creds.len() as u32)
            .clamp(1, 10_000),
    };
    let effective = policy_from_options(&ctx.opts)?.resolve();
    // The policy dial first (a run without credentials refuses an authenticated technique), then the
    // D7 lockout arithmetic — the same preflight every credentialed command uses.
    let plan = auth::preflight_credentialed(
        lockout,
        protocol.technique(),
        &effective,
        creds.len(),
        options,
    )?;
    // An authenticated check is traffic to the host: it goes through the scope guard before any
    // credential is sent (ROADMAP H54).
    if !guard::enforce_hosts(ctx, &[target_host])? {
        return Ok(());
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("the runtime could not start: {e}"))?;
    let gate = crate::ui::args::gate_from_options(&ctx.opts)?;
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
    let mut accounts: Vec<String> = creds.items().iter().map(ledger_key).collect();
    accounts.sort_unstable();
    accounts.dedup();
    for credential in creds.items() {
        if spray && valid > 0 && stop_on_success {
            lines.push(format!(
                "  stopped: {last_valid} is valid; the remaining credentials were not tried (--spray-all tries them anyway)"
            ));
            break;
        }
        if let Err(refusal) = ledger.record(&ledger_key(credential)) {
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
        let (outcome, conclusive, locked, description) = match protocol {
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
                    matches!(bind, ldap::Bind::AccountLocked),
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
                    matches!(login, auth::smb::Login::AccountLocked),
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
        // A locked account is the one answer a spray must never continue past: every further
        // attempt deepens the lockout the preflight exists to avoid.
        if locked {
            lines.push(format!(
                "  stopped: {} is locked out; the remaining attempts would only deepen the lockout",
                credential.principal()
            ));
            break;
        }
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
        accounts.len()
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
        refuse_empty_passwords(&creds)?;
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
    if password.is_empty() {
        return Err(auth::ldap::EMPTY_PASSWORD.into());
    }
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

/// Refuses a credential file line whose password is empty.
///
/// An empty password with a user name is an unauthenticated bind (RFC 4513 §5.1.2): servers often
/// accept it without checking anything, so it can never be evidence that the credential is valid.
fn refuse_empty_passwords(creds: &Creds) -> Result<(), String> {
    if creds
        .items()
        .iter()
        .any(|credential| credential.password.is_empty() && !credential.user.is_empty())
    {
        return Err(auth::ldap::EMPTY_PASSWORD.into());
    }
    Ok(())
}

/// The name an LDAP bind uses.
///
/// A full DN is passed through untouched. A down-level `DOMAIN\user` is passed through verbatim as
/// well: Active Directory accepts it for a simple bind whether `DOMAIN` is a NetBIOS name or a DNS
/// domain, while rewriting it to `user@DOMAIN` is only valid for a DNS suffix — and is rejected for
/// a NetBIOS one. A bare user name stays as typed.
fn ldap_name(credential: &Credential) -> String {
    if credential.user.contains('=') && credential.user.contains(',') {
        return credential.user.clone();
    }
    match &credential.domain {
        Some(domain) if !domain.is_empty() => format!("{}\\{}", domain, credential.user),
        _ => credential.user.clone(),
    }
}

/// The key the lockout ledger counts one attempt under.
///
/// The credential's own `account_key` keeps `DOMAIN\user` and a UPN apart. The domain, however,
/// tests one account however it is spelled, so:
///
/// - `alice@corp.local` and `alice@elsewhere` both count as `alice` (the realm is not the account);
/// - `DOMAIN\alice` stays `domain\alice`, lower-cased;
/// - a full DN (`CN=…,DC=…`) is its own key: `CN` is not reliably the `sAMAccountName`, and guessing
///   a name from it could let a spray treat one account as two (or two as one).
fn ledger_key(credential: &Credential) -> String {
    let principal = credential.principal();
    if principal.contains('=') && principal.contains(',') {
        return principal.to_lowercase();
    }
    if let Some((local, _realm)) = principal.split_once('@') {
        return local.to_lowercase();
    }
    principal.to_lowercase()
}

#[cfg(test)]
mod tests {
    use super::{ldap_name, ledger_key};
    use crate::creds::{Credential, Secret};
    use crate::ui::{ExitCode, run, testutil::args};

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
            "--scope",
            "127.0.0.0/8",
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
            "--scope",
            "127.0.0.0/8",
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

    /// The short `BindResponse` a mock uses for a result code.
    fn simple_response(code: u8) -> Vec<u8> {
        vec![
            0x30, 0x0c, 0x02, 0x01, 0x01, 0x61, 0x07, 0x0a, 0x01, code, 0x04, 0x00, 0x04, 0x00,
        ]
    }

    /// The AD answer for a locked account: result 49 plus the `data 775` sub-code.
    fn locked_response() -> Vec<u8> {
        let diagnostic = b"80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data 775, v2580";
        assert!(diagnostic.len() < 0x80);
        let mut op = vec![0x0a, 0x01, 0x31, 0x04, 0x00, 0x04, diagnostic.len() as u8];
        op.extend_from_slice(diagnostic);
        let mut message = vec![0x02, 0x01, 0x01, 0x61, op.len() as u8];
        message.extend(op);
        let mut out = vec![0x30, message.len() as u8];
        out.extend(message);
        out
    }

    /// Starts a mock LDAP server whose response is built from the parsed bind.
    fn mock_ldap_with(
        respond: impl Fn(&str, &str) -> Vec<u8> + Send + 'static,
    ) -> (std::net::SocketAddr, std::sync::mpsc::Sender<()>) {
        use std::io::Write;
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
                        // Read the whole BER message: a message split over two segments used to be
                        // parsed as a failure, and the mock then closed with unread data, which is
                        // a RST on Windows and made the spray report an inconclusive attempt.
                        let message = read_ber(&mut socket);
                        let response = parse_bind(&message).map_or_else(
                            || simple_response(49),
                            |(name, password)| respond(&name, &password),
                        );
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

    /// Reads one complete BER message (tag, length, body); empty on EOF or timeout.
    fn read_ber(socket: &mut std::net::TcpStream) -> Vec<u8> {
        use std::io::Read;
        let mut out = Vec::new();
        let mut head = [0u8; 2];
        if socket.read_exact(&mut head).is_err() {
            return out;
        }
        out.extend_from_slice(&head);
        let mut len = usize::from(head[1]);
        if head[1] & 0x80 != 0 {
            let n = len & 0x7f;
            if n == 0 || n > 4 {
                return out;
            }
            let mut bytes = [0u8; 4];
            if socket.read_exact(&mut bytes[..n]).is_err() {
                return out;
            }
            out.extend_from_slice(&bytes[..n]);
            len = bytes[..n]
                .iter()
                .fold(0usize, |acc, b| (acc << 8) | usize::from(*b));
        }
        let mut body = vec![0u8; len];
        if socket.read_exact(&mut body).is_err() {
            return out;
        }
        out.extend_from_slice(&body);
        out
    }

    /// Starts a mock LDAP server in a background thread that answers via `decide(name, password)`.
    fn mock_ldap(
        decide: impl Fn(&str, &str) -> u8 + Send + 'static,
    ) -> (std::net::SocketAddr, std::sync::mpsc::Sender<()>) {
        mock_ldap_with(move |name, password| simple_response(decide(name, password)))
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
            "--scope",
            "127.0.0.0/8",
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
            "--scope",
            "127.0.0.0/8",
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

    fn credential(user: &str, domain: Option<&str>) -> Credential {
        Credential {
            user: user.into(),
            domain: domain.map(str::to_string),
            password: Secret::new("x"),
        }
    }

    #[test]
    fn a_down_level_domain_is_passed_through_and_a_dn_is_untouched() {
        // AD accepts DOMAIN\user for a simple bind even when DOMAIN is a NetBIOS name; rewriting
        // it to user@DOMAIN is what AD rejects for a NetBIOS domain.
        assert_eq!(ldap_name(&credential("alice", Some("CORP"))), "CORP\\alice");
        assert_eq!(
            ldap_name(&credential("alice", Some("corp.local"))),
            "corp.local\\alice"
        );
        // A bare UPN is already what the user meant.
        assert_eq!(
            ldap_name(&credential("alice@corp.local", None)),
            "alice@corp.local"
        );
        // A full DN is not re-written.
        let dn = "CN=alice,OU=Users,DC=corp,DC=local";
        assert_eq!(ldap_name(&credential(dn, None)), dn);
    }

    #[test]
    fn the_lockout_ledger_counts_a_upn_against_its_local_account() {
        assert_eq!(
            ledger_key(&credential("alice", Some("CORP"))),
            "corp\\alice"
        );
        assert_eq!(
            ledger_key(&credential("Alice@corp.local", None)),
            "alice",
            "the realm is not part of the account"
        );
        assert_eq!(
            ledger_key(&credential("alice@elsewhere.example", None)),
            "alice"
        );
        // A DN is its own key: its CN is not reliably the account name, so no name is guessed.
        assert_eq!(
            ledger_key(&credential("CN=Alice,OU=Users,DC=corp", None)),
            "cn=alice,ou=users,dc=corp"
        );
        assert_eq!(ledger_key(&credential("Bob", None)), "bob");
    }

    #[test]
    fn two_upns_for_one_account_are_tried_once() {
        let (addr, stop) = mock_ldap(|_name, _password| 49);
        let dir = std::env::temp_dir().join(format!("ns-alias-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let creds = write_creds(&dir, "alice@corp.local:wrong\nalice@other.local:wrong\n");
        let out = dir.join("alias.txt");
        run(&args(&[
            "auth-check",
            "--target",
            &format!("127.0.0.1:{}", addr.port()),
            "--creds",
            creds.to_str().unwrap(),
            "--spray",
            "--lockout-threshold",
            "5",
            "--scope",
            "127.0.0.0/8",
            "--output",
            out.to_str().unwrap(),
        ]))
        .unwrap();
        let text = std::fs::read_to_string(&out).unwrap();
        assert!(text.contains("not attempted"), "{text}");
        assert!(text.contains("already has 1 attempt"), "{text}");
        assert!(text.contains("1 attempt(s) sent"), "{text}");
        let _ = stop.send(());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_locked_account_stops_the_spray_and_says_so() {
        let (addr, stop) = mock_ldap_with(|_name, _password| locked_response());
        let dir = std::env::temp_dir().join(format!("ns-spray-lock-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let creds = write_creds(&dir, "alice:wrong\nbob:wrong\n");
        let out = dir.join("locked.txt");
        run(&args(&[
            "auth-check",
            "--target",
            &format!("127.0.0.1:{}", addr.port()),
            "--creds",
            creds.to_str().unwrap(),
            "--spray",
            "--lockout-threshold",
            "5",
            "--scope",
            "127.0.0.0/8",
            "--output",
            out.to_str().unwrap(),
        ]))
        .unwrap();
        let text = std::fs::read_to_string(&out).unwrap();
        assert!(text.contains("locked out"), "{text}");
        assert!(text.contains("stopped:"), "{text}");
        assert!(
            !text.contains("bob:"),
            "the spray must stop before the next account: {text}"
        );
        assert!(text.contains("1 attempt(s) sent"), "{text}");
        let _ = stop.send(());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_empty_password_from_the_environment_is_refused() {
        // SAFETY: this test name is only read by this test.
        unsafe { std::env::set_var("NS_TEST_EMPTY_PW", "") };
        let err = run(&args(&[
            "auth-check",
            "--target",
            "127.0.0.1:1",
            "--user",
            "alice",
            "--password-env",
            "NS_TEST_EMPTY_PW",
            "--lockout-threshold",
            "5",
        ]))
        .unwrap_err();
        assert!(err.contains("unauthenticated bind"), "{err}");
        assert!(err.contains("refusing"), "{err}");
    }

    #[test]
    fn an_empty_password_from_a_credential_file_is_refused() {
        let dir = std::env::temp_dir().join(format!("ns-empty-pw-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let creds = write_creds(&dir, "alice:\n");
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
        assert!(err.contains("unauthenticated bind"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_credential_dial_refuses_an_authenticated_check() {
        unsafe { std::env::set_var("NS_TEST_AUTH_PW", "hunter2") };
        let err = run(&args(&[
            "auth-check",
            "--target",
            "127.0.0.1:1",
            "--user",
            "alice",
            "--password-env",
            "NS_TEST_AUTH_PW",
            "--lockout-threshold",
            "5",
            "--no-credentials",
        ]))
        .unwrap_err();
        assert!(err.contains("needs credentials"), "{err}");
        assert!(err.contains("--credentials"), "{err}");
    }

    #[test]
    fn repeated_attempts_without_a_lockout_window_are_refused() {
        unsafe { std::env::set_var("NS_TEST_AUTH_PW", "hunter2") };
        let err = run(&args(&[
            "auth-check",
            "--target",
            "127.0.0.1:1",
            "--user",
            "alice",
            "--password-env",
            "NS_TEST_AUTH_PW",
            "--lockout-threshold",
            "5",
            "--attempts",
            "2",
        ]))
        .unwrap_err();
        assert!(err.contains("--lockout-window"), "{err}");
        assert!(err.contains("one attempt per account"), "{err}");
    }

    /// Starts a mock SMB2 server that accepts the credential and answers STATUS_ACCOUNT_LOCKED_OUT.
    ///
    /// It follows the real exchange: NEGOTIATE, an NTLM challenge to the first SESSION_SETUP, and a
    /// locked status to the Type 3. The credential is never verified, which is the point: the status
    /// alone must stop the spray.
    fn mock_smb_locked() -> std::net::SocketAddr {
        use std::io::{Read, Write};
        fn read_frame(socket: &mut std::net::TcpStream) -> bool {
            let mut length = [0u8; 4];
            if socket.read_exact(&mut length).is_err() {
                return false;
            }
            let len = u32::from_be_bytes([0, length[1], length[2], length[3]]) as usize;
            let mut body = vec![0u8; len];
            socket.read_exact(&mut body).is_ok()
        }
        fn frame(status: u32, session_id: u64, security: Option<&[u8]>) -> Vec<u8> {
            let mut m = vec![0xFE, b'S', b'M', b'B'];
            m.extend(64u16.to_le_bytes());
            m.extend([0u8; 2]);
            m.extend(status.to_le_bytes());
            m.extend(1u16.to_le_bytes()); // command: SESSION_SETUP
            m.extend(1u16.to_le_bytes());
            m.extend([0u8; 12]);
            m.extend([0u8; 16]);
            m.extend(session_id.to_le_bytes());
            m.extend([0u8; 16]);
            if let Some(token) = security {
                m.extend(9u16.to_le_bytes());
                m.push(0);
                m.push(1);
                m.extend([0u8; 4]);
                m.extend([0u8; 4]);
                m.extend(72u16.to_le_bytes()); // security buffer offset
                m.extend((token.len() as u16).to_le_bytes());
                m.extend([0u8; 8]);
                m.extend(token);
            }
            let mut out = vec![0];
            out.extend(&(m.len() as u32).to_be_bytes()[1..]);
            out.extend(m);
            out
        }
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let Ok((mut socket, _)) = listener.accept() else {
                return;
            };
            socket
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            // NEGOTIATE.
            if !read_frame(&mut socket) {
                return;
            }
            let _ = socket.write_all(&frame(0, 0, None));
            // SESSION_SETUP 1: the NTLM challenge.
            if !read_frame(&mut socket) {
                return;
            }
            let mut challenge = b"NTLMSSP\0".to_vec();
            challenge.extend(2u32.to_le_bytes());
            challenge.extend([0u8; 8]);
            challenge.extend(0xE208_8205u32.to_le_bytes());
            challenge.extend([0x5Au8; 8]);
            challenge.extend([0u8; 16]);
            let _ = socket.write_all(&frame(0xC000_0016, 7, Some(&challenge)));
            // SESSION_SETUP 2: the credential is locked, whatever it was.
            if !read_frame(&mut socket) {
                return;
            }
            let _ = socket.write_all(&frame(0xC000_0234, 7, None));
        });
        addr
    }

    #[test]
    fn an_smb_locked_account_stops_the_spray() {
        let addr = mock_smb_locked();
        let dir = std::env::temp_dir().join(format!("ns-smb-lock-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let creds = write_creds(&dir, "alice:wrong\nbob:wrong\n");
        let out = dir.join("smb-locked.txt");
        run(&args(&[
            "auth-check",
            "--protocol",
            "smb",
            "--target",
            &format!("127.0.0.1:{}", addr.port()),
            "--creds",
            creds.to_str().unwrap(),
            "--spray",
            "--lockout-threshold",
            "5",
            "--scope",
            "127.0.0.0/8",
            "--timeout",
            "2000",
            "--output",
            out.to_str().unwrap(),
        ]))
        .unwrap();
        let text = std::fs::read_to_string(&out).unwrap();
        assert!(text.contains("locked out"), "{text}");
        assert!(text.contains("stopped:"), "{text}");
        assert!(
            !text.contains("bob:"),
            "the spray must stop before the next account: {text}"
        );
        assert!(text.contains("1 attempt(s) sent"), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_public_target_is_refused_by_the_scope_guard_before_any_bind() {
        unsafe { std::env::set_var("NS_TEST_AUTH_PW", "hunter2") };
        let status = run(&args(&[
            "auth-check",
            "--target",
            "8.8.8.8",
            "--user",
            "alice",
            "--password-env",
            "NS_TEST_AUTH_PW",
            "--lockout-threshold",
            "5",
            "--scope",
            "10.0.0.0/8",
        ]))
        .unwrap();
        assert_eq!(status, ExitCode::Refused);
        assert_eq!(status.code(), 2);
    }
}
