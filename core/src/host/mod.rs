// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! Host telemetry (PLAN.md W13): what *this* machine is running, read-only.
//!
//! A scan says what the network exposes. This says what the machine is: listening sockets and the
//! processes behind them, local accounts and their privilege, persistence that starts things at logon,
//! and the scheduled work that runs without anyone watching. It is the defensive half of the same
//! question an attacker asks after a foothold — and it is the half that fits on the operator's own
//! host, so it never scans anything.
//!
//! # Read-only, and honest about it
//!
//! Everything here is collections: filenames, command output, file contents. Nothing is written,
//! stopped, disabled or changed, and nothing needs elevation. Every source that cannot be read
//! becomes an explicit **unknown** line rather than an empty list, because "I could not look" and
//! "there is nothing there" are different facts.
//!
//! Each item carries an **attack** reading and a **defence** reading. That pairing is the point: the
//! same `Run` key is a persistence mechanism to a red teamer and an integrity control to a blue one.
use std::fmt;

/// What kind of thing an item is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    ListeningSocket,
    Account,
    Autorun,
    ScheduledTask,
    Service,
}

impl Kind {
    pub const fn id(self) -> &'static str {
        match self {
            Self::ListeningSocket => "listening-socket",
            Self::Account => "account",
            Self::Autorun => "autorun",
            Self::ScheduledTask => "scheduled-task",
            Self::Service => "service",
        }
    }
}

/// One observation about the host.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Item {
    pub kind: Kind,
    pub name: String,
    pub detail: String,
    /// The source the fact came from (a file path or the command that produced it).
    pub source: String,
    /// What it means to someone attacking this host.
    pub attack: &'static str,
    /// What it means to someone defending it.
    pub defence: &'static str,
}

/// One listening socket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listening {
    pub proto: String,
    pub local: String,
    pub pid: Option<u32>,
    pub process: Option<String>,
}

impl Listening {
    /// The port, when the address carries one.
    pub fn port(&self) -> Option<u16> {
        let at = self.local.rfind(':')?;
        self.local[at + 1..].parse().ok()
    }
    /// True when the socket is bound to every interface.
    pub fn exposed(&self) -> bool {
        self.local.starts_with("0.0.0.0:")
            || self.local.starts_with("[::]:")
            || self.local.starts_with("*:")
            || self.local.starts_with(":::")
    }
}

/// One local account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    pub name: String,
    pub uid: u32,
    pub shell: String,
}

impl Account {
    /// True for a UID-0 account other than `root`: an extra root-equivalent identity.
    pub fn extra_root(&self) -> bool {
        self.uid == 0 && self.name != "root"
    }
}

/// One scheduled entry (cron line, systemd timer unit, Windows task summary).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Schedule {
    pub source: String,
    pub when: String,
    pub command: String,
}

/// Raw text pulled from the host, all optional so the analysis can run on canned data in tests.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Sources {
    /// The output of `ss -tulpn` or `netstat -ano`.
    pub sockets: Option<String>,
    /// The `/etc/passwd` content.
    pub passwd: Option<String>,
    /// The user crontab (`crontab -l`).
    pub crontab: Option<String>,
    /// The names of the files in the system cron directories.
    pub cron_files: Option<String>,
    /// The `reg query` output for the Run keys.
    pub run_keys: Option<String>,
    /// The systemd units enabled on boot.
    pub systemd_units: Option<String>,
    /// The `/etc/sudoers` content or `sudo -l` output.
    pub sudoers: Option<String>,
    /// Enabled systemd units with their `ExecStart` path, when the unit file could be read.
    pub unit_exec: Option<Vec<(String, String)>>,
    /// Permission problems found for those paths while collecting (world- or group-writable).
    pub writable: Option<Vec<(String, String)>>,
    /// The `schtasks /query /fo LIST /v` output.
    pub schtasks: Option<String>,
}

/// One Windows scheduled task, as `schtasks` prints it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Task {
    pub name: String,
    pub run_as: String,
    pub schedule: String,
    pub action: String,
}

/// Parses `schtasks /query /fo LIST /v`: one block per task, `Field: value` lines, translated on
/// localised Windows, so the parser accepts the English field names and keeps unknown fields out.
pub fn parse_schtasks(text: &str) -> Vec<Task> {
    let mut out = vec![];
    let mut task = Task {
        name: String::new(),
        run_as: String::new(),
        schedule: String::new(),
        action: String::new(),
    };
    let mut any = false;
    let flush = |task: &mut Task, any: &mut bool, out: &mut Vec<Task>| {
        if *any && !task.name.is_empty() {
            out.push(std::mem::replace(
                task,
                Task {
                    name: String::new(),
                    run_as: String::new(),
                    schedule: String::new(),
                    action: String::new(),
                },
            ));
        }
        *any = false;
    };
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            flush(&mut task, &mut any, &mut out);
            continue;
        }
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let (key, value) = (key.trim(), value.trim().to_string());
        match key {
            "TaskName" => {
                flush(&mut task, &mut any, &mut out);
                task.name = value;
                any = true;
            }
            "Run As User" => task.run_as = value,
            "Schedule Type" => task.schedule = value,
            "Task To Run" => task.action = value,
            _ => {}
        }
    }
    flush(&mut task, &mut any, &mut out);
    out.retain(|t| !t.name.is_empty());
    out
}

/// True for a path under a directory that is writable by users other than its owner: the classic
/// place to swap a service binary. This reads the path only; the permission bits are checked by
/// the collector, which records them in [`Sources::writable`].
pub fn suspicious_binary_path(path: &str) -> bool {
    let lower = path.to_lowercase();
    lower.starts_with("/tmp/")
        || lower.starts_with("/var/tmp/")
        || lower.starts_with("/dev/shm/")
        || lower.starts_with("/home/")
        || lower.starts_with("\\users\\")
        || lower.starts_with("c:\\users\\")
        || lower.starts_with("/users/")
}

/// What the host telemetry found.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Report {
    pub platform: String,
    pub items: Vec<Item>,
    /// Sources that could not be read, with the reason: an unknown, never an empty result.
    pub unknown: Vec<String>,
}

impl Default for Report {
    fn default() -> Self {
        Self {
            platform: std::env::consts::OS.to_string(),
            items: vec![],
            unknown: vec![],
        }
    }
}

impl Report {
    /// The items of one kind.
    pub fn of(&self, kind: Kind) -> Vec<&Item> {
        self.items.iter().filter(|i| i.kind == kind).collect()
    }
    /// The text report.
    pub fn text(&self) -> String {
        let mut out = format!(
            "Host telemetry on {}: {} observation(s)\n\n",
            self.platform,
            self.items.len()
        );
        for kind in [
            Kind::ListeningSocket,
            Kind::Account,
            Kind::Autorun,
            Kind::ScheduledTask,
            Kind::Service,
        ] {
            let items = self.of(kind);
            if items.is_empty() {
                continue;
            }
            out.push_str(&format!("{}:\n", title(kind)));
            for item in items {
                out.push_str(&format!("  {}\n    {}\n", item.name, item.detail));
                out.push_str(&format!(
                    "    attack: {}\n    defence: {}\n",
                    item.attack, item.defence
                ));
            }
            out.push('\n');
        }
        if !self.unknown.is_empty() {
            out.push_str("not read:\n");
            for line in &self.unknown {
                out.push_str(&format!("  {line}\n"));
            }
            out.push('\n');
        }
        out.push_str(
            "Read-only: nothing was started, stopped, disabled or changed, and nothing was escalated.\n",
        );
        out
    }
}

fn title(kind: Kind) -> &'static str {
    match kind {
        Kind::ListeningSocket => "listening sockets",
        Kind::Account => "accounts",
        Kind::Autorun => "autorun",
        Kind::ScheduledTask => "scheduled work",
        Kind::Service => "services",
    }
}

/// Parses `ss -tulpn` output.
pub fn parse_ss(text: &str) -> Vec<Listening> {
    let mut out = vec![];
    for line in text.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 5 {
            continue;
        }
        // ss -tulpn: Netid State Recv-Q Send-Q Local:Port Peer:Port Process
        let proto = fields[0].to_string();
        let local = fields[4].to_string();
        // The process field looks like `users:(("sshd",pid=812,fd=3))`.
        let mut pid = None;
        let mut process = None;
        if let Some(rest) = line.split("users:((").nth(1) {
            let inner = rest.split('"').nth(1).unwrap_or("");
            if !inner.is_empty() {
                process = Some(inner.to_string());
            }
            if let Some(at) = rest.find("pid=") {
                let digits: String = rest[at + 4..]
                    .chars()
                    .take_while(char::is_ascii_digit)
                    .collect();
                pid = digits.parse().ok();
            }
        }
        out.push(Listening {
            proto,
            local,
            pid,
            process,
        });
    }
    out
}

/// Parses `netstat -ano` output (the Windows shape).
pub fn parse_netstat(text: &str) -> Vec<Listening> {
    let mut out = vec![];
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 {
            continue;
        }
        let proto = fields[0].to_ascii_lowercase();
        if !matches!(proto.as_str(), "tcp" | "udp" | "tcpv6" | "udpv6") {
            continue;
        }
        let local = fields[1].to_string();
        // The PID is the last column on Windows; on other netstat shapes it may be absent.
        let pid = fields.last().and_then(|v| v.parse::<u32>().ok());
        out.push(Listening {
            proto,
            local,
            pid,
            process: None,
        });
    }
    out
}

/// Parses `/etc/passwd`.
pub fn parse_passwd(text: &str) -> Vec<Account> {
    let mut out = vec![];
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() < 7 {
            continue;
        }
        let Ok(uid) = fields[2].parse::<u32>() else {
            continue;
        };
        out.push(Account {
            name: fields[0].to_string(),
            uid,
            shell: fields[6].to_string(),
        });
    }
    out
}

/// Parses a crontab (or a file in `/etc/cron.d`).
pub fn parse_crontab(text: &str) -> Vec<Schedule> {
    let mut out = vec![];
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('@') {
            let (when, command) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
            out.push(Schedule {
                source: "cron".into(),
                when: when.to_string(),
                command: compact(command),
            });
            continue;
        }
        // Five time fields, then the command. The command is the rest of the line after the fifth
        // token, so its own spacing (and an aligned crontab's wide gaps) is kept as written.
        let mut offset = 0usize;
        let mut when = String::new();
        let mut time_fields = 0usize;
        for field in 0..5 {
            while offset < line.len() && line.as_bytes()[offset].is_ascii_whitespace() {
                offset += 1;
            }
            let start = offset;
            while offset < line.len() && !line.as_bytes()[offset].is_ascii_whitespace() {
                offset += 1;
            }
            if start == offset {
                break;
            }
            time_fields += 1;
            if field > 0 {
                when.push(' ');
            }
            when.push_str(&line[start..offset]);
        }
        if time_fields < 5 {
            continue;
        }
        let command = line[offset..].trim();
        if command.is_empty() {
            continue;
        }
        out.push(Schedule {
            source: "cron".into(),
            when,
            command: compact(command),
        });
    }
    out
}

/// Parses `reg query ...Run` output. Each value line is `    Name    REG_SZ    path`: the columns
/// are separated by runs of four or more spaces, so a value name may contain single spaces
/// (`electron.app.LM Studio`, `Focusrite Notifier`).
pub fn parse_run_keys(text: &str) -> Vec<(String, String)> {
    let mut out = vec![];
    for line in text.lines() {
        let columns = reg_columns(line);
        if columns.len() < 3 {
            continue;
        }
        let name = columns[0].1;
        let kind = columns[1].1;
        if !kind.starts_with("REG_") {
            continue;
        }
        // The value is the rest of the line after the type column, so a path that happens to
        // contain a wide gap is kept verbatim.
        let value = line[columns[2].0..].trim();
        if value.is_empty() {
            continue;
        }
        out.push((name.to_string(), value.to_string()));
    }
    out
}

/// The byte ranges of a `reg query` line's columns, trimmed and located, splitting at each run of
/// four or more spaces (a value name keeps its single spaces).
fn reg_columns(line: &str) -> Vec<(usize, &str)> {
    let bytes = line.as_bytes();
    let mut columns: Vec<(usize, &str)> = vec![];
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] != b' ' && bytes[i] != b'\t' {
            i += 1;
            continue;
        }
        let run = i;
        while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
            i += 1;
        }
        if i - run < 4 {
            continue;
        }
        let segment = line[start..run].trim_end();
        if !segment.is_empty() {
            let from = start + (segment.len() - segment.trim_start().len());
            columns.push((from, line[from..run].trim_end()));
        }
        start = i;
    }
    let tail = &line[start..];
    let trimmed = tail.trim_end();
    if !trimmed.is_empty() {
        let from = start + (trimmed.len() - trimmed.trim_start().len());
        columns.push((from, &line[from..]));
    }
    columns
}

/// Parses `systemctl list-unit-files --state=enabled --type=service --no-legend`.
pub fn parse_systemd_units(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|line| {
            let name = line.split_whitespace().next()?;
            name.ends_with(".service").then(|| name.to_string())
        })
        .collect()
}

/// The executable a systemd unit starts, from its `ExecStart` line: the program without arguments,
/// with the `-`/`@`/`+`/`!` prefixes systemd allows, and without a leading `-` on the command.
pub fn exec_start(unit_file: &str) -> Option<String> {
    for line in unit_file.lines() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix("ExecStart=") else {
            continue;
        };
        let mut command = rest.trim_start_matches(['-', '@', '+', '!']).trim();
        if command.is_empty() {
            continue;
        }
        // The program ends at the first space, unless it is quoted.
        if let Some(quoted) = command.strip_prefix('"') {
            command = quoted.split('"').next().unwrap_or("");
        } else {
            command = command.split_whitespace().next().unwrap_or("");
        }
        // systemd specifiers (%i, %n) are not a path we can check; report the literal prefix.
        if command.is_empty() {
            return None;
        }
        return Some(command.to_string());
    }
    None
}

fn compact(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The analysis: turns raw sources into items and unknowns. Pure, so it is testable anywhere.
pub fn analyse(sources: &Sources) -> Report {
    let mut report = Report::default();
    // Listening sockets. The two tools have different column layouts, and the header is what
    // says which one produced the text.
    let sockets = sources.sockets.as_deref().map(|text| {
        if text.contains("Netid") {
            parse_ss(text)
        } else if text.contains("Foreign") {
            parse_netstat(text)
        } else {
            // No header to go by: `ss` first, because a bare `ss` line starts with the protocol and a
            // bare `netstat` line does too; the exposure check below only needs the address.
            parse_ss(text)
        }
    });
    match sockets {
        Some(sockets) => {
            for socket in sockets {
                let port = socket.port().map(|p| p.to_string()).unwrap_or_default();
                let process = socket
                    .process
                    .clone()
                    .map(|p| format!(" ({p})"))
                    .unwrap_or_default();
                let pid = socket.pid.map(|p| format!(" pid {p}")).unwrap_or_default();
                report.items.push(Item {
                    kind: Kind::ListeningSocket,
                    name: format!("{} {}{}", socket.proto, socket.local, process),
                    detail: format!(
                        "port {port}{pid}{}",
                        if socket.exposed() {
                            " — bound to every interface"
                        } else {
                            " — bound to loopback or one interface"
                        }
                    ),
                    source: "sockets".into(),
                    attack: if socket.exposed() {
                        "a port every interface answers is reachable from the network"
                    } else {
                        "loopback-only listeners are reachable only from this host"
                    },
                    defence: "compare this list with the firewall and the service inventory: an \
                              unexpected listener is the first thing to explain",
                });
            }
        }
        None => report
            .unknown
            .push("listening sockets: neither `ss` nor `netstat` could be read".into()),
    }
    // Accounts.
    if let Some(passwd) = sources.passwd.as_deref() {
        for account in parse_passwd(passwd) {
            let interactive = !matches!(
                account.shell.as_str(),
                "/usr/sbin/nologin" | "/sbin/nologin" | "/bin/false" | ""
            );
            if account.extra_root() {
                report.items.push(Item {
                    kind: Kind::Account,
                    name: account.name.clone(),
                    detail: format!("uid 0 (root-equivalent), shell {}", account.shell),
                    source: "/etc/passwd".into(),
                    attack: "a second uid-0 account is a full-privilege identity that is not `root`",
                    defence: "there should be exactly one uid-0 account; anything else needs an owner",
                });
            } else if interactive {
                report.items.push(Item {
                    kind: Kind::Account,
                    name: account.name.clone(),
                    detail: format!("uid {}, shell {}", account.uid, account.shell),
                    source: "/etc/passwd".into(),
                    attack: "a shell account is a place to log in if its password or key is weak",
                    defence: "accounts with a shell should be the ones an operator expects; the \
                              rest belong to services and should not have one",
                });
            }
        }
    } else {
        report
            .unknown
            .push("accounts: /etc/passwd was not read".into());
    }
    // Autoruns.
    if let Some(keys) = sources.run_keys.as_deref() {
        for (name, path) in parse_run_keys(keys) {
            report.items.push(Item {
                kind: Kind::Autorun,
                name: name.clone(),
                detail: path.clone(),
                source: "registry Run key".into(),
                attack: "a Run key starts this binary at logon without any service configuration",
                defence: "every Run value should name a path the operator can explain; an unsigned \
                          one in a user-writable directory is the classic persistence shape",
            });
        }
    } else if cfg!(windows) {
        report
            .unknown
            .push("autorun: the Run keys were not read".into());
    }
    let mut schedules = sources
        .crontab
        .as_deref()
        .map(parse_crontab)
        .unwrap_or_default();
    if let Some(files) = sources.cron_files.as_deref() {
        for name in files.lines().map(str::trim).filter(|n| !n.is_empty()) {
            schedules.push(Schedule {
                source: "cron file".into(),
                when: "system".into(),
                command: name.to_string(),
            });
        }
    }
    for schedule in &schedules {
        report.items.push(Item {
            kind: Kind::ScheduledTask,
            name: format!("{} [{}]", schedule.command, schedule.when),
            detail: format!("from {}", schedule.source),
            source: "cron".into(),
            attack: "scheduled work runs with its owner's privilege and often with a writable script",
            defence: "the interesting questions are who can edit the command and whether its output \
                      is watched",
        });
    }
    if sources.crontab.is_none() && sources.cron_files.is_none() {
        report.unknown.push(
            "scheduled work: neither the user crontab nor the system cron directories were read \
             (no POSIX cron source answered)"
                .into(),
        );
    }
    if sources.schtasks.is_none() {
        report.unknown.push(
            "scheduled work: the Windows task list (`schtasks /query /fo LIST /v`) was not read"
                .into(),
        );
    }
    // Windows scheduled tasks, in full: who runs them, when, and what they run. A task running as a
    // privileged account from a user-writable path is the classic local persistence.
    if let Some(tasks) = sources.schtasks.as_deref() {
        let parsed = parse_schtasks(tasks);
        // A localised `schtasks` prints translated field names, which the parser cannot read: an
        // empty list then means "not understood", not "no scheduled work".
        if parsed.is_empty() && !tasks.trim().is_empty() && !english_schtasks_fields(tasks) {
            report.unknown.push(
                "scheduled work: `schtasks` printed output but none of its fields were recognised \
                 (a localised Windows task list), so the tasks were not read"
                    .into(),
            );
        }
        for task in parsed {
            let path = task.action.trim_matches('"');
            let binary = path.split('"').next().unwrap_or(path).trim();
            let privileged = task.run_as.eq_ignore_ascii_case("system")
                || task.run_as.to_lowercase().contains("\\system")
                || task.run_as.to_lowercase().starts_with("nt authority");
            let writable = suspicious_binary_path(binary);
            report.items.push(Item {
                kind: Kind::ScheduledTask,
                name: format!("{} [{}]", task.name, task.schedule),
                detail: format!(
                    "runs as {}: {}{}",
                    if task.run_as.is_empty() {
                        "unknown"
                    } else {
                        &task.run_as
                    },
                    task.action,
                    if writable {
                        " (under a user-writable directory)"
                    } else {
                        ""
                    }
                ),
                source: "schtasks".into(),
                attack: if privileged && writable {
                    "a task running with SYSTEM privilege from a user-writable path is a local \
                     privilege escalation: whoever can write the file runs as SYSTEM"
                } else if privileged {
                    "a task running with SYSTEM privilege can do anything on this host"
                } else if writable {
                    "the task runs a file under a user-writable directory, so its behaviour can \
                     change without touching the task"
                } else {
                    "scheduled work runs with its owner's privilege and often with a writable script"
                },
                defence: if privileged && writable {
                    "move the binary out of the user-writable directory, or drop the task to an \
                     unprivileged account; then review who can write the path"
                } else {
                    "the interesting questions are who can edit the command and whether its output \
                     is watched"
                },
            });
        }
    }
    // Boot services, with the binary each one runs when its unit file was readable.
    let execs: std::collections::BTreeMap<String, String> = sources
        .unit_exec
        .as_deref()
        .unwrap_or_default()
        .iter()
        .cloned()
        .collect();
    let writable: std::collections::BTreeMap<String, String> = sources
        .writable
        .as_deref()
        .unwrap_or_default()
        .iter()
        .cloned()
        .collect();
    if let Some(units) = sources.systemd_units.as_deref() {
        for unit in parse_systemd_units(units) {
            let exec = execs.get(&unit);
            let permission = exec
                .and_then(|path| writable.get(path))
                .map(String::as_str)
                .or_else(|| {
                    exec.filter(|path| suspicious_binary_path(path))
                        .map(|_| "under a user-writable directory")
                });
            let detail = match exec {
                Some(path) => format!("enabled at boot; runs {path}"),
                None => "enabled at boot; the unit file was not readable, so its binary is unknown"
                    .to_string(),
            };
            report.items.push(Item {
                kind: Kind::Service,
                name: unit.clone(),
                detail,
                source: "systemd".into(),
                attack: match permission {
                    Some(why) if why.contains("writable") => {
                        "the binary this unit runs is writable by a user other than its owner: \
                         replacing it gets that unit's privilege"
                    }
                    _ => "a unit enabled at boot is persistence that survives a reboot",
                },
                defence: if permission.is_some_and(|why| why.contains("writable")) {
                    "fix the permission bits on the binary and its directory before anything else: \
                     this is a privilege escalation through a service"
                } else {
                    "it should be in the service inventory with an owner and a reason"
                },
            });
        }
    } else {
        report.unknown.push(
            "boot services: the systemd unit list (`systemctl list-unit-files --state=enabled`) \
             was not read"
                .into(),
        );
    }
    // Sudo rules: named, not interpreted.
    if let Some(sudoers) = sources.sudoers.as_deref() {
        for line in sudoers.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with("Defaults") {
                continue;
            }
            if line.contains("ALL=(ALL") || line.contains("ALL=(ALL:ALL)") {
                report.items.push(Item {
                    kind: Kind::Account,
                    name: line.chars().take(80).collect(),
                    detail: "sudo rule granting broad privilege".into(),
                    source: "sudoers".into(),
                    attack: "this principal can become root; its credentials are worth as much as root's",
                    defence: "confirm the rule is intended: a broad NOPASSWD rule is both a privilege \
                              and an audit gap",
                });
            }
        }
    } else {
        report.unknown.push(
            "sudo rules: /etc/sudoers was not read (the file is root-only) and `sudo -l` was not \
             attempted, so no sudo rule is listed"
                .into(),
        );
    }
    report
}

/// True when `schtasks` output carries at least one English field name, so an empty parse is a
/// malformed output rather than a translated one.
fn english_schtasks_fields(text: &str) -> bool {
    [
        "TaskName:",
        "Run As User:",
        "Schedule Type:",
        "Task To Run:",
    ]
    .iter()
    .any(|field| text.contains(field))
}

/// Runs the collectors and analyses what came back.
pub fn collect() -> Report {
    let mut sources = Sources {
        sockets: run(&["ss", "-tulpn"]).or_else(|| run(&["netstat", "-ano"])),
        crontab: run(&["crontab", "-l"]),
        ..Sources::default()
    };
    if cfg!(unix) {
        sources.passwd = std::fs::read_to_string("/etc/passwd").ok();
    }
    sources.cron_files = std::fs::read_dir("/etc/cron.d").ok().map(|entries| {
        entries
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().to_string())
            .collect::<Vec<_>>()
            .join("\n")
    });
    sources.systemd_units = run(&[
        "systemctl",
        "list-unit-files",
        "--state=enabled",
        "--type=service",
        "--no-legend",
    ]);
    if cfg!(windows) {
        // Both hives are persistence of their own: a machine-wide Run value must be reported even
        // when the user's own key answered (an `.or_else` hid it entirely).
        sources.run_keys = merge_queries(
            run(&[
                "reg",
                "query",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
            ]),
            run(&[
                "reg",
                "query",
                r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run",
            ]),
        );
    }
    sources.sudoers = std::fs::read_to_string("/etc/sudoers").ok();
    // The binary each enabled unit runs, read from its unit file (the first 64 units; a host with
    // more enabled units has a bigger question to answer than this report).
    if let Some(units) = sources.systemd_units.clone() {
        let mut execs: Vec<(String, String)> = vec![];
        for unit in parse_systemd_units(&units).into_iter().take(64) {
            for dir in [
                "/etc/systemd/system",
                "/lib/systemd/system",
                "/usr/lib/systemd/system",
            ] {
                let path = std::path::Path::new(dir).join(&unit);
                let Ok(text) = std::fs::read_to_string(&path) else {
                    continue;
                };
                if let Some(exec) = exec_start(&text) {
                    execs.push((unit.clone(), exec));
                    break;
                }
            }
        }
        sources.unit_exec = Some(execs);
    }
    // Permission bits on those binaries and their directories: world- or group-writable is the
    // finding, and the collector records the reason so the analysis stays pure.
    if let Some(execs) = sources.unit_exec.clone() {
        #[allow(unused_mut)]
        let mut writable: Vec<(String, String)> = vec![];
        for (_, exec) in execs {
            let path = std::path::Path::new(&exec);
            for candidate in [Some(path), path.parent().filter(|p| p.exists())]
                .into_iter()
                .flatten()
            {
                let Ok(meta) = std::fs::metadata(candidate) else {
                    continue;
                };
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let mode = meta.permissions().mode();
                    if mode & 0o002 != 0 {
                        writable.push((
                            exec.clone(),
                            format!("{} is world-writable", candidate.display()),
                        ));
                        break;
                    }
                    if mode & 0o020 != 0 {
                        writable.push((
                            exec.clone(),
                            format!("{} is group-writable", candidate.display()),
                        ));
                        break;
                    }
                }
                #[cfg(not(unix))]
                {
                    let _ = (&meta, candidate);
                }
            }
        }
        if !writable.is_empty() {
            sources.writable = Some(writable);
        }
    }
    if cfg!(windows) {
        sources.schtasks = run(&["schtasks", "/query", "/fo", "LIST", "/v"]);
    }
    analyse(&sources)
}

/// Runs a command and returns its stdout, or `None` when it is missing or fails.
fn run(argv: &[&str]) -> Option<String> {
    let output = std::process::Command::new(argv[0])
        .args(&argv[1..])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).to_string())
}

/// The concatenation of two source queries: both results are kept (the two Windows Run hives are
/// separate persistence), and a source is an unknown only when neither half answered.
fn merge_queries(first: Option<String>, second: Option<String>) -> Option<String> {
    match (first, second) {
        (Some(a), Some(b)) => Some(format!("{a}\n{b}")),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.id())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ss_output_is_parsed_with_ports_processes_and_exposure() {
        let text = "\
Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process
udp   UNCONN 0      0      0.0.0.0:68         0.0.0.0:*     users:((\"dhclient\",pid=812,fd=6))
tcp   LISTEN 0      128    127.0.0.1:631      0.0.0.0:*     users:((\"cupsd\",pid=900,fd=7))
tcp   LISTEN 0      128    [::]:22            [::]:*        users:((\"sshd\",pid=700,fd=3))
";
        let sockets = parse_ss(text);
        assert_eq!(sockets.len(), 3);
        assert_eq!(sockets[0].port(), Some(68));
        assert!(sockets[0].exposed());
        assert_eq!(sockets[0].process.as_deref(), Some("dhclient"));
        assert_eq!(sockets[0].pid, Some(812));
        assert_eq!(sockets[1].port(), Some(631));
        assert!(!sockets[1].exposed());
        assert!(sockets[2].exposed(), "an IPv6 wildcard is exposed");
    }

    #[test]
    fn windows_netstat_output_is_parsed() {
        let text = "\
Active Connections
  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       1024
  TCP    127.0.0.1:445          0.0.0.0:0              LISTENING       4
  UDP    0.0.0.0:5353           *:*                                    1888
";
        let sockets = parse_netstat(text);
        assert_eq!(sockets.len(), 3);
        assert_eq!(sockets[0].port(), Some(135));
        assert_eq!(sockets[0].pid, Some(1024));
        assert!(sockets[0].exposed());
        assert!(!sockets[1].exposed());
        assert_eq!(sockets[2].pid, Some(1888));
    }

    #[test]
    fn passwd_accounts_are_parsed_and_an_extra_root_is_flagged() {
        let text = "\
root:x:0:0:root:/root:/bin/bash
backdoor:x:0:0::/root:/bin/bash
alice:x:1000:1000::/home/alice:/bin/bash
daemon:x:1:1::/usr/sbin:/usr/sbin/nologin
";
        let accounts = parse_passwd(text);
        assert_eq!(accounts.len(), 4);
        assert!(accounts[1].extra_root());
        assert!(
            !accounts[0].extra_root(),
            "root itself is not an extra root"
        );
    }

    #[test]
    fn cron_lines_keep_the_command_intact() {
        let text = "\
# a comment
*/5 * * * * /usr/local/bin/backup.sh --full >/var/log/b.log 2>&1
@reboot /opt/agent/start
";
        let entries = parse_crontab(text);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].when, "*/5 * * * *");
        assert!(entries[0].command.starts_with("/usr/local/bin/backup.sh"));
        assert_eq!(entries[1].when, "@reboot");
    }

    /// An aligned crontab pads its fields: splitting on every whitespace character loses the
    /// command, so the command is the rest of the line after the fifth time field.
    #[test]
    fn an_aligned_crontab_keeps_its_command() {
        let text = "*/5  * * * * /bin/x\n0\t3\t* * 1   /usr/bin/run --flag\n";
        let entries = parse_crontab(text);
        assert_eq!(entries.len(), 2, "{entries:?}");
        assert_eq!(entries[0].when, "*/5 * * * *");
        assert_eq!(entries[0].command, "/bin/x");
        assert_eq!(entries[1].when, "0 3 * * 1");
        assert_eq!(entries[1].command, "/usr/bin/run --flag");
    }

    #[test]
    fn run_key_values_are_parsed_from_reg_output() {
        let text = "\
HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run
    OneDrive    REG_SZ    \"C:\\Users\\a\\OneDrive.exe\" /background
    Updater     REG_SZ    C:\\Users\\a\\AppData\\Roaming\\upd.exe
";
        let values = parse_run_keys(text);
        assert_eq!(values.len(), 2);
        assert_eq!(values[0].0, "OneDrive");
        assert!(values[1].1.contains("upd.exe"));
    }

    /// `reg query` separates its columns with runs of spaces, so a value name may contain single
    /// spaces and must not be truncated to its first word.
    #[test]
    fn run_key_names_with_spaces_are_kept() {
        let text = "\
HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run
    electron.app.LM Studio    REG_SZ    \"C:\\Users\\a\\AppData\\Local\\Programs\\LM Studio\\LM Studio.exe\"
    Focusrite Notifier    REG_SZ    C:\\Program Files\\Focusrite\\Notifier.exe
HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows\\CurrentVersion\\Run
    SecurityHealth    REG_SZ    C:\\Windows\\system32\\SecurityHealthSystray.exe
    (Default)    REG_EXPAND_SZ    %SystemRoot%\\tool.exe --quiet
";
        let values = parse_run_keys(text);
        assert_eq!(values.len(), 4, "{values:?}");
        assert_eq!(values[0].0, "electron.app.LM Studio");
        assert!(
            values[0].1.contains("LM Studio.exe") && values[0].1.starts_with('"'),
            "{values:?}"
        );
        assert_eq!(values[1].0, "Focusrite Notifier");
        assert_eq!(values[1].1, "C:\\Program Files\\Focusrite\\Notifier.exe");
        assert_eq!(values[2].0, "SecurityHealth");
        assert_eq!(values[3].0, "(Default)");
        assert_eq!(values[3].1, "%SystemRoot%\\tool.exe --quiet");
    }

    /// Both Windows Run hives are persistence of their own; the source is an unknown only when
    /// neither could be read.
    #[test]
    fn both_run_hives_are_read() {
        let hkcu = "HKEY_CURRENT_USER\n    One    REG_SZ    C:\\a.exe\n";
        let hklm = "HKEY_LOCAL_MACHINE\n    Two    REG_SZ    C:\\b.exe\n";
        assert!(
            merge_queries(Some(hkcu.into()), None).is_some()
                && merge_queries(None, Some(hklm.into())).is_some()
        );
        assert_eq!(merge_queries(None, None), None);
        let sources = Sources {
            run_keys: merge_queries(Some(hkcu.into()), Some(hklm.into())),
            ..Sources::default()
        };
        let report = analyse(&sources);
        let names: Vec<&str> = report
            .of(Kind::Autorun)
            .iter()
            .map(|i| i.name.as_str())
            .collect();
        assert!(names.contains(&"One"), "{names:?}");
        assert!(names.contains(&"Two"), "{names:?}");
    }

    /// A localised `schtasks` prints translated field names: an empty parse then means "not
    /// understood", not "no scheduled work".
    #[test]
    fn a_localised_task_list_is_an_unknown_not_an_empty_result() {
        let text = "Ordnername: \\\nAufgabenname: \\Update\nAusführen als: SYSTEM\n";
        let report = analyse(&Sources {
            schtasks: Some(text.into()),
            ..Sources::default()
        });
        assert!(
            report.items.iter().all(|i| i.kind != Kind::ScheduledTask),
            "{:?}",
            report.items
        );
        assert!(
            report
                .unknown
                .iter()
                .any(|u| u.contains("none of its fields were recognised")),
            "{:?}",
            report.unknown
        );
        // English fields with no task are malformed output, not a translation: no such unknown.
        let report = analyse(&Sources {
            schtasks: Some("TaskName: \\X\nTask To Run: C:\\x.exe\n".into()),
            ..Sources::default()
        });
        assert!(
            report.items.iter().any(|i| i.kind == Kind::ScheduledTask),
            "{:?}",
            report.items
        );
        assert!(
            !report
                .unknown
                .iter()
                .any(|u| u.contains("none of its fields were recognised")),
            "{:?}",
            report.unknown
        );
    }

    /// Every source that could not be read is an explicit unknown, never an empty list.
    #[test]
    fn unread_sources_become_unknowns() {
        let report = analyse(&Sources::default());
        for needle in [
            "systemd unit list",
            "/etc/sudoers",
            "sudo -l",
            "Windows task list",
            "user crontab",
        ] {
            assert!(
                report.unknown.iter().any(|u| u.contains(needle)),
                "{needle} missing from {:?}",
                report.unknown
            );
        }
        if cfg!(windows) {
            assert!(
                report
                    .unknown
                    .iter()
                    .any(|u| u.contains("the Run keys were not read")),
                "{:?}",
                report.unknown
            );
        }
    }

    #[test]
    fn the_analysis_reports_unknowns_rather_than_empty_lists() {
        let report = analyse(&Sources::default());
        assert!(report.items.is_empty());
        assert!(!report.unknown.is_empty());
        assert!(report.unknown.iter().any(|u| u.contains("listening")));
        let text = report.text();
        assert!(text.contains("not read:"), "{text}");
        assert!(text.contains("Read-only"), "{text}");
    }

    #[test]
    fn the_analysis_carries_both_readings_for_every_item() {
        let sources = Sources {
            sockets: Some(
                "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port\n\
                 tcp LISTEN 0 128 0.0.0.0:4444 0.0.0.0:* users:((\"nc\",pid=42,fd=3))\n"
                    .into(),
            ),
            passwd: Some("root:x:0:0::/root:/bin/bash\nshell:x:0:0::/root:/bin/bash\n".into()),
            crontab: Some("*/1 * * * * /tmp/x.sh\n".into()),
            cron_files: Some("backup\n".into()),
            systemd_units: Some("sshd.service enabled\n".into()),
            sudoers: Some("%users ALL=(ALL:ALL) NOPASSWD: ALL\n".into()),
            ..Sources::default()
        };
        let report = analyse(&sources);
        assert!(report.of(Kind::ListeningSocket).len() == 1);
        assert!(report.of(Kind::Account).len() >= 2);
        assert!(!report.of(Kind::ScheduledTask).is_empty());
        assert_eq!(report.of(Kind::Service).len(), 1);
        for item in &report.items {
            assert!(!item.attack.is_empty(), "{item:?}");
            assert!(!item.defence.is_empty(), "{item:?}");
        }
        let text = report.text();
        assert!(text.contains("4444"), "{text}");
        assert!(text.contains("attack:"), "{text}");
        assert!(text.contains("defence:"), "{text}");
    }

    #[test]
    fn a_broad_sudo_rule_is_named() {
        let sources = Sources {
            sudoers: Some("alice ALL=(ALL:ALL) NOPASSWD: ALL\n".into()),
            ..Sources::default()
        };
        let report = analyse(&sources);
        let text = report.text();
        assert!(text.contains("alice"), "{text}");
        assert!(text.contains("broad privilege"), "{text}");
    }

    #[test]
    fn a_unit_file_yields_the_binary_not_its_arguments() {
        let text = "[Service]
Type=simple
ExecStart=/usr/sbin/nginx -g 'daemon off;'
";
        assert_eq!(exec_start(text).as_deref(), Some("/usr/sbin/nginx"));
        // The prefixes systemd allows, and a quoted program with a space in it.
        assert_eq!(
            exec_start("ExecStart=-/usr/bin/env FOO=1 /bin/true").as_deref(),
            Some("/usr/bin/env")
        );
        assert_eq!(
            exec_start("ExecStart=\"/opt/My App/bin/run\" --flag").as_deref(),
            Some("/opt/My App/bin/run")
        );
        assert_eq!(
            exec_start(
                "ExecStartPre=/bin/true
"
            ),
            None
        );
    }

    #[test]
    fn a_writable_service_binary_is_reported_as_a_privilege_path() {
        let sources = Sources {
            systemd_units: Some("agent.service enabled\n".into()),
            unit_exec: Some(vec![("agent.service".into(), "/home/dev/agent".into())]),
            writable: Some(vec![(
                "/home/dev/agent".into(),
                "/home/dev/agent is world-writable".into(),
            )]),
            ..Sources::default()
        };
        let report = analyse(&sources);
        let service = report
            .items
            .iter()
            .find(|i| i.kind == Kind::Service)
            .expect("the unit is a service item");
        assert!(service.detail.contains("/home/dev/agent"), "{service:?}");
        assert!(service.attack.contains("writable"), "{service:?}");
        assert!(service.defence.contains("permission bits"), "{service:?}");
    }

    #[test]
    fn a_system_task_from_a_user_directory_is_the_escalation() {
        let text = "\nFolder: \\
HostName:                             HOST\nTaskName:                             \\UpdateCheck\n\
Next Run Time:                        N/A\nStatus:                              Ready\n\
Task To Run:                          C:\\Users\\dev\\update.exe --quiet\n\
Run As User:                          SYSTEM\nSchedule Type:                       Daily\n";
        let tasks = parse_schtasks(text);
        assert_eq!(tasks.len(), 1, "{tasks:?}");
        assert_eq!(tasks[0].name, "\\UpdateCheck");
        assert_eq!(tasks[0].run_as, "SYSTEM");
        let sources = Sources {
            schtasks: Some(text.into()),
            ..Sources::default()
        };
        let report = analyse(&sources);
        let item = report
            .items
            .iter()
            .find(|i| i.kind == Kind::ScheduledTask)
            .expect("the task is reported");
        assert!(item.name.contains("UpdateCheck"), "{item:?}");
        assert!(item.detail.contains("runs as SYSTEM"), "{item:?}");
        assert!(
            item.attack.contains("local privilege escalation"),
            "{item:?}"
        );
    }

    #[test]
    fn windows_scheduled_work_is_not_reported_as_unknown() {
        let sources = Sources {
            schtasks: Some("TaskName: \\One\nRun As User: user\nSchedule Type: Daily\nTask To Run: C:\\tool.exe\n".into()),
            ..Sources::default()
        };
        let report = analyse(&sources);
        assert!(
            report.items.iter().any(|i| i.kind == Kind::ScheduledTask),
            "{:?}",
            report.items
        );
        assert!(
            !report.unknown.iter().any(|u| u.contains("task list")),
            "{:?}",
            report.unknown
        );
    }
}
