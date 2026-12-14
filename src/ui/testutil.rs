// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! Helpers shared by the tests of the `ui` modules.
use crate::{passive, scan};
use std::collections::BTreeMap;

pub fn args(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

/// Validates a printed JSON document against its schema file in `docs/schema/`.
///
/// This is the other half of the schema contract: the core tests own the schema subset checker, and
/// this checks that the document a command actually prints conforms to the file a consumer reads.
pub fn assert_schema(kind: &str, text: &str) {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let path = root
        .join("docs")
        .join("schema")
        .join(format!("{kind}.v1.schema.json"));
    let schema_text =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let schema: serde_json::Value = serde_json::from_str(&schema_text).unwrap();
    let document: serde_json::Value = serde_json::from_str(text).unwrap();
    if let Err(e) = network_scope_core::schema::validate(&schema, &document) {
        panic!("{kind} output does not match its schema: {e}\n{text}");
    }
}

pub fn obs(
    mac: &str,
    protocol: &str,
    ip: Option<&str>,
    field: (&str, &str),
) -> passive::Observation {
    passive::Observation {
        protocol: protocol.into(),
        mac: mac.into(),
        ip: ip.map(|i| i.parse().unwrap()),
        fields: BTreeMap::from([(field.0.to_string(), field.1.to_string())]),
    }
}

/// A responding host with a telnet banner on port 23 in its identity, with the given open ports.
pub fn tui_host(ip: &str, open: Vec<u16>) -> scan::Host {
    scan::Host {
        ip: ip.parse().unwrap(),
        responding: true,
        ping: Some(1),
        ttl: None,
        hostname: String::new(),
        mac: String::new(),
        open,
        closed: 0,
        unanswered: 0,
        errors: vec![],
        ports_checked: true,
        identity: BTreeMap::from([("svc.23".to_string(), "telnet".to_string())]),
        udp_open: vec![],
        trace: vec![],
    }
}

/// Serialises tests that change process environment variables.
///
/// The environment is process-global, so two tests that set the same variable (a vault passphrase, a
/// token) fail intermittently when they run in parallel. Every test that writes one takes this lock.
pub(crate) fn env_lock() -> std::sync::MutexGuard<'static, ()> {
    use std::sync::{Mutex, OnceLock};
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}
