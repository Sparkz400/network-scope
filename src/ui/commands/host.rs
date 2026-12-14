// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! `host inventory` (PLAN.md W13): read-only telemetry for the machine the scanner runs on.
use crate::{
    host::{self, Kind},
    ui::{Ctx, output},
};

pub(super) fn run(ctx: &mut Ctx) -> Result<(), String> {
    match ctx.pos.first().map(String::as_str) {
        None | Some("inventory") => inventory(ctx),
        Some(other) => Err(format!(
            "Unknown host action {other}; use inventory (the default)"
        )),
    }
}

fn inventory(ctx: &mut Ctx) -> Result<(), String> {
    let report = host::collect();
    if ctx.opts.get("format").map(String::as_str) == Some("json") {
        let doc = crate::schema::object("host-telemetry", &report)?;
        return output(&format!("{doc}\n"), &ctx.opts);
    }
    let mut text = report.text();
    if !report.items.is_empty() {
        text.push_str(&format!(
            "\n{} socket(s), {} account(s), {} autorun(s), {} scheduled item(s), {} service(s).\n",
            report.of(Kind::ListeningSocket).len(),
            report.of(Kind::Account).len(),
            report.of(Kind::Autorun).len(),
            report.of(Kind::ScheduledTask).len(),
            report.of(Kind::Service).len()
        ));
    }
    output(&text, &ctx.opts)
}

#[cfg(test)]
mod tests {
    use crate::ui::{run, testutil::args};

    #[test]
    fn the_inventory_reports_what_it_read_and_what_it_did_not() {
        let dir = std::env::temp_dir().join(format!("ns-host-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("host.txt");
        run(&args(&[
            "host",
            "inventory",
            "--output",
            out.to_str().unwrap(),
        ]))
        .unwrap();
        let text = std::fs::read_to_string(&out).unwrap();
        assert!(text.contains("Host telemetry on"), "{text}");
        assert!(text.contains("Read-only"), "{text}");
        // Every report ends with the honesty line: an unread source is an unknown, not an empty list.
        assert!(
            text.contains("not read:") || text.contains("account(s)"),
            "{text}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_default_action_is_inventory_and_an_unknown_one_is_refused() {
        let dir = std::env::temp_dir().join(format!("ns-host2-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("host.txt");
        run(&args(&["host", "--output", out.to_str().unwrap()])).unwrap();
        let text = std::fs::read_to_string(&out).unwrap();
        assert!(text.contains("Host telemetry on"), "{text}");
        assert!(run(&args(&["host", "nonsense"])).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_json_envelope_carries_the_items() {
        let dir = std::env::temp_dir().join(format!("ns-host3-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("host.json");
        run(&args(&[
            "host",
            "inventory",
            "--format",
            "json",
            "--output",
            out.to_str().unwrap(),
        ]))
        .unwrap();
        let text = std::fs::read_to_string(&out).unwrap();
        let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(doc["schema"], "network-scope/host-telemetry/v1");
        crate::ui::testutil::assert_schema("host-telemetry", &text);
        assert!(doc["items"].is_array(), "{text}");
        assert!(doc["platform"].is_string(), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
