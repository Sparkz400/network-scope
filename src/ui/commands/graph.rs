// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! `graph [SCAN] [--from NODE] [--to KIND] [--format text|dot|json]` (PLAN.md W9).
//!
//! Reads a stored scan and draws what it observed as a graph: hosts, the services they expose, and
//! the potential moves between them. With `--from` and `--to` it reports the shortest path and the
//! evidence for every edge on it.
use crate::{
    graph::{self, Graph, NodeKind},
    ui::{Ctx, output},
};
use std::path::Path;

pub(super) fn run(ctx: &mut Ctx) -> Result<(), String> {
    let (id, snapshot) = match ctx.id(0) {
        Ok(id) => (id, crate::store::load(&ctx.db, id)?),
        Err(_) => {
            let id = crate::store::latest_complete_id(&ctx.db)?
                .ok_or("There is no complete scan to graph; run a scan first or name a scan id")?;
            (id, crate::store::load(&ctx.db, id)?)
        }
    };
    let mut graph = graph::build(&snapshot);
    // `--zones FILE` marks which edges cross a declared segmentation boundary.
    if let Some(path) = ctx.opts.get("zones") {
        let model = crate::segmentation::ZoneModel::load(std::path::Path::new(path))?;
        let report = graph::annotate_zones(&mut graph, &model);
        if ctx.opts.get("format").map(String::as_str) == Some("json") {
            let doc = format!("{}\n", crate::schema::object("attack-graph", &graph)?);
            let zones = serde_json::json!({
                "crossings": report.crossings.len(),
                "undeclared": report.undeclared.len(),
                "unzoned": report.unzoned.len(),
            });
            let mut parsed: serde_json::Value = serde_json::from_str(&doc)
                .map_err(|e| format!("the graph document did not parse: {e}"))?;
            parsed["segmentation"] = zones;
            return output(&format!("{parsed}\n"), &ctx.opts);
        }
        return output(&report.text(), &ctx.opts);
    }
    // `--base ID` reports what appeared since an older scan instead of drawing the graph.
    if let Some(base_text) = ctx.opts.get("base") {
        let base_id: i64 = base_text
            .parse()
            .map_err(|_| format!("--base takes a scan id (got {base_text:?})"))?;
        let base = graph::build(&crate::store::load(&ctx.db, base_id)?);
        let growth = graph::compare(&base, &graph, base_id, id);
        if ctx.opts.get("format").map(String::as_str) == Some("json") {
            let doc = format!(
                "{}\n",
                crate::schema::object("attack-graph-growth", &growth)?
            );
            return output(&doc, &ctx.opts);
        }
        return output(&growth.text(), &ctx.opts);
    }
    if let Some(node) = ctx.opts.get("from") {
        let kind = match ctx.opts.get("to").map(String::as_str).unwrap_or("tier0") {
            "tier0" => NodeKind::Tier0,
            "ot" => NodeKind::Ot,
            "data" => NodeKind::Data,
            "remote" => NodeKind::Remote,
            "management" => NodeKind::Management,
            other => {
                return Err(format!(
                    "Unknown --to {other}; use tier0, ot, data, remote or management"
                ));
            }
        };
        if !graph.nodes.iter().any(|n| &n.id == node) {
            return Err(format!(
                "{node} is not a node in this graph; use an id from the report (host:10.0.0.5)"
            ));
        }
        let text = match graph.path(node, kind) {
            Some(path) => {
                let hazard = Graph::path_hazard(&path);
                let mut out = format!(
                    "Path from {node} to a {} node: {} edge(s), riskiest step {}\n",
                    kind.id(),
                    path.len(),
                    hazard.map_or("none", crate::policy::Hazard::id)
                );
                for edge in path {
                    out.push_str(&format!(
                        "  {} -{}-> {}  ({}) {}\n",
                        edge.from,
                        edge.kind.id(),
                        edge.to,
                        edge.hazard.id(),
                        edge.evidence
                    ));
                }
                out.push_str(
                    "\nThe edges are potential: the scan saw both endpoints, not that the move succeeds.\n",
                );
                out
            }
            None => format!(
                "No path observed from {node} to a {} node. Nothing in this snapshot connects them; \
                 that is not proof the path does not exist.\n",
                kind.id()
            ),
        };
        return output(&text, &ctx.opts);
    }
    match ctx.opts.get("format").map(String::as_str).unwrap_or("text") {
        "text" => {
            let mut text = format!("Scan #{id}\n\n");
            text.push_str(&graph.text());
            output(&text, &ctx.opts)
        }
        "dot" => output(&graph.dot(), &ctx.opts),
        "json" => {
            let doc = format!("{}\n", crate::schema::object("attack-graph", &graph)?);
            output(&doc, &ctx.opts)
        }
        other => Err(format!(
            "Unknown --format {other} for graph; use text, dot or json"
        )),
    }
    .map(|()| {
        // A `.dot` written through --output is meant to be fed to Graphviz, so say how.
        if ctx.opts.get("format").map(String::as_str) == Some("dot")
            && let Some(path) = ctx.opts.get("output")
        {
            eprintln!(
                "Attack graph written to {}; render it with: dot -Tpng {} -o graph.png",
                path,
                Path::new(path).display()
            );
        }
    })
}

#[cfg(test)]
mod tests {
    use crate::ui::{run, testutil::args};
    use std::net::{IpAddr, Ipv4Addr};

    fn host(ip: u8, open: Vec<u16>) -> crate::scan::Host {
        crate::scan::Host {
            ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, ip)),
            responding: true,
            ping: None,
            ttl: None,
            hostname: String::new(),
            mac: String::new(),
            open,
            closed: 0,
            unanswered: 0,
            errors: vec![],
            ports_checked: true,
            identity: Default::default(),
            udp_open: vec![],
            trace: vec![],
        }
    }

    fn save(dir: &Path) -> (std::path::PathBuf, i64) {
        let db = dir.join("scans.db");
        let snapshot = crate::store::Snapshot {
            targets: "10.0.0.0/24".into(),
            complete: true,
            settings: crate::scan::Settings::default(),
            hosts: vec![host(20, vec![445]), host(10, vec![88, 389])],
            observations: vec![],
            notes: Default::default(),
            sent: vec![],
        };
        let id = crate::store::save(&db, &snapshot).unwrap();
        (db, id)
    }

    use std::path::Path;

    fn dir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("ns-graph-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn the_zones_option_reports_a_crossing_without_a_conduit() {
        let dir = std::env::temp_dir().join(format!("ns-graph-zones-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("inventory.sqlite");
        let mut office = host(5, vec![445]);
        office.ip = "10.0.0.5".parse().unwrap();
        let mut plant = host(7, vec![88]);
        plant.ip = "10.9.0.7".parse().unwrap();
        let id = crate::store::save(
            &db,
            &crate::store::Snapshot {
                targets: "10.0.0.0/24".into(),
                complete: true,
                settings: crate::scan::Settings::default(),
                hosts: vec![office, plant],
                observations: vec![],
                notes: Default::default(),
                sent: vec![],
            },
        )
        .unwrap();
        let zones = dir.join("zones.json");
        std::fs::write(
            &zones,
            r#"{"zones": {"office": ["10.0.0.0/24"], "plant": ["10.9.0.0/24"]}}"#,
        )
        .unwrap();
        let out = dir.join("zones.txt");
        run(&args(&[
            "graph",
            &id.to_string(),
            "--zones",
            zones.to_str().unwrap(),
            "--db",
            db.to_str().unwrap(),
            "--output",
            out.to_str().unwrap(),
        ]))
        .unwrap();
        let text = std::fs::read_to_string(&out).unwrap();
        assert!(text.contains("crossing(s)"), "{text}");
        assert!(text.contains("no declared conduit"), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_base_option_reports_what_the_newer_scan_added() {
        let dir = std::env::temp_dir().join(format!("ns-graph-base-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("inventory.sqlite");
        let write = |hosts: Vec<crate::scan::Host>| {
            crate::store::save(
                &db,
                &crate::store::Snapshot {
                    targets: "10.0.0.0/24".into(),
                    complete: true,
                    settings: crate::scan::Settings::default(),
                    hosts,
                    observations: vec![],
                    notes: Default::default(),
                    sent: vec![],
                },
            )
            .unwrap()
        };
        let base = write(vec![host(5, vec![22])]);
        let now = write(vec![host(5, vec![22, 445]), host(6, vec![3389])]);
        let out = dir.join("growth.txt");
        run(&args(&[
            "graph",
            &now.to_string(),
            "--base",
            &base.to_string(),
            "--db",
            db.to_str().unwrap(),
            "--output",
            out.to_str().unwrap(),
        ]))
        .unwrap();
        let text = std::fs::read_to_string(&out).unwrap();
        assert!(text.contains("node(s) added"), "{text}");
        assert!(text.contains("10.0.0.6"), "{text}");
        // And the JSON is the registered schema.
        run(&args(&[
            "graph",
            &now.to_string(),
            "--base",
            &base.to_string(),
            "--format",
            "json",
            "--db",
            db.to_str().unwrap(),
            "--output",
            out.to_str().unwrap(),
        ]))
        .unwrap();
        let json = std::fs::read_to_string(&out).unwrap();
        crate::ui::testutil::assert_schema("attack-graph-growth", &json);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_text_report_lists_tier0_and_says_edges_are_potential() {
        let d = dir("text");
        let (db, id) = save(&d);
        let out = d.join("graph.txt");
        run(&args(&[
            "graph",
            &id.to_string(),
            "--db",
            db.to_str().unwrap(),
            "--output",
            out.to_str().unwrap(),
        ]))
        .unwrap();
        let text = std::fs::read_to_string(&out).unwrap();
        assert!(text.contains("Attack graph of 10.0.0.0/24"), "{text}");
        assert!(text.contains("tier0"), "{text}");
        assert!(text.contains("Edges are potential"), "{text}");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_path_is_reported_with_every_edges_evidence() {
        let d = dir("path");
        let (db, id) = save(&d);
        let out = d.join("path.txt");
        run(&args(&[
            "graph",
            &id.to_string(),
            "--db",
            db.to_str().unwrap(),
            "--from",
            "service:10.0.0.20:445",
            "--to",
            "tier0",
            "--output",
            out.to_str().unwrap(),
        ]))
        .unwrap();
        let text = std::fs::read_to_string(&out).unwrap();
        assert!(text.contains("Path from service:10.0.0.20:445"), "{text}");
        assert!(text.contains("signing"), "{text}");
        assert!(text.contains("riskiest step elicit"), "{text}");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn dot_and_json_exports_work_and_bad_arguments_are_refused() {
        let d = dir("export");
        let (db, id) = save(&d);
        let dot = d.join("graph.dot");
        run(&args(&[
            "graph",
            &id.to_string(),
            "--db",
            db.to_str().unwrap(),
            "--format",
            "dot",
            "--output",
            dot.to_str().unwrap(),
        ]))
        .unwrap();
        assert!(
            std::fs::read_to_string(&dot)
                .unwrap()
                .starts_with("digraph attack {")
        );
        let json = d.join("graph.json");
        run(&args(&[
            "graph",
            &id.to_string(),
            "--db",
            db.to_str().unwrap(),
            "--format",
            "json",
            "--output",
            json.to_str().unwrap(),
        ]))
        .unwrap();
        let doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&json).unwrap()).unwrap();
        assert!(doc["nodes"].as_array().unwrap().len() >= 2, "{doc}");
        assert_eq!(doc["schema"], "network-scope/attack-graph/v1");
        assert!(
            run(&args(&[
                "graph",
                &id.to_string(),
                "--db",
                db.to_str().unwrap(),
                "--format",
                "nope"
            ]))
            .is_err()
        );
        assert!(
            run(&args(&[
                "graph",
                &id.to_string(),
                "--db",
                db.to_str().unwrap(),
                "--from",
                "host:10.9.9.9",
                "--to",
                "tier0"
            ]))
            .is_err()
        );
        assert!(
            run(&args(&[
                "graph",
                &id.to_string(),
                "--db",
                db.to_str().unwrap(),
                "--from",
                "host:10.0.0.20",
                "--to",
                "nonsense"
            ]))
            .is_err()
        );
        let _ = std::fs::remove_dir_all(&d);
    }
}
