// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! The attack graph (PLAN.md W9): what the snapshot says about how one asset leads to another.
//!
//! The graph is built only from observations the scan actually made — open ports, the services they
//! answer as, and identity fields the scan lifted. Every edge therefore carries the evidence that
//! produced it and the hazard class of the action it represents, so a path in the graph is a list of
//! *potential* moves, each one checkable, rather than a claim that an attack works.
//!
//! # What it does not model
//!
//! - Credentials are not drawn as edges unless a caller supplies them, and a path never assumes
//!   one works: the `Relay` edge means "this SMB service and that controller", not "relay succeeded".
//! - Firewall rules between segments are invisible to a scan; an edge means the scan saw both
//!   endpoints, not that the path is open.
//! - Time is not modelled: the graph is one snapshot, not a sequence.
//!
//! These limits are printed with every report instead of being buried here.
use crate::{audit, policy::Hazard, store::Snapshot};
use serde::Serialize;
use std::collections::{BTreeMap, VecDeque};

/// What a node is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum NodeKind {
    /// A host that answered.
    Host,
    /// An authentication authority (a directory controller).
    Tier0,
    /// An industrial endpoint.
    Ot,
    /// A data store.
    Data,
    /// Interactive remote access.
    Remote,
    /// A management or file service.
    Management,
    /// An appliance or printer.
    Appliance,
}

impl NodeKind {
    pub const fn id(self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::Tier0 => "tier0",
            Self::Ot => "ot",
            Self::Data => "data",
            Self::Remote => "remote",
            Self::Management => "management",
            Self::Appliance => "appliance",
        }
    }
}

/// One node in the graph.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Node {
    /// Stable id: `host:10.0.0.5`, `service:10.0.0.5:445`.
    pub id: String,
    pub kind: NodeKind,
    /// What a person reads: `10.0.0.5`, `smb (445)`.
    pub label: String,
}

/// What an edge represents.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum EdgeKind {
    /// The host exposes this service.
    Exposes,
    /// The service can be used to move to another host (SMB relay, remote access).
    Lateral,
    /// The service exposes data that can be read.
    ReadsData,
    /// The service exposes a process that can be read (and, in another hand, written).
    ReadsProcess,
}

impl EdgeKind {
    pub const fn id(self) -> &'static str {
        match self {
            Self::Exposes => "exposes",
            Self::Lateral => "lateral",
            Self::ReadsData => "reads-data",
            Self::ReadsProcess => "reads-process",
        }
    }
}

/// One edge, with what produced it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Edge {
    pub from: String,
    pub to: String,
    pub kind: EdgeKind,
    /// The hazard class of taking this edge.
    pub hazard: Hazard,
    /// Why the edge exists: the observation, in the scan's own words.
    pub evidence: String,
    /// The zone the edge starts in, when a zone model was supplied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone_from: Option<String>,
    /// The zone the edge ends in, when a zone model was supplied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone_to: Option<String>,
    /// True when the edge crosses a zone boundary (both ends in different declared zones).
    #[serde(default, skip_serializing_if = "is_false")]
    pub crosses_zone: bool,
    /// True when the model declares a conduit for the crossing; false when it does not, which is
    /// the finding: observed reachability the segmentation model says should not exist.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conduit_declared: Option<bool>,
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// The graph of one snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Graph {
    pub targets: String,
    pub nodes: Vec<Node>,
    pub edges: Vec<Edge>,
    /// Tier-0 authority hosts as node ids, nearest first: `host:10.0.0.10`.
    pub tier0: Vec<String>,
}

/// One edge that appeared or disappeared between two snapshots.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct EdgeChange {
    pub from: String,
    pub to: String,
    /// The edge kind's canonical id, as it prints (`exposes`, `lateral`, `reads-data`,
    /// `reads-process`).
    pub kind: String,
    /// The hazard's canonical id (`observe`, `elicit`, `traverse`, `mutate`, `ot-read`).
    pub hazard: String,
    pub evidence: String,
}

/// A reachability to a tier-0 asset that exists now and did not in the base graph.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct NewPath {
    pub from: String,
    pub to: String,
    /// The riskiest hazard on the path, by its canonical id.
    pub hazard: String,
    /// The path as `node -> node -> node`.
    pub path: String,
}

/// What changed between two graphs (PLAN.md W9, the time-series part).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Growth {
    pub base_scan: i64,
    pub now_scan: i64,
    /// Nodes that only the newer graph has (new hosts and new services).
    pub nodes_added: Vec<String>,
    /// Nodes that only the base graph has.
    pub nodes_removed: Vec<String>,
    pub edges_added: Vec<EdgeChange>,
    pub edges_removed: Vec<EdgeChange>,
    /// Reaching a tier-0 authority that the base graph did not show a way to.
    pub new_tier0_paths: Vec<NewPath>,
    /// What this comparison cannot claim.
    pub notes: Vec<String>,
}

impl Growth {
    /// True when nothing appeared and nothing disappeared.
    pub fn is_unchanged(&self) -> bool {
        self.nodes_added.is_empty()
            && self.nodes_removed.is_empty()
            && self.edges_added.is_empty()
            && self.edges_removed.is_empty()
            && self.new_tier0_paths.is_empty()
    }
    /// The text report.
    pub fn text(&self) -> String {
        let mut out = format!(
            "Attack graph of scan #{} against #{}: {} node(s) added, {} removed, {} edge(s) added,              {} removed, {} new path(s) to tier-0.\n",
            self.now_scan,
            self.base_scan,
            self.nodes_added.len(),
            self.nodes_removed.len(),
            self.edges_added.len(),
            self.edges_removed.len(),
            self.new_tier0_paths.len()
        );
        for (label, items) in [
            ("hosts and services that appeared", &self.nodes_added),
            ("hosts and services that went away", &self.nodes_removed),
        ] {
            if items.is_empty() {
                continue;
            }
            out.push_str(&format!("\n{label}:\n"));
            for id in items {
                out.push_str(&format!("  {id}\n"));
            }
        }
        if !self.edges_added.is_empty() {
            out.push_str("\nreachability that appeared:\n");
            for e in &self.edges_added {
                out.push_str(&format!(
                    "  {} -> {} ({}, {} hazard): {}\n",
                    e.from, e.to, e.kind, e.hazard, e.evidence
                ));
            }
        }
        if !self.edges_removed.is_empty() {
            out.push_str("\nreachability that went away:\n");
            for e in &self.edges_removed {
                out.push_str(&format!(
                    "  {} -> {} ({}, {} hazard)\n",
                    e.from, e.to, e.kind, e.hazard
                ));
            }
        }
        if !self.new_tier0_paths.is_empty() {
            out.push_str("\nnew ways to a tier-0 authority:\n");
            for p in &self.new_tier0_paths {
                out.push_str(&format!(
                    "  {} ({}): {} -> {}\n",
                    p.path, p.hazard, p.from, p.to
                ));
            }
        }
        for note in &self.notes {
            out.push_str(&format!("Note: {note}\n"));
        }
        out
    }
}

/// What a zone annotation found: the crossings in the graph and the ones the model does not allow.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ZoneReport {
    /// Every edge that crosses a declared zone boundary, in graph order.
    pub crossings: Vec<EdgeChange>,
    /// The crossings the model declares no conduit for: observed reachability the segmentation
    /// model says should not exist. This is a finding, not a fact about intent.
    pub undeclared: Vec<EdgeChange>,
    /// Nodes whose address falls in no declared zone.
    pub unzoned: Vec<String>,
    /// What the annotation cannot claim.
    pub notes: Vec<String>,
}

/// Marks every edge with the zones its endpoints are in, and reports the crossings.
///
/// A crossing is only a *statement about the model*: the model declares which zones may talk to
/// which, and an edge that crosses without a conduit contradicts it. It is not proof of a firewall
/// hole or of a successful hop — the graph's edges are potential reachability, and only the two
/// endpoints were observed.
pub fn annotate_zones(graph: &mut Graph, model: &crate::segmentation::ZoneModel) -> ZoneReport {
    let zone_of = |id: &str| -> Option<String> {
        let ip = node_ip(id)?;
        model.zone_of(ip).map(str::to_string)
    };
    let mut crossings = vec![];
    let mut undeclared = vec![];
    for edge in graph.edges.iter_mut() {
        let from_zone = zone_of(&edge.from);
        let to_zone = zone_of(&edge.to);
        edge.zone_from.clone_from(&from_zone);
        edge.zone_to.clone_from(&to_zone);
        let (Some(from), Some(to)) = (&from_zone, &to_zone) else {
            edge.crosses_zone = false;
            edge.conduit_declared = None;
            continue;
        };
        if from == to {
            edge.crosses_zone = false;
            edge.conduit_declared = None;
            continue;
        }
        let declared = model.conduit_declared(from, to);
        edge.crosses_zone = true;
        edge.conduit_declared = Some(declared);
        let change = change(edge);
        crossings.push(change.clone());
        if !declared {
            undeclared.push(change);
        }
    }
    let unzoned: Vec<String> = graph
        .nodes
        .iter()
        .filter(|n| zone_of(&n.id).is_none())
        .map(|n| n.id.clone())
        .collect();
    let mut notes = vec![
        "A crossing says the observed services in two declared zones can reach each other; it does \
         not prove a hop succeeded, and a firewall the scanner cannot see may sit between them."
            .to_string(),
    ];
    if !undeclared.is_empty() {
        notes.push(format!(
            "{} crossing(s) have no declared conduit: either the zone model is incomplete or the \
             observed reachability contradicts it",
            undeclared.len()
        ));
    }
    ZoneReport {
        crossings,
        undeclared,
        unzoned,
        notes,
    }
}

/// The address a node id names: `host:<ip>` or `service:<ip>:<port>`.
///
/// The naive `rsplit_once(':')` breaks on IPv6 addresses, because the address itself is full of
/// colons. The kind prefix is stripped first and the remainder parsed as an address; for a service
/// the port is split from the right and only the address part is parsed (brackets are accepted).
pub fn node_ip(id: &str) -> Option<std::net::IpAddr> {
    if let Some(rest) = id.strip_prefix("host:") {
        return rest.trim_matches(['[', ']']).parse().ok();
    }
    let rest = id.strip_prefix("service:")?;
    let (ip, port) = rest.rsplit_once(':')?;
    port.parse::<u16>().ok()?;
    ip.trim_matches(['[', ']']).parse().ok()
}

impl ZoneReport {
    /// The text report.
    pub fn text(&self) -> String {
        let mut out = format!(
            "Segmentation check: {} crossing(s) of a declared zone boundary, {} without a declared \
             conduit.\n",
            self.crossings.len(),
            self.undeclared.len()
        );
        if !self.crossings.is_empty() {
            out.push_str("\ncrossings:\n");
            for c in &self.crossings {
                out.push_str(&format!(
                    "  {} -> {} ({}, {} hazard){}\n",
                    c.from,
                    c.to,
                    c.kind,
                    c.hazard,
                    if self.undeclared.contains(c) {
                        " - no declared conduit"
                    } else {
                        ""
                    }
                ));
            }
        }
        if !self.unzoned.is_empty() {
            out.push_str(&format!(
                "\n{} node(s) fall in no declared zone: {}\n",
                self.unzoned.len(),
                self.unzoned.join(", ")
            ));
        }
        for note in &self.notes {
            out.push_str(&format!("Note: {note}\n"));
        }
        out
    }
}

/// Compares two graphs: what the newer one has that the base did not.
///
/// Both graphs are built from one snapshot each, so "appeared" means "in the newer scan and not in
/// the older one" — not "was installed in between". A host that was off during the base scan
/// appears here exactly like a new one; the notes say so.
pub fn compare(base: &Graph, now: &Graph, base_scan: i64, now_scan: i64) -> Growth {
    let base_nodes: std::collections::BTreeSet<&str> =
        base.nodes.iter().map(|n| n.id.as_str()).collect();
    let now_nodes: std::collections::BTreeSet<&str> =
        now.nodes.iter().map(|n| n.id.as_str()).collect();
    let nodes_added: Vec<String> = now_nodes
        .difference(&base_nodes)
        .map(|s| (*s).to_string())
        .collect();
    let nodes_removed: Vec<String> = base_nodes
        .difference(&now_nodes)
        .map(|s| (*s).to_string())
        .collect();
    let key = |e: &Edge| (e.from.clone(), e.to.clone(), e.kind);
    let base_edges: std::collections::BTreeMap<_, &Edge> =
        base.edges.iter().map(|e| (key(e), e)).collect();
    let now_edges: std::collections::BTreeMap<_, &Edge> =
        now.edges.iter().map(|e| (key(e), e)).collect();
    let mut edges_added = vec![];
    let mut edges_removed = vec![];
    for (k, e) in &now_edges {
        if !base_edges.contains_key(k) {
            edges_added.push(change(e));
        }
    }
    for (k, e) in &base_edges {
        if !now_edges.contains_key(k) {
            edges_removed.push(change(e));
        }
    }
    // New ways to a tier-0 authority: for every node that can reach one now but not before.
    let tier0: Vec<&str> = now.tier0.iter().map(String::as_str).collect();
    let mut new_tier0_paths = vec![];
    for node in &now.nodes {
        for target in &tier0 {
            if &node.id == target {
                continue;
            }
            let Some(path) = now.path(&node.id, NodeKind::Host) else {
                continue;
            };
            let reaches = path.last().map(|e| e.to == *target).unwrap_or(false);
            if !reaches {
                continue;
            }
            let had = base
                .path(&node.id, NodeKind::Host)
                .map(|p| p.last().map(|e| e.to == *target).unwrap_or(false))
                .unwrap_or(false);
            if had {
                continue;
            }
            let mut ids = vec![node.id.clone()];
            ids.extend(path.iter().map(|e| e.to.clone()));
            new_tier0_paths.push(NewPath {
                from: node.id.clone(),
                to: (*target).to_string(),
                hazard: Graph::path_hazard(&path)
                    .map(|h| h.id().to_string())
                    .unwrap_or_else(|| "none".into()),
                path: ids.join(" -> "),
            });
        }
    }
    // Deterministic order: by source, then target.
    edges_added.sort_by(|a, b| (&a.from, &a.to, &a.kind).cmp(&(&b.from, &b.to, &b.kind)));
    edges_removed.sort_by(|a, b| (&a.from, &a.to, &a.kind).cmp(&(&b.from, &b.to, &b.kind)));
    new_tier0_paths.sort_by(|a, b| (&a.from, &a.to).cmp(&(&b.from, &b.to)));
    let mut notes = vec![
        "Each side is one snapshot: a node that appeared may have been off during the base scan \
         rather than new, and a path that went away may have been blocked by a firewall the graph \
         cannot see."
            .to_string(),
    ];
    if !edges_added.is_empty() || !new_tier0_paths.is_empty() {
        notes.push(
            "reachability here is potential, not proven: an edge means the service that carries it \
             was observed, not that the hop was exercised"
                .to_string(),
        );
    }
    Growth {
        base_scan,
        now_scan,
        nodes_added,
        nodes_removed,
        edges_added,
        edges_removed,
        new_tier0_paths,
        notes,
    }
}

fn change(e: &Edge) -> EdgeChange {
    EdgeChange {
        from: e.from.clone(),
        to: e.to.clone(),
        kind: e.kind.id().to_string(),
        hazard: e.hazard.id().to_string(),
        evidence: e.evidence.clone(),
    }
}

impl Graph {
    /// The neighbours of `id`, in a deterministic order.
    fn out(&self, id: &str) -> Vec<&Edge> {
        self.edges.iter().filter(|e| e.from == id).collect()
    }
    /// The shortest path (by edges) from `from` to any node of `to_kind`.
    ///
    /// Returns the nodes along the path, the edges, and the hazard of the riskiest edge on it.
    pub fn path(&self, from: &str, to_kind: NodeKind) -> Option<Vec<&Edge>> {
        if !self.nodes.iter().any(|n| n.id == from) {
            return None;
        }
        let mut seen: BTreeMap<&str, (&str, &Edge)> = BTreeMap::new();
        let mut queue: VecDeque<&str> = VecDeque::new();
        queue.push_back(from);
        let mut visited = std::collections::BTreeSet::new();
        visited.insert(from);
        while let Some(current) = queue.pop_front() {
            let mut next = self.out(current);
            next.sort_by(|a, b| a.to.cmp(&b.to));
            for edge in next {
                if !visited.insert(edge.to.as_str()) {
                    continue;
                }
                seen.insert(&edge.to, (current, edge));
                if let Some(node) = self.nodes.iter().find(|n| n.id == edge.to)
                    && node.kind == to_kind
                {
                    // Walk back.
                    let mut path = vec![];
                    let mut at = edge;
                    loop {
                        path.push(at);
                        let Some((parent, _)) = seen.get(at.from.as_str()) else {
                            break;
                        };
                        let Some(parent_edge) =
                            self.out(parent).into_iter().find(|e| e.to == at.from)
                        else {
                            break;
                        };
                        at = parent_edge;
                    }
                    path.reverse();
                    return Some(path);
                }
                queue.push_back(&edge.to);
            }
        }
        None
    }
    /// The hazard of the riskiest edge on a path.
    pub fn path_hazard(path: &[&Edge]) -> Option<Hazard> {
        path.iter().map(|e| e.hazard).max_by_key(|h| h.rank())
    }
    /// The text report.
    pub fn text(&self) -> String {
        let mut out = format!(
            "Attack graph of {}: {} node(s), {} edge(s), {} tier-0 host(s)\n\n",
            self.targets,
            self.nodes.len(),
            self.edges.len(),
            self.tier0.len()
        );
        for node in &self.nodes {
            out.push_str(&format!(
                "  {} [{}] {}\n",
                node.id,
                node.kind.id(),
                node.label
            ));
        }
        out.push('\n');
        for edge in &self.edges {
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
            "\nEdges are potential: the scan saw both endpoints, not that the move succeeds. \
             Firewall rules between segments are invisible to a scan, and no credential on any edge is \
             assumed to work.\n",
        );
        out
    }
    /// Graphviz DOT.
    pub fn dot(&self) -> String {
        let mut out = String::from("digraph attack {\n  rankdir=LR;\n");
        for node in &self.nodes {
            out.push_str(&format!(
                "  \"{}\" [label=\"{}\"];\n",
                escape_dot(&node.id),
                escape_dot(&format!("{} ({})", node.label, node.kind.id()))
            ));
        }
        for edge in &self.edges {
            out.push_str(&format!(
                "  \"{}\" -> \"{}\" [label=\"{}\", style={}];\n",
                escape_dot(&edge.from),
                escape_dot(&edge.to),
                escape_dot(edge.kind.id()),
                match edge.kind {
                    EdgeKind::Exposes => "dotted",
                    EdgeKind::Lateral => "bold",
                    EdgeKind::ReadsData | EdgeKind::ReadsProcess => "dashed",
                }
            ));
        }
        out.push_str("}\n");
        out
    }
}

fn escape_dot(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            '"' => "\\\"".to_string(),
            '\\' => "\\\\".to_string(),
            c if c.is_control() => String::new(),
            c => c.to_string(),
        })
        .collect()
}

fn host_node(ip: std::net::IpAddr) -> Node {
    Node {
        id: format!("host:{ip}"),
        kind: NodeKind::Host,
        label: ip.to_string(),
    }
}

fn service_node(ip: std::net::IpAddr, port: u16, service: &str) -> Node {
    Node {
        id: format!("service:{ip}:{port}"),
        kind: NodeKind::Host,
        label: format!("{service} ({port})"),
    }
}

/// Builds the graph from one snapshot. Pure: no I/O, no traffic.
pub fn build(snapshot: &Snapshot) -> Graph {
    let mut nodes: Vec<Node> = vec![];
    let mut edges: Vec<Edge> = vec![];
    let mut tier0: Vec<String> = vec![];
    // Pass 1: hosts and their services.
    for host in &snapshot.hosts {
        let ip = host.ip;
        let host_id = format!("host:{ip}");
        nodes.push(host_node(ip));
        let mut add = |port: u16, service: &str, kind: NodeKind, hazard: Hazard, why: &str| {
            let service_id = format!("service:{ip}:{port}");
            let mut node = service_node(ip, port, service);
            node.kind = kind;
            nodes.push(node);
            edges.push(Edge {
                from: host_id.clone(),
                to: service_id.clone(),
                kind: EdgeKind::Exposes,
                hazard,
                evidence: why.to_string(),
                zone_from: None,
                zone_to: None,
                crosses_zone: false,
                conduit_declared: None,
            });
            // A data store and a management interface are not just open ports: they answer reads.
            // The edge says what the service is, not that a credential for it was tried.
            let (read_kind, read_evidence) = match kind {
                NodeKind::Data => (
                    EdgeKind::ReadsData,
                    format!(
                        "{service} ({port}) stores data: a read of it would return what this host holds"
                    ),
                ),
                NodeKind::Ot => (
                    EdgeKind::ReadsData,
                    format!(
                        "{service} ({port}) is an industrial endpoint: its registers and status are readable"
                    ),
                ),
                NodeKind::Management => (
                    EdgeKind::ReadsProcess,
                    format!(
                        "{service} ({port}) is a management interface: a process on this host is readable through it"
                    ),
                ),
                _ => return,
            };
            edges.push(Edge {
                from: host_id.clone(),
                to: service_id,
                kind: read_kind,
                hazard: if kind == NodeKind::Ot {
                    Hazard::OtRead
                } else {
                    Hazard::Observe
                },
                evidence: read_evidence,
                zone_from: None,
                zone_to: None,
                crosses_zone: false,
                conduit_declared: None,
            });
        };
        for (port, service) in audit::TIER0 {
            if host.open.contains(port) {
                add(
                    *port,
                    service,
                    NodeKind::Tier0,
                    Hazard::Elicit,
                    "authentication authority port",
                );
            }
        }
        for (port, service) in audit::OT {
            if host.open.contains(port) || host.udp_open.contains(port) {
                add(
                    *port,
                    service,
                    NodeKind::Ot,
                    Hazard::OtRead,
                    "industrial protocol port",
                );
            }
        }
        for (port, service) in audit::REMOTE {
            if host.open.contains(port) {
                add(
                    *port,
                    service,
                    NodeKind::Remote,
                    Hazard::Elicit,
                    "interactive remote access port",
                );
            }
        }
        for (port, service) in audit::DATA {
            if host.open.contains(port) || host.udp_open.contains(port) {
                add(
                    *port,
                    service,
                    NodeKind::Data,
                    Hazard::Observe,
                    "data store port",
                );
            }
        }
        for (port, service) in audit::MANAGEMENT {
            if host.open.contains(port) || host.udp_open.contains(port) {
                add(
                    *port,
                    service,
                    NodeKind::Management,
                    Hazard::Elicit,
                    "management or file service",
                );
            }
        }
        if audit::TIER0
            .iter()
            .any(|(port, _)| host.open.contains(port))
        {
            // The node id, not the bare address: `compare` matches it against an edge's `to`.
            tier0.push(format!("host:{ip}"));
        }
    }
    // Pass 2: lateral potential, edge by edge, with the observation that supports it.
    let smb_hosts: Vec<std::net::IpAddr> = snapshot
        .hosts
        .iter()
        .filter(|h| h.open.contains(&445))
        .map(|h| h.ip)
        .collect();
    let remote_hosts: Vec<std::net::IpAddr> = snapshot
        .hosts
        .iter()
        .filter(|h| {
            h.open
                .iter()
                .any(|p| audit::REMOTE.iter().any(|(rp, _)| rp == p))
        })
        .map(|h| h.ip)
        .collect();
    for host in &snapshot.hosts {
        // SMB relay: any host with SMB is a candidate to relay to a controller. The evidence says
        // what is missing (signing), because the same port is harmless when signing is enforced.
        if host.open.contains(&445) {
            for dc in snapshot
                .hosts
                .iter()
                .filter(|h| audit::TIER0.iter().any(|(port, _)| h.open.contains(port)))
            {
                if dc.ip == host.ip {
                    continue;
                }
                edges.push(Edge {
                    from: format!("service:{}:445", host.ip),
                    to: format!("host:{}", dc.ip),
                    kind: EdgeKind::Lateral,
                    hazard: Hazard::Elicit,
                    evidence:
                        "SMB relay candidate: signing state of the relay target is not observed"
                            .to_string(),
                    zone_from: None,
                    zone_to: None,
                    crosses_zone: false,
                    conduit_declared: None,
                });
            }
        }
        // Remote access: anyone who reaches the network can try a login there.
        if remote_hosts.contains(&host.ip) {
            for other in &snapshot.hosts {
                if other.ip == host.ip {
                    continue;
                }
                let Some((port, service)) = audit::REMOTE
                    .iter()
                    .find(|(p, _)| host.open.contains(p))
                    .copied()
                else {
                    continue;
                };
                edges.push(Edge {
                    from: format!("host:{}", other.ip),
                    to: format!("service:{}:{port}", host.ip),
                    kind: EdgeKind::Lateral,
                    hazard: Hazard::Elicit,
                    evidence: format!("{service} reachable on this network"),
                    zone_from: None,
                    zone_to: None,
                    crosses_zone: false,
                    conduit_declared: None,
                });
            }
        }
    }
    let _ = smb_hosts;
    nodes.sort_by(|a, b| a.id.cmp(&b.id));
    nodes.dedup_by(|a, b| a.id == b.id);
    edges.sort_by(|a, b| (&a.from, &a.to, a.kind).cmp(&(&b.from, &b.to, b.kind)));
    edges.dedup_by(|a, b| (&a.from, &a.to, a.kind) == (&b.from, &b.to, b.kind));
    tier0.sort();
    tier0.dedup();
    Graph {
        targets: snapshot.targets.clone(),
        nodes,
        edges,
        tier0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::{Host, Settings};
    use std::net::{IpAddr, Ipv4Addr};

    fn host(ip: u8, open: Vec<u16>) -> Host {
        Host {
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

    fn snapshot(hosts: Vec<Host>) -> Snapshot {
        Snapshot {
            targets: "10.0.0.0/24".into(),
            complete: true,
            settings: Settings::default(),
            hosts,
            observations: vec![],
            notes: Default::default(),
            sent: vec![],
        }
    }

    #[test]
    fn a_controller_becomes_tier0_and_services_hang_off_hosts() {
        let graph = build(&snapshot(vec![host(10, vec![88, 389, 445])]));
        assert_eq!(graph.tier0, vec!["host:10.0.0.10".to_string()]);
        let kinds: Vec<&str> = graph.nodes.iter().map(|n| n.kind.id()).collect();
        assert!(kinds.contains(&"tier0"), "{kinds:?}");
        // Host -> every service it exposes.
        let exposed = graph
            .edges
            .iter()
            .filter(|e| e.kind == EdgeKind::Exposes)
            .count();
        assert_eq!(exposed, 3, "88, 389 and 445 are the only mapped ports");
    }

    #[test]
    fn the_global_catalog_ports_make_a_host_tier0_in_both_passes() {
        // 3268/3269 are the Global Catalog: a domain controller answers there, so a host with one is
        // tier-0 in its own right, not only on 88/389/636.
        for port in [3268, 3269] {
            let graph = build(&snapshot(vec![host(10, vec![port])]));
            assert_eq!(
                graph.tier0,
                vec!["host:10.0.0.10".to_string()],
                "port {port}"
            );
            assert!(
                graph
                    .nodes
                    .iter()
                    .any(|n| n.id == format!("service:10.0.0.10:{port}")
                        && n.kind == NodeKind::Tier0),
                "port {port} must be a tier-0 service node"
            );
        }
        // The SMB-relay filter must treat a Global Catalog port as a controller too.
        let graph = build(&snapshot(vec![host(20, vec![445]), host(10, vec![3269])]));
        assert!(
            graph.edges.iter().any(|e| e.kind == EdgeKind::Lateral
                && e.from == "service:10.0.0.20:445"
                && e.to == "host:10.0.0.10"),
            "{:?}",
            graph.edges
        );
    }

    #[test]
    fn data_ot_and_management_services_emit_the_reads_edges_the_docs_promise() {
        let graph = build(&snapshot(vec![host(5, vec![5432, 445])]));
        let edge = |from: &str, to: &str, kind: EdgeKind| {
            graph
                .edges
                .iter()
                .find(|e| e.from == from && e.to == to && e.kind == kind)
        };
        let data = edge(
            "host:10.0.0.5",
            "service:10.0.0.5:5432",
            EdgeKind::ReadsData,
        )
        .expect("a database port is a data read");
        assert_eq!(data.hazard, Hazard::Observe);
        assert!(!data.evidence.is_empty());
        let process = edge(
            "host:10.0.0.5",
            "service:10.0.0.5:445",
            EdgeKind::ReadsProcess,
        )
        .expect("a management port is a process read");
        assert_eq!(process.hazard, Hazard::Observe);
        // An industrial read is classified as such, and is still a read of data.
        let graph = build(&snapshot(vec![host(6, vec![502])]));
        let ot = graph
            .edges
            .iter()
            .find(|e| e.kind == EdgeKind::ReadsData && e.to == "service:10.0.0.6:502")
            .expect("a Modbus port is a data read");
        assert_eq!(ot.hazard, Hazard::OtRead);
    }

    #[test]
    fn a_change_prints_the_canonical_ids() {
        let graph = build(&snapshot(vec![host(5, vec![5432])]));
        let data = graph
            .edges
            .iter()
            .find(|e| e.kind == EdgeKind::ReadsData)
            .unwrap();
        let printed = change(data);
        assert_eq!(printed.kind, "reads-data", "{printed:?}");
        assert_eq!(printed.hazard, "observe", "{printed:?}");
        let exposes = graph
            .edges
            .iter()
            .find(|e| e.kind == EdgeKind::Exposes)
            .unwrap();
        assert_eq!(change(exposes).kind, "exposes");
    }

    #[test]
    fn a_new_route_to_a_controller_is_a_new_tier0_path() {
        let base = snapshot(vec![host(20, vec![445])]);
        let now = snapshot(vec![host(20, vec![445]), host(10, vec![88, 389])]);
        let growth = compare(&build(&base), &build(&now), 1, 2);
        assert!(!growth.new_tier0_paths.is_empty(), "{growth:?}");
        let path = &growth.new_tier0_paths[0];
        assert_eq!(path.to, "host:10.0.0.10", "{growth:?}");
        assert_eq!(path.hazard, "elicit", "{growth:?}");
        assert!(path.path.contains("service:10.0.0.20:445"), "{}", path.path);
        // The same pair with the controller in both scans is not a new path.
        let base = snapshot(vec![host(20, vec![445]), host(10, vec![88])]);
        let growth = compare(&build(&base), &build(&now), 1, 2);
        assert!(growth.new_tier0_paths.is_empty(), "{growth:?}");
    }

    #[test]
    fn ipv6_node_ids_resolve_to_their_address() {
        let ip: IpAddr = "2001:db8::1".parse().unwrap();
        assert_eq!(node_ip("host:2001:db8::1"), Some(ip));
        assert_eq!(node_ip("service:2001:db8::1:445"), Some(ip));
        assert_eq!(node_ip("host:[2001:db8::1]"), Some(ip));
        assert_eq!(node_ip("host:10.0.0.5"), Some("10.0.0.5".parse().unwrap()));
        assert_eq!(
            node_ip("service:10.0.0.5:445"),
            Some("10.0.0.5".parse().unwrap())
        );
        assert_eq!(node_ip("host:not-an-address"), None);
        assert_eq!(node_ip("service:10.0.0.5:notaport"), None);
        assert_eq!(node_ip("service:no-port"), None);
        assert_eq!(node_ip("nowhere"), None);
    }

    #[test]
    fn an_ipv6_host_is_zoned_by_its_address() {
        let model =
            crate::segmentation::ZoneModel::parse(br#"{"zones": {"v6": ["2001:db8::/32"]}}"#)
                .unwrap();
        let mut v6 = host(5, vec![88]);
        v6.ip = "2001:db8::5".parse().unwrap();
        let mut graph = build(&snapshot(vec![v6]));
        let report = annotate_zones(&mut graph, &model);
        assert!(report.unzoned.is_empty(), "{report:?}");
        assert!(report.crossings.is_empty(), "{report:?}");
    }

    #[test]
    fn an_smb_host_reaches_the_controller_by_relay_and_the_path_names_the_evidence() {
        let graph = build(&snapshot(vec![
            host(20, vec![445]),
            host(10, vec![88, 389]),
        ]));
        let path = graph
            .path("service:10.0.0.20:445", NodeKind::Tier0)
            .expect("a relay path");
        // Relay onto the controller's host, then its tier-0 service.
        assert_eq!(path.len(), 2, "{path:?}");
        assert_eq!(path[0].kind, EdgeKind::Lateral);
        assert_eq!(path[1].kind, EdgeKind::Exposes);
        assert!(path[0].evidence.contains("signing"), "{}", path[0].evidence);
        assert_eq!(Graph::path_hazard(&path), Some(Hazard::Elicit));
    }

    #[test]
    fn an_isolated_host_has_no_path_to_a_controller() {
        let graph = build(&snapshot(vec![host(30, vec![8080]), host(10, vec![88])]));
        assert!(
            graph.path("host:10.0.0.30", NodeKind::Tier0).is_none(),
            "nothing observed connects a web host to the controller"
        );
    }

    #[test]
    fn the_report_says_that_edges_are_potential() {
        let graph = build(&snapshot(vec![host(20, vec![445]), host(10, vec![389])]));
        let text = graph.text();
        assert!(text.contains("tier0"), "{text}");
        assert!(text.contains("Edges are potential"), "{text}");
        assert!(text.contains("not that the move succeeds"), "{text}");
    }

    #[test]
    fn dot_export_escapes_quotes_and_is_deterministic() {
        let graph = build(&snapshot(vec![host(20, vec![445]), host(10, vec![389])]));
        let a = graph.dot();
        let b = graph.dot();
        assert_eq!(a, b);
        assert!(a.starts_with("digraph attack {"));
        assert!(a.contains("\"service:10.0.0.20:445\" -> \"host:10.0.0.10\""));
        assert_eq!(a.matches('{').count(), a.matches('}').count());
        assert_eq!(escape_dot("a\"b\\c"), "a\\\"b\\\\c");
    }

    #[test]
    fn the_graph_is_deterministic_regardless_of_host_order() {
        let a = build(&snapshot(vec![host(20, vec![445]), host(10, vec![88])]));
        let b = build(&snapshot(vec![host(10, vec![88]), host(20, vec![445])]));
        assert_eq!(a.nodes, b.nodes);
        assert_eq!(a.edges, b.edges);
    }

    #[test]
    fn the_json_shape_is_stable_enough_to_cite() {
        let graph = build(&snapshot(vec![host(10, vec![88])]));
        let json = serde_json::to_string(&graph).unwrap();
        assert!(json.contains("\"nodes\""));
        assert!(json.contains("\"edges\""));
        assert!(json.contains("\"tier0\""));
        assert!(json.contains("authentication authority port"));
    }

    #[test]
    fn growth_reports_the_node_and_edge_a_newer_scan_added() {
        let base = snapshot(vec![host(5, vec![22])]);
        let now = snapshot(vec![host(5, vec![22, 3389]), host(6, vec![445])]);
        let report = compare(&build(&base), &build(&now), 1, 2);
        assert!(
            report.nodes_added.iter().any(|n| n.contains("10.0.0.6")),
            "{report:?}"
        );
        assert!(report.nodes_removed.is_empty(), "{report:?}");
        assert!(!report.is_unchanged());
        let text = report.text();
        assert!(text.contains("appeared"), "{text}");
    }

    #[test]
    fn two_identical_snapshots_have_no_growth_and_say_what_they_cannot_claim() {
        let s = snapshot(vec![host(5, vec![22])]);
        let report = compare(&build(&s), &build(&s), 1, 2);
        assert!(report.is_unchanged(), "{report:?}");
        assert!(
            report.notes.iter().any(|n| n.contains("one snapshot")),
            "{:?}",
            report.notes
        );
    }

    fn host_at(ip: &str, open: Vec<u16>) -> Host {
        let mut h = host(5, open);
        h.ip = ip.parse().unwrap();
        h
    }

    #[test]
    fn a_crossing_without_a_conduit_is_reported_as_the_contradiction() {
        let model = crate::segmentation::ZoneModel::parse(
            br#"{
                "zones": {"office": ["10.0.0.0/24"], "plant": ["10.9.0.0/24"]},
                "conduits": [{"from": "office", "to": "plant", "ports": ["tcp/502"]}]
            }"#,
        )
        .unwrap();
        // Office host with SMB next to a plant host: the model declares office -> plant, so the
        // crossing exists but is not a contradiction.
        let snap = snapshot(vec![
            host_at("10.0.0.5", vec![445]),
            host_at("10.9.0.7", vec![88]),
        ]);
        let mut graph = build(&snap);
        let report = annotate_zones(&mut graph, &model);
        assert!(!report.crossings.is_empty(), "{report:?}");
        assert!(report.undeclared.is_empty(), "{report:?}");
        assert!(report.text().contains("crossing(s)"), "{}", report.text());

        // With no conduit at all, the same crossing contradicts the model.
        let model = crate::segmentation::ZoneModel::parse(
            br#"{"zones": {"office": ["10.0.0.0/24"], "plant": ["10.9.0.0/24"]}}"#,
        )
        .unwrap();
        let mut graph = build(&snap);
        let report = annotate_zones(&mut graph, &model);
        assert!(!report.undeclared.is_empty(), "{report:?}");
        assert!(
            report.text().contains("no declared conduit"),
            "{}",
            report.text()
        );
        assert!(
            report.notes.iter().any(|n| n.contains("does not prove")),
            "{:?}",
            report.notes
        );
    }

    #[test]
    fn an_edge_inside_one_zone_does_not_cross_and_a_foreign_address_is_unzoned() {
        let model =
            crate::segmentation::ZoneModel::parse(br#"{"zones": {"office": ["10.0.0.0/24"]}}"#)
                .unwrap();
        let mut graph = build(&snapshot(vec![host(5, vec![445]), host(6, vec![88])]));
        let report = annotate_zones(&mut graph, &model);
        assert!(report.crossings.is_empty(), "{report:?}");
        assert!(graph.edges.iter().all(|e| !e.crosses_zone));
        // A host outside every declared zone is named as unzoned, not silently accepted.
        let mut graph = build(&snapshot(vec![host(5, vec![445])]));
        graph.nodes.push(Node {
            id: "host:192.168.50.9".into(),
            kind: NodeKind::Host,
            label: "192.168.50.9".into(),
        });
        let report = annotate_zones(&mut graph, &model);
        assert!(
            report.unzoned.iter().any(|n| n.contains("192.168.50.9")),
            "{report:?}"
        );
    }
}
