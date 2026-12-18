// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! `emit [--sensor lab|span] [--family suricata,zeek,sigma,kql] [--probes FILE] [--format text|json]`:
//! the detection pack for what this scanner can send (PLAN.md W11).
//!
//! It generates rules for the probe database rather than for one scan, so a defender can load them
//! before the next assessment. Nothing is sent and nothing is read from the network; `--format
//! json` prints the whole [`crate::emit::Pack`], including the sensor profile and the digest a
//! report can cite.
use crate::emit::{
    self,
    profile::{Family, SensorProfile},
};
use crate::ui::{Ctx, output};

pub(super) fn run(ctx: &mut Ctx) -> Result<(), String> {
    let mut profile = match ctx.opts.get("sensor").map(String::as_str).unwrap_or("lab") {
        "lab" => SensorProfile::lab(),
        "span" => SensorProfile::span(),
        other => {
            return Err(format!(
                "Unknown --sensor {other}; use lab (everything visible) or span (wire only)"
            ));
        }
    };
    if let Some(list) = ctx.opts.get("family") {
        let mut families = vec![];
        for part in list.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let family = Family::parse(part).ok_or_else(|| {
                format!("Unknown --family {part}; use suricata, zeek, sigma or kql")
            })?;
            if !families.contains(&family) {
                families.push(family);
            }
        }
        if families.is_empty() {
            return Err("--family needs at least one family".into());
        }
        profile.families = families;
    }
    let probe_file = ctx.opts.get("probes").cloned().unwrap_or_default();
    let db = crate::service::ProbeDb::load(&probe_file)?;
    let mut pack = emit::generate(&db, &profile);
    // Optional: check the pack against the scan's own recording. When no engine is available the
    // pack stays unverified and the note says why (PLAN.md W11).
    if let Some(capture) = ctx.opts.get("verify-capture") {
        let engine = ctx
            .opts
            .get("suricata")
            .map(String::as_str)
            .unwrap_or("suricata");
        let verification = emit::verify::check(&pack, std::path::Path::new(capture), engine);
        if verification.is_clean() {
            for detection in &mut pack.detections {
                if detection.family == Family::Suricata {
                    detection.verified = true;
                }
            }
        }
        pack.verification = Some(verification);
        emit::reseal(&mut pack);
    }
    let debt = emit::debt::of(&pack);
    if ctx.opts.get("format").map(String::as_str) == Some("json") {
        let doc = serde_json::to_string_pretty(&pack).map_err(|e| e.to_string())?;
        return output(&doc, &ctx.opts);
    }
    let mut text = String::new();
    text.push_str(&format!(
        "Detection pack for {}\n{}\n\n",
        profile.describe(),
        debt.summary()
    ));
    for detection in &pack.detections {
        text.push_str(&format!("# {}\n{}\n\n", detection.probe, detection.body));
    }
    if !pack.gaps.is_empty() {
        text.push_str(&format!(
            "{} emission(s) without a rule:\n",
            pack.gaps.len()
        ));
        for gap in pack.gaps.iter().take(10) {
            text.push_str(&format!(
                "  {} {}: {}\n",
                gap.transport, gap.probe, gap.detail
            ));
        }
        text.push('\n');
    }
    if let Some(v) = &pack.verification {
        text.push_str(&format!("verification: {}\n", v.summary()));
    }
    text.push_str(&format!("pack digest: {}", pack.digest));
    output(text.trim_end(), &ctx.opts)
}

#[cfg(test)]
mod tests {
    use crate::ui::{run, testutil::args};

    #[test]
    fn a_pack_lists_suricata_rules_and_its_digest() {
        let dir = std::env::temp_dir().join(format!("ns-emit-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("pack.txt");
        let status = run(&args(&[
            "emit",
            "--format",
            "text",
            "--output",
            out.to_str().unwrap(),
        ]))
        .unwrap();
        assert_eq!(status, crate::ui::ExitCode::Success);
        let text = std::fs::read_to_string(&out).unwrap();
        assert!(text.starts_with("Detection pack for lab"), "{text:.200}");
        assert!(text.contains("alert tcp any any ->"), "{text:.400}");
        assert!(text.contains("sid:19"), "sids come from the private range");
        assert!(text.contains("pack digest: "), "{text:.200}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_sensor_and_family_dials_narrow_the_pack() {
        let dir = std::env::temp_dir().join(format!("ns-emit2-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("pack.json");
        run(&args(&[
            "emit",
            "--sensor",
            "span",
            "--family",
            "suricata",
            "--format",
            "json",
            "--output",
            out.to_str().unwrap(),
        ]))
        .unwrap();
        let doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
        assert_eq!(doc["profile"]["name"], "span");
        assert_eq!(doc["profile"]["families"], serde_json::json!(["suricata"]));
        assert!(
            doc["detections"]
                .as_array()
                .unwrap()
                .iter()
                .all(|d| d["family"] == "suricata"),
            "only the requested family is rendered"
        );
        assert!(doc["emitted"].as_u64().unwrap() > 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_shipper_families_are_rendered_too() {
        let dir = std::env::temp_dir().join(format!("ns-emit3-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("pack.json");
        run(&args(&[
            "emit",
            "--family",
            "sigma,kql",
            "--format",
            "json",
            "--output",
            out.to_str().unwrap(),
        ]))
        .unwrap();
        let doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
        let families: Vec<&str> = doc["detections"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| d["family"].as_str().unwrap())
            .collect();
        assert!(families.contains(&"sigma"), "{families:?}");
        assert!(families.contains(&"kql"), "{families:?}");
        assert!(
            doc["detections"]
                .as_array()
                .unwrap()
                .iter()
                .all(|d| d["verified"] == false),
            "a generated rule is never verified by default"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn verification_without_an_engine_stays_unverified_and_says_so() {
        let dir = std::env::temp_dir().join(format!("ns-emit4-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let capture = dir.join("scan.pcapng");
        std::fs::write(&capture, b"not a capture").unwrap();
        let out = dir.join("pack.txt");
        run(&args(&[
            "emit",
            "--verify-capture",
            capture.to_str().unwrap(),
            "--suricata",
            "suricata-does-not-exist-here",
            "--output",
            out.to_str().unwrap(),
        ]))
        .unwrap();
        let text = std::fs::read_to_string(&out).unwrap();
        assert!(text.contains("verification: not verified:"), "{text:.300}");
        assert!(text.contains("not available"), "{text:.400}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unknown_dials_are_refused() {
        for list in [
            vec!["emit", "--sensor", "nope"],
            vec!["emit", "--family", "nope"],
            vec!["emit", "--family", " , "],
        ] {
            assert!(crate::ui::run(&args(&list)).is_err(), "{list:?}");
        }
    }
}
