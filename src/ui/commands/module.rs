// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! `module run DIR` and `module check DIR` (PLAN.md W14): run a sandboxed plugin module.
//!
//! A module directory holds `manifest.json` and either `module.wasm` (the shipped form) or
//! `module.wat` (text, for development). The manifest's declared capabilities are checked against
//! the effective policy before the module is instantiated: a module that declares `mutate` does not
//! run under `standard`, and there is no path that skips that check.
use crate::{
    module::{self, Manifest},
    ui::{Ctx, args::policy_from_options, output},
};
use std::path::{Path, PathBuf};

pub(super) fn run(ctx: &mut Ctx) -> Result<(), String> {
    match ctx.pos.first().map(String::as_str) {
        Some("run") => execute(ctx),
        Some("check") => check(ctx),
        Some(other) => Err(format!("Unknown module action {other}; use run or check")),
        None => Err("module needs an action: run DIR, or check DIR".into()),
    }
}

/// Resolves a module directory into its manifest and its code.
struct Loaded {
    dir: PathBuf,
    manifest: Manifest,
    wasm: Option<Vec<u8>>,
    wat: Option<String>,
}

fn load(dir: &str) -> Result<Loaded, String> {
    let dir = PathBuf::from(dir);
    if !dir.is_dir() {
        return Err(format!("{} is not a directory", dir.display()));
    }
    let manifest_path = dir.join("manifest.json");
    let text = std::fs::read_to_string(&manifest_path)
        .map_err(|e| format!("{}: {e}", manifest_path.display()))?;
    let manifest = Manifest::parse(&text)?;
    let wasm_path = dir.join("module.wasm");
    let wat_path = dir.join("module.wat");
    let (wasm, wat) = if wasm_path.is_file() {
        let bytes =
            std::fs::read(&wasm_path).map_err(|e| format!("{}: {e}", wasm_path.display()))?;
        (Some(bytes), None)
    } else if wat_path.is_file() {
        let text = std::fs::read_to_string(&wat_path)
            .map_err(|e| format!("{}: {e}", wat_path.display()))?;
        (None, Some(text))
    } else {
        return Err(format!(
            "{} has neither module.wasm nor module.wat",
            dir.display()
        ));
    };
    Ok(Loaded {
        dir,
        manifest,
        wasm,
        wat,
    })
}

fn check(ctx: &mut Ctx) -> Result<(), String> {
    let path = ctx
        .pos
        .get(1)
        .cloned()
        .ok_or("module check needs a directory")?;
    let loaded = load(&path)?;
    let effective = policy_from_options(&ctx.opts)?.resolve();
    let mut allowed = true;
    let mut problem = None;
    if let Err(e) = loaded.manifest.permitted_by(effective.ceiling) {
        allowed = false;
        problem = Some(e);
    }
    // A check also validates the module itself without calling it: compile only.
    let mut compile_error = None;
    if allowed && let Err(e) = module::compile_check(loaded.wasm.as_deref(), loaded.wat.as_deref())
    {
        compile_error = Some(e);
    }
    let mut text = format!(
        "{}: module `{}` v{}, ABI {}, declared hazard {}\n",
        loaded.dir.display(),
        loaded.manifest.name,
        loaded.manifest.version,
        loaded.manifest.abi,
        loaded.manifest.hazard().id()
    );
    text.push_str(&format!(
        "  capabilities: {}\n",
        if loaded.manifest.capabilities.is_empty() {
            "(none)".to_string()
        } else {
            loaded.manifest.capabilities.join(", ")
        }
    ));
    text.push_str(&format!(
        "  {} under the {} ceiling\n",
        if allowed { "allowed" } else { "refused" },
        effective.ceiling.id()
    ));
    if let Some(problem) = &problem {
        text.push_str(&format!("  {problem}\n"));
    }
    if let Some(error) = &compile_error {
        text.push_str(&format!("  {error}\n"));
    }
    if allowed && compile_error.is_none() {
        text.push_str("  the module compiles and is permitted to run\n");
    }
    output(&text, &ctx.opts)?;
    if let Some(problem) = problem.or(compile_error) {
        return Err(problem);
    }
    Ok(())
}

fn execute(ctx: &mut Ctx) -> Result<(), String> {
    let path = ctx
        .pos
        .get(1)
        .cloned()
        .ok_or("module run needs a directory")?;
    let loaded = load(&path)?;
    let effective = policy_from_options(&ctx.opts)?.resolve();
    let ceiling = effective.ceiling;
    let run = match (&loaded.wasm, &loaded.wat) {
        (Some(bytes), _) => module::run_binary(bytes, &loaded.manifest, ceiling)?,
        (None, Some(text)) => module::run_wat(text, &loaded.manifest, ceiling)?,
        (None, None) => unreachable!("load guarantees one of them"),
    };
    if ctx.opts.get("format").map(String::as_str) == Some("json") {
        let doc = format!(
            "{}\n",
            crate::schema::object(
                "module-run",
                &serde_json::json!({
                    "module": loaded.manifest.name,
                    "version": loaded.manifest.version,
                    "hazard": loaded.manifest.hazard().id(),
                    "ceiling": ceiling.id(),
                    "findings": run.findings,
                    "unparsable": run.unparsable,
                    "truncated": run.truncated,
                    "elapsed_ms": run.elapsed_ms,
                    "error": run.error,
                })
            )?
        );
        return output(&doc, &ctx.opts);
    }
    let mut text = format!(
        "{}: module `{}` v{} (declared hazard {}, ceiling {})\n\n",
        Path::new(&path).display(),
        loaded.manifest.name,
        loaded.manifest.version,
        loaded.manifest.hazard().id(),
        ceiling.id()
    );
    text.push_str(&run.text());
    output(&text, &ctx.opts)?;
    if let Some(error) = &run.error {
        return Err(format!("the module stopped: {error}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::ui::{run, testutil::args};

    fn emitter_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("ns-mod-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let line = r#"{"kind":"module-test","detail":"ran"}"#;
        std::fs::write(
            dir.join("manifest.json"),
            r#"{"name":"probe","version":"0.1.0","abi":1,"capabilities":["http"]}"#,
        )
        .unwrap();
        std::fs::write(
            dir.join("module.wat"),
            format!(
                r#"
                (module
                  (import "ns" "emit" (func $emit (param i32 i32)))
                  (memory (export "memory") 1)
                  (data (i32.const 0) "{}")
                  (func (export "run")
                    (call $emit (i32.const 0) (i32.const {}))
                  )
                )
                "#,
                line.replace('"', "\\\""),
                line.len()
            ),
        )
        .unwrap();
        dir
    }

    #[test]
    fn a_module_runs_and_reports_its_findings() {
        let dir = emitter_dir("run");
        let out = dir.join("run.txt");
        run(&args(&[
            "module",
            "run",
            dir.to_str().unwrap(),
            "--output",
            out.to_str().unwrap(),
        ]))
        .unwrap();
        let text = std::fs::read_to_string(&out).unwrap();
        assert!(text.contains("module `probe`"), "{text}");
        assert!(text.contains("[module-test] ran"), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_json_envelope_matches_its_schema() {
        let dir = emitter_dir("jsonschema");
        let out = dir.join("run.json");
        run(&args(&[
            "module",
            "run",
            dir.to_str().unwrap(),
            "--format",
            "json",
            "--output",
            out.to_str().unwrap(),
        ]))
        .unwrap();
        let text = std::fs::read_to_string(&out).unwrap();
        crate::ui::testutil::assert_schema("module-run", &text);
        let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(doc["schema"], "network-scope/module-run/v1");
        assert_eq!(doc["findings"][0]["kind"], "module-test");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_module_that_declares_more_than_the_policy_allows_is_refused_before_it_runs() {
        let dir = emitter_dir("refused");
        std::fs::write(
            dir.join("manifest.json"),
            r#"{"name":"probe","version":"0.1.0","abi":1,"capabilities":["wol"]}"#,
        )
        .unwrap();
        let err = run(&args(&[
            "module",
            "run",
            dir.to_str().unwrap(),
            "--policy",
            "standard",
        ]))
        .unwrap_err();
        assert!(err.contains("wol"), "{err}");
        // The same module is allowed under a policy with a `mutate` ceiling.
        run(&args(&[
            "module",
            "run",
            dir.to_str().unwrap(),
            "--policy",
            "lab",
        ]))
        .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn check_validates_without_running() {
        let dir = emitter_dir("check");
        let out = dir.join("check.txt");
        run(&args(&[
            "module",
            "check",
            dir.to_str().unwrap(),
            "--output",
            out.to_str().unwrap(),
        ]))
        .unwrap();
        let text = std::fs::read_to_string(&out).unwrap();
        assert!(text.contains("permitted to run"), "{text}");
        // A module with a broken manifest is refused.
        std::fs::write(dir.join("manifest.json"), r#"{"name":"p","version":"1"}"#).unwrap();
        let err = run(&args(&["module", "check", dir.to_str().unwrap()])).unwrap_err();
        assert!(err.to_lowercase().contains("abi"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_directory_without_code_or_a_missing_directory_is_an_error() {
        let dir = std::env::temp_dir().join(format!("ns-mod-empty-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("manifest.json"),
            r#"{"name":"p","version":"1","abi":1}"#,
        )
        .unwrap();
        let err = run(&args(&["module", "run", dir.to_str().unwrap()])).unwrap_err();
        assert!(err.contains("neither module.wasm nor module.wat"), "{err}");
        assert!(run(&args(&["module", "run", "C:\\definitely\\missing"])).is_err());
        assert!(run(&args(&["module", "nonsense"])).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn module_output_cannot_inject_a_report_line() {
        let dir = std::env::temp_dir().join(format!("ns-mod-inject-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("manifest.json"),
            r#"{"name":"probe","version":"0.1.0","abi":1}"#,
        )
        .unwrap();
        // The emitted JSON carries the two characters `\n`; serde would turn them into a real
        // newline, so the host has to escape them again before they reach a report line.
        let line = r#"{"kind":"safe","detail":"x\nFAKE"}"#;
        let wat_line = line.replace('\\', "\\\\").replace('"', "\\\"");
        std::fs::write(
            dir.join("module.wat"),
            format!(
                r#"
                (module
                  (import "ns" "emit" (func $emit (param i32 i32)))
                  (memory (export "memory") 1)
                  (data (i32.const 0) "{wat_line}")
                  (func (export "run")
                    (call $emit (i32.const 0) (i32.const {}))
                  )
                )
                "#,
                line.len()
            ),
        )
        .unwrap();
        let out = dir.join("run.txt");
        run(&args(&[
            "module",
            "run",
            dir.to_str().unwrap(),
            "--output",
            out.to_str().unwrap(),
        ]))
        .unwrap();
        let text = std::fs::read_to_string(&out).unwrap();
        assert!(text.contains("[safe] x\\nFAKE"), "{text}");
        assert!(
            !text
                .lines()
                .any(|line| line.trim_start().starts_with("FAKE")),
            "the injection must not become its own line: {text}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
