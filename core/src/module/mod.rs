// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! The module ABI (PLAN.md W14): plugins run sandboxed, and can only ask for what they declared.
//!
//! A module is a WebAssembly file plus a manifest. The manifest says **which techniques it needs**
//! (`capabilities`), and the host refuses to instantiate a module whose declared capabilities exceed
//! the permit it was given — so a module that declares `Mutate` cannot run under an `Observe` permit,
//! and there is no ambient authority for it to fall back on. That is P3 and P8 meeting the same
//! kernel the rest of the scanner uses.
//!
//! # What the sandbox gives a module
//!
//! Exactly two host functions and nothing else:
//!
//! - `ns.emit(ptr, len)` — hand one line of JSON to the host. This is the module's entire output
//!   channel.
//! - `ns.abi()` — the ABI version, so a module can refuse to run against a host it does not know.
//!
//! There is **no WASI**: a module cannot read a file, open a socket, read the clock or spawn a
//! process. It also cannot import anything else, because the linker only knows those two names —
//! an unexpected import is an instantiation error, not a warning.
//!
//! # What the host enforces
//!
//! - **fuel**: a count of instructions; an infinite loop stops with `OutOfFuel` instead of hanging.
//! - **memory**: a store limiter caps linear memory and table growth.
//! - **output**: a byte cap and a line cap on what `ns.emit` may accumulate.
//! - **schema**: every emitted line must be `{"kind": "...", "detail": "..."}` with non-empty
//!   strings; anything else is reported as unparsable rather than silently dropped.
//!
//! The output is [`DeviceText`]-free on purpose — it is machine data, and the report layer treats it
//! as untrusted text.
use crate::policy::{Hazard, Technique};
use std::time::{Duration, Instant};

/// The ABI version this host speaks.
pub const ABI_VERSION: u32 = 1;

/// The most fuel a manifest may ask for, whatever it says.
pub const MAX_FUEL: u64 = 5_000_000_000;
/// The most memory a module may ask for.
pub const MAX_MEMORY: usize = 64 << 20;
/// The most lines a module may emit.
pub const MAX_LINES: usize = 4_096;
/// The most bytes of emitted output kept.
pub const MAX_OUTPUT: usize = 1 << 20;
/// The largest module file accepted.
pub const MAX_MODULE_BYTES: usize = 16 << 20;

/// What a module declares about itself.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Manifest {
    pub name: String,
    pub version: String,
    /// The ABI the module was written against.
    pub abi: u32,
    #[serde(default)]
    pub description: String,
    /// The techniques the module needs. Each is validated against the policy's set.
    #[serde(default)]
    pub capabilities: Vec<String>,
    /// The exported function to call; `run` by default.
    #[serde(default = "default_entry")]
    pub entry: String,
    #[serde(default)]
    pub limits: Limits,
}

fn default_entry() -> String {
    "run".into()
}

/// What a module may ask the host to spend on it. The host clamps every value.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Limits {
    #[serde(default = "default_fuel")]
    pub fuel: u64,
    #[serde(default = "default_memory")]
    pub memory_bytes: usize,
}

fn default_fuel() -> u64 {
    200_000_000
}
fn default_memory() -> usize {
    16 << 20
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            fuel: default_fuel(),
            memory_bytes: default_memory(),
        }
    }
}

impl Manifest {
    /// Parses a manifest, rejecting anything the ABI does not support.
    pub fn parse(json: &str) -> Result<Self, String> {
        let manifest: Self = serde_json::from_str(json)
            .map_err(|e| format!("the manifest is not valid JSON: {e}"))?;
        manifest.validate()?;
        Ok(manifest)
    }
    /// Checks the ABI version, the name and every capability.
    pub fn validate(&self) -> Result<(), String> {
        if self.abi != ABI_VERSION {
            return Err(format!(
                "the module declares ABI {}, this host speaks ABI {ABI_VERSION}",
                self.abi
            ));
        }
        if self.name.is_empty()
            || !self
                .name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return Err(format!(
                "the module name {:?} may only contain letters, digits, '-', '_' and '.'",
                self.name
            ));
        }
        if self.entry.is_empty()
            || !self
                .entry
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return Err(format!(
                "the entry {:?} may only contain letters, digits, '-', '_' and '.'",
                self.entry
            ));
        }
        for capability in &self.capabilities {
            if Technique::parse(capability).is_none() {
                return Err(format!(
                    "the module declares the unknown capability {capability:?}; the known ones are {}",
                    Technique::ALL
                        .iter()
                        .map(|t| t.id())
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
        }
        if self.limits.fuel == 0 {
            return Err("the module asks for zero fuel, which cannot run".into());
        }
        Ok(())
    }
    /// The techniques the module declared.
    pub fn techniques(&self) -> Vec<Technique> {
        self.capabilities
            .iter()
            .filter_map(|id| Technique::parse(id))
            .collect()
    }
    /// The highest hazard among the declared capabilities (`Observe` when none).
    pub fn hazard(&self) -> Hazard {
        self.techniques()
            .into_iter()
            .map(Technique::hazard)
            .max_by_key(|hazard| hazard.rank())
            .unwrap_or(Hazard::Observe)
    }
    /// True when every declared technique is allowed by `ceiling`.
    pub fn permitted_by(&self, ceiling: Hazard) -> Result<(), String> {
        for technique in self.techniques() {
            if technique.hazard().rank() > ceiling.rank() {
                return Err(format!(
                    "the module needs {} ({}), which {} does not permit",
                    technique.id(),
                    technique.hazard().id(),
                    ceiling.id()
                ));
            }
        }
        Ok(())
    }
}

/// One finding a module emitted.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Finding {
    pub kind: String,
    pub detail: String,
}

/// What running a module produced.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct Run {
    pub findings: Vec<Finding>,
    /// Lines that were not a valid finding, kept so the operator can see what the module did wrong.
    pub unparsable: Vec<String>,
    /// True when the output cap stopped collection.
    pub truncated: bool,
    /// How long the call took.
    pub elapsed_ms: u64,
    /// The reason the call stopped early, if it did.
    pub error: Option<String>,
}

impl Run {
    /// The text report.
    pub fn text(&self) -> String {
        let mut out = format!(
            "Module run: {} finding(s) in {} ms\n",
            self.findings.len(),
            self.elapsed_ms
        );
        for finding in &self.findings {
            out.push_str(&format!("  [{}] {}\n", finding.kind, finding.detail));
        }
        if !self.unparsable.is_empty() {
            out.push_str(&format!(
                "\n{} line(s) were not valid findings:\n",
                self.unparsable.len()
            ));
            for line in &self.unparsable {
                out.push_str(&format!("  {line}\n"));
            }
        }
        if let Some(error) = &self.error {
            out.push_str(&format!("\nthe module stopped: {error}\n"));
        }
        if self.truncated {
            out.push_str("\nthe output cap stopped collection\n");
        }
        out
    }
}

/// The host state a module's `ns.emit` writes into.
struct Host {
    lines: Vec<String>,
    bytes: usize,
    truncated: bool,
    limits: wasmi::StoreLimits,
}

/// Runs `module` (binary WASM) against `manifest`.
///
/// The manifest's declared capabilities are checked against `ceiling` before anything is
/// instantiated, so a module that asks for more than the permit allows never starts.
pub fn run_binary(module: &[u8], manifest: &Manifest, ceiling: Hazard) -> Result<Run, String> {
    manifest.validate()?;
    manifest.permitted_by(ceiling)?;
    if module.len() > MAX_MODULE_BYTES {
        return Err(format!(
            "the module is {} bytes, more than the {MAX_MODULE_BYTES} this host accepts",
            module.len()
        ));
    }
    let started = Instant::now();
    let mut config = wasmi::Config::default();
    config.consume_fuel(true);
    // A module may not run code in `start`: it gets called, or it does not run.
    config.allow_start_fn(false);
    let engine = wasmi::Engine::new(&config);
    let parsed = wasmi::Module::new(&engine, module)
        .map_err(|e| format!("the module is not valid WebAssembly: {e}"))?;
    run_parsed(&engine, &parsed, manifest, started)
}

/// Runs a module given as text (`.wat`), which is how the ABI's own tests are written.
pub fn run_wat(text: &str, manifest: &Manifest, ceiling: Hazard) -> Result<Run, String> {
    manifest.validate()?;
    manifest.permitted_by(ceiling)?;
    let started = Instant::now();
    let mut config = wasmi::Config::default();
    config.consume_fuel(true);
    config.allow_start_fn(false);
    let engine = wasmi::Engine::new(&config);
    let parsed = wasmi::Module::new(&engine, text)
        .map_err(|e| format!("the module is not valid WebAssembly text: {e}"))?;
    run_parsed(&engine, &parsed, manifest, started)
}

fn run_parsed(
    engine: &wasmi::Engine,
    parsed: &wasmi::Module,
    manifest: &Manifest,
    started: Instant,
) -> Result<Run, String> {
    let fuel = manifest.limits.fuel.min(MAX_FUEL);
    let memory = manifest.limits.memory_bytes.clamp(1 << 16, MAX_MEMORY);
    let host = Host {
        lines: vec![],
        bytes: 0,
        truncated: false,
        limits: wasmi::StoreLimitsBuilder::new()
            .memory_size(memory)
            .tables(8)
            .instances(4)
            .build(),
    };
    let mut store = wasmi::Store::new(engine, host);
    store
        .set_fuel(fuel)
        .map_err(|e| format!("fuel could not be set: {e}"))?;
    store.limiter(|state: &mut Host| &mut state.limits);
    let mut linker = wasmi::Linker::new(engine);
    linker
        .func_wrap(
            "ns",
            "emit",
            |mut caller: wasmi::Caller<'_, Host>, ptr: i32, len: i32| {
                emit(&mut caller, ptr, len);
            },
        )
        .map_err(|e| format!("the host function could not be defined: {e}"))?;
    linker
        .func_wrap("ns", "abi", || -> i32 { ABI_VERSION as i32 })
        .map_err(|e| format!("the host function could not be defined: {e}"))?;
    let instance = match linker.instantiate_and_start(&mut store, parsed) {
        Ok(instance) => instance,
        Err(e) => {
            let mut run = Run {
                elapsed_ms: started.elapsed().as_millis() as u64,
                ..Run::default()
            };
            run.error = Some(format!("the module could not be instantiated: {e}"));
            return Ok(run);
        }
    };
    let entry = instance
        .get_typed_func::<(), ()>(&store, &manifest.entry)
        .map_err(|e| {
            format!(
                "the module does not export `{}` as a function taking nothing and returning nothing: {e}",
                manifest.entry
            )
        })?;
    let result = entry
        .call(&mut store, ())
        .map_err(|e| format!("the entry point failed: {e}"));
    let elapsed_ms = started.elapsed().as_millis() as u64;
    let host = store.data();
    let mut run = Run {
        findings: vec![],
        unparsable: vec![],
        truncated: host.truncated,
        elapsed_ms,
        error: None,
    };
    for line in &host.lines {
        match parse_finding(line) {
            Some(finding) => run.findings.push(finding),
            None => run.unparsable.push(line.clone()),
        }
    }
    if let Err(e) = result {
        run.error = Some(e);
    }
    Ok(run)
}

/// `ns.emit`: copies one line of UTF-8 out of the module's memory.
fn emit(caller: &mut wasmi::Caller<'_, Host>, ptr: i32, len: i32) {
    if len <= 0 {
        return;
    }
    let len = len as usize;
    if caller.data().bytes + len > MAX_OUTPUT || caller.data().lines.len() >= MAX_LINES {
        caller.data_mut().truncated = true;
        return;
    }
    let Some(memory) = caller.get_export("memory").and_then(|e| e.into_memory()) else {
        return;
    };
    let start = ptr.max(0) as usize;
    let data = memory.data(&*caller);
    let Some(bytes) = data.get(start..start.saturating_add(len)) else {
        return;
    };
    let Ok(text) = std::str::from_utf8(bytes) else {
        return;
    };
    let text = text.to_string();
    let state = caller.data_mut();
    state.bytes += text.len();
    state.lines.push(text);
}

/// Reads one emitted line as a finding.
fn parse_finding(line: &str) -> Option<Finding> {
    let value: serde_json::Value = serde_json::from_str(line).ok()?;
    let kind = value.get("kind")?.as_str()?.to_string();
    let detail = value.get("detail")?.as_str()?.to_string();
    if kind.is_empty() || detail.is_empty() {
        return None;
    }
    Some(Finding { kind, detail })
}

/// Compiles a module without running it: the check the CLI performs.
pub fn compile_check(wasm: Option<&[u8]>, wat: Option<&str>) -> Result<(), String> {
    let mut config = wasmi::Config::default();
    config.consume_fuel(true);
    let engine = wasmi::Engine::new(&config);
    let result: Result<(), String> = match (wasm, wat) {
        (Some(bytes), _) => wasmi::Module::new(&engine, bytes)
            .map(|_| ())
            .map_err(|e| e.to_string()),
        (None, Some(text)) => wasmi::Module::new(&engine, text)
            .map(|_| ())
            .map_err(|e| e.to_string()),
        (None, None) => Err("no module bytes or text to compile".into()),
    };
    result.map_err(|e| format!("the module does not compile: {e}"))
}

/// How long a run is given outside the fuel budget, for the host's own bookkeeping.
pub const RUN_BUDGET: Duration = Duration::from_millis(100);

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(capabilities: &[&str]) -> Manifest {
        Manifest {
            name: "probe".into(),
            version: "0.1.0".into(),
            abi: ABI_VERSION,
            description: "a test module".into(),
            capabilities: capabilities.iter().map(|s| (*s).to_string()).collect(),
            entry: "run".into(),
            limits: Limits {
                fuel: 10_000_000,
                memory_bytes: 1 << 20,
            },
        }
    }

    #[test]
    fn a_manifest_is_validated_before_anything_runs() {
        let good = r#"{"name":"probe","version":"0.1.0","abi":1,"capabilities":["http"]}"#;
        let parsed = Manifest::parse(good).unwrap();
        assert_eq!(parsed.entry, "run");
        assert_eq!(parsed.techniques(), vec![Technique::Http]);
        // A wrong ABI is refused with the version named.
        let wrong = Manifest::parse(r#"{"name":"p","version":"1","abi":2}"#).unwrap_err();
        assert!(wrong.contains("ABI 1"), "{wrong}");
        // An unknown capability is refused with the known list.
        let unknown =
            Manifest::parse(r#"{"name":"p","version":"1","abi":1,"capabilities":["telepathy"]}"#)
                .unwrap_err();
        assert!(unknown.contains("telepathy"), "{unknown}");
        assert!(unknown.contains("http"), "{unknown}");
        // A name that could escape a path is refused.
        assert!(Manifest::parse(r#"{"name":"../evil","version":"1","abi":1}"#).is_err());
        assert!(Manifest::parse("not json").unwrap_err().contains("JSON"));
    }

    #[test]
    fn the_declared_hazard_is_the_highest_capability() {
        assert_eq!(manifest(&[]).hazard(), Hazard::Observe);
        assert_eq!(manifest(&["http"]).hazard(), Hazard::Observe);
        assert_eq!(manifest(&["smb-login"]).hazard(), Hazard::Elicit);
        assert_eq!(
            manifest(&["smb-login", "socks-pivot"]).hazard(),
            Hazard::Traverse
        );
    }

    #[test]
    fn a_module_cannot_run_beyond_the_permit_it_was_given() {
        let needs_elicit = manifest(&["smb-login"]);
        let refused = needs_elicit.permitted_by(Hazard::Observe).unwrap_err();
        assert!(refused.contains("smb-login"), "{refused}");
        assert!(needs_elicit.permitted_by(Hazard::Elicit).is_ok());
        // A module that declares nothing runs under the lowest permit.
        assert!(manifest(&[]).permitted_by(Hazard::Observe).is_ok());
    }

    /// A module that emits one valid finding and one invalid line.
    fn emitter_wat() -> String {
        let good_json = r#"{"kind":"wasm-test","detail":"the module ran"}"#;
        let good = good_json.replace('"', "\\\"");
        let bad = "not json at all".to_string();
        format!(
            r#"
            (module
              (import "ns" "emit" (func $emit (param i32 i32)))
              (memory (export "memory") 1)
              (data (i32.const 0) "{good}")
              (data (i32.const 200) "{bad}")
              (func (export "run")
                (call $emit (i32.const 0) (i32.const {good_len}))
                (call $emit (i32.const 200) (i32.const {bad_len}))
              )
            )
            "#,
            good_len = good_json.len(),
            bad_len = bad.len()
        )
    }

    #[test]
    fn a_module_that_emits_findings_is_read_and_its_bad_lines_are_kept() {
        let run = run_wat(&emitter_wat(), &manifest(&["http"]), Hazard::Observe).unwrap();
        assert_eq!(run.findings.len(), 1, "{run:?}");
        assert_eq!(run.findings[0].kind, "wasm-test");
        assert_eq!(run.findings[0].detail, "the module ran");
        assert_eq!(run.unparsable, vec!["not json at all".to_string()]);
        assert!(run.error.is_none());
        assert!(run.text().contains("1 finding(s)"));
        assert!(run.text().contains("not valid findings"));
    }

    #[test]
    fn an_infinite_loop_stops_on_fuel_instead_of_hanging() {
        let spinner = r#"
            (module
              (func (export "run")
                (loop $forever (br $forever))
              )
            )
        "#;
        let mut tiny = manifest(&["http"]);
        tiny.limits.fuel = 100_000;
        let run = run_wat(spinner, &tiny, Hazard::Observe).unwrap();
        assert!(run.error.is_some(), "{run:?}");
        assert!(
            run.error.as_deref().unwrap().contains("fuel")
                || run.error.as_deref().unwrap().contains("out of fuel"),
            "{run:?}"
        );
    }

    #[test]
    fn an_import_the_host_does_not_define_is_an_instantiation_error_not_a_warning() {
        let needs_wasi = r#"
            (module
              (import "wasi_snapshot_preview1" "fd_write" (func $w (param i32 i32 i32 i32) (result i32)))
              (func (export "run"))
            )
        "#;
        let run = run_wat(needs_wasi, &manifest(&[]), Hazard::Observe).unwrap();
        assert!(run.error.is_some(), "{run:?}");
        let error = run.error.unwrap();
        assert!(
            error.contains("instantiated") || error.contains("import"),
            "{error}"
        );
    }

    #[test]
    fn a_missing_entry_point_is_named() {
        let no_entry = r#"(module (func (export "other")))"#;
        let error = run_wat(no_entry, &manifest(&[]), Hazard::Observe).unwrap_err();
        assert!(error.contains("does not export `run`"), "{error}");
    }

    #[test]
    fn the_abi_version_is_visible_to_a_module() {
        let line_json = r#"{"kind":"abi","detail":"ok"}"#;
        let line = line_json.replace('"', "\\\"");
        let asks = format!(
            r#"
            (module
              (import "ns" "emit" (func $emit (param i32 i32)))
              (import "ns" "abi" (func $abi (result i32)))
              (memory (export "memory") 1)
              (data (i32.const 0) "{line}")
              (func (export "run")
                (if (i32.ne (call $abi) (i32.const 1)) (then (unreachable)))
                (call $emit (i32.const 0) (i32.const {len}))
              )
            )
            "#,
            line = line,
            len = line_json.len()
        );
        let run = run_wat(&asks, &manifest(&[]), Hazard::Observe).unwrap();
        assert!(run.error.is_none(), "{run:?}");
        assert_eq!(run.findings.len(), 1, "{run:?}");
    }
}
