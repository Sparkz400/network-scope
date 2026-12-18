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
//! - **time**: every `ns.emit` checks a wall-clock budget and traps when it is exhausted. wasmi has
//!   no interrupt, so a module that never calls `ns.emit` is bounded by its fuel alone; the fuel
//!   ceiling is set low for exactly that reason.
//! - **memory**: one linear memory per store (multi-memory is disabled), capped in bytes, with a
//!   bounded number of tables and table elements.
//! - **output**: a byte cap and a line cap on what `ns.emit` may accumulate.
//! - **schema**: every emitted line must be `{"kind": "...", "detail": "..."}` with non-empty
//!   strings; anything else is reported as unparsable rather than silently dropped. A line that is
//!   not a valid pointer or not UTF-8 traps the module instead of disappearing.
//!
//! The output is [`DeviceText`]-free on purpose — it is machine data, and the report layer treats it
//! as untrusted text.
use crate::policy::{Hazard, Technique};
use std::time::{Duration, Instant};

/// The ABI version this host speaks.
pub const ABI_VERSION: u32 = 1;

/// The most fuel a manifest may ask for, whatever it says. The host also enforces a wall-clock
/// budget whenever the module calls `ns.emit`; fuel is the only bound for a module that never
/// emits, so this cap is deliberately lower than the old five billion: roughly seconds of
/// instructions rather than minutes.
pub const MAX_FUEL: u64 = 1_000_000_000;
/// The most memory a module may ask for.
pub const MAX_MEMORY: usize = 64 << 20;
/// The most memories one store may hold: the ABI gives a module exactly one linear memory.
pub const MAX_MEMORIES: usize = 1;
/// The most elements across the store's tables.
pub const MAX_TABLE_ELEMENTS: usize = 1_000_000;
/// The most lines a module may emit.
pub const MAX_LINES: usize = 4_096;
/// The most bytes of emitted output kept.
pub const MAX_OUTPUT: usize = 1 << 20;
/// The largest module file accepted.
pub const MAX_MODULE_BYTES: usize = 16 << 20;
/// How long a module's `ns.emit` calls are allowed to keep running. wasmi has no interrupt, so a
/// wall-clock check is only possible at a host call: a module that loops without ever calling
/// `ns.emit` is bounded by its fuel alone. This budget is what stops the common case — a module
/// that keeps emitting while it spins — from holding the host for the full fuel budget.
pub const RUN_BUDGET: Duration = Duration::from_secs(2);
/// The longest `kind` or `detail` value kept after escaping. A module must not be able to grow a
/// report line (or a terminal line) without bound.
pub const MAX_FIELD: usize = 512;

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
                // Module output is untrusted: unparsable lines are escaped and capped too.
                out.push_str(&format!("  {}\n", clip(&crate::text::escape(line))));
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
    started: Instant,
    budget: Duration,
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
    // The ABI gives a module one linear memory; the multi-memory proposal would let it allocate
    // an unbounded number of them inside one store.
    config.wasm_multi_memory(false);
    let engine = wasmi::Engine::new(&config);
    let parsed = wasmi::Module::new(&engine, module)
        .map_err(|e| format!("the module is not valid WebAssembly: {e}"))?;
    run_parsed(&engine, &parsed, manifest, started, RUN_BUDGET)
}

/// Runs a module given as text (`.wat`), which is how the ABI's own tests are written.
pub fn run_wat(text: &str, manifest: &Manifest, ceiling: Hazard) -> Result<Run, String> {
    run_wat_budgeted(text, manifest, ceiling, RUN_BUDGET)
}

/// [`run_wat`] with an explicit wall-clock budget, so the deadline can be tested in milliseconds.
fn run_wat_budgeted(
    text: &str,
    manifest: &Manifest,
    ceiling: Hazard,
    budget: Duration,
) -> Result<Run, String> {
    manifest.validate()?;
    manifest.permitted_by(ceiling)?;
    if text.len() > MAX_MODULE_BYTES {
        return Err(format!(
            "the module text is {} bytes, more than the {MAX_MODULE_BYTES} this host accepts",
            text.len()
        ));
    }
    let started = Instant::now();
    let mut config = wasmi::Config::default();
    config.consume_fuel(true);
    config.allow_start_fn(false);
    config.wasm_multi_memory(false);
    let engine = wasmi::Engine::new(&config);
    let parsed = wasmi::Module::new(&engine, text)
        .map_err(|e| format!("the module is not valid WebAssembly text: {e}"))?;
    run_parsed(&engine, &parsed, manifest, started, budget)
}

fn run_parsed(
    engine: &wasmi::Engine,
    parsed: &wasmi::Module,
    manifest: &Manifest,
    started: Instant,
    budget: Duration,
) -> Result<Run, String> {
    let fuel = manifest.limits.fuel.min(MAX_FUEL);
    let memory = manifest.limits.memory_bytes.clamp(1 << 16, MAX_MEMORY);
    let host = Host {
        lines: vec![],
        bytes: 0,
        truncated: false,
        limits: wasmi::StoreLimitsBuilder::new()
            .memory_size(memory)
            .memories(MAX_MEMORIES)
            .tables(8)
            .table_elements(MAX_TABLE_ELEMENTS)
            .instances(4)
            .build(),
        started,
        budget,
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
            |mut caller: wasmi::Caller<'_, Host>, ptr: i32, len: i32| emit(&mut caller, ptr, len),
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

/// True when the wall-clock budget is exhausted. Split out so the rule can be unit-tested without
/// waiting for a module to spin.
fn deadline_exceeded(started: Instant, budget: Duration) -> bool {
    started.elapsed() > budget
}

/// `ns.emit`: copies one line of UTF-8 out of the module's memory.
///
/// A bad pointer, a non-UTF-8 line or an over-budget clock is a trap, not a silent drop: the run
/// records that the module failed, and none of its later output is accepted. The output caps
/// (`MAX_OUTPUT`, `MAX_LINES`) are different: they stop collection but let the module finish, and
/// `Run::truncated` says so.
fn emit(caller: &mut wasmi::Caller<'_, Host>, ptr: i32, len: i32) -> Result<(), wasmi::Error> {
    if deadline_exceeded(caller.data().started, caller.data().budget) {
        return Err(wasmi::Error::new(
            "ns.emit: the module exceeded its wall-clock budget and was stopped",
        ));
    }
    if len <= 0 {
        return Err(wasmi::Error::new(
            "ns.emit: the line length must be positive",
        ));
    }
    let len = len as usize;
    if caller.data().bytes.saturating_add(len) > MAX_OUTPUT
        || caller.data().lines.len() >= MAX_LINES
    {
        caller.data_mut().truncated = true;
        return Ok(());
    }
    let Some(memory) = caller.get_export("memory").and_then(|e| e.into_memory()) else {
        return Err(wasmi::Error::new(
            "ns.emit: the module has no exported memory",
        ));
    };
    let Ok(start) = usize::try_from(ptr) else {
        return Err(wasmi::Error::new(
            "ns.emit: the pointer is outside the module's memory",
        ));
    };
    let data = memory.data(&*caller);
    let Some(bytes) = data.get(start..start.saturating_add(len)) else {
        return Err(wasmi::Error::new(
            "ns.emit: the pointer and length are outside the module's memory",
        ));
    };
    let Ok(text) = std::str::from_utf8(bytes) else {
        return Err(wasmi::Error::new("ns.emit: the line is not valid UTF-8"));
    };
    let text = text.to_string();
    let state = caller.data_mut();
    state.bytes += text.len();
    state.lines.push(text);
    Ok(())
}

/// Reads one emitted line as a finding.
fn parse_finding(line: &str) -> Option<Finding> {
    let value: serde_json::Value = serde_json::from_str(line).ok()?;
    // Module text is untrusted. A JSON `\n` in a detail becomes a real line break when serde
    // unescapes it, so every field goes through `escape` (and the length cap) before it can reach
    // a report line; otherwise a module writes the report.
    let kind = sanitize(value.get("kind")?.as_str()?);
    let detail = sanitize(value.get("detail")?.as_str()?);
    if kind.is_empty() || detail.is_empty() {
        return None;
    }
    Some(Finding { kind, detail })
}

/// Escapes one module-provided field and caps it.
fn sanitize(raw: &str) -> String {
    clip(&crate::text::escape(raw))
}

/// Caps already-escaped text at [`MAX_FIELD`] characters.
fn clip(escaped: &str) -> String {
    if escaped.chars().count() <= MAX_FIELD {
        return escaped.to_string();
    }
    let mut out: String = escaped.chars().take(MAX_FIELD).collect();
    out.push('…');
    out
}

/// Compiles a module without running it: the check the CLI performs.
pub fn compile_check(wasm: Option<&[u8]>, wat: Option<&str>) -> Result<(), String> {
    if let Some(bytes) = wasm
        && bytes.len() > MAX_MODULE_BYTES
    {
        return Err(format!(
            "the module is {} bytes, more than the {MAX_MODULE_BYTES} this host accepts",
            bytes.len()
        ));
    }
    if let Some(text) = wat
        && text.len() > MAX_MODULE_BYTES
    {
        return Err(format!(
            "the module text is {} bytes, more than the {MAX_MODULE_BYTES} this host accepts",
            text.len()
        ));
    }
    let mut config = wasmi::Config::default();
    config.consume_fuel(true);
    config.wasm_multi_memory(false);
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

    #[test]
    fn module_output_cannot_inject_a_report_line() {
        // serde turns the JSON `\n` into a real newline; parsing must escape it again.
        let finding = parse_finding(r#"{"kind":"safe","detail":"x\nFAKE"}"#).unwrap();
        assert_eq!(finding.detail, "x\\nFAKE");
        let run = Run {
            findings: vec![finding],
            unparsable: vec!["one\ntwo".into()],
            ..Run::default()
        };
        let text = run.text();
        assert!(text.contains("[safe] x\\nFAKE"), "{text}");
        assert!(!text.contains("\nFAKE"), "{text}");
        assert!(text.contains("one\\ntwo"), "{text}");
        assert!(!text.contains("\ntwo"), "{text}");
    }

    #[test]
    fn an_overlong_module_field_is_capped() {
        let long = "a".repeat(MAX_FIELD * 2);
        let finding = parse_finding(&format!(r#"{{"kind":"k","detail":"{long}"}}"#)).unwrap();
        assert!(finding.detail.chars().count() <= MAX_FIELD + 1);
        assert!(finding.detail.ends_with('…'));
    }

    #[test]
    fn the_deadline_helper_sees_an_exhausted_budget() {
        let past = Instant::now().checked_sub(Duration::from_secs(1)).unwrap();
        assert!(deadline_exceeded(past, Duration::from_millis(1)));
        assert!(!deadline_exceeded(Instant::now(), Duration::from_secs(60)));
    }

    #[test]
    fn a_module_that_keeps_emitting_past_the_deadline_is_stopped() {
        let line_json = r#"{"kind":"spam","detail":"x"}"#;
        let line = line_json.replace('"', "\\\"");
        let spinner = format!(
            r#"
            (module
              (import "ns" "emit" (func $emit (param i32 i32)))
              (memory (export "memory") 1)
              (data (i32.const 0) "{line}")
              (func (export "run")
                (loop $forever
                  (call $emit (i32.const 0) (i32.const {len}))
                  (br $forever)
                )
              )
            )
            "#,
            len = line_json.len()
        );
        let run = run_wat_budgeted(
            &spinner,
            &manifest(&[]),
            Hazard::Observe,
            Duration::from_millis(1),
        )
        .unwrap();
        assert!(run.error.is_some(), "{run:?}");
        assert!(
            run.error.as_deref().unwrap().contains("wall-clock"),
            "{run:?}"
        );
    }

    #[test]
    fn an_emit_outside_memory_traps_instead_of_being_dropped() {
        let out_of_bounds = r#"
            (module
              (import "ns" "emit" (func $emit (param i32 i32)))
              (memory (export "memory") 1)
              (func (export "run")
                (call $emit (i32.const 65530) (i32.const 100))
              )
            )
        "#;
        let run = run_wat(out_of_bounds, &manifest(&[]), Hazard::Observe).unwrap();
        assert!(run.findings.is_empty(), "{run:?}");
        assert!(run.error.is_some(), "{run:?}");
        assert!(run.error.as_deref().unwrap().contains("outside"), "{run:?}");
    }

    #[test]
    fn a_non_utf8_emit_traps_instead_of_being_dropped() {
        let bad_bytes = r#"
            (module
              (import "ns" "emit" (func $emit (param i32 i32)))
              (memory (export "memory") 1)
              (data (i32.const 0) "\ff\fe")
              (func (export "run")
                (call $emit (i32.const 0) (i32.const 2))
              )
            )
        "#;
        let run = run_wat(bad_bytes, &manifest(&[]), Hazard::Observe).unwrap();
        assert!(run.findings.is_empty(), "{run:?}");
        assert!(run.error.as_deref().unwrap().contains("UTF-8"), "{run:?}");
    }

    #[test]
    fn a_text_module_over_the_size_cap_is_refused() {
        let huge = " ".repeat(MAX_MODULE_BYTES + 1);
        let err = run_wat(&huge, &manifest(&[]), Hazard::Observe).unwrap_err();
        assert!(err.contains("module text"), "{err}");
    }

    #[test]
    fn a_second_memory_is_refused_by_the_sandbox() {
        let two_memories = r#"
            (module
              (memory 1)
              (memory 1)
              (func (export "run"))
            )
        "#;
        let err = run_wat(two_memories, &manifest(&[]), Hazard::Observe).unwrap_err();
        assert!(err.contains("not valid WebAssembly text"), "{err}");
    }

    #[test]
    fn a_table_larger_than_the_element_cap_is_refused() {
        let huge_table = format!(
            r#"(module (table {} funcref) (func (export "run")))"#,
            MAX_TABLE_ELEMENTS + 1
        );
        let run = run_wat(&huge_table, &manifest(&[]), Hazard::Observe).unwrap();
        assert!(run.error.is_some(), "{run:?}");
    }
}
