// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! `ot-read TARGET [--read holding|input|coils|discrete] [--start N] [--count N] [--unit N]`:
//! a read-only Modbus/TCP content read on port 502.
//!
//! This is the first content read in the tool (PLAN.md W10). It sends one request from the sealed
//! allow-list in [`crate::ot::readonly`], so a write, a diagnostic or a program function cannot be
//! expressed: the request type is built from [`ModbusRequest::read`], which only accepts the four
//! data-read function codes and a window the protocol allows.
//!
//! The prerequisites every transmitting command has apply here too: the scope guard runs before
//! anything is sent, `--dry-run` prints the exact request (function, window, target) and sends
//! nothing, the policy ceiling is consulted first (an `ot-content-read` refusal names the flag
//! that would allow it), and `--sent-log` prints what was actually transmitted.
use crate::{
    authority,
    ot::{
        self,
        readonly::{ModbusFunction, ModbusRequest, ReadOnlyRequest},
    },
    plan, policy, sendlog,
    ui::{
        Ctx,
        args::{number, policy_from_options},
        dryrun, guard, output,
    },
};

pub(super) fn run(ctx: &mut Ctx) -> Result<(), String> {
    let opts = ctx.opts.clone();
    let opts = &opts;
    let target: std::net::IpAddr = ctx
        .pos
        .first()
        .ok_or(
            "Usage: ot-read TARGET [--read holding|input|coils|discrete] [--start N] [--count N]",
        )?
        .parse()
        .map_err(|_| "Target must be an IP address".to_string())?;
    // An OT content read is `OtRead`: read-only, so it ranks with observe and an observe ceiling
    // still allows it. A `--skip ot-content-read` (or an `--only` list without it) refuses it, and
    // the refusal says why.
    let effective = policy_from_options(opts)?.resolve();
    if let Err(denial) = effective.allows(policy::Technique::OtContentRead) {
        return Err(denial.explain(policy::Technique::OtContentRead, effective.ceiling));
    }
    // An OT content read is not sent through a SOCKS5 pivot: OT identification (and the rest of
    // this plane) includes UDP protocols a SOCKS5 CONNECT cannot carry, and the scanner's own
    // address would be the one on the wire. Refuse rather than silently connect directly.
    if opts.get("route").is_some_and(|r| !r.trim().is_empty()) {
        return Err(
            "ot-read does not traverse a pivot (OT includes UDP protocols SOCKS5 cannot carry); \
             drop --route for this command"
                .into(),
        );
    }
    let (function, default_count) = match opts.get("read").map(String::as_str).unwrap_or("holding")
    {
        "holding" => (ModbusFunction::ReadHoldingRegisters, 8u16),
        "input" => (ModbusFunction::ReadInputRegisters, 8),
        "coils" => (ModbusFunction::ReadCoils, 16),
        "discrete" => (ModbusFunction::ReadDiscreteInputs, 16),
        other => {
            return Err(format!(
                "Unknown --read {other}; use holding, input, coils or discrete"
            ));
        }
    };
    let unit: u8 = number(opts, "unit", 1)?;
    let start: u16 = number(opts, "start", 0)?;
    let count: u16 = number(opts, "count", default_count)?;
    let request = ModbusRequest::read(unit, function, start, count)?;
    let host_plan = plan::ot_modbus_read(target, request);
    if dryrun::requested(opts) {
        let mut text = String::from("DRY RUN: nothing was sent.\n\n");
        for line in host_plan.lines() {
            text.push_str(&format!("  {line}\n"));
        }
        text.push_str(
            "\nA Modbus read cannot change a device: the request type has no write form.",
        );
        return output(&text, opts);
    }
    if !guard::enforce(ctx, &[target][..])? {
        return Ok(());
    }
    let log = std::sync::Arc::new(sendlog::SentLog::new());
    let gate = crate::core::Gate::new(1000).with_log(log.clone());
    // The permit is the authority for this send (PLAN.md W2): minted from the policy's ceiling,
    // carrying the OtRead class, and required by the engine before a byte leaves.
    let mut cx = authority::Cx::new(&gate, authority::Lease::unbounded(&effective));
    let permit = cx
        .authorize::<authority::OtRead>(policy::Technique::OtContentRead)
        .map_err(|d| d.explain())?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let data = runtime.block_on(ot::modbus_read(target, request, &permit, &log))?;
    log.seal_ledger();
    let mut text = format!("{}:502 unit {unit} {}\n", target, request.info().label());
    match data {
        ot::ModbusData::Registers(values) => {
            for (i, value) in values.iter().enumerate() {
                text.push_str(&format!(
                    "  {:>5}: {:>5}  0x{value:04X}\n",
                    usize::from(start) + i,
                    value
                ));
            }
        }
        ot::ModbusData::Bits(bits) => {
            for (i, bit) in bits.iter().enumerate() {
                text.push_str(&format!(
                    "  {:>5}: {}\n",
                    usize::from(start) + i,
                    if *bit { "on" } else { "off" }
                ));
            }
        }
    }
    if opts.contains_key("sent-log") {
        eprintln!("{}", sendlog::format_table(&log.snapshot()));
        eprintln!(
            "send ledger: {} block(s), root {}",
            log.ledger().blocks().len(),
            log.ledger_root()
        );
    }
    output(text.trim_end(), opts)
}

#[cfg(test)]
mod tests {
    use crate::ui::{run, testutil::args};

    #[test]
    fn a_read_outside_the_allow_list_is_refused_before_anything_is_sent() {
        for list in [
            vec!["ot-read"],
            vec!["ot-read", "not-an-ip"],
            vec!["ot-read", "10.0.0.5", "--read", "write-register"],
            // A count of zero, above the protocol maximum, and a window past 65535 are all errors
            // from the request constructor, not clamped by the command.
            vec!["ot-read", "10.0.0.5", "--count", "0"],
            vec!["ot-read", "10.0.0.5", "--read", "holding", "--count", "126"],
            vec!["ot-read", "10.0.0.5", "--read", "coils", "--count", "2001"],
            vec!["ot-read", "10.0.0.5", "--start", "65535", "--count", "2"],
            // The policy dial can refuse the technique, and says how to allow it.
            vec!["ot-read", "10.0.0.5", "--skip", "ot-content-read"],
        ] {
            let e = run(&args(&list)).unwrap_err();
            assert!(!e.is_empty(), "{list:?}");
        }
        let e = run(&args(&["ot-read", "10.0.0.5", "--skip", "ot-content-read"])).unwrap_err();
        assert!(e.contains("--skip"), "{e}");
    }

    /// The policy is consulted before the socket is opened: a skipped content read makes no
    /// connection at all, so nothing can reach a controller.
    #[test]
    fn a_skipped_content_read_is_refused_before_any_connection() {
        // Port 502 needs a privilege on Unix; where it cannot be bound, the check is skipped.
        let Ok(listener) = std::net::TcpListener::bind("127.0.0.1:502") else {
            return;
        };
        listener.set_nonblocking(true).unwrap();
        let err = run(&args(&[
            "ot-read",
            "127.0.0.1",
            "--skip",
            "ot-content-read",
        ]))
        .unwrap_err();
        assert!(err.contains("--skip"), "{err}");
        std::thread::sleep(std::time::Duration::from_millis(150));
        assert!(
            listener.accept().is_err(),
            "a connection was made although the policy refused the read"
        );
    }

    #[test]
    fn dry_run_lists_the_read_and_sends_nothing() {
        let dir = std::env::temp_dir().join(format!("ns-otread-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("out.txt");
        let status = run(&args(&[
            "ot-read",
            "10.0.0.5",
            "--read",
            "holding",
            "--start",
            "100",
            "--count",
            "4",
            "--dry-run",
            "--output",
            out.to_str().unwrap(),
        ]))
        .unwrap();
        assert_eq!(status, crate::ui::ExitCode::Success);
        let text = std::fs::read_to_string(&out).unwrap();
        assert!(text.starts_with("DRY RUN: nothing was sent."), "{text}");
        assert!(
            text.contains("ot-request") && text.contains("start 100 count 4"),
            "{text}"
        );
        assert!(text.contains("10.0.0.5:502"), "{text}");
        assert!(text.contains("no write form"), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_observe_ceiling_still_allows_a_read_only_ot_read() {
        // OtRead ranks with Observe: the strict preset must not block a read-only content read.
        let dir = std::env::temp_dir().join(format!("ns-otread-strict-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("out.txt");
        let status = run(&args(&[
            "ot-read",
            "10.0.0.5",
            "--policy",
            "strict",
            "--dry-run",
            "--output",
            out.to_str().unwrap(),
        ]))
        .unwrap();
        assert_eq!(status, crate::ui::ExitCode::Success);
        let text = std::fs::read_to_string(&out).unwrap();
        assert!(text.contains("ot-request"), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
