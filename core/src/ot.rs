// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! Explicit read-only identification requests. No write, control or program services.
//!
//! Requests are built and sent only through [`readonly`]: its allow-listed request types are
//! the only values the socket wrappers accept, so a write or control service is a type error
//! (see the module documentation there).
pub mod diff;
pub(crate) mod extra;
pub(crate) mod opcua;
pub mod readonly;
use crate::sendlog::{PacketKind, SentLog};
use crate::{
    core::Gate,
    scan::{Host, Settings},
};
use readonly::{
    BacnetRequest, BacnetService, EnipCommand, EnipRequest, ModbusFunction, ModbusRequest,
    OtStream, OtUdp, S7Request, S7Szl,
};
use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::io::AsyncReadExt;
type Fields = BTreeMap<String, String>;
/// Text from an untrusted device: no control characters (no terminal escapes), at most 2048
/// characters.
pub(crate) fn clean(b: &[u8]) -> String {
    String::from_utf8_lossy(b)
        .trim_matches(|c: char| c == '\0' || c.is_whitespace())
        .chars()
        .filter(|c| !c.is_control())
        .take(2048)
        .collect()
}
fn be16(b: &[u8], i: usize) -> Result<u16, String> {
    Ok(u16::from_be_bytes(
        b.get(i..i + 2)
            .ok_or("Truncated response")?
            .try_into()
            .unwrap(),
    ))
}
/// The protocols `identify` talks to and their ports (BACnet over UDP, the rest over TCP).
/// The dry run (`plan`) reads this table too.
pub(crate) const TARGETS: [(&str, u16); 9] = [
    ("Modbus", 502),
    ("S7", 102),
    ("OPC UA", 4840),
    ("EtherNet/IP", 44818),
    ("BACnet", 47808),
    ("Omron FINS", 9600),
    ("Niagara Fox", 1911),
    ("MQTT", 1883),
    ("KNXnet/IP", 3671),
];
/// The ports of `TARGETS` that are UDP. A silent host gets only the BACnet Who-Is; the other two
/// are sent to hosts that answered something else.
pub(crate) const UDP_TARGETS: [u16; 3] = [47808, 9600, 3671];
/// Start of the error text when the TCP connection to the OT port could not be made (the port
/// had been found open, so this is a device that stopped answering, not a protocol problem).
pub(crate) const CONNECT_FAILED: &str = "connect: ";
/// A failed connection attempt as an identification error.
pub(crate) fn connect_error(e: std::io::Error) -> String {
    format!("{CONNECT_FAILED}{e}")
}

/// Identifies the OT protocols on the host's open ports (and BACnet). Returns the open TCP ports
/// that could not be connected to this time: the back-off treats them like any open port that
/// stops answering.
pub async fn identify(h: &mut Host, s: &Settings, gate: &Gate) -> Vec<u16> {
    // OT identification includes UDP protocols (BACnet Who-Is, FINS over UDP) and raw DCP, none of
    // which a SOCKS5 pivot can carry. Sending the TCP half directly while the run asked for a
    // pivot would leak the scanner's own address, so the whole pass is declined instead.
    if gate.route().is_some() {
        h.identity.insert(
            "ot.refused".into(),
            "OT identification is not sent through a pivot: it includes UDP protocols SOCKS5 \
             cannot carry; drop --route or scan OT without it"
                .into(),
        );
        return vec![];
    }
    // The permit for every OT request this pass sends. `OtRead` ranks with `Observe`, so the
    // default policy allows it; a stricter policy refuses here, once, instead of at each send.
    // The gate's lease carries the run's ceiling, budget and technique selection; minting from a
    // fresh lease built from `settings` would step around the packet budget an attended run set.
    let mut cx = crate::authority::Cx::new(gate, gate.lease().clone());
    let permit =
        match cx.authorize::<crate::authority::OtRead>(crate::policy::Technique::OtIdentify) {
            Ok(permit) => permit,
            Err(denial) => {
                h.identity.insert("ot.refused".into(), denial.explain());
                return vec![];
            }
        };
    let permit = &permit;
    let mut unreachable = vec![];
    for (protocol, port) in TARGETS {
        let udp = UDP_TARGETS.contains(&port);
        if !udp && !h.open.contains(&port) {
            continue;
        }
        // FINS and KNX over UDP only go to hosts that answered something else.
        if udp && port != 47808 && !h.responding {
            continue;
        }
        // With --services the probes.json MQTT probe has already sent the same CONNECT.
        if port == 1883 && s.services {
            continue;
        }
        // The requests themselves are counted by the logged sockets; the TCP connect here.
        if udp {
            gate.wait().await;
        } else {
            gate.wait_for(PacketKind::TcpConnect, "OT identification")
                .await;
        }
        let log = gate.log();
        let task = async {
            match port {
                502 => modbus(h.ip, s.modbus_unit, log, permit).await.map(Some),
                102 => s7(h.ip, s.s7_rack, s.s7_slot, gate, permit).await.map(Some),
                4840 => opcua::discover(h.ip, gate, permit).await.map(Some),
                44818 => enip(h.ip, log, permit).await.map(Some),
                9600 => extra::fins(SocketAddr::new(h.ip, 9600), log, permit).await,
                1911 => extra::fox(h.ip, log, permit).await.map(Some),
                1883 => extra::mqtt(h.ip, log, permit).await.map(Some),
                3671 => extra::knx(SocketAddr::new(h.ip, 3671), log, permit).await,
                _ => bacnet(SocketAddr::new(h.ip, 47808), log, permit).await,
            }
        };
        match tokio::time::timeout(identify_timeout(port, s.port_timeout), task).await {
            // UDP: no answer or an ICMP "port unreachable" simply means no such device.
            Ok(Ok(None)) => {}
            Ok(Ok(Some(fields))) => {
                h.responding = true;
                for (key, value) in fields {
                    h.identity.insert(format!("{protocol}.{key}"), value);
                }
            }
            Ok(Err(e)) => {
                if !udp && e.starts_with(CONNECT_FAILED) {
                    unreachable.push(port);
                }
                h.errors.push(format!("{protocol}: {e}"));
            }
            Err(_) => {
                if !udp {
                    h.errors
                        .push(format!("{protocol}: identification timed out"));
                }
            }
        }
    }
    unreachable.extend(identify_tcp_more(h, s, gate).await);
    unreachable
}

/// The TCP requests that sit beside the table above: FINS over TCP (`--ot`, tcp/9600 found open),
/// and the two that need a second option, because they have no safe default: the MELSEC MC
/// protocol on the port the user names (`--melsec-port`) and DNP3 on tcp/20000 to the outstation
/// address the user names (`--dnp3-address`). Each goes only to a port that was found open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TcpMore {
    FinsTcp,
    Melsec,
    Dnp3(u16),
}
/// What [`identify_tcp_more`] would do for these settings: (protocol, port, request).
pub(crate) fn tcp_more_targets(s: &Settings) -> Vec<(&'static str, u16, TcpMore)> {
    let mut out = vec![("Omron FINS/TCP", 9600, TcpMore::FinsTcp)];
    // the MC protocol has no standard port: never guessed, never an industrial port that has a
    // protocol of its own (a misdirected request), never a well-known low port
    if s.melsec_port >= 1024 && !crate::service::is_ot_port_candidate(s.melsec_port) {
        out.push(("MELSEC", s.melsec_port, TcpMore::Melsec));
    }
    if let Some(address) = s.dnp3_address {
        out.push(("DNP3", 20000, TcpMore::Dnp3(address)));
    }
    out
}
async fn identify_tcp_more(h: &mut Host, s: &Settings, gate: &Gate) -> Vec<u16> {
    let effective = s.policy.resolve();
    let mut cx = crate::authority::Cx::new(gate, crate::authority::Lease::unbounded(&effective));
    let permit =
        match cx.authorize::<crate::authority::OtRead>(crate::policy::Technique::OtIdentify) {
            Ok(permit) => permit,
            Err(_) => return vec![],
        };
    let permit = &permit;
    let mut unreachable = vec![];
    for (protocol, port, request) in tcp_more_targets(s) {
        if !h.open.contains(&port) {
            continue;
        }
        gate.wait_for(PacketKind::TcpConnect, "OT identification")
            .await;
        let log = gate.log();
        let task = async {
            match request {
                TcpMore::FinsTcp => extra::fins_tcp(SocketAddr::new(h.ip, 9600), log, permit).await,
                TcpMore::Melsec => extra::melsec(SocketAddr::new(h.ip, port), log, permit).await,
                TcpMore::Dnp3(address) => {
                    extra::dnp3(
                        SocketAddr::new(h.ip, 20000),
                        address,
                        s.dnp3_master,
                        log,
                        permit,
                    )
                    .await
                }
            }
        };
        match tokio::time::timeout(identify_timeout(port, s.port_timeout), task).await {
            Ok(Ok(fields)) => {
                h.responding = true;
                for (key, value) in fields {
                    h.identity.insert(format!("{protocol}.{key}"), value);
                }
            }
            Ok(Err(e)) => {
                if e.starts_with(CONNECT_FAILED) {
                    unreachable.push(port);
                }
                h.errors.push(format!("{protocol}: {e}"));
            }
            Err(_) => h
                .errors
                .push(format!("{protocol}: identification timed out")),
        }
    }
    unreachable
}
/// How long one identification exchange may take. The BACnet Who-Is is sent to every host,
/// open port or not, so a silent host must not cost more than one port timeout (at most 2 s).
fn identify_timeout(port: u16, port_timeout: u32) -> Duration {
    if UDP_TARGETS.contains(&port) {
        Duration::from_millis(u64::from(port_timeout.clamp(200, 2000)))
    } else {
        Duration::from_millis(u64::from(port_timeout.clamp(500, 10000)) * 4)
    }
}

/// The permit a Modbus data read requires. Only the explicit `ot-read` command mints
/// `OtContentRead`; the identification mints `OtIdentify` and never calls the data reader, so a
/// permit for any other technique is refused here instead of sending bytes it was not minted for.
fn require_content_read(
    permit: &crate::authority::Permit<'_, crate::authority::OtRead>,
) -> Result<(), String> {
    let technique = permit.technique();
    if technique != crate::policy::Technique::OtContentRead {
        return Err(format!(
            "Refusing a Modbus data read: the permit authorises {}, not ot-content-read",
            technique.id()
        ));
    }
    Ok(())
}

/// A refused/reset UDP exchange (ICMP port unreachable; WSAECONNRESET on Windows) means nothing
/// listens there: not an error.
fn no_listener(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionRefused
    )
}
async fn modbus(
    ip: IpAddr,
    unit: u8,
    log: &Arc<SentLog>,
    permit: &crate::authority::Permit<'_, crate::authority::OtRead>,
) -> Result<Fields, String> {
    let socket = OtStream::connect((ip, 502))
        .await
        .map_err(connect_error)?
        .with_log(log.clone());
    modbus_stream(socket, unit, permit).await
}
async fn modbus_stream(
    socket: impl Into<OtStream>,
    unit: u8,
    permit: &crate::authority::Permit<'_, crate::authority::OtRead>,
) -> Result<Fields, String> {
    let mut socket = socket.into();
    socket
        .send(
            &ModbusRequest::new(unit, ModbusFunction::ReadDeviceIdentification),
            permit,
        )
        .await
        .map_err(|e| e.to_string())?;
    let mut header = [0u8; 7];
    socket
        .read_exact(&mut header)
        .await
        .map_err(|e| e.to_string())?;
    if header[..4] != [0x4e, 0x53, 0, 0] || header[6] != unit {
        return Err("Mismatched transaction or unit".into());
    }
    let length = be16(&header, 4)? as usize;
    if !(2..=254).contains(&length) {
        return Err("Invalid Modbus length".into());
    }
    let mut body = vec![0; length - 1];
    socket
        .read_exact(&mut body)
        .await
        .map_err(|e| e.to_string())?;
    parse_modbus(&body)
}
pub(crate) fn parse_modbus(b: &[u8]) -> Result<Fields, String> {
    if b.len() >= 2 && b[0] == 0xab {
        return Err(format!("Device identification exception {}", b[1]));
    }
    if b.len() < 7 || b[..3] != [0x2b, 0x0e, 1] {
        return Err("Invalid device identification response".into());
    }
    let mut result = Fields::new();
    let mut i = 7;
    for _ in 0..b[6] {
        let id = *b.get(i).ok_or("Missing object ID")?;
        let len = *b.get(i + 1).ok_or("Missing object length")? as usize;
        i += 2;
        let value = b.get(i..i + len).ok_or("Truncated object")?;
        i += len;
        let key = match id {
            0 => "vendor".into(),
            1 => "product".into(),
            2 => "firmware".into(),
            _ => format!("object_{id}"),
        };
        result.insert(key, clean(value));
    }
    if b[4] != 0 {
        result.insert(
            "partial".into(),
            "Additional identification objects available".into(),
        );
    }
    Ok(result)
}
/// What a read-only Modbus data read returned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ModbusData {
    /// Holding or input registers, in request order.
    Registers(Vec<u16>),
    /// Coil or discrete-input states, in request order (bit 0 of the first byte is the first).
    Bits(Vec<bool>),
}

/// Reads `request`'s address window from a Modbus/TCP device on port 502.
///
/// Read-only by construction: the request type cannot express a write (see `ot::readonly`), so
/// there is no path here that could send one. The reply is bounded by the request's own count, so
/// a hostile device cannot make the parser allocate more than was asked for.
pub async fn modbus_read(
    ip: IpAddr,
    request: ModbusRequest,
    permit: &crate::authority::Permit<'_, crate::authority::OtRead>,
    log: &Arc<SentLog>,
) -> Result<ModbusData, String> {
    // The permit is the authority for this send: it carries the technique, its class and the
    // session sequence, so a caller cannot reach this function without having been authorized,
    // and the technique has to be the one the explicit content read mints.
    require_content_read(permit)?;
    let socket = OtStream::connect((ip, 502))
        .await
        .map_err(connect_error)?
        .with_log(log.clone());
    modbus_read_stream(socket, request, permit).await
}

/// The stream form of [`modbus_read`], for a connection that already exists.
pub async fn modbus_read_stream(
    socket: impl Into<OtStream>,
    request: ModbusRequest,
    permit: &crate::authority::Permit<'_, crate::authority::OtRead>,
) -> Result<ModbusData, String> {
    require_content_read(permit)?;
    let mut socket = socket.into();
    socket
        .send(&request, permit)
        .await
        .map_err(|e| e.to_string())?;
    let mut header = [0u8; 7];
    socket
        .read_exact(&mut header)
        .await
        .map_err(|e| e.to_string())?;
    if header[..4] != [0x4e, 0x53, 0, 0] || header[6] != request.unit() {
        return Err("Mismatched transaction or unit".into());
    }
    let length = be16(&header, 4)? as usize;
    if !(2..=254).contains(&length) {
        return Err("Invalid Modbus length".into());
    }
    let mut body = vec![0; length - 1];
    socket
        .read_exact(&mut body)
        .await
        .map_err(|e| e.to_string())?;
    parse_modbus_read(&body, &request)
}

/// Parses the PDU of a data-read reply. `request` is what was sent: the reply must answer that
/// function and carry exactly the number of items asked for, so a short or padded answer is an
/// error rather than a partial reading that looks complete.
pub(crate) fn parse_modbus_read(
    body: &[u8],
    request: &ModbusRequest,
) -> Result<ModbusData, String> {
    let function = request.function();
    if !function.is_address_read() {
        return Err(format!("{} is not an address read", function.name()));
    }
    let code = function.function_code();
    let Some(&first) = body.first() else {
        return Err("Empty Modbus reply".into());
    };
    if first == code | 0x80 {
        let exception = body.get(1).copied().unwrap_or(0);
        return Err(format!("Modbus exception {exception}"));
    }
    if first != code {
        return Err(format!(
            "Modbus reply is for function {first:#04X}, not {code:#04X}"
        ));
    }
    let wanted = usize::from(request.read_plan().count);
    let Some(&len) = body.get(1) else {
        return Err("Missing Modbus byte count".into());
    };
    let data = body
        .get(2..2 + usize::from(len))
        .ok_or("Truncated Modbus reply")?;
    match function {
        ModbusFunction::ReadHoldingRegisters | ModbusFunction::ReadInputRegisters => {
            if data.len() != wanted * 2 {
                return Err(format!(
                    "Expected {wanted} registers, got {} bytes",
                    data.len()
                ));
            }
            Ok(ModbusData::Registers(
                data.as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_be_bytes(*c))
                    .collect(),
            ))
        }
        ModbusFunction::ReadCoils | ModbusFunction::ReadDiscreteInputs => {
            if data.len() != wanted.div_ceil(8) {
                return Err(format!(
                    "Expected {wanted} bits ({} bytes), got {}",
                    wanted.div_ceil(8),
                    data.len()
                ));
            }
            let mut bits = Vec::with_capacity(wanted);
            for i in 0..wanted {
                bits.push(data[i / 8] & (1 << (i % 8)) != 0);
            }
            Ok(ModbusData::Bits(bits))
        }
        ModbusFunction::ReadDeviceIdentification => {
            Err("Use parse_modbus for the identification read".into())
        }
    }
}

async fn enip(
    ip: IpAddr,
    log: &Arc<SentLog>,
    permit: &crate::authority::Permit<'_, crate::authority::OtRead>,
) -> Result<Fields, String> {
    let socket = OtStream::connect((ip, 44818))
        .await
        .map_err(connect_error)?
        .with_log(log.clone());
    enip_stream(socket, permit).await
}
async fn enip_stream(
    socket: impl Into<OtStream>,
    permit: &crate::authority::Permit<'_, crate::authority::OtRead>,
) -> Result<Fields, String> {
    let mut socket = socket.into();
    socket
        .send(&EnipRequest::new(EnipCommand::ListIdentity), permit)
        .await
        .map_err(|e| e.to_string())?;
    let mut header = [0; 24];
    socket
        .read_exact(&mut header)
        .await
        .map_err(|e| e.to_string())?;
    if header[..2] != [0x63, 0]
        || header[8..12] != [0; 4]
        || header[12..20] != EnipRequest::SENDER_CONTEXT
    {
        return Err("Invalid List Identity header".into());
    }
    let len = u16::from_le_bytes([header[2], header[3]]) as usize;
    if !(2..=8192).contains(&len) {
        return Err("Invalid List Identity size".into());
    }
    let mut b = vec![0; len];
    socket.read_exact(&mut b).await.map_err(|e| e.to_string())?;
    parse_list_identity(&b)
}
/// Parses the data of a List Identity reply (item count first, no encapsulation header).
pub(crate) fn parse_list_identity(b: &[u8]) -> Result<Fields, String> {
    if b.len() < 2 {
        return Err("Truncated List Identity".into());
    }
    let count = u16::from_le_bytes([b[0], b[1]]);
    let mut i = 2;
    for _ in 0..count {
        let head = b.get(i..i + 4).ok_or("Truncated identity item")?;
        i += 4;
        let len = u16::from_le_bytes([head[2], head[3]]) as usize;
        let v = b.get(i..i + len).ok_or("Truncated identity")?;
        i += len;
        if head[..2] != [0x0c, 0] || v.len() < 34 {
            continue;
        }
        let word = |n| u16::from_le_bytes([v[n], v[n + 1]]).to_string();
        let mut f = Fields::new();
        f.insert("vendor_id".into(), word(18));
        if let Some(name) = crate::oui::cip_vendor(u16::from_le_bytes([v[18], v[19]])) {
            f.insert("vendor".into(), name.to_string());
        }
        f.insert("device_type".into(), word(20));
        f.insert("product_code".into(), word(22));
        f.insert("firmware".into(), format!("{}.{}", v[24], v[25]));
        f.insert(
            "serial".into(),
            u32::from_le_bytes(v[28..32].try_into().unwrap()).to_string(),
        );
        f.insert(
            "name".into(),
            clean(
                v.get(33..33 + v[32] as usize)
                    .ok_or("Truncated product name")?,
            ),
        );
        return Ok(f);
    }
    Err("No identity item returned".into())
}
/// `Ok(None)`: no BACnet device answers there (port unreachable). Silence is left to the
/// caller's timeout.
async fn bacnet(
    target: SocketAddr,
    log: &Arc<SentLog>,
    permit: &crate::authority::Permit<'_, crate::authority::OtRead>,
) -> Result<Option<Fields>, String> {
    if !target.is_ipv4() {
        return Ok(None);
    }
    let local = if target.ip().is_loopback() {
        "127.0.0.1:0"
    } else {
        "0.0.0.0:0"
    };
    let socket = OtUdp::connect(local, target)
        .await
        .map_err(|e| e.to_string())?
        .with_log(log.clone());
    // Unicast Who-Is. Never a subnet-wide broadcast.
    match socket
        .send(&BacnetRequest::new(BacnetService::WhoIs), permit)
        .await
    {
        Ok(_) => {}
        Err(e) if no_listener(&e) => return Ok(None),
        Err(e) => return Err(e.to_string()),
    }
    let mut b = [0u8; 2048];
    match socket.recv(&mut b).await {
        Ok(n) => parse_bacnet(&b[..n]).map(Some),
        Err(e) if no_listener(&e) => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}
pub(crate) fn parse_bacnet(b: &[u8]) -> Result<Fields, String> {
    if b.len() < 8
        || b[0] != 0x81
        || ![0x0a, 0x0b].contains(&b[1])
        || be16(b, 2)? as usize != b.len()
        || b[4] != 1
        || b[5] & 0x80 != 0
    {
        return Err("Unsupported BACnet frame".into());
    }
    // NPCI control (ASHRAE 135 clause 6.2.2): 0x80 network layer message, 0x20 DNET/DLEN/DADR
    // present, 0x08 SNET/SLEN/SADR present, 0x04 expecting reply, 0x03 priority. A hop count
    // follows the source specifier when DNET is present.
    let control = b[5];
    let mut i = 6;
    if control & 0x20 != 0 {
        let n = *b.get(i + 2).ok_or("Truncated NPDU")? as usize;
        i += 3 + n;
    }
    if control & 0x08 != 0 {
        let n = *b.get(i + 2).ok_or("Truncated NPDU")? as usize;
        i += 3 + n;
    }
    if control & 0x20 != 0 {
        i += 1;
    }
    if b.get(i..i + 2) != Some(&[0x10, 0][..]) {
        return Err("Not an I-Am response".into());
    }
    i += 2;
    let mut value = |tag: u8| -> Result<u32, String> {
        let t = *b.get(i).ok_or("Missing BACnet tag")?;
        i += 1;
        let n = (t & 7) as usize;
        if t >> 4 != tag || t & 8 != 0 || !(1..=4).contains(&n) {
            return Err("Unexpected BACnet tag".into());
        }
        let bytes = b.get(i..i + n).ok_or("Truncated BACnet value")?;
        i += n;
        Ok(bytes.iter().fold(0, |a, v| (a << 8) | *v as u32))
    };
    let object = value(12)?;
    if object >> 22 != 8 {
        return Err("I-Am object is not a device".into());
    }
    let max = value(2)?;
    let segmentation = value(9)?;
    let vendor = value(2)?;
    Ok(Fields::from([
        ("device_id".into(), (object & 0x3fffff).to_string()),
        ("max_apdu".into(), max.to_string()),
        ("segmentation".into(), segmentation.to_string()),
        ("vendor_id".into(), vendor.to_string()),
    ]))
}
async fn tpkt(
    socket: &mut OtStream,
    request: &S7Request,
    permit: &crate::authority::Permit<'_, crate::authority::OtRead>,
) -> Result<Vec<u8>, String> {
    socket
        .send(request, permit)
        .await
        .map_err(|e| e.to_string())?;
    let mut head = [0; 4];
    socket
        .read_exact(&mut head)
        .await
        .map_err(|e| e.to_string())?;
    let n = be16(&head, 2)? as usize;
    if head[..2] != [3, 0] || !(7..=8192).contains(&n) {
        return Err("Invalid TPKT".into());
    }
    let mut b = vec![0; n];
    b[..4].copy_from_slice(&head);
    socket
        .read_exact(&mut b[4..])
        .await
        .map_err(|e| e.to_string())?;
    Ok(b)
}
/// One SZL read reply (`seq` and SZL `id` of the request) into `fields`.
pub(crate) fn parse_szl(b: &[u8], seq: u8, id: u8, fields: &mut Fields) -> Result<(), String> {
    if b.get(7..9) != Some(&[0x32, 7][..]) || b.get(11..13) != Some(&[0, seq][..]) {
        return Err("Invalid S7 SZL reply".into());
    }
    let plen = be16(b, 13)? as usize;
    let dlen = be16(b, 15)? as usize;
    let params = b.get(17..17 + plen).ok_or("Truncated S7 parameters")?;
    if params.len() < 12 || params[10..12] != [0, 0] || params[9] != 0 {
        return Err("S7 SZL denied or segmented reply unsupported".into());
    }
    let data = b
        .get(17 + plen..17 + plen + dlen)
        .ok_or("Truncated S7 data")?;
    if data.len() < 12 || data[0] != 0xff || data[1] != 9 || be16(data, 4)? != id as u16 {
        return Err("S7 SZL unavailable".into());
    }
    let len = be16(data, 8)? as usize;
    let count = be16(data, 10)? as usize;
    if len < 2 || count * len > data.len() - 12 {
        return Err("Invalid SZL record sizes".into());
    }
    for record in data[12..].chunks_exact(len).take(count) {
        let index = be16(record, 0)?;
        if id == 0x11 && len >= 28 {
            if index == 1 {
                fields.insert("order_code".into(), clean(&record[2..22]));
            }
            if index == 7 {
                fields.insert(
                    "firmware".into(),
                    format!("{}.{}.{}", record[25], record[26], record[27]),
                );
            }
        } else if id == 0x1c {
            let key = match index {
                1 => "name",
                2 => "module",
                4 => "copyright",
                5 => "serial",
                7 => "cpu_type",
                _ => continue,
            };
            fields.insert(key.into(), clean(&record[2..]));
        }
    }
    Ok(())
}
async fn s7(
    ip: IpAddr,
    rack: u8,
    slot: u8,
    gate: &Gate,
    permit: &crate::authority::Permit<'_, crate::authority::OtRead>,
) -> Result<Fields, String> {
    let socket = OtStream::connect((ip, 102))
        .await
        .map_err(connect_error)?
        .with_log(gate.log().clone());
    s7_stream(socket, rack, slot, gate, permit).await
}
async fn s7_stream(
    socket: impl Into<OtStream>,
    rack: u8,
    slot: u8,
    gate: &Gate,
    permit: &crate::authority::Permit<'_, crate::authority::OtRead>,
) -> Result<Fields, String> {
    let cr =
        S7Request::connection_request(rack, slot).ok_or("S7 rack must be 0–7 and slot 0–31")?;
    let mut socket = socket.into();
    let response = tpkt(&mut socket, &cr, permit).await?;
    if response.get(5) != Some(&0xd0) {
        return Err("COTP connection refused".into());
    }
    gate.wait().await;
    let response = tpkt(&mut socket, &S7Request::setup_communication(), permit).await?;
    if response.get(7..9) != Some(&[0x32, 3][..]) || response.get(17..19) != Some(&[0, 0][..]) {
        return Err("S7 setup rejected".into());
    }
    let mut fields = Fields::new();
    for (seq, szl) in [
        (2u8, S7Szl::ModuleIdentification),
        (3, S7Szl::ComponentIdentification),
    ] {
        gate.wait().await;
        let b = tpkt(&mut socket, &S7Request::read_szl(seq, szl), permit).await?;
        parse_szl(&b, seq, szl.id(), &mut fields)?;
    }
    Ok(fields)
}
/// A permit for the protocol tests: leaked so a test can hold one without threading a `Cx`
/// through every call. Test-only; production code always mints its permit from the scan's gate.
#[cfg(test)]
pub(crate) fn test_permit() -> crate::authority::Permit<'static, crate::authority::OtRead> {
    use crate::authority::{Cx, Lease, OtRead};
    use std::sync::OnceLock;
    static GATE: OnceLock<&'static crate::core::Gate> = OnceLock::new();
    static EFFECTIVE: OnceLock<&'static crate::policy::Effective> = OnceLock::new();
    let gate = GATE.get_or_init(|| Box::leak(Box::new(crate::core::Gate::unlimited())));
    let effective =
        EFFECTIVE.get_or_init(|| Box::leak(Box::new(crate::policy::Policy::default().resolve())));
    let cx: &'static mut Cx<'static> =
        Box::leak(Box::new(Cx::new(gate, Lease::unbounded(effective))));
    cx.authorize::<OtRead>(crate::policy::Technique::OtIdentify)
        .expect("the default policy allows OT identification")
}

#[cfg(test)]
mod tests {
    // The protocol functions take a permit; these shims keep the tests readable by minting the
    // shared test permit. They exist only in the test module, so production signatures stay strict.
    async fn modbus_stream(socket: impl Into<OtStream>, unit: u8) -> Result<Fields, String> {
        let permit = test_permit();
        super::modbus_stream(socket, unit, &permit).await
    }
    async fn enip_stream(socket: impl Into<OtStream>) -> Result<Fields, String> {
        let permit = test_permit();
        super::enip_stream(socket, &permit).await
    }
    async fn bacnet(
        target: std::net::SocketAddr,
        log: &std::sync::Arc<crate::sendlog::SentLog>,
    ) -> Result<Option<Fields>, String> {
        let permit = test_permit();
        super::bacnet(target, log, &permit).await
    }
    async fn s7_stream(
        socket: impl Into<OtStream>,
        rack: u8,
        slot: u8,
        gate: &crate::core::Gate,
    ) -> Result<Fields, String> {
        let permit = test_permit();
        super::s7_stream(socket, rack, slot, gate, &permit).await
    }

    use super::*;
    use tokio::{
        io::AsyncWriteExt,
        net::{TcpStream, UdpSocket},
    };
    /// An open OT port that refuses the identification connection is reported to the caller (the
    /// back-off counts it); a protocol error on a connection that worked is not.
    #[test]
    fn identify_reports_open_ports_that_refuse_the_connection() {
        assert!(connect_error(std::io::Error::other("x")).starts_with(CONNECT_FAILED));
        // `identify` also sends the BACnet Who-Is to the fixed port: keep it away from the test
        // that simulates a device there (a plain test, so the lock is not held across an await).
        let _port = crate::core::BACNET_PORT
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // Nothing may listen on 502 here (the lab simulator does on some machines: skip then).
        let Ok(free) = std::net::TcpListener::bind("127.0.0.1:502") else {
            return;
        };
        drop(free);
        let mut h = Host {
            ip: "127.0.0.1".parse().unwrap(),
            responding: true,
            ping: None,
            ttl: None,
            hostname: String::new(),
            mac: String::new(),
            open: vec![502],
            closed: 0,
            unanswered: 0,
            errors: vec![],
            ports_checked: true,
            identity: BTreeMap::new(),
            udp_open: vec![],
            trace: vec![],
        };
        let s = Settings {
            ot: true,
            port_timeout: 1500,
            ..Settings::default()
        };
        // Skip when something took the port after all.
        if std::net::TcpStream::connect("127.0.0.1:502").is_ok() {
            return;
        }
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let failed = runtime.block_on(identify(&mut h, &s, &Gate::unlimited()));
        assert_eq!(failed, [502], "{:?}", h.errors);
        assert!(
            h.errors[0].starts_with("Modbus: connect: "),
            "{:?}",
            h.errors
        );
    }
    #[tokio::test]
    async fn modbus_fragmented_tcp_response() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0; 11];
            socket.read_exact(&mut request).await.unwrap();
            assert_eq!(request, [0x4e, 0x53, 0, 0, 0, 5, 7, 0x2b, 0x0e, 1, 0]);
            for part in [
                &[0x4e, 0x53, 0][..],
                &[0, 0, 13, 7][..],
                &[0x2b, 0x0e, 1, 1, 0, 0, 1, 0, 3, b'P', b'L', b'C'][..],
            ] {
                socket.write_all(part).await.unwrap();
                tokio::task::yield_now().await;
            }
        });
        let fields = modbus_stream(TcpStream::connect(address).await.unwrap(), 7)
            .await
            .unwrap();
        assert_eq!(fields["vendor"], "PLC");
        server.await.unwrap();
    }
    #[test]
    fn modbus_registers_and_coils_decode_exactly_what_was_asked_for() {
        // Holding registers: 3 registers, big-endian, in request order.
        let request = ModbusRequest::read(1, ModbusFunction::ReadHoldingRegisters, 10, 3).unwrap();
        let data =
            parse_modbus_read(&[0x03, 6, 0x00, 0x2a, 0xff, 0xfe, 0x00, 0x01], &request).unwrap();
        assert_eq!(data, ModbusData::Registers(vec![0x002a, 0xfffe, 0x0001]));
        // Coils: bit 0 of the first byte is the first coil, and only the requested count is
        // returned even when the byte holds spare bits.
        let request = ModbusRequest::read(1, ModbusFunction::ReadCoils, 0, 4).unwrap();
        let data = parse_modbus_read(&[0x01, 1, 0b0000_1101], &request).unwrap();
        assert_eq!(data, ModbusData::Bits(vec![true, false, true, true]));
        // An exception reply is an error naming the code, not a reading. Function 0x03 with code
        // 0x02: the high bit of the function byte says "exception".
        let registers =
            ModbusRequest::read(1, ModbusFunction::ReadHoldingRegisters, 10, 3).unwrap();
        let err = parse_modbus_read(&[0x83, 0x02], &registers).unwrap_err();
        assert!(err.contains("exception 2"), "{err}");
        // A reply for another function, a short body and a padded body are all errors.
        assert!(parse_modbus_read(&[0x04, 2, 0, 1], &request).is_err());
        assert!(parse_modbus_read(&[0x03, 2, 0, 1], &request).is_err());
        assert!(parse_modbus_read(&[0x03, 4, 0, 1, 0, 2, 0, 3], &request).is_err());
        // A count of zero bytes is not a valid answer to a one-item read.
        assert!(parse_modbus_read(&[0x03, 0], &request).is_err());
        assert!(parse_modbus_read(&[], &request).is_err());
        // The identification read is not decoded by this parser.
        let id = ModbusRequest::new(1, ModbusFunction::ReadDeviceIdentification);
        assert!(parse_modbus_read(&[0x2b, 0x0e, 1], &id).is_err());
    }
    #[tokio::test]
    async fn modbus_read_stream_validates_the_answered_unit() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0; 12];
            socket.read_exact(&mut request).await.unwrap();
            assert_eq!(request, [0x4e, 0x53, 0, 0, 0, 6, 9, 0x04, 0, 5, 0, 2]);
            // Unit 9, function 0x04, two registers: 0x1234 and 0x5678.
            socket
                .write_all(&[0x4e, 0x53, 0, 0, 0, 7, 9, 0x04, 4, 0x12, 0x34, 0x56, 0x78])
                .await
                .unwrap();
        });
        let request = ModbusRequest::read(9, ModbusFunction::ReadInputRegisters, 5, 2).unwrap();
        let gate = Gate::unlimited();
        let effective = crate::policy::Policy::default().resolve();
        let mut cx =
            crate::authority::Cx::new(&gate, crate::authority::Lease::unbounded(&effective));
        let permit = cx
            .authorize::<crate::authority::OtRead>(crate::policy::Technique::OtContentRead)
            .unwrap();
        let data = modbus_read_stream(TcpStream::connect(address).await.unwrap(), request, &permit)
            .await
            .unwrap();
        assert_eq!(data, ModbusData::Registers(vec![0x1234, 0x5678]));
        server.await.unwrap();
    }

    /// A content read is authorised by `OtContentRead` (what `ot-read` mints), never by the
    /// identification's `OtIdentify`: the reader refuses the wrong permit before it sends.
    #[test]
    fn a_data_read_requires_the_content_read_technique() {
        // `test_permit()` is the identification's permit (OtIdentify).
        let wrong = test_permit();
        let err = require_content_read(&wrong).unwrap_err();
        assert!(
            err.contains("ot-content-read") && err.contains("ot-identify"),
            "{err}"
        );
        let gate = Gate::unlimited();
        let effective = crate::policy::Policy::default().resolve();
        let mut cx =
            crate::authority::Cx::new(&gate, crate::authority::Lease::unbounded(&effective));
        let right = cx
            .authorize::<crate::authority::OtRead>(crate::policy::Technique::OtContentRead)
            .unwrap();
        assert!(require_content_read(&right).is_ok());
    }

    #[tokio::test]
    async fn a_data_read_with_the_identification_permit_sends_nothing() {
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let received = Arc::new(AtomicUsize::new(0));
        let counter = received.clone();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut got = vec![];
            let _ =
                tokio::time::timeout(Duration::from_secs(2), socket.read_to_end(&mut got)).await;
            counter.store(got.len(), SeqCst);
        });
        let request = ModbusRequest::read(1, ModbusFunction::ReadHoldingRegisters, 0, 1).unwrap();
        let permit = test_permit();
        let err = modbus_read_stream(TcpStream::connect(address).await.unwrap(), request, &permit)
            .await
            .unwrap_err();
        assert!(err.contains("ot-content-read"), "{err}");
        server.await.unwrap();
        assert_eq!(received.load(SeqCst), 0, "a request was put on the wire");
        // The `modbus_read` entry point refuses before it even connects.
        let log = Arc::new(SentLog::new());
        let request = ModbusRequest::read(1, ModbusFunction::ReadCoils, 0, 8).unwrap();
        let err = modbus_read("127.0.0.1".parse().unwrap(), request, &permit, &log)
            .await
            .unwrap_err();
        assert!(err.contains("ot-content-read"), "{err}");
        assert!(log.snapshot().is_empty(), "{:?}", log.snapshot());
    }
    #[test]
    fn device_id_and_errors() {
        let f = parse_modbus(&[
            0x2b, 0x0e, 1, 1, 0, 0, 2, 0, 3, b'A', b'B', b'C', 2, 3, b'1', b'.', b'2',
        ])
        .unwrap();
        assert_eq!(f["vendor"], "ABC");
        assert_eq!(f["firmware"], "1.2");
        assert!(parse_modbus(&[0xab, 1]).is_err());
        assert!(parse_modbus(&[0x2b, 0x0e, 1, 1, 0, 0, 1, 0, 50]).is_err());
    }
    #[test]
    fn list_identity_names_the_odva_vendor() {
        let identity = |vendor: u16| {
            let mut v = vec![1, 0];
            v.extend([0u8; 16]);
            v.extend(vendor.to_le_bytes());
            v.extend(14u16.to_le_bytes());
            v.extend(55u16.to_le_bytes());
            v.extend([32, 11, 0, 0]);
            v.extend(7u32.to_le_bytes());
            v.push(4);
            v.extend(b"PLC1");
            v.push(3);
            let mut b = vec![1, 0, 0x0c, 0];
            b.extend((v.len() as u16).to_le_bytes());
            b.extend(v);
            b
        };
        let f = parse_list_identity(&identity(1)).unwrap();
        assert_eq!(f["vendor"], "Rockwell Automation/Allen-Bradley");
        assert_eq!((f["vendor_id"].as_str(), f["name"].as_str()), ("1", "PLC1"));
        // an ID missing from data/cip_vendors.tsv keeps only the number
        let f = parse_list_identity(&identity(65_000)).unwrap();
        assert_eq!(f["vendor_id"], "65000");
        assert!(!f.contains_key("vendor"));
    }
    #[test]
    fn bacnet_identity() {
        let f = parse_bacnet(&[
            0x81, 0x0a, 0, 20, 1, 0, 0x10, 0, 0xc4, 2, 0, 0, 42, 0x22, 5, 0xdc, 0x91, 3, 0x21, 15,
        ])
        .unwrap();
        assert_eq!(f["device_id"], "42");
        assert_eq!(f["vendor_id"], "15");
    }
    const IAM: [u8; 14] = [0x10, 0, 0xc4, 2, 0, 0, 42, 0x22, 5, 0xdc, 0x91, 3, 0x21, 15];
    fn bvlc(control: u8, npci: &[u8]) -> Vec<u8> {
        let mut b = vec![0x81, 0x0a, 0, 0, 1, control];
        b.extend(npci);
        b.extend(IAM);
        let n = b.len() as u16;
        b[2..4].copy_from_slice(&n.to_be_bytes());
        b
    }
    #[test]
    fn bacnet_npci_control_bits() {
        // 0x04 "expecting reply" has no address fields after it.
        assert_eq!(parse_bacnet(&bvlc(0x04, &[])).unwrap()["device_id"], "42");
        // I-Am from a device behind a router: SNET 5, SLEN 1, SADR 0x07.
        let routed = parse_bacnet(&bvlc(0x08, &[0, 5, 1, 7])).unwrap();
        assert_eq!(routed["device_id"], "42");
        // DNET (global broadcast, DLEN 0) plus SNET, then the hop count.
        let both = parse_bacnet(&bvlc(0x28, &[0xff, 0xff, 0, 0, 5, 1, 7, 255])).unwrap();
        assert_eq!(both["vendor_id"], "15");
        // A network layer message is not an I-Am.
        assert!(parse_bacnet(&bvlc(0x80, &[])).is_err());
        // Truncated address specifiers fail cleanly.
        assert!(parse_bacnet(&[0x81, 0x0a, 0, 8, 1, 0x08, 0, 5]).is_err());
    }
    #[tokio::test]
    async fn bacnet_port_unreachable_is_not_an_error() {
        // A port nothing listens on: the ICMP port unreachable (WSAECONNRESET on Windows,
        // ECONNREFUSED elsewhere) means "no BACnet", not a host error.
        let closed = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let target = closed.local_addr().unwrap();
        drop(closed);
        let r = tokio::time::timeout(
            Duration::from_secs(2),
            bacnet(target, &Arc::new(SentLog::new())),
        )
        .await;
        // A timeout (no ICMP delivered on this platform) is silence, left to the caller.
        if let Ok(result) = r {
            assert_eq!(result, Ok(None));
        }
        // And a real answer still parses.
        let device = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = device.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut b = [0u8; 64];
            let (_, from) = device.recv_from(&mut b).await.unwrap();
            device.send_to(&bvlc(0, &[]), from).await.unwrap();
        });
        let f = bacnet(address, &Arc::new(SentLog::new()))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(f["device_id"], "42");
        server.await.unwrap();
    }
    #[test]
    fn bacnet_wait_is_capped() {
        assert_eq!(identify_timeout(47808, 2000), Duration::from_secs(2));
        assert_eq!(identify_timeout(47808, 10000), Duration::from_secs(2));
        assert_eq!(identify_timeout(47808, 300), Duration::from_millis(300));
        assert_eq!(identify_timeout(502, 2000), Duration::from_secs(8));
    }
    /// An S7 SZL read reply (TPKT, COTP, S7 header, parameters, data) with fixed-size records.
    fn szl_reply(seq: u8, id: u8, len: u16, records: &[(u16, &[u8])]) -> Vec<u8> {
        let mut data = vec![0xff, 9, 0, 0, 0, id, 0, 0];
        data.extend(len.to_be_bytes());
        data.extend((records.len() as u16).to_be_bytes());
        for (index, text) in records {
            let mut r = index.to_be_bytes().to_vec();
            r.extend(*text);
            r.resize(usize::from(len), 0);
            data.extend(r);
        }
        let params = [0, 1, 0x12, 8, 0x12, 0x84, 1, seq, 0, 0, 0, 0];
        let mut b = vec![3, 0, 0, 0, 2, 0xf0, 0x80, 0x32, 7, 0, 0, 0, seq];
        b.extend((params.len() as u16).to_be_bytes());
        b.extend((data.len() as u16).to_be_bytes());
        b.extend(params);
        b.extend(data);
        let n = b.len() as u16;
        b[2..4].copy_from_slice(&n.to_be_bytes());
        b
    }
    #[test]
    fn szl_replies_are_parsed_and_bounded() {
        let mut f = Fields::new();
        let reply = szl_reply(3, 0x1c, 34, &[(1, b"PLC_1"), (5, b"S C-X4U")]);
        parse_szl(&reply, 3, 0x1c, &mut f).unwrap();
        assert_eq!(
            (f["name"].as_str(), f["serial"].as_str()),
            ("PLC_1", "S C-X4U")
        );
        let reply = szl_reply(2, 0x11, 28, &[(1, b"6ES7 315-2EH14-0AB0 "), (7, &[0; 23])]);
        parse_szl(&reply, 2, 0x11, &mut f).unwrap();
        assert_eq!(f["order_code"], "6ES7 315-2EH14-0AB0");
        assert!(f.contains_key("firmware"));
        assert!(
            parse_szl(&reply, 3, 0x11, &mut f).is_err(),
            "sequence mismatch"
        );
        assert!(
            parse_szl(&reply, 2, 0x1c, &mut f).is_err(),
            "SZL id mismatch"
        );
        for cut in 0..reply.len() {
            assert!(parse_szl(&reply[..cut], 2, 0x11, &mut f).is_err());
        }
        let mut huge = reply.clone();
        huge[29..31].copy_from_slice(&[0xff, 0xff]); // record count
        assert!(parse_szl(&huge, 2, 0x11, &mut f).is_err());
    }

    // ---- the network halves of the identification, against scripted devices on loopback ----

    use tokio::net::TcpListener;

    /// A TCP device that answers each request it reads with the next scripted reply (then closes).
    async fn scripted(replies: Vec<Vec<u8>>) -> TcpStream {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            for reply in replies {
                let mut b = [0u8; 512];
                if socket.read(&mut b).await.unwrap_or(0) == 0 {
                    return;
                }
                if socket.write_all(&reply).await.is_err() {
                    return;
                }
            }
        });
        TcpStream::connect(address).await.unwrap()
    }

    /// The data of a List Identity reply with one identity item.
    fn identity_body(vendor: u16, name: &[u8]) -> Vec<u8> {
        let mut v = vec![1, 0];
        v.extend([0u8; 16]);
        v.extend(vendor.to_le_bytes());
        v.extend(14u16.to_le_bytes());
        v.extend(55u16.to_le_bytes());
        v.extend([32, 11, 0, 0]);
        v.extend(7u32.to_le_bytes());
        v.push(name.len() as u8);
        v.extend(name);
        v.push(3);
        let mut b = vec![1, 0, 0x0c, 0];
        b.extend((v.len() as u16).to_le_bytes());
        b.extend(v);
        b
    }

    /// The encapsulation header (24 bytes) and body of a List Identity reply.
    fn enip_reply(body: &[u8]) -> Vec<u8> {
        let mut h = vec![0x63, 0];
        h.extend((body.len() as u16).to_le_bytes());
        h.extend([0; 4]); // session handle
        h.extend([0; 4]); // status
        h.extend(EnipRequest::SENDER_CONTEXT);
        h.extend([0; 4]); // options
        h.extend(body);
        h
    }

    #[tokio::test]
    async fn enip_reads_a_list_identity_reply_and_refuses_the_rest() {
        let good = enip_reply(&identity_body(1, b"PLC1"));
        let f = enip_stream(scripted(vec![good.clone()]).await)
            .await
            .unwrap();
        assert_eq!(f["name"], "PLC1");
        assert_eq!(f["vendor"], "Rockwell Automation/Allen-Bradley");
        // Not a List Identity reply (wrong command), a foreign sender context, a non-zero status.
        for (at, value) in [(0usize, 0x65u8), (12, b'X'), (8, 1)] {
            let mut bad = good.clone();
            bad[at] = value;
            let e = enip_stream(scripted(vec![bad]).await).await.unwrap_err();
            assert_eq!(e, "Invalid List Identity header", "byte {at}");
        }
        // A size outside 2..=8192 is never read.
        for size in [0u16, 1, 8193, 60_000] {
            let mut bad = good.clone();
            bad[2..4].copy_from_slice(&size.to_le_bytes());
            let e = enip_stream(scripted(vec![bad]).await).await.unwrap_err();
            assert_eq!(e, "Invalid List Identity size", "size {size}");
        }
        // The device closes in the middle of the reply: an error, not a hang.
        let cut = good[..good.len() - 5].to_vec();
        assert!(enip_stream(scripted(vec![cut]).await).await.is_err());
        // No identity item in a well-formed reply.
        let empty = enip_reply(&[0, 0]);
        assert_eq!(
            enip_stream(scripted(vec![empty]).await).await.unwrap_err(),
            "No identity item returned"
        );
    }

    #[test]
    fn list_identity_malformed_bodies_are_errors() {
        assert_eq!(
            parse_list_identity(&[1]),
            Err("Truncated List Identity".into())
        );
        // One item announced, none present.
        assert_eq!(
            parse_list_identity(&[1, 0]),
            Err("Truncated identity item".into())
        );
        // The item claims more bytes than there are.
        assert_eq!(
            parse_list_identity(&[1, 0, 0x0c, 0, 200, 0, 1, 2]),
            Err("Truncated identity".into())
        );
        // An item of another type is skipped; a short identity is skipped.
        assert_eq!(
            parse_list_identity(&[1, 0, 0x86, 0, 2, 0, 1, 2]),
            Err("No identity item returned".into())
        );
        assert_eq!(
            parse_list_identity(&[1, 0, 0x0c, 0, 2, 0, 1, 2]),
            Err("No identity item returned".into())
        );
        // The product name length runs past the item.
        let mut body = identity_body(1, b"PLC1");
        let name_len_at = body.len() - 6;
        body[name_len_at] = 100;
        assert_eq!(
            parse_list_identity(&body),
            Err("Truncated product name".into())
        );
        // Names are cleaned: control characters and padding disappear.
        let f = parse_list_identity(&identity_body(1, b"  PL\x07C1\0\0")).unwrap();
        assert_eq!(f["name"], "PLC1");
    }

    #[tokio::test]
    async fn modbus_stream_refuses_replies_that_do_not_match() {
        let reply = |header: [u8; 7], body: &[u8]| {
            let mut b = header.to_vec();
            b.extend(body);
            b
        };
        let ok_body = [0x2b, 0x0e, 1, 1, 0, 0, 1, 0, 3, b'P', b'L', b'C'];
        // Wrong transaction id, wrong unit.
        for header in [[0x4e, 0x54, 0, 0, 0, 13, 7], [0x4e, 0x53, 0, 0, 0, 13, 8]] {
            let e = modbus_stream(scripted(vec![reply(header, &ok_body)]).await, 7)
                .await
                .unwrap_err();
            assert_eq!(e, "Mismatched transaction or unit");
        }
        // A length outside 2..=254.
        for length in [0u8, 1] {
            let e = modbus_stream(
                scripted(vec![reply([0x4e, 0x53, 0, 0, 0, length, 7], &[])]).await,
                7,
            )
            .await
            .unwrap_err();
            assert_eq!(e, "Invalid Modbus length");
        }
        let e = modbus_stream(
            scripted(vec![reply([0x4e, 0x53, 0, 0, 1, 0, 7], &[])]).await,
            7,
        )
        .await
        .unwrap_err();
        assert_eq!(e, "Invalid Modbus length", "256 is too long");
        // The device answers with an exception to the identification request.
        let e = modbus_stream(
            scripted(vec![reply([0x4e, 0x53, 0, 0, 0, 3, 7], &[0xab, 1])]).await,
            7,
        )
        .await
        .unwrap_err();
        assert_eq!(e, "Device identification exception 1");
        // The reply stops after the header.
        assert!(
            modbus_stream(
                scripted(vec![reply([0x4e, 0x53, 0, 0, 0, 13, 7], &[0x2b])]).await,
                7
            )
            .await
            .is_err()
        );
        // And the good one still works through the same path.
        let f = modbus_stream(
            scripted(vec![reply([0x4e, 0x53, 0, 0, 0, 13, 7], &ok_body)]).await,
            7,
        )
        .await
        .unwrap();
        assert_eq!(f["vendor"], "PLC");
    }

    #[test]
    fn bacnet_frames_that_are_not_an_i_am_are_refused() {
        let good = bvlc(0, &[]);
        assert!(parse_bacnet(&good).is_ok());
        // Not BVLC type 0x81, not a unicast/broadcast result, wrong length, wrong version,
        // network-layer bit set: all "unsupported".
        for (at, value) in [(0usize, 0x82u8), (1, 0x01), (3, 99), (4, 2), (5, 0x80)] {
            let mut bad = good.clone();
            bad[at] = value;
            assert_eq!(
                parse_bacnet(&bad),
                Err("Unsupported BACnet frame".into()),
                "byte {at}"
            );
        }
        assert!(parse_bacnet(&good[..7]).is_err());
        // Another APDU (an unconfirmed Who-Has, service 1) is not an I-Am.
        let mut other = good.clone();
        other[7] = 1;
        assert_eq!(parse_bacnet(&other), Err("Not an I-Am response".into()));
        // The object is not a device (analog input 42).
        let mut object = good.clone();
        object[9..13].copy_from_slice(&[0, 0, 0, 42]);
        assert_eq!(
            parse_bacnet(&object),
            Err("I-Am object is not a device".into())
        );
        // Tags that are wrong, application-class, too long or missing.
        for (at, value) in [(8usize, 0xd4u8), (8, 0xcc), (8, 0xc5), (13, 0x32)] {
            let mut bad = good.clone();
            bad[at] = value;
            assert!(parse_bacnet(&bad).is_err(), "byte {at} = {value:#x}");
        }
        // Truncated inside the vendor value, and right after the object.
        for keep in [good.len() - 1, 13] {
            let mut cut = good[..keep].to_vec();
            let n = cut.len() as u16;
            cut[2..4].copy_from_slice(&n.to_be_bytes());
            assert!(parse_bacnet(&cut).is_err(), "kept {keep}");
        }
    }

    /// A COTP connection confirm, an S7 setup reply and two SZL replies, as a device sends them.
    fn s7_script() -> Vec<Vec<u8>> {
        let mut confirm = vec![3, 0, 0, 11, 6, 0xd0, 0, 0, 0, 1, 0];
        let n = confirm.len() as u16;
        confirm[2..4].copy_from_slice(&n.to_be_bytes());
        let mut setup = vec![
            3, 0, 0, 0, 2, 0xf0, 0x80, 0x32, 3, 0, 0, 0, 0, 0, 8, 0, 0, 0, 0,
        ];
        setup.extend([0xf0, 0, 0, 1, 0, 1, 0x01, 0xe0]);
        let n = setup.len() as u16;
        setup[2..4].copy_from_slice(&n.to_be_bytes());
        vec![
            confirm,
            setup,
            szl_reply(2, 0x11, 28, &[(1, b"6ES7 315-2EH14-0AB0 "), (7, &[0; 23])]),
            szl_reply(3, 0x1c, 34, &[(1, b"PLC_1"), (5, b"S C-X4U")]),
        ]
    }

    #[tokio::test]
    async fn s7_identification_runs_the_four_exchanges() {
        let gate = Gate::unlimited();
        let f = s7_stream(scripted(s7_script()).await, 0, 2, &gate)
            .await
            .unwrap();
        assert_eq!(f["order_code"], "6ES7 315-2EH14-0AB0");
        assert_eq!(f["name"], "PLC_1");
        assert_eq!(f["serial"], "S C-X4U");
        // A connection refused at the COTP level (0xd2 is a disconnect request).
        let mut script = s7_script();
        script[0][5] = 0xd2;
        let e = s7_stream(scripted(script).await, 0, 2, &gate)
            .await
            .unwrap_err();
        assert_eq!(e, "COTP connection refused");
        // Setup rejected (error class 0x81).
        let mut script = s7_script();
        script[1][17] = 0x81;
        let e = s7_stream(scripted(script).await, 0, 2, &gate)
            .await
            .unwrap_err();
        assert_eq!(e, "S7 setup rejected");
        // Something that is not TPKT, and a TPKT that claims too much or too little.
        for head in [[9u8, 9, 0, 11], [3, 0, 0, 3], [3, 0, 0x30, 0]] {
            let mut script = s7_script();
            script[0][..4].copy_from_slice(&head);
            let e = s7_stream(scripted(script).await, 0, 2, &gate)
                .await
                .unwrap_err();
            assert_eq!(e, "Invalid TPKT", "{head:?}");
        }
        // The second SZL reply is for another sequence number.
        let mut script = s7_script();
        script[3] = szl_reply(9, 0x1c, 34, &[(1, b"PLC_1")]);
        assert!(
            s7_stream(scripted(script).await, 0, 2, &gate)
                .await
                .is_err()
        );
        // The device goes away after the connect: an error, not a hang.
        assert!(
            s7_stream(scripted(s7_script()[..1].to_vec()).await, 0, 2, &gate)
                .await
                .is_err()
        );
        // A rack or slot outside the S7 range is refused before anything is sent.
        for (rack, slot) in [(8u8, 0u8), (0, 32)] {
            let e = s7_stream(scripted(vec![]).await, rack, slot, &gate)
                .await
                .unwrap_err();
            assert_eq!(e, "S7 rack must be 0–7 and slot 0–31");
        }
    }

    fn quiet_host(open: Vec<u16>, responding: bool) -> Host {
        Host {
            ip: "127.0.0.1".parse().unwrap(),
            responding,
            ping: None,
            ttl: None,
            hostname: String::new(),
            mac: String::new(),
            open,
            closed: 0,
            unanswered: 0,
            errors: vec![],
            ports_checked: true,
            identity: BTreeMap::new(),
            udp_open: vec![],
            trace: vec![],
        }
    }

    /// What `identify` does not send: no TCP request to a closed port, no FINS or KNX datagram to
    /// a host that answered nothing, and no second MQTT CONNECT when service detection has sent
    /// the probe's one.
    #[test]
    fn identify_leaves_out_what_would_be_pointless_or_a_duplicate() {
        let _port = crate::core::BACNET_PORT
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        // Ports not open: no TCP identification at all; a silent host: no FINS or KNX.
        let mut h = quiet_host(vec![80, 8080], false);
        let s = Settings {
            ot: true,
            port_timeout: 600,
            ..Settings::default()
        };
        let gate = Gate::unlimited();
        let failed = runtime.block_on(identify(&mut h, &s, &gate));
        assert!(failed.is_empty() && h.errors.is_empty(), "{:?}", h.errors);
        let sent = gate.log().snapshot();
        assert!(
            sent.iter().all(|p| p.kind != PacketKind::TcpConnect),
            "{sent:?}"
        );
        // MQTT open, but services is on: the probe has sent the CONNECT, so no attempt here.
        let mut h = quiet_host(vec![1883], true);
        let s = Settings {
            services: true,
            ..s
        };
        let gate = Gate::unlimited();
        let failed = runtime.block_on(identify(&mut h, &s, &gate));
        assert!(failed.is_empty(), "{:?}", h.errors);
        assert!(
            !h.errors.iter().any(|e| e.starts_with("MQTT")),
            "{:?}",
            h.errors
        );
        assert!(
            gate.log()
                .snapshot()
                .iter()
                .all(|p| p.kind != PacketKind::TcpConnect)
        );
    }
}
