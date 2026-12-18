// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! The wire plane (PLAN.md W2): the choke points where the engine puts bytes on a socket.
//!
//! Today this module holds [`write_all`] — the async socket write every sender uses — and the
//! [`census`] that lists the send sites which have not moved here yet. Each function takes a
//! [`crate::authority::Permit`]: a caller cannot write without one, and the permit's class says
//! what the write is.
//!
//! The migration is incremental and ratcheted: [`census::MIGRATED`] names the files that are done
//! and a test fails if one of them loses its permit parameter. The census's allow-list is
//! enforced and **has no gaps**: every sender in the engine takes a permit, a raw-capture class or
//! an `Allowed` token (the borrow-free form, for code that runs on a blocking thread).
use crate::authority::Permit;
use tokio::io::{AsyncWrite, AsyncWriteExt};

pub mod census;

/// Writes `buf` to `stream`. The permit is the authority for the write; its class is whatever the
/// caller obtained, and the caller is what makes the class honest (an identification request takes
/// `Observe`, a `web mutate` round trip takes `Mutate`, an OT request takes `OtRead`). The class
/// cannot be narrowed here because the same helper serves all three, but the *technique* is not
/// trusted either: it was checked against the run's `--only`/`--skip`/credential dial at the mint
/// (see `authority::Selection`), so a permit for a technique the operator switched off cannot be
/// minted at all.
pub async fn write_all<C, S>(
    stream: &mut S,
    buf: &[u8],
    _permit: &Permit<'_, C>,
) -> std::io::Result<()>
where
    C: crate::authority::Class,
    S: AsyncWrite + Unpin,
{
    stream.write_all(buf).await
}

/// Writes `buf` to a blocking stream. The same rule as [`write_all`] for the code that is not
/// async — the notification sinks deliver from a synchronous monitor cycle.
pub fn write_all_sync<C, W>(
    writer: &mut W,
    buf: &[u8],
    _permit: &Permit<'_, C>,
) -> std::io::Result<()>
where
    C: crate::authority::Class,
    W: std::io::Write,
{
    std::io::Write::write_all(writer, buf)
}

/// Sends one UDP datagram to `addr` on an unconnected socket: the `send_to` chokepoint.
pub fn udp_send_to(
    socket: &std::net::UdpSocket,
    buf: &[u8],
    addr: std::net::SocketAddr,
    _allowed: crate::authority::Allowed,
) -> std::io::Result<usize> {
    socket.send_to(buf, addr)
}

/// Sends on a `socket2` socket, which is how the raw-ICMP and traceroute paths write.
#[cfg(not(windows))]
pub fn socket_send_to(
    socket: &socket2::Socket,
    buf: &[u8],
    addr: &socket2::SockAddr,
    _allowed: crate::authority::Allowed,
) -> std::io::Result<usize> {
    socket.send_to(buf, addr)
}

/// Sends one UDP datagram on a connected socket. Same rule as [`write_all`]: the permit is the
/// authority, and this form accepts the `Observe` class only (the UDP senders are probes).
pub fn udp_send(
    socket: &std::net::UdpSocket,
    buf: &[u8],
    _permit: &Permit<'_, crate::authority::Observe>,
) -> std::io::Result<usize> {
    socket.send(buf)
}

/// A connected-socket send carrying an [`crate::authority::Allowed`] token, for the code that runs
/// on a blocking thread and cannot hold a borrowed permit.
pub fn udp_send_allowed(
    socket: &std::net::UdpSocket,
    buf: &[u8],
    _allowed: crate::authority::Allowed,
) -> std::io::Result<usize> {
    socket.send(buf)
}

/// The async form of [`udp_send`], for any permit class: the permit is the authority and its class
/// is whatever the caller obtained.
pub async fn udp_send_async<C>(
    socket: &tokio::net::UdpSocket,
    buf: &[u8],
    _permit: &Permit<'_, C>,
) -> std::io::Result<usize>
where
    C: crate::authority::Class,
{
    socket.send(buf).await
}
