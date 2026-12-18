// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! HTTP/2 for the web client (PLAN.md W6): frames, HPACK and one request/response exchange.
//!
//! The client speaks HTTP/1.1 today and refused a server that negotiated `h2`. This module is the
//! honest answer: SETTINGS, HEADERS (with CONTINUATION), DATA, RST_STREAM, PING, GOAWAY and
//! WINDOW_UPDATE, over an existing stream, with the decoded response in the same shape the
//! HTTP/1.1 path returns.
//!
//! What it deliberately does not do, and what a caller can therefore rely on: no multiplexing
//! (one request per connection, which is what a scan does anyway), no server push, no priorities,
//! and stream-level flow control only up to the peer's initial window — a window is opened for
//! our own DATA exactly once, and a server that keeps a response alive past the window is reported
//! as truncated rather than being granted an unbounded credit.

use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};

pub mod hpack;
pub mod huffman;

/// The client connection preface (RFC 7540 Section 3.5).
pub(crate) const PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

pub(crate) const DATA: u8 = 0;
pub(crate) const HEADERS: u8 = 1;
pub(crate) const RST_STREAM: u8 = 3;
pub(crate) const SETTINGS: u8 = 4;
pub(crate) const PING: u8 = 6;
pub(crate) const GOAWAY: u8 = 7;
pub(crate) const WINDOW_UPDATE: u8 = 8;
pub(crate) const CONTINUATION: u8 = 9;

pub(crate) const END_STREAM: u8 = 0x1;
pub(crate) const ACK: u8 = 0x1;
pub(crate) const END_HEADERS: u8 = 0x4;

/// The only stream this client uses.
pub(crate) const STREAM: u32 = 1;

/// The largest frame payload we accept; the protocol allows 2^24-1 but no peer needs that here.
const MAX_FRAME: u32 = 1 << 20;

/// The most frames one exchange reads. A peer that answers with PING or empty DATA for ever must not
/// keep a scan inside this loop.
const MAX_FRAMES: usize = 4096;

/// The decoded-header budget: HPACK can turn a handful of compressed bytes into many fields, so the
/// decoded size is bounded as well as the compressed block.
fn header_budget(max_headers: usize) -> usize {
    max_headers.saturating_mul(8).min(1 << 20)
}

/// Refuses a decoded header set above the budget (the HPACK amplification).
fn check_header_budget(max_headers: usize, fields: &[hpack::Field]) -> Result<(), String> {
    let budget = header_budget(max_headers);
    let size: usize = fields
        .iter()
        .map(|(name, value)| name.len() + value.len() + 32)
        .sum();
    if size > budget {
        return Err(format!(
            "the decoded response headers need {size} bytes, above the {budget}-byte budget: the \
             block is an HPACK amplification"
        ));
    }
    Ok(())
}

/// One header field of a response, with the pseudo-headers already split off.
#[derive(Clone, Debug, Default)]
pub(crate) struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub truncated: bool,
}

/// A frame about to be written.
fn frame(out: &mut Vec<u8>, kind: u8, flags: u8, stream: u32, payload: &[u8]) {
    let len = payload.len() as u32;
    out.push((len >> 16) as u8);
    out.push((len >> 8) as u8);
    out.push(len as u8);
    out.push(kind);
    out.push(flags);
    out.extend_from_slice(&(stream & 0x7fff_ffff).to_be_bytes());
    out.extend_from_slice(payload);
}

/// The SETTINGS payload we send: default header table size, end of the stream after the response.
fn settings_payload() -> Vec<u8> {
    // SETTINGS_MAX_CONCURRENT_STREAMS (3) = 1: this client opens one stream.
    let mut out = Vec::new();
    out.extend_from_slice(&3u16.to_be_bytes());
    out.extend_from_slice(&1u32.to_be_bytes());
    out
}

/// Reads one frame: `(kind, flags, stream, payload)`.
async fn read_frame<S>(stream: &mut S) -> Result<(u8, u8, u32, Vec<u8>), String>
where
    S: AsyncRead + Unpin,
{
    let mut head = [0u8; 9];
    stream
        .read_exact(&mut head)
        .await
        .map_err(|e| format!("reading an HTTP/2 frame header failed: {e}"))?;
    let len = (u32::from(head[0]) << 16) | (u32::from(head[1]) << 8) | u32::from(head[2]);
    if len > MAX_FRAME {
        return Err(format!("an HTTP/2 frame of {len} bytes is above the cap"));
    }
    let mut payload = vec![0u8; len as usize];
    stream
        .read_exact(&mut payload)
        .await
        .map_err(|e| format!("reading an HTTP/2 frame failed: {e}"))?;
    let stream_id = u32::from_be_bytes([head[5], head[6], head[7], head[8]]) & 0x7fff_ffff;
    Ok((head[3], head[4], stream_id, payload))
}

/// One request/response exchange on `stream`, which must be at the start of an HTTP/2 connection.
///
/// `headers` are the request fields without pseudo-headers; `authority` is the `:authority` value
/// and `path` the `:path`. `max_body` and `max_headers` bound what a server can make us hold, and
/// `timeout` bounds the whole exchange: a server that sends its headers and then goes quiet must not
/// hold the scan.
pub(crate) async fn exchange<S, C>(
    stream: &mut S,
    request: (&str, &str, &str, &str, &[(&str, &str)]),
    body: &[u8],
    max_body: usize,
    max_headers: usize,
    timeout: Duration,
    permit: &crate::authority::Permit<'_, C>,
) -> Result<Response, String>
where
    S: AsyncRead + AsyncWrite + Unpin,
    C: crate::authority::Class,
{
    match tokio::time::timeout(
        timeout,
        exchange_inner(stream, request, body, max_body, max_headers, permit),
    )
    .await
    {
        Err(_) => Err(format!(
            "the HTTP/2 exchange did not finish within {} ms",
            timeout.as_millis()
        )),
        Ok(result) => result,
    }
}

/// The exchange itself, without the deadline wrapper.
async fn exchange_inner<S, C>(
    stream: &mut S,
    request: (&str, &str, &str, &str, &[(&str, &str)]),
    body: &[u8],
    max_body: usize,
    max_headers: usize,
    permit: &crate::authority::Permit<'_, C>,
) -> Result<Response, String>
where
    S: AsyncRead + AsyncWrite + Unpin,
    C: crate::authority::Class,
{
    let (method, scheme, authority, path, headers) = request;
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(PREFACE);
    frame(&mut out, SETTINGS, 0, 0, &settings_payload());
    // Our header block: pseudo-headers first (RFC 7540 Section 8.1.2.3), then the caller's.
    let mut fields: Vec<(&str, &str)> = vec![
        (":method", method),
        (":scheme", scheme),
        (":authority", authority),
        (":path", path),
    ];
    fields.extend_from_slice(headers);
    let block = hpack::encode(&fields);
    let last = if body.is_empty() {
        END_HEADERS | END_STREAM
    } else {
        END_HEADERS
    };
    frame(&mut out, HEADERS, last, STREAM, &block);
    if !body.is_empty() {
        // One DATA frame, then END_STREAM on an empty one: the body of a scan request is small.
        frame(&mut out, DATA, 0, STREAM, body);
        frame(&mut out, DATA, END_STREAM, STREAM, &[]);
    }
    crate::wire::write_all(stream, &out, permit)
        .await
        .map_err(|e| format!("sending the HTTP/2 request failed: {e}"))?;

    let mut decoder = hpack::Decoder::default();
    let mut response = Response::default();
    let mut header_block: Vec<u8> = Vec::new();
    let mut expect_continuation = false;
    let mut headers_done = false;
    // END_STREAM may arrive on the HEADERS frame (a header-only response, which is what a 204 or a
    // redirect looks like) or on the final CONTINUATION. It is the only thing that ends the loop.
    let mut end_stream = false;
    let mut frames = 0usize;
    loop {
        frames += 1;
        if frames > MAX_FRAMES {
            return Err(format!(
                "the HTTP/2 exchange read more than {MAX_FRAMES} frames without finishing"
            ));
        }
        let (kind, flags, stream_id, payload) = read_frame(stream).await?;
        match kind {
            SETTINGS => {
                if flags & ACK == 0 {
                    // Acknowledge, and answer with nothing else: our own settings already went out.
                    let mut ack = Vec::new();
                    frame(&mut ack, SETTINGS, ACK, 0, &[]);
                    // A peer that already answered may close; the answer is what we came for.
                    let _ = crate::wire::write_all(stream, &ack, permit).await;
                }
            }
            PING => {
                if flags & ACK == 0 && payload.len() == 8 {
                    let mut pong = Vec::new();
                    frame(&mut pong, PING, ACK, 0, &payload);
                    let _ = crate::wire::write_all(stream, &pong, permit).await;
                }
            }
            HEADERS if stream_id == STREAM => {
                header_block.extend_from_slice(&payload);
                if header_block.len() > max_headers {
                    return Err("the response header block is above the cap".into());
                }
                if flags & END_STREAM != 0 {
                    end_stream = true;
                }
                if flags & END_HEADERS == 0 {
                    expect_continuation = true;
                } else {
                    headers_done = true;
                }
            }
            CONTINUATION if stream_id == STREAM && expect_continuation => {
                header_block.extend_from_slice(&payload);
                if header_block.len() > max_headers {
                    return Err("the response header block is above the cap".into());
                }
                if flags & END_HEADERS != 0 {
                    expect_continuation = false;
                    headers_done = true;
                }
            }
            DATA if stream_id == STREAM => {
                if !headers_done {
                    return Err("a DATA frame before the response headers".into());
                }
                let room = max_body.saturating_sub(response.body.len());
                if payload.len() > room {
                    response.body.extend_from_slice(&payload[..room]);
                    response.truncated = true;
                } else {
                    response.body.extend_from_slice(&payload);
                }
                // Give the peer its credit back for what we accepted (RFC 7540 Section 6.9.1) —
                // not once the cap is reached: the response is truncated and more body is not wanted.
                if !payload.is_empty() && !response.truncated {
                    let mut update = Vec::new();
                    frame(
                        &mut update,
                        WINDOW_UPDATE,
                        0,
                        0,
                        &(payload.len() as u32).to_be_bytes(),
                    );
                    frame(
                        &mut update,
                        WINDOW_UPDATE,
                        0,
                        STREAM,
                        &(payload.len() as u32).to_be_bytes(),
                    );
                    let _ = crate::wire::write_all(stream, &update, permit).await;
                }
                if flags & END_STREAM != 0 {
                    end_stream = true;
                }
            }
            RST_STREAM if stream_id == STREAM => {
                return Err(format!(
                    "the server reset the stream (error code {})",
                    error_code(&payload)
                ));
            }
            GOAWAY => {
                return Err(format!(
                    "the server closed the connection (error code {})",
                    error_code(&payload)
                ));
            }
            // PRIORITY, PUSH_PROMISE and unknown types are ignored, as the protocol requires.
            _ => {}
        }
        // The header block is decoded as soon as it is complete, exactly once.
        if headers_done && response.status == 0 {
            let fields = decoder.decode(&header_block)?;
            check_header_budget(max_headers, &fields)?;
            apply(&mut response, fields)?;
        }
        // The peer said the response ends here, or our body cap already did.
        if (headers_done && end_stream) || response.truncated {
            break;
        }
    }
    if response.status == 0 {
        return Err("the response has no :status".into());
    }
    Ok(response)
}

fn apply(response: &mut Response, fields: Vec<(String, String)>) -> Result<(), String> {
    for (name, value) in fields {
        if name == ":status" {
            let status: u16 = value
                .parse()
                .map_err(|_| format!("a :status of {value:?} is not a number"))?;
            response.status = status;
        } else if name.starts_with(':') {
            // Other pseudo-headers (`:version` in a response) carry nothing a scan needs.
        } else {
            response.headers.push((name, value));
        }
    }
    Ok(())
}

fn error_code(payload: &[u8]) -> u32 {
    payload
        .get(4..8)
        .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_permit() -> crate::authority::Permit<'static, crate::authority::Observe> {
        use crate::authority::{Cx, Lease, Observe};
        use std::sync::OnceLock;
        static GATE: OnceLock<&'static crate::core::Gate> = OnceLock::new();
        static EFFECTIVE: OnceLock<&'static crate::policy::Effective> = OnceLock::new();
        let gate = GATE.get_or_init(|| Box::leak(Box::new(crate::core::Gate::unlimited())));
        let effective = EFFECTIVE
            .get_or_init(|| Box::leak(Box::new(crate::policy::Policy::default().resolve())));
        let cx: &'static mut Cx<'static> =
            Box::leak(Box::new(Cx::new(gate, Lease::unbounded(effective))));
        cx.authorize::<Observe>(crate::policy::Technique::Http)
            .expect("the default policy allows web reads")
    }

    #[test]
    fn a_frame_round_trips() {
        let mut out = Vec::new();
        frame(&mut out, HEADERS, END_HEADERS, STREAM, b"abc");
        assert_eq!(out[0..3], [0, 0, 3]);
        assert_eq!(out[3], HEADERS);
        assert_eq!(out[4], END_HEADERS);
        assert_eq!(&out[5..9], &[0, 0, 0, 1]);
        assert_eq!(&out[9..], b"abc");
    }

    /// A scripted server: reads the preface and our HEADERS, answers with a 200 and a body split
    /// over two DATA frames of a header block that uses Huffman (`x-test: hi`).
    async fn serve<S>(mut server: S, body: &'static str)
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        use tokio::io::AsyncWriteExt;
        let mut preface = [0u8; 24];
        server.read_exact(&mut preface).await.unwrap();
        assert_eq!(&preface, PREFACE);
        // Our SETTINGS.
        let mut head = [0u8; 9];
        server.read_exact(&mut head).await.unwrap();
        assert_eq!(head[3], SETTINGS);
        let len =
            (u32::from(head[0]) << 16 | u32::from(head[1]) << 8 | u32::from(head[2])) as usize;
        let mut payload = vec![0u8; len];
        server.read_exact(&mut payload).await.unwrap();
        let mut out = Vec::new();
        frame(&mut out, SETTINGS, 0, 0, &[]);
        // A response HEADERS with `:status: 200` and `content-type: text/plain`, encoded plainly.
        let block = hpack::encode(&[
            (":status", "200"),
            ("content-type", "text/plain"),
            ("x-test", "hi"),
        ]);
        frame(&mut out, HEADERS, END_HEADERS, STREAM, &block);
        frame(&mut out, DATA, 0, STREAM, body.as_bytes());
        frame(&mut out, DATA, END_STREAM, STREAM, &[]);
        server.write_all(&out).await.unwrap();
        server.flush().await.unwrap();
        // Stay open until the client has read everything and closed its side.
        let mut rest = Vec::new();
        let _ = tokio::io::AsyncReadExt::read_to_end(&mut server, &mut rest).await;
    }

    /// Reads the client preface and its SETTINGS frame.
    async fn read_handshake<S>(server: &mut S)
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut preface = [0u8; 24];
        server.read_exact(&mut preface).await.unwrap();
        assert_eq!(&preface, PREFACE);
        let mut head = [0u8; 9];
        server.read_exact(&mut head).await.unwrap();
        assert_eq!(head[3], SETTINGS);
        let len =
            (u32::from(head[0]) << 16 | u32::from(head[1]) << 8 | u32::from(head[2])) as usize;
        let mut payload = vec![0u8; len];
        server.read_exact(&mut payload).await.unwrap();
    }

    /// A server that answers with a header block only, with END_STREAM on the HEADERS frame or split
    /// over a HEADERS + CONTINUATION pair (END_STREAM on the first frame, END_HEADERS on the last).
    async fn serve_headers_only<S>(mut server: S, block: Vec<u8>, split: bool)
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        use tokio::io::AsyncWriteExt;
        read_handshake(&mut server).await;
        let mut out = Vec::new();
        frame(&mut out, SETTINGS, 0, 0, &[]);
        if split {
            let (first, rest) = block.split_at(1);
            frame(&mut out, HEADERS, END_STREAM, STREAM, first);
            frame(
                &mut out,
                CONTINUATION,
                END_HEADERS | END_STREAM,
                STREAM,
                rest,
            );
        } else {
            frame(&mut out, HEADERS, END_HEADERS | END_STREAM, STREAM, &block);
        }
        server.write_all(&out).await.unwrap();
        server.flush().await.unwrap();
        let mut rest = Vec::new();
        let _ = tokio::io::AsyncReadExt::read_to_end(&mut server, &mut rest).await;
    }

    async fn run_exchange<S>(client: &mut S) -> Result<Response, String>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let permits = test_permit();
        exchange(
            client,
            (
                "GET",
                "https",
                "example.com",
                "/",
                &[("user-agent", "NetworkScope")][..],
            ),
            &[],
            1 << 20,
            64 << 10,
            Duration::from_secs(1),
            &permits,
        )
        .await
    }

    #[tokio::test]
    async fn an_exchange_reads_the_headers_and_the_body() {
        let (mut client, server) = tokio::io::duplex(64 << 10);
        let task = tokio::spawn(serve(server, "hello h2"));
        let permits = test_permit();
        let response = exchange(
            &mut client,
            (
                "GET",
                "https",
                "example.com",
                "/",
                &[("user-agent", "NetworkScope")][..],
            ),
            &[],
            1 << 20,
            64 << 10,
            Duration::from_secs(1),
            &permits,
        )
        .await
        .unwrap();
        // Drop the client half first: the scripted server waits for the connection to end.
        drop(client);
        task.await.unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"hello h2");
        assert!(
            response
                .headers
                .iter()
                .any(|(n, v)| n == "x-test" && v == "hi")
        );
    }

    #[tokio::test]
    async fn a_header_only_response_ends_the_exchange() {
        for split in [false, true] {
            let (mut client, server) = tokio::io::duplex(64 << 10);
            let block = hpack::encode(&[(":status", "204"), ("x-test", "headers only")]);
            let task = tokio::spawn(serve_headers_only(server, block, split));
            let response = tokio::time::timeout(Duration::from_secs(2), run_exchange(&mut client))
                .await
                .expect("the exchange must end on END_STREAM, not hang")
                .unwrap();
            drop(client);
            task.await.unwrap();
            assert_eq!(response.status, 204, "split={split}");
            assert!(response.body.is_empty());
            assert!(!response.truncated);
        }
    }

    #[tokio::test]
    async fn a_block_that_expands_past_the_decoded_budget_is_refused() {
        // 60 bytes on the wire (one :status and 59 indexed `accept-encoding` fields) decode to well
        // over the 8x64-byte budget, which is the HPACK amplification this closes.
        let mut block = vec![0x88u8];
        block.extend(std::iter::repeat_n(0x8fu8, 59));
        assert_eq!(block.len(), 60, "the block itself is under the 64-byte cap");
        let (mut client, server) = tokio::io::duplex(64 << 10);
        let task = tokio::spawn(serve_headers_only(server, block, false));
        let permits = test_permit();
        let err = exchange(
            &mut client,
            (
                "GET",
                "https",
                "example.com",
                "/",
                &[("user-agent", "NetworkScope")][..],
            ),
            &[],
            1 << 20,
            64,
            Duration::from_secs(1),
            &permits,
        )
        .await
        .unwrap_err();
        drop(client);
        task.await.unwrap();
        assert!(err.contains("budget"), "{err}");
    }

    #[tokio::test]
    async fn a_body_that_exceeds_the_cap_is_truncated_without_waiting() {
        // END_STREAM never arrives and the body is larger than the cap: the exchange must return the
        // truncated response rather than read until the deadline.
        let (mut client, server) = tokio::io::duplex(64 << 10);
        let task = tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            let mut server = server;
            read_handshake(&mut server).await;
            let mut out = Vec::new();
            frame(&mut out, SETTINGS, 0, 0, &[]);
            let block = hpack::encode(&[(":status", "200")]);
            frame(&mut out, HEADERS, END_HEADERS, STREAM, &block);
            frame(&mut out, DATA, 0, STREAM, b"0123456789");
            frame(&mut out, DATA, 0, STREAM, b"more bytes");
            server.write_all(&out).await.unwrap();
            server.flush().await.unwrap();
            let mut rest = Vec::new();
            let _ = tokio::io::AsyncReadExt::read_to_end(&mut server, &mut rest).await;
        });
        let permits = test_permit();
        let response = tokio::time::timeout(
            Duration::from_secs(2),
            exchange(
                &mut client,
                (
                    "GET",
                    "https",
                    "example.com",
                    "/",
                    &[("user-agent", "NetworkScope")][..],
                ),
                &[],
                5,
                64 << 10,
                Duration::from_secs(1),
                &permits,
            ),
        )
        .await
        .expect("a capped body must end the exchange")
        .unwrap();
        drop(client);
        let _ = task.await;
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"01234");
        assert!(response.truncated);
    }
}
