// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! Transport and pivoting (PLAN.md W4): reaching a segment through a chain of SOCKS5 proxies.
//!
//! A pivot is how a scanner gets into a network it was not placed in. That makes it a traversal of
//! a trust boundary, not an observation: every hop is an [`crate::policy::Hazard::Traverse`] action
//! and [`dial`] will not run without a permit of that class. The permit is threaded into the
//! function rather than checked by the caller so a new caller cannot forget it.
//!
//! # Routes
//!
//! A route is an ordered list of proxies, nearest first:
//!
//! ```text
//! socks5://10.0.0.5:1080                      one hop
//! socks5://10.0.0.5:1080,socks5://10.0.0.9:1080   the far hop is reached through the near one
//! ```
//!
//! Only SOCKS5 without authentication is supported. A proxy that offers only username/password is
//! refused with a message that says so, rather than silently downgrading to a different protocol.
//!
//! The protocol work is deliberately small: one greeting, one CONNECT per hop, and the reply codes
//! translated into sentences. UDP ASSOCIATE and BIND are not implemented: a scan over a pivot is
//! TCP, and a UDP path that cannot be tested is worse than an absent one.
use crate::authority::{Permit, Traverse};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

/// One proxy in a route.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Hop {
    /// `host:port` of the proxy.
    pub addr: String,
    /// The user name for SOCKS5 username/password authentication, when the proxy needs one. The
    /// password is never part of the route: it is read from the environment variable named by
    /// [`PASSWORD_ENV`] at connect time.
    #[serde(default)]
    pub user: Option<String>,
}

/// The environment variable the SOCKS5 password is read from. A password on the command line would
/// be visible in the process list and the shell history, which is the same rule the vault follows.
pub const PASSWORD_ENV: &str = "NETWORK_SCOPE_SOCKS_PASSWORD";

/// An ordered chain of proxies, nearest first.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Route {
    hops: Vec<Hop>,
}

impl Route {
    /// A route with no proxy: the direct connection, i.e. the program's normal behaviour.
    pub fn direct() -> Self {
        Self { hops: vec![] }
    }
    /// Parses `socks5://host:port[,socks5://host:port]`. An empty string is the direct route.
    pub fn parse(spec: &str) -> Result<Self, String> {
        let spec = spec.trim();
        if spec.is_empty() {
            return Ok(Self::direct());
        }
        let mut hops = vec![];
        for part in spec.split(',') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            let Some(rest) = part.strip_prefix("socks5://") else {
                return Err(format!(
                    "{part} is not a SOCKS5 hop; use socks5://HOST:PORT (only SOCKS5 without \
                     authentication is supported)"
                ));
            };
            if !rest.contains(':') {
                return Err(format!("{part} has no port; use socks5://HOST:PORT"));
            }
            let port = rest.rsplit(':').next().unwrap_or_default();
            let port: u16 = port
                .parse()
                .map_err(|_| format!("{part} does not name a port between 1 and 65535"))?;
            if port == 0 {
                return Err(format!("{part} names port 0"));
            }
            let host = &rest[..rest.len() - port.to_string().len() - 1];
            if host.is_empty() {
                return Err(format!("{part} has no host"));
            }
            let (user, host) = match host.split_once('@') {
                Some((user, host)) => {
                    if user.is_empty() {
                        return Err(format!("{part} has an empty user name"));
                    }
                    if user.contains(':') {
                        return Err(format!(
                            "{part} contains a password: the route never carries one; set \
                             {PASSWORD_ENV} in the environment instead"
                        ));
                    }
                    if !user
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
                    {
                        return Err(format!(
                            "{part}: the user name has characters a proxy will not accept"
                        ));
                    }
                    (Some(user.to_string()), host)
                }
                None => (None, host),
            };
            if host.is_empty() {
                return Err(format!("{part} has no host"));
            }
            hops.push(Hop {
                addr: format!("{host}:{port}"),
                user,
            });
        }
        if hops.len() > 8 {
            return Err(
                "a route is limited to 8 hops; a longer chain is a sign of a design problem".into(),
            );
        }
        Ok(Self { hops })
    }
    pub fn is_direct(&self) -> bool {
        self.hops.is_empty()
    }
    pub fn hops(&self) -> &[Hop] {
        &self.hops
    }
    /// A one-line description for the report and the dry run.
    pub fn describe(&self) -> String {
        // `describe` is printed; it names the user and never the password.
        if self.is_direct() {
            return "direct".into();
        }
        format!(
            "through {}",
            self.hops
                .iter()
                .map(|h| match &h.user {
                    Some(user) => format!("{user}@{}", h.addr),
                    None => h.addr.clone(),
                })
                .collect::<Vec<_>>()
                .join(" -> ")
        )
    }
}

/// What a route check found.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Check {
    pub route: String,
    pub target: String,
    pub hops: usize,
    /// Round-trip milliseconds for the whole chain (connect plus every CONNECT).
    pub millis: u64,
}

/// Opens a TCP connection to `target`, through `route`.
///
/// The permit is the authority for the traversal and must be of the `Traverse` class. A refused
/// permit is a caller bug (this function has no policy of its own); the policy check happens when
/// the permit is minted.
pub async fn dial(
    route: &Route,
    target: &str,
    timeout: Duration,
    permit: &Permit<'_, Traverse>,
) -> Result<TcpStream, String> {
    let technique = permit.technique();
    let mut stream = connect_to(
        &route
            .hops
            .first()
            .map_or(target.to_string(), |h| h.addr.clone()),
        timeout,
    )
    .await
    .map_err(|e| {
        if route.is_direct() {
            e
        } else {
            format!(
                "{} (first hop {}): {e}",
                route.describe(),
                route.hops[0].addr
            )
        }
    })?;
    // Each CONNECT turns the stream into a pipe to the next hop; the last one is the target.
    for hop in route.hops.iter().skip(1) {
        let credentials = credentials(hop)?;
        socks5_connect(
            &mut stream,
            &hop.addr,
            timeout,
            credentials.as_ref().map(|(u, p)| (u.as_str(), p.as_str())),
        )
        .await
        .map_err(|e| {
            format!(
                "the proxy {} could not reach the next hop {}: {e}",
                route.hops[0].addr, hop.addr
            )
        })?;
    }
    if !route.is_direct() {
        let via = route
            .hops
            .last()
            .map(|h| h.addr.as_str())
            .unwrap_or_default()
            .to_string();
        let last = route.hops.last().ok_or("the route has no hop")?;
        let credentials = credentials(last)?;
        socks5_connect(
            &mut stream,
            target,
            timeout,
            credentials.as_ref().map(|(u, p)| (u.as_str(), p.as_str())),
        )
        .await
        .map_err(|e| format!("the proxy {via} refused the connection to {target}: {e}"))?;
    }
    let _ = technique;
    Ok(stream)
}

/// Dial and close: proves the whole chain reaches the target without keeping the connection.
pub async fn check(
    route: &Route,
    target: &str,
    timeout: Duration,
    permit: &Permit<'_, Traverse>,
) -> Result<Check, String> {
    let started = std::time::Instant::now();
    let stream = dial(route, target, timeout, permit).await?;
    drop(stream);
    Ok(Check {
        route: route.describe(),
        target: target.into(),
        hops: route.hops.len(),
        millis: started.elapsed().as_millis() as u64,
    })
}

/// The user name and password for one hop: the user from the route, the password from
/// [`PASSWORD_ENV`]. `Err` when a user is configured and the variable is missing or empty, because a
/// silent fall-back to "no authentication" would be a confusing failure at the proxy.
fn credentials(hop: &Hop) -> Result<Option<(String, String)>, String> {
    let Some(user) = &hop.user else {
        return Ok(None);
    };
    let password = std::env::var(PASSWORD_ENV).map_err(|_| {
        format!(
            "{} names the user {user} but {PASSWORD_ENV} is not set (the password never goes in \
             the route)",
            hop.addr
        )
    })?;
    if password.is_empty() {
        return Err(format!("{PASSWORD_ENV} is empty"));
    }
    Ok(Some((user.clone(), password)))
}

async fn connect_to(addr: &str, timeout: Duration) -> Result<TcpStream, String> {
    let address = addr.to_string();
    match tokio::time::timeout(timeout, TcpStream::connect(address.as_str())).await {
        Err(_) => Err(format!("connecting to {address} timed out")),
        Ok(Err(e)) => Err(format!("connecting to {address}: {e}")),
        Ok(Ok(stream)) => Ok(stream),
    }
}

/// Runs the SOCKS5 handshake for one hop on an established stream.
///
/// On success the stream carries the connection to `target`.
async fn socks5_connect(
    stream: &mut TcpStream,
    target: &str,
    timeout: Duration,
    user: Option<(&str, &str)>,
) -> Result<(), String> {
    let (host, port) = split_target(target)?;
    // Greeting: version 5, one method — "no authentication", or username/password (0x02) when the
    // hop names a user.
    let method = if user.is_some() { 0x02 } else { 0x00 };
    let greet = async {
        stream
            .write_all(&[0x05, 0x01, method])
            .await
            .map_err(|e| format!("sending the greeting failed: {e}"))?;
        let mut reply = [0u8; 2];
        stream
            .read_exact(&mut reply)
            .await
            .map_err(|e| format!("reading the greeting reply failed: {e}"))?;
        if reply[0] != 0x05 {
            return Err(format!(
                "the proxy answered with SOCKS version {}",
                reply[0]
            ));
        }
        match (reply[1], user) {
            (0x00, None) => Ok(()),
            (0x02, Some(_)) => Ok(()),
            (0x02, None) => Err(format!(
                "the proxy wants username/password authentication; put the user in the route as \
                 socks5://USER@HOST:PORT and the password in {PASSWORD_ENV}"
            )),
            (0x00, Some(_)) => Err(
                "the proxy accepted no authentication; a user in the route is not needed and was \
                 not used"
                    .to_string(),
            ),
            (0xff, _) => {
                Err("the proxy accepts none of the authentication methods offered".to_string())
            }
            (other, _) => Err(format!(
                "the proxy chose authentication method 0x{other:02x}, which this build does not support"
            )),
        }
    };
    match tokio::time::timeout(timeout, greet).await {
        Err(_) => return Err("the SOCKS5 greeting timed out".into()),
        Ok(result) => result?,
    }
    // RFC 1929 username/password sub-negotiation, when the proxy chose it.
    if let Some((username, password)) = user {
        if username.len() > 255 || password.len() > 255 {
            return Err("the SOCKS5 user name and password are limited to 255 bytes each".into());
        }
        let mut auth = vec![0x01];
        auth.push(username.len() as u8);
        auth.extend_from_slice(username.as_bytes());
        auth.push(password.len() as u8);
        auth.extend_from_slice(password.as_bytes());
        let exchange = async {
            stream
                .write_all(&auth)
                .await
                .map_err(|e| format!("sending the SOCKS5 credentials failed: {e}"))?;
            let mut reply = [0u8; 2];
            stream
                .read_exact(&mut reply)
                .await
                .map_err(|e| format!("reading the SOCKS5 authentication reply failed: {e}"))?;
            if reply[0] != 0x01 {
                return Err(format!(
                    "the proxy answered the credentials with SOCKS version {}",
                    reply[0]
                ));
            }
            if reply[1] != 0x00 {
                return Err("the proxy rejected the user name or the password".to_string());
            }
            Ok(())
        };
        match tokio::time::timeout(timeout, exchange).await {
            Err(_) => return Err("the SOCKS5 authentication timed out".into()),
            Ok(result) => result?,
        }
    }

    // CONNECT request.
    let mut request = vec![0x05, 0x01, 0x00];
    encode_target(&mut request, &host, port)?;
    let connect = async {
        stream
            .write_all(&request)
            .await
            .map_err(|e| format!("sending CONNECT failed: {e}"))?;
        let mut head = [0u8; 4];
        stream
            .read_exact(&mut head)
            .await
            .map_err(|e| format!("reading the CONNECT reply failed: {e}"))?;
        if head[0] != 0x05 {
            return Err(format!("the proxy answered with SOCKS version {}", head[0]));
        }
        if head[1] != 0x00 {
            return Err(connect_error(head[1]));
        }
        // Consume the bound address so the stream is positioned at the payload.
        let addr_len = match head[3] {
            0x01 => 4,
            0x04 => 16,
            0x03 => {
                let mut len = [0u8; 1];
                stream
                    .read_exact(&mut len)
                    .await
                    .map_err(|e| format!("reading the reply address failed: {e}"))?;
                usize::from(len[0])
            }
            other => return Err(format!("the proxy named address type 0x{other:02x}")),
        };
        let mut rest = vec![0u8; addr_len + 2];
        stream
            .read_exact(&mut rest)
            .await
            .map_err(|e| format!("reading the reply address failed: {e}"))?;
        Ok(())
    };
    match tokio::time::timeout(timeout, connect).await {
        Err(_) => Err("the SOCKS5 CONNECT timed out".into()),
        Ok(result) => result,
    }
}

fn connect_error(code: u8) -> String {
    let reason = match code {
        0x01 => "a general SOCKS server failure",
        0x02 => "the connection is not allowed by the proxy's rules",
        0x03 => "the network is unreachable",
        0x04 => "the host is unreachable",
        0x05 => "the connection was refused",
        0x06 => "TTL expired",
        0x07 => "the command is not supported",
        0x08 => "the address type is not supported",
        _ => "an undocumented reply code",
    };
    format!("{reason} (SOCKS5 reply 0x{code:02x})")
}

fn split_target(target: &str) -> Result<(String, u16), String> {
    let (host, port) = target
        .rsplit_once(':')
        .ok_or_else(|| format!("{target} is not HOST:PORT"))?;
    if host.is_empty() {
        return Err(format!("{target} has no host"));
    }
    let port: u16 = port
        .parse()
        .map_err(|_| format!("{target} does not name a port between 1 and 65535"))?;
    if port == 0 {
        return Err(format!("{target} names port 0"));
    }
    Ok((host.trim_matches(['[', ']']).to_string(), port))
}

fn encode_target(out: &mut Vec<u8>, host: &str, port: u16) -> Result<(), String> {
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        out.push(0x01);
        out.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
        out.push(0x04);
        out.extend_from_slice(&ip.octets());
    } else {
        let bytes = host.as_bytes();
        if bytes.len() > 255 {
            return Err(format!("{host} is too long for a SOCKS5 domain name"));
        }
        out.push(0x03);
        out.push(bytes.len() as u8);
        out.extend_from_slice(bytes);
    }
    out.extend_from_slice(&port.to_be_bytes());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authority::{Cx, Lease};
    use crate::core::Gate;
    use crate::policy::Technique;
    use std::net::SocketAddr;
    use tokio::net::TcpListener;

    /// A permit for one pivot, minted the way a command mints one.
    fn permit<'a>(cx: &'a mut Cx<'_>) -> Permit<'a, Traverse> {
        cx.authorize::<Traverse>(Technique::SocksPivot)
            .expect("the explicit lease covers the pivot's own class")
    }

    async fn gate() -> Gate {
        Gate::unlimited()
    }

    /// An echo server: accepts one connection, echoes what it reads.
    async fn echo() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = [0u8; 64];
                if let Ok(n) = socket.read(&mut buf).await {
                    let _ = socket.write_all(&buf[..n]).await;
                }
            }
        });
        addr
    }

    /// How the mock proxy should behave.
    #[derive(Clone, Copy)]
    enum Behaviour {
        Relay,
        RequiresAuth,
        Refuses,
        /// Offers username/password, checks it, then relays.
        AuthRelay,
    }

    /// A minimal SOCKS5 proxy: no-auth greeting, CONNECT to whatever was asked, then relay.
    async fn proxy(behaviour: Behaviour) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((mut client, _)) = listener.accept().await else {
                return;
            };
            let mut head = [0u8; 2];
            if client.read_exact(&mut head).await.is_err() {
                return;
            }
            let mut methods = vec![0u8; usize::from(head[1])];
            if client.read_exact(&mut methods).await.is_err() {
                return;
            }
            let mut authed = false;
            match behaviour {
                Behaviour::RequiresAuth => {
                    let _ = client.write_all(&[0x05, 0xff]).await;
                    return;
                }
                Behaviour::AuthRelay => {
                    if !methods.contains(&0x02) {
                        let _ = client.write_all(&[0x05, 0xff]).await;
                        return;
                    }
                    if client.write_all(&[0x05, 0x02]).await.is_err() {
                        return;
                    }
                    let mut head = [0u8; 2];
                    if client.read_exact(&mut head).await.is_err() || head[0] != 0x01 {
                        return;
                    }
                    let mut user = vec![0u8; usize::from(head[1])];
                    if client.read_exact(&mut user).await.is_err() {
                        return;
                    }
                    let mut plen = [0u8; 1];
                    if client.read_exact(&mut plen).await.is_err() {
                        return;
                    }
                    let mut password = vec![0u8; usize::from(plen[0])];
                    if client.read_exact(&mut password).await.is_err() {
                        return;
                    }
                    let ok = user == b"scan" && password == b"s3cret";
                    let _ = client
                        .write_all(&[0x01, if ok { 0x00 } else { 0x01 }])
                        .await;
                    if !ok {
                        return;
                    }
                    authed = true;
                }
                Behaviour::Refuses => {
                    if client.write_all(&[0x05, 0x00]).await.is_err() {
                        return;
                    }
                    let _ = read_request(&mut client).await;
                    let _ = client
                        .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await;
                    return;
                }
                Behaviour::Relay => {}
            }
            if !authed && client.write_all(&[0x05, 0x00]).await.is_err() {
                return;
            }
            let Some(target) = read_request(&mut client).await else {
                return;
            };
            let Ok(mut upstream) = TcpStream::connect(target.as_str()).await else {
                let _ = client
                    .write_all(&[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
                return;
            };
            if client
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .is_err()
            {
                return;
            }
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        });
        addr
    }

    /// Reads one CONNECT request and returns `host:port`.
    async fn read_request(stream: &mut TcpStream) -> Option<String> {
        let mut head = [0u8; 4];
        stream.read_exact(&mut head).await.ok()?;
        if head[0] != 0x05 || head[1] != 0x01 {
            return None;
        }
        let host = match head[3] {
            0x01 => {
                let mut octets = [0u8; 4];
                stream.read_exact(&mut octets).await.ok()?;
                std::net::Ipv4Addr::from(octets).to_string()
            }
            0x03 => {
                let mut len = [0u8; 1];
                stream.read_exact(&mut len).await.ok()?;
                let mut name = vec![0u8; usize::from(len[0])];
                stream.read_exact(&mut name).await.ok()?;
                String::from_utf8_lossy(&name).to_string()
            }
            _ => return None,
        };
        let mut port = [0u8; 2];
        stream.read_exact(&mut port).await.ok()?;
        Some(format!("{host}:{}", u16::from_be_bytes(port)))
    }

    #[test]
    fn route_specs_parse_and_refuse_nonsense() {
        assert!(Route::parse("").unwrap().is_direct());
        let one = Route::parse("socks5://127.0.0.1:1080").unwrap();
        assert_eq!(one.hops().len(), 1);
        assert_eq!(one.describe(), "through 127.0.0.1:1080");
        let two = Route::parse("socks5://10.0.0.5:1080, socks5://10.0.0.9:9050").unwrap();
        assert_eq!(two.hops().len(), 2);
        assert!(two.describe().contains("10.0.0.5:1080 -> 10.0.0.9:9050"));
        for bad in [
            "http://proxy:8080",
            "socks5://proxy",
            "socks5://:1080",
            "socks5://proxy:0",
            "socks5://proxy:notaport",
        ] {
            assert!(Route::parse(bad).is_err(), "{bad} should not parse");
        }
        let too_many = (0..9)
            .map(|i| format!("socks5://10.0.0.{i}:1080"))
            .collect::<Vec<_>>()
            .join(",");
        assert!(Route::parse(&too_many).unwrap_err().contains("8 hops"));
    }

    #[tokio::test]
    async fn a_direct_route_reaches_the_target_without_a_proxy() {
        let echo = echo().await;
        let gate = gate().await;
        let mut cx = Cx::new(&gate, Lease::explicit(Technique::SocksPivot));
        let mut stream = dial(
            &Route::direct(),
            &echo.to_string(),
            Duration::from_secs(5),
            &permit(&mut cx),
        )
        .await
        .expect("a direct dial");
        stream.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
    }

    #[tokio::test]
    async fn one_hop_carries_the_connection_and_the_payload() {
        let echo = echo().await;
        let proxy = proxy(Behaviour::Relay).await;
        let route = Route::parse(&format!("socks5://{proxy}")).unwrap();
        let gate = gate().await;
        let mut cx = Cx::new(&gate, Lease::explicit(Technique::SocksPivot));
        let mut stream = dial(
            &route,
            &echo.to_string(),
            Duration::from_secs(5),
            &permit(&mut cx),
        )
        .await
        .expect("a one-hop dial");
        stream.write_all(b"through").await.unwrap();
        let mut buf = [0u8; 7];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"through");
    }

    #[tokio::test]
    async fn two_hops_chain_and_the_second_proxy_is_reached_through_the_first() {
        let echo = echo().await;
        let far = proxy(Behaviour::Relay).await;
        let near = proxy(Behaviour::Relay).await;
        let route = Route::parse(&format!("socks5://{near},socks5://{far}")).unwrap();
        assert_eq!(route.hops().len(), 2);
        let gate = gate().await;
        let mut cx = Cx::new(&gate, Lease::explicit(Technique::SocksPivot));
        let mut stream = dial(
            &route,
            &echo.to_string(),
            Duration::from_secs(5),
            &permit(&mut cx),
        )
        .await
        .expect("a two-hop dial");
        stream.write_all(b"chain").await.unwrap();
        let mut buf = [0u8; 5];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"chain");
    }

    #[tokio::test]
    async fn a_proxy_that_requires_authentication_is_named_as_such() {
        let echo = echo().await;
        let proxy = proxy(Behaviour::RequiresAuth).await;
        let route = Route::parse(&format!("socks5://{proxy}")).unwrap();
        let gate = gate().await;
        let mut cx = Cx::new(&gate, Lease::explicit(Technique::SocksPivot));
        let err = dial(
            &route,
            &echo.to_string(),
            Duration::from_secs(5),
            &permit(&mut cx),
        )
        .await
        .unwrap_err();
        assert!(err.contains("authentication"), "{err}");
    }

    #[tokio::test]
    async fn a_refused_connect_carries_the_proxy_reply() {
        let echo = echo().await;
        let proxy = proxy(Behaviour::Refuses).await;
        let route = Route::parse(&format!("socks5://{proxy}")).unwrap();
        let gate = gate().await;
        let mut cx = Cx::new(&gate, Lease::explicit(Technique::SocksPivot));
        let err = dial(
            &route,
            &echo.to_string(),
            Duration::from_secs(5),
            &permit(&mut cx),
        )
        .await
        .unwrap_err();
        assert!(err.contains("refused"), "{err}");
        assert!(err.contains("0x05"), "{err}");
    }

    #[tokio::test]
    async fn a_check_reports_the_hops_and_time() {
        let echo = echo().await;
        let proxy = proxy(Behaviour::Relay).await;
        let route = Route::parse(&format!("socks5://{proxy}")).unwrap();
        let gate = gate().await;
        let mut cx = Cx::new(&gate, Lease::explicit(Technique::SocksPivot));
        let check = check(
            &route,
            &echo.to_string(),
            Duration::from_secs(5),
            &permit(&mut cx),
        )
        .await
        .unwrap();
        assert_eq!(check.hops, 1);
        assert!(check.route.contains("through"));
        assert_eq!(check.target, echo.to_string());
    }

    #[test]
    fn a_target_without_a_port_is_refused_before_any_traffic() {
        assert!(split_target("10.0.0.5").is_err());
        assert!(split_target("10.0.0.5:0").is_err());
        assert_eq!(split_target("[::1]:443").unwrap(), ("::1".to_string(), 443));
    }

    #[test]
    fn a_route_accepts_a_user_but_never_a_password() {
        let route = Route::parse("socks5://scan@127.0.0.1:1080").unwrap();
        assert_eq!(route.hops()[0].user.as_deref(), Some("scan"));
        assert_eq!(route.hops()[0].addr, "127.0.0.1:1080");
        assert!(route.describe().contains("scan@127.0.0.1:1080"));
        // A password in the route is refused with the variable to use instead.
        let err = Route::parse("socks5://scan:s3cret@127.0.0.1:1080").unwrap_err();
        assert!(err.contains("never carries one"), "{err}");
        assert!(err.contains(PASSWORD_ENV), "{err}");
        // A user without a password variable cannot be dialled.
        let hop = route.hops()[0].clone();
        assert!(credentials(&hop).is_err() || std::env::var(PASSWORD_ENV).is_ok());
    }

    #[tokio::test]
    async fn the_password_negotiation_reaches_the_target() {
        let target = echo().await;
        let proxy_addr = proxy(Behaviour::AuthRelay).await;
        unsafe { std::env::set_var(PASSWORD_ENV, "s3cret") };
        let route = Route::parse(&format!("socks5://scan@{proxy_addr}")).unwrap();
        let gate = gate().await;
        let mut cx = Cx::new(&gate, Lease::explicit(Technique::SocksPivot));
        let permit = cx
            .authorize::<crate::authority::Traverse>(Technique::SocksPivot)
            .unwrap();
        let mut stream = dial(&route, &target.to_string(), Duration::from_secs(5), &permit)
            .await
            .expect("the authenticated chain dials");
        // A wrong password is refused, by name. A fresh proxy: the mock accepts one connection.
        let second = proxy(Behaviour::AuthRelay).await;
        let wrong_route = Route::parse(&format!("socks5://scan@{second}")).unwrap();
        unsafe { std::env::set_var(PASSWORD_ENV, "wrong") };
        let err = dial(
            &wrong_route,
            &target.to_string(),
            Duration::from_secs(5),
            &permit,
        )
        .await
        .unwrap_err();
        assert!(err.contains("rejected"), "{err}");
        let _ = stream.shutdown().await;
        unsafe { std::env::remove_var(PASSWORD_ENV) };
    }
}
