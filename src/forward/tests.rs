//! End-to-end tests of streams and DNS forwards over real sockets on 127.0.0.1.

use super::dns::{self, DnsSpec, Upstream, wire};
use super::stream::{self, StreamSpec};
use super::*;
use crate::state::{AccessListConfig, AccessListIpConfig, ProxyConfig};
use openssl::asn1::Asn1Time;
use openssl::hash::MessageDigest;
use openssl::pkey::{PKey, Private};
use openssl::rsa::Rsa;
use openssl::ssl::{SslAcceptor, SslConnector, SslMethod};
use openssl::x509::extension::SubjectAlternativeName;
use openssl::x509::{X509, X509NameBuilder};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;

const T: Duration = Duration::from_secs(5);

fn guard() -> Guard {
    Guard::new(Arc::new(AppState::new()), HashSet::new())
}

fn guard_with_list(list_id: i64, rules: &[(&str, &str)]) -> Guard {
    let state = AppState::new();
    let mut config = ProxyConfig::default();
    config.access_lists.insert(
        list_id,
        AccessListConfig {
            id: list_id,
            name: "test".into(),
            clients: vec![],
            ips: rules
                .iter()
                .map(|(ip, action)| AccessListIpConfig {
                    ip: ip.to_string(),
                    action: action.to_string(),
                })
                .collect(),
        },
    );
    state.update_config(config);
    Guard::new(Arc::new(state), HashSet::new())
}

/// A self-signed certificate for `dns.test`, `localhost` and 127.0.0.1.
fn test_cert() -> (X509, PKey<Private>) {
    let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "dns.test").unwrap();
    let name = name.build();
    let mut b = X509::builder().unwrap();
    b.set_version(2).unwrap();
    b.set_subject_name(&name).unwrap();
    b.set_issuer_name(&name).unwrap();
    b.set_pubkey(&key).unwrap();
    b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    b.set_not_after(&Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    let san = SubjectAlternativeName::new()
        .dns("dns.test")
        .dns("localhost")
        .ip("127.0.0.1")
        .build(&b.x509v3_context(None, None))
        .unwrap();
    b.append_extension(san).unwrap();
    b.sign(&key, MessageDigest::sha256()).unwrap();
    (b.build(), key)
}

fn acceptor(cert: &X509, key: &PKey<Private>) -> Arc<SslAcceptor> {
    let mut a = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
    a.set_certificate(cert).unwrap();
    a.set_private_key(key).unwrap();
    a.set_alpn_select_callback(|_, client| {
        openssl::ssl::select_next_proto(b"\x08http/1.1", client)
            .ok_or(openssl::ssl::AlpnError::NOACK)
    });
    Arc::new(a.build())
}

fn trusting_connector(cert: &X509) -> SslConnector {
    let mut c = SslConnector::builder(SslMethod::tls_client()).unwrap();
    c.cert_store_mut().add_cert(cert.clone()).unwrap();
    c.build()
}

/// Answers every query with `records` A records.
fn answer_for(query: &[u8], records: u16) -> Vec<u8> {
    wire::tests::answer(query, records)
}

async fn fake_udp_upstream(records: u16) -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            let (n, peer) = sock.recv_from(&mut buf).await.unwrap();
            let mut answer = answer_for(&buf[..n], records);
            if answer.len() > 512 {
                // Like a real server: truncate over UDP.
                answer = wire::truncated(&buf[..n], &answer);
            }
            sock.send_to(&answer, peer).await.unwrap();
        }
    });
    addr
}

async fn serve_framed<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    mut s: S,
    records: u16,
) {
    loop {
        let mut len = [0u8; 2];
        if s.read_exact(&mut len).await.is_err() {
            return;
        }
        let mut q = vec![0u8; usize::from(u16::from_be_bytes(len))];
        if s.read_exact(&mut q).await.is_err() {
            return;
        }
        let a = answer_for(&q, records);
        let mut out = (a.len() as u16).to_be_bytes().to_vec();
        out.extend_from_slice(&a);
        if s.write_all(&out).await.is_err() {
            return;
        }
    }
}

/// A TCP DNS server; counts accepted connections.
async fn fake_tcp_upstream(records: u16) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let counter = accepted.clone();
    tokio::spawn(async move {
        loop {
            let (s, _) = listener.accept().await.unwrap();
            counter.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(serve_framed(s, records));
        }
    });
    (addr, accepted)
}

async fn fake_tls_upstream(acceptor: Arc<SslAcceptor>) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handshakes = Arc::new(AtomicUsize::new(0));
    let counter = handshakes.clone();
    tokio::spawn(async move {
        loop {
            let (s, _) = listener.accept().await.unwrap();
            let acceptor = acceptor.clone();
            let counter = counter.clone();
            tokio::spawn(async move {
                let ssl = openssl::ssl::Ssl::new(acceptor.context()).unwrap();
                let mut tls = tokio_openssl::SslStream::new(ssl, s).unwrap();
                if Pin::new(&mut tls).accept().await.is_ok() {
                    counter.fetch_add(1, Ordering::SeqCst);
                    serve_framed(tls, 1).await;
                }
            });
        }
    });
    (addr, handshakes)
}

/// A minimal HTTP/1.1 DoH server (POST application/dns-message).
async fn fake_doh_upstream(acceptor: Arc<SslAcceptor>, status: u16) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = listener.accept().await.unwrap();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let ssl = openssl::ssl::Ssl::new(acceptor.context()).unwrap();
                let mut tls = tokio_openssl::SslStream::new(ssl, s).unwrap();
                if Pin::new(&mut tls).accept().await.is_err() {
                    return;
                }
                let mut buf = Vec::new();
                loop {
                    let mut chunk = [0u8; 4096];
                    let n = match tls.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&chunk[..n]);
                    let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
                        continue;
                    };
                    let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
                    assert!(head.starts_with("post /dns-query"), "{head}");
                    assert!(head.contains("content-type: application/dns-message"));
                    let len: usize = head
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length: "))
                        .unwrap()
                        .trim()
                        .parse()
                        .unwrap();
                    while buf.len() < end + 4 + len {
                        let n = tls.read(&mut chunk).await.unwrap();
                        buf.extend_from_slice(&chunk[..n]);
                    }
                    let body = answer_for(&buf[end + 4..end + 4 + len], 1);
                    let head = format!(
                        "HTTP/1.1 {status} X\r\ncontent-type: application/dns-message\r\ncontent-length: {}\r\n\r\n",
                        body.len()
                    );
                    tls.write_all(head.as_bytes()).await.unwrap();
                    tls.write_all(&body).await.unwrap();
                    buf.drain(..end + 4 + len);
                }
            });
        }
    });
    addr
}

fn q(id: u16) -> Vec<u8> {
    wire::tests::query(id, "example.com", None)
}

fn answers(answer: &[u8]) -> u16 {
    u16::from_be_bytes([answer[6], answer[7]])
}

// ------------------------------------------------------------ upstreams

#[tokio::test]
async fn udp_upstream_answers() {
    let addr = fake_udp_upstream(1).await;
    let up = Upstream::udp("127.0.0.1", addr.port());
    let a = up.query(&q(11), true).await.unwrap();
    assert_eq!(wire::id(&a), 11);
    assert_eq!(answers(&a), 1);
}

#[tokio::test]
async fn udp_upstream_truncation_retries_over_tcp_for_tcp_clients() {
    // Same port number for the UDP and the TCP server.
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = tcp.local_addr().unwrap().port();
    let udp = UdpSocket::bind(("127.0.0.1", port)).await.unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = tcp.accept().await.unwrap();
            tokio::spawn(serve_framed(s, 100));
        }
    });
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            let (n, peer) = udp.recv_from(&mut buf).await.unwrap();
            let full = answer_for(&buf[..n], 100);
            udp.send_to(&wire::truncated(&buf[..n], &full), peer)
                .await
                .unwrap();
        }
    });
    let up = Upstream::udp("127.0.0.1", port);
    let for_udp = up.query(&q(1), true).await.unwrap();
    assert!(wire::is_truncated(&for_udp));
    let for_tcp = up.query(&q(2), false).await.unwrap();
    assert!(!wire::is_truncated(&for_tcp));
    assert_eq!(answers(&for_tcp), 100);
}

#[tokio::test]
async fn tcp_upstream_reuses_connection() {
    let (addr, accepted) = fake_tcp_upstream(1).await;
    let up = Upstream::tcp("127.0.0.1", addr.port());
    for id in 0..5 {
        let a = up.query(&q(id), false).await.unwrap();
        assert_eq!(wire::id(&a), id);
    }
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn tls_upstream_checks_certificate_and_reuses_connection() {
    let (cert, key) = test_cert();
    let (addr, handshakes) = fake_tls_upstream(acceptor(&cert, &key)).await;

    let good = Upstream::tls_with(
        "127.0.0.1",
        addr.port(),
        "dns.test",
        trusting_connector(&cert),
    );
    for id in 0..3 {
        assert_eq!(wire::id(&good.query(&q(id), true).await.unwrap()), id);
    }
    assert_eq!(handshakes.load(Ordering::SeqCst), 1, "connection reused");

    // By IP address (the certificate lists 127.0.0.1).
    let by_ip = Upstream::tls_with(
        "127.0.0.1",
        addr.port(),
        "127.0.0.1",
        trusting_connector(&cert),
    );
    assert!(by_ip.query(&q(1), true).await.is_ok());

    let wrong_name = Upstream::tls_with(
        "127.0.0.1",
        addr.port(),
        "other.test",
        trusting_connector(&cert),
    );
    let e = wrong_name.query(&q(1), true).await.unwrap_err();
    assert!(e.to_string().contains("TLS handshake"), "{e}");

    // The system store does not trust a self-signed certificate.
    let untrusted = Upstream::tls("127.0.0.1", addr.port(), "dns.test").unwrap();
    assert!(untrusted.query(&q(1), true).await.is_err());
}

#[tokio::test]
async fn https_upstream_answers() {
    let (cert, key) = test_cert();
    let addr = fake_doh_upstream(acceptor(&cert, &key), 200).await;
    let builder = reqwest::Client::builder()
        .add_root_certificate(reqwest::Certificate::from_pem(&cert.to_pem().unwrap()).unwrap());
    let url = format!("https://localhost:{}/dns-query", addr.port());
    let up = Upstream::https_with(&url, builder).unwrap();
    for id in 0..3 {
        let a = up.query(&q(id), true).await.unwrap();
        assert_eq!(wire::id(&a), id);
        assert_eq!(answers(&a), 1);
    }
}

#[tokio::test]
async fn https_upstream_error_status_fails() {
    let (cert, key) = test_cert();
    let addr = fake_doh_upstream(acceptor(&cert, &key), 500).await;
    let builder = reqwest::Client::builder()
        .add_root_certificate(reqwest::Certificate::from_pem(&cert.to_pem().unwrap()).unwrap());
    let up = Upstream::https_with(
        &format!("https://localhost:{}/dns-query", addr.port()),
        builder,
    )
    .unwrap();
    assert!(up.query(&q(1), true).await.is_err());
}

// ------------------------------------------------------------ DNS listeners

fn dns_spec(upstreams: Vec<Upstream>, balance: Balance, acl: Option<i64>) -> Arc<DnsSpec> {
    dns_spec_with(upstreams, balance, acl, Notifier::disabled())
}

fn dns_spec_with(
    upstreams: Vec<Upstream>,
    balance: Balance,
    acl: Option<i64>,
    notifier: Notifier,
) -> Arc<DnsSpec> {
    let items = upstreams
        .into_iter()
        .enumerate()
        .map(|(i, u)| {
            let member = Member::new("DNS forward :test", format!("up{i}"), notifier.clone());
            (u, Arc::new(member))
        })
        .collect();
    Arc::new(DnsSpec::new(
        0,
        Balancer::new(balance, items),
        acl,
        "example.com".into(),
    ))
}

async fn start_dns(upstream: Upstream, guard: Guard, acl: Option<i64>) -> u16 {
    serve_dns(dns_spec(vec![upstream], Balance::Fastest, acl), guard).await
}

async fn serve_dns(spec: Arc<DnsSpec>, guard: Guard) -> u16 {
    // A free TCP port whose UDP twin is free too (another test may hold it).
    let (tcp, udp, port) = loop {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = tcp.local_addr().unwrap().port();
        if let Ok(udp) = UdpSocket::bind(("127.0.0.1", port)).await {
            break (tcp, udp, port);
        }
    };
    tokio::spawn(dns::serve_tcp(tcp, spec.clone(), guard.clone()));
    tokio::spawn(dns::serve_udp(udp, spec, guard));
    port
}

async fn ask_udp(port: u16, query: &[u8]) -> Option<Vec<u8>> {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    s.send_to(query, ("127.0.0.1", port)).await.unwrap();
    let mut buf = vec![0u8; 65535];
    let (n, _) = timeout(Duration::from_millis(800), s.recv_from(&mut buf))
        .await
        .ok()?
        .ok()?;
    Some(buf[..n].to_vec())
}

async fn ask_tcp(port: u16, queries: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut out = Vec::new();
    for query in queries {
        let mut framed = (query.len() as u16).to_be_bytes().to_vec();
        framed.extend_from_slice(query);
        s.write_all(&framed).await.unwrap();
        let mut len = [0u8; 2];
        timeout(T, s.read_exact(&mut len)).await.unwrap().unwrap();
        let mut a = vec![0u8; usize::from(u16::from_be_bytes(len))];
        s.read_exact(&mut a).await.unwrap();
        out.push(a);
    }
    out
}

#[tokio::test]
async fn dns_forward_udp_and_tcp_clients_over_dot() {
    let (cert, key) = test_cert();
    let (addr, _) = fake_tls_upstream(acceptor(&cert, &key)).await;
    let up = Upstream::tls_with(
        "127.0.0.1",
        addr.port(),
        "dns.test",
        trusting_connector(&cert),
    );
    let port = start_dns(up, guard(), None).await;

    let a = ask_udp(port, &q(0x1234)).await.unwrap();
    assert_eq!(wire::id(&a), 0x1234);
    assert_eq!(answers(&a), 1);

    let all = ask_tcp(port, &[q(1), q(2), q(3)]).await;
    assert_eq!(
        all.iter().map(|a| wire::id(a)).collect::<Vec<_>>(),
        vec![1, 2, 3]
    );
}

#[tokio::test]
async fn dns_forward_truncates_big_answers_for_udp_clients_only() {
    let (addr, _) = fake_tcp_upstream(100).await;
    let port = start_dns(Upstream::tcp("127.0.0.1", addr.port()), guard(), None).await;

    let small = ask_udp(port, &q(5)).await.unwrap();
    assert!(wire::is_truncated(&small) && small.len() <= 512);
    assert_eq!(answers(&small), 0);

    // With EDNS 4096 the full answer (about 1.6 KB) fits.
    let edns = wire::tests::query(6, "example.com", Some(4096));
    let full = ask_udp(port, &edns).await.unwrap();
    assert!(!wire::is_truncated(&full));
    assert_eq!(answers(&full), 100);

    let over_tcp = ask_tcp(port, &[q(7)]).await;
    assert_eq!(answers(&over_tcp[0]), 100);
}

#[tokio::test]
async fn dns_forward_answers_servfail_when_upstream_is_down() {
    // Nothing listens on this port.
    let closed = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let port = start_dns(Upstream::tcp("127.0.0.1", closed), guard(), None).await;
    let a = ask_udp(port, &q(9)).await.unwrap();
    assert_eq!(wire::id(&a), 9);
    assert_eq!(a[3] & 0x0F, 2, "SERVFAIL");
}

#[tokio::test]
async fn dns_forward_respects_access_list() {
    let addr = fake_udp_upstream(1).await;
    let denied = start_dns(
        Upstream::udp("127.0.0.1", addr.port()),
        guard_with_list(7, &[("127.0.0.1", "deny")]),
        Some(7),
    )
    .await;
    assert!(ask_udp(denied, &q(1)).await.is_none());

    let allowed = start_dns(
        Upstream::udp("127.0.0.1", addr.port()),
        guard_with_list(7, &[("127.0.0.1", "allow")]),
        Some(7),
    )
    .await;
    assert!(ask_udp(allowed, &q(1)).await.is_some());

    let blocked = Guard::new(
        Arc::new(AppState::new()),
        ["127.0.0.1".parse().unwrap()].into_iter().collect(),
    );
    let port = start_dns(Upstream::udp("127.0.0.1", addr.port()), blocked, None).await;
    assert!(ask_udp(port, &q(1)).await.is_none());
}

#[tokio::test]
async fn dns_forward_ignores_garbage() {
    let addr = fake_udp_upstream(1).await;
    let port = start_dns(Upstream::udp("127.0.0.1", addr.port()), guard(), None).await;
    assert!(ask_udp(port, b"hello").await.is_none());
    // A response (QR set) is not a query.
    let resp = answer_for(&q(1), 1);
    assert!(ask_udp(port, &resp).await.is_none());
    // Still works afterwards.
    assert!(ask_udp(port, &q(2)).await.is_some());
}

// ------------------------------------------------------------ streams

/// A TCP server that writes `tag` then echoes what it receives.
async fn tagged_echo(tag: &'static [u8]) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let _ = s.write_all(tag).await;
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

fn tcp_config(targets: Vec<Target>, routes: Vec<(&str, Vec<Target>)>) -> StreamConfig {
    StreamConfig {
        listen_port: 0,
        protocol: Proto::Tcp,
        targets,
        sni_routes: routes
            .into_iter()
            .map(|(p, t)| (p.to_string(), t))
            .collect(),
        balance: Balance::Fastest,
        check_secs: None,
        access_list_id: None,
    }
}

fn spec_of(config: &StreamConfig) -> StreamSpec {
    build_stream_spec(config, &Notifier::disabled())
}

fn t(addr: SocketAddr) -> Target {
    Target {
        host: addr.ip().to_string(),
        port: addr.port(),
    }
}

async fn start_tcp_stream(spec: StreamSpec, guard: Guard) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(stream::serve_tcp(l, Arc::new(spec), guard));
    port
}

/// Connects, sends `first`, and returns the backend's tag (or None if closed).
async fn tag_of(port: u16, first: &[u8]) -> Option<Vec<u8>> {
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    s.write_all(first).await.ok()?;
    let mut tag = [0u8; 1];
    match timeout(T, s.read_exact(&mut tag)).await {
        Ok(Ok(_)) => {}
        _ => return None,
    }
    // The first bytes arrive at the backend unchanged.
    let mut echoed = vec![0u8; first.len()];
    timeout(T, s.read_exact(&mut echoed)).await.ok()?.ok()?;
    assert_eq!(echoed, first);
    Some(tag.to_vec())
}

#[tokio::test]
async fn sni_routing_picks_backend() {
    let a = tagged_echo(b"A").await;
    let b = tagged_echo(b"B").await;
    let d = tagged_echo(b"D").await;
    let spec = spec_of(&tcp_config(
        vec![t(d)],
        vec![("*.bka.sh", vec![t(a)]), ("pay.bka.sh", vec![t(b)])],
    ));
    let port = start_tcp_stream(spec, guard()).await;
    let hello = |name: &str| sni::tests::client_hello(Some(name));
    assert_eq!(tag_of(port, &hello("www.bka.sh")).await.unwrap(), b"A");
    assert_eq!(tag_of(port, &hello("pay.bka.sh")).await.unwrap(), b"B");
    assert_eq!(tag_of(port, &hello("example.com")).await.unwrap(), b"D");
    assert_eq!(
        tag_of(port, &sni::tests::client_hello(None)).await.unwrap(),
        b"D"
    );
    assert_eq!(tag_of(port, b"plain text").await.unwrap(), b"D");
}

#[tokio::test]
async fn sni_only_stream_closes_unmatched() {
    let a = tagged_echo(b"A").await;
    let spec = spec_of(&tcp_config(vec![], vec![("*.bka.sh", vec![t(a)])]));
    let port = start_tcp_stream(spec, guard()).await;
    assert_eq!(
        tag_of(port, &sni::tests::client_hello(Some("x.bka.sh")))
            .await
            .unwrap(),
        b"A"
    );
    assert!(
        tag_of(port, &sni::tests::client_hello(Some("x.com")))
            .await
            .is_none()
    );
}

#[tokio::test]
async fn plain_tcp_stream_and_access_list() {
    let a = tagged_echo(b"A").await;
    let spec = || {
        spec_of(&StreamConfig {
            access_list_id: Some(3),
            ..tcp_config(vec![t(a)], vec![])
        })
    };
    let open = start_tcp_stream(spec(), guard_with_list(3, &[("127.0.0.1", "allow")])).await;
    assert_eq!(tag_of(open, b"hi").await.unwrap(), b"A");
    let closed = start_tcp_stream(spec(), guard_with_list(3, &[("10.0.0.1", "allow")])).await;
    assert!(tag_of(closed, b"hi").await.is_none());
}

#[tokio::test]
async fn udp_stream_forwards_both_ways() {
    let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            let (n, peer) = echo.recv_from(&mut buf).await.unwrap();
            echo.send_to(&buf[..n], peer).await.unwrap();
        }
    });
    let listen = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = listen.local_addr().unwrap().port();
    let spec = Arc::new(spec_of(&StreamConfig {
        protocol: Proto::Udp,
        ..tcp_config(vec![t(echo_addr)], vec![])
    }));
    let member = spec.members[0].1.clone();
    assert_eq!(member.health().state, health::State::Unknown);
    tokio::spawn(stream::serve_udp(listen, spec.clone(), guard()));

    for client_no in 0..2 {
        let c = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        for i in 0..3u8 {
            let msg = [client_no, i];
            c.send_to(&msg, ("127.0.0.1", port)).await.unwrap();
            let mut buf = [0u8; 16];
            let (n, _) = timeout(T, c.recv_from(&mut buf)).await.unwrap().unwrap();
            assert_eq!(&buf[..n], &msg);
        }
    }

    // A reply marks the destination up; traffic is counted both ways.
    assert_eq!(member.health().state, health::State::Up);
    let stats = spec.counters.stats();
    assert_eq!(stats.total, 2, "two client sessions");
    assert_eq!(stats.active, 2);
    assert_eq!((stats.bytes_in, stats.bytes_out), (12, 12));
    assert!(stats.last_at.is_some() && stats.last_reply.is_some());
}

// ------------------------------------------------------------ manager

async fn test_manager() -> ForwardManager {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .connect("sqlite::memory:")
        .await
        .unwrap();
    ForwardManager::new(
        pool,
        Arc::new(AppState::new()),
        HashSet::new(),
        Notifier::disabled(),
        super::firewall::Mode::Off,
    )
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("0.0.0.0:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn stream_config(port: u16, proto: Proto, target: SocketAddr) -> StreamConfig {
    StreamConfig {
        listen_port: port,
        protocol: proto,
        targets: vec![t(target)],
        sni_routes: vec![],
        balance: Balance::Fastest,
        check_secs: None,
        access_list_id: None,
    }
}

#[tokio::test]
async fn manager_rebinds_and_reports_port_in_use() {
    let m = test_manager().await;
    let a = tagged_echo(b"A").await;
    let b = tagged_echo(b"B").await;
    let port = free_port();
    let first = stream_config(port, Proto::Tcp, a);
    m.replace_stream(None, Some(&first)).await.unwrap();
    assert_eq!(m.status(first.key()), ListenerStatus::Running);
    assert_eq!(tag_of(port, b"x").await.unwrap(), b"A");

    // Replacing on the same port works at once (the old socket is closed first).
    let second = stream_config(port, Proto::Tcp, b);
    m.replace_stream(Some(&first), Some(&second)).await.unwrap();
    assert_eq!(tag_of(port, b"x").await.unwrap(), b"B");

    // A port held by someone else is reported, and the old stream keeps running.
    let busy = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
    let busy_port = busy.local_addr().unwrap().port();
    let moved = stream_config(busy_port, Proto::Tcp, a);
    let err = m
        .replace_stream(Some(&second), Some(&moved))
        .await
        .unwrap_err();
    assert!(err.contains(&format!("{busy_port}/tcp")), "{err}");
    assert_eq!(m.status(second.key()), ListenerStatus::Running);
    assert_eq!(tag_of(port, b"x").await.unwrap(), b"B");

    // TCP and UDP on the same port are separate listeners.
    let udp = stream_config(port, Proto::Udp, a);
    m.replace_stream(None, Some(&udp)).await.unwrap();
    assert_eq!(m.running().len(), 2);

    // Deleting closes the port.
    m.replace_stream(Some(&second), None).await.unwrap();
    assert_eq!(m.status(second.key()), ListenerStatus::Stopped);
    assert!(TcpStream::connect(("127.0.0.1", port)).await.is_err());
    std::net::TcpListener::bind(("0.0.0.0", port)).expect("port is free again");
}

#[tokio::test]
async fn manager_dns_both_protocols_and_rollback() {
    let m = test_manager().await;
    let up = fake_udp_upstream(1).await;
    let port = free_port();
    let config = DnsForwardConfig {
        listen_port: port,
        listen_udp: true,
        listen_tcp: true,
        upstreams: vec![UpstreamConfig::Udp {
            host: "127.0.0.1".into(),
            port: up.port(),
        }],
        balance: Balance::Fastest,
        check_name: "example.com".into(),
        check_secs: None,
        access_list_id: None,
    };
    m.replace_dns(None, Some(&config)).await.unwrap();
    assert!(ask_udp(port, &q(1)).await.is_some());
    assert_eq!(ask_tcp(port, &[q(2)]).await.len(), 1);

    // If the TCP side of the new config cannot bind, nothing of it stays open
    // and the old config runs again.
    let busy = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
    let busy_port = busy.local_addr().unwrap().port();
    let moved = DnsForwardConfig {
        listen_port: busy_port,
        ..config.clone()
    };
    assert!(m.replace_dns(Some(&config), Some(&moved)).await.is_err());
    assert!(
        std::net::UdpSocket::bind(("0.0.0.0", busy_port)).is_ok(),
        "UDP side released"
    );
    assert!(ask_udp(port, &q(3)).await.is_some(), "old config restored");
}

// ------------------------------------------------------------ health and balancing

/// A port with nothing listening on it (connections are refused at once).
fn closed_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn closed_target() -> Target {
    Target {
        host: "127.0.0.1".into(),
        port: closed_port(),
    }
}

/// Waits until the stream has no open connection left.
async fn idle(spec: &StreamSpec) {
    for _ in 0..100 {
        if spec.counters.stats().active == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("connections stayed open");
}

/// Runs a stream and returns its port and its running form.
async fn run_stream(config: &StreamConfig, notifier: Notifier) -> (u16, Arc<StreamSpec>) {
    let spec = Arc::new(build_stream_spec(config, &notifier));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(stream::serve_tcp(l, spec.clone(), guard()));
    (port, spec)
}

#[tokio::test]
async fn tcp_stream_fails_over_and_counts_traffic() {
    let dead = closed_target();
    let a = tagged_echo(b"A").await;
    let config = StreamConfig {
        balance: Balance::Failover,
        ..tcp_config(vec![dead.clone(), t(a)], vec![])
    };
    let (port, spec) = run_stream(&config, Notifier::disabled()).await;
    for _ in 0..4 {
        assert_eq!(tag_of(port, b"hello").await.unwrap(), b"A");
    }
    idle(&spec).await;

    // Connections to the dead destination failed (and moved on); after three
    // failures it is down and tried last.
    let dead_health = spec.member(&dead).unwrap().health();
    assert_eq!(dead_health.state, health::State::Down);
    assert_eq!(dead_health.failures, 3, "skipped once it was down");
    assert!(dead_health.last_error.is_some());
    let a_health = spec.member(&t(a)).unwrap().health();
    assert_eq!(a_health.state, health::State::Up);
    assert_eq!(a_health.requests, 4);
    assert!(a_health.latency_ms.is_some());

    let stats = spec.counters.stats();
    assert_eq!((stats.total, stats.failed, stats.active), (4, 0, 0));
    assert_eq!(stats.bytes_in, 4 * 5, "\"hello\" four times");
    assert_eq!(stats.bytes_out, 4 * 6, "tag + echo");
    assert!(stats.last_at.is_some());
}

#[tokio::test]
async fn tcp_stream_with_no_destination_left_counts_a_failure() {
    let config = tcp_config(vec![closed_target(), closed_target()], vec![]);
    let (port, spec) = run_stream(&config, Notifier::disabled()).await;
    assert!(tag_of(port, b"x").await.is_none());
    idle(&spec).await;
    let stats = spec.counters.stats();
    assert_eq!((stats.total, stats.failed), (1, 1));
}

#[tokio::test]
async fn tcp_stream_round_robin_spreads_connections() {
    let a = tagged_echo(b"A").await;
    let b = tagged_echo(b"B").await;
    let config = StreamConfig {
        balance: Balance::RoundRobin,
        ..tcp_config(vec![t(a), t(b)], vec![])
    };
    let (port, _spec) = run_stream(&config, Notifier::disabled()).await;
    let mut tags = Vec::new();
    for _ in 0..4 {
        tags.push(tag_of(port, b"x").await.unwrap());
    }
    assert_eq!(
        tags,
        vec![b"A".to_vec(), b"B".to_vec(), b"A".to_vec(), b"B".to_vec()]
    );
}

#[tokio::test]
async fn sni_route_with_several_destinations_shares_health() {
    let dead = closed_target();
    let a = tagged_echo(b"A").await;
    let d = tagged_echo(b"D").await;
    // The dead destination is both a default and a route destination: one health record.
    let config = StreamConfig {
        balance: Balance::Failover,
        ..tcp_config(
            vec![dead.clone(), t(d)],
            vec![("*.bka.sh", vec![dead.clone(), t(a)])],
        )
    };
    let (port, spec) = run_stream(&config, Notifier::disabled()).await;
    assert_eq!(spec.members.len(), 3);
    let hello = sni::tests::client_hello(Some("pay.bka.sh"));
    assert_eq!(tag_of(port, &hello).await.unwrap(), b"A");
    assert_eq!(tag_of(port, b"plain").await.unwrap(), b"D");
    idle(&spec).await;
    assert_eq!(spec.member(&dead).unwrap().health().failures, 2);
}

#[tokio::test]
async fn tcp_health_checks_mark_down_and_up_with_alerts() {
    let (notifier, mut alerts) = Notifier::for_tests();
    let a = tagged_echo(b"A").await;
    let flaky = closed_target();
    let config = StreamConfig {
        check_secs: Some(30),
        ..tcp_config(vec![t(a), flaky.clone()], vec![])
    };
    let spec = Arc::new(build_stream_spec(&config, &notifier));

    spec.check_all().await;
    let h = spec.member(&t(a)).unwrap().health();
    assert_eq!(h.state, health::State::Up);
    assert!(h.last_check.is_some() && h.latency_ms.is_some());
    assert_eq!(h.requests, 0, "checks are not client traffic");

    for _ in 0..3 {
        spec.check_all().await;
    }
    let h = spec.member(&flaky).unwrap().health();
    assert_eq!(h.state, health::State::Down);
    let alert = alerts.try_recv().unwrap();
    assert!(
        alert.starts_with(&format!("🔴 Stream :0/tcp: {flaky} is down")),
        "{alert}"
    );
    assert!(alerts.try_recv().is_err(), "one alert per change");

    // The destination comes back: two good checks bring it up.
    let _listener = TcpListener::bind(flaky.addr()).await.unwrap();
    spec.check_all().await;
    assert_eq!(
        spec.member(&flaky).unwrap().health().state,
        health::State::Down
    );
    spec.check_all().await;
    assert_eq!(
        spec.member(&flaky).unwrap().health().state,
        health::State::Up
    );
    let alert = alerts.try_recv().unwrap();
    assert!(
        alert.starts_with(&format!("🟢 Stream :0/tcp: {flaky} is up again")),
        "{alert}"
    );
}

/// A UDP DNS server that answers with `rcode` after `delay`, counting queries.
async fn dns_server(rcode: u8, delay: Duration) -> (SocketAddr, Arc<AtomicUsize>) {
    let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr = sock.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let counter = count.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            let (n, peer) = sock.recv_from(&mut buf).await.unwrap();
            counter.fetch_add(1, Ordering::SeqCst);
            let mut answer = answer_for(&buf[..n], u16::from(rcode == 0));
            answer[3] = (answer[3] & 0xF0) | rcode;
            let sock = sock.clone();
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                let _ = sock.send_to(&answer, peer).await;
            });
        }
    });
    (addr, count)
}

fn udp_up(addr: SocketAddr) -> Upstream {
    Upstream::udp("127.0.0.1", addr.port())
}

#[tokio::test]
async fn dns_forward_fails_over_to_the_next_upstream() {
    let (good, _) = dns_server(0, Duration::ZERO).await;
    // TCP to a closed port is refused at once.
    let dead = Upstream::tcp("127.0.0.1", closed_port());
    let spec = dns_spec(vec![dead, udp_up(good)], Balance::Failover, None);
    let port = serve_dns(spec.clone(), guard()).await;
    for id in 1..=4 {
        let a = ask_udp(port, &q(id)).await.unwrap();
        assert_eq!(wire::id(&a), id);
        assert_eq!(answers(&a), 1);
    }
    let dead = spec.upstreams.items[0].1.health();
    assert_eq!(dead.state, health::State::Down);
    assert_eq!(dead.failures, 3);
    let good = spec.upstreams.items[1].1.health();
    assert_eq!((good.state, good.requests), (health::State::Up, 4));
}

#[tokio::test]
async fn dns_forward_moves_on_from_a_silent_upstream_in_time() {
    let (good, _) = dns_server(0, Duration::ZERO).await;
    // Answers after 3 s: longer than one attempt may take when others remain.
    let (slow, _) = dns_server(0, Duration::from_secs(3)).await;
    let spec = dns_spec(vec![udp_up(slow), udp_up(good)], Balance::Failover, None);
    let port = serve_dns(spec.clone(), guard()).await;
    let started = std::time::Instant::now();
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    s.send_to(&q(5), ("127.0.0.1", port)).await.unwrap();
    let mut buf = vec![0u8; 512];
    let (n, _) = timeout(T, s.recv_from(&mut buf)).await.unwrap().unwrap();
    assert_eq!(answers(&buf[..n]), 1);
    let took = started.elapsed();
    assert!(
        took >= Duration::from_secs(2) && took < Duration::from_secs(3),
        "{took:?}"
    );
    // A slow answer is not counted against the upstream (only checks count timeouts).
    assert_eq!(spec.upstreams.items[0].1.health().failures, 0);
}

#[tokio::test]
async fn dns_forward_round_robin_uses_every_upstream() {
    let (a, a_count) = dns_server(0, Duration::ZERO).await;
    let (b, b_count) = dns_server(0, Duration::ZERO).await;
    let spec = dns_spec(vec![udp_up(a), udp_up(b)], Balance::RoundRobin, None);
    let port = serve_dns(spec, guard()).await;
    for id in 0..6 {
        assert!(ask_udp(port, &q(id)).await.is_some());
    }
    assert_eq!(a_count.load(Ordering::SeqCst), 3);
    assert_eq!(b_count.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn dns_forward_fastest_prefers_the_quicker_upstream() {
    let (slow, slow_count) = dns_server(0, Duration::from_millis(150)).await;
    let (fast, fast_count) = dns_server(0, Duration::ZERO).await;
    let spec = dns_spec(vec![udp_up(slow), udp_up(fast)], Balance::Fastest, None);
    // Health checks measure both.
    spec.check_all().await;
    let port = serve_dns(spec, guard()).await;
    for id in 0..5 {
        assert!(ask_udp(port, &q(id)).await.is_some());
    }
    assert_eq!(slow_count.load(Ordering::SeqCst), 1, "only the check");
    assert_eq!(fast_count.load(Ordering::SeqCst), 1 + 5);
}

#[tokio::test]
async fn dns_health_checks_need_a_real_answer() {
    let (notifier, mut alerts) = Notifier::for_tests();
    let (ok, ok_count) = dns_server(0, Duration::ZERO).await;
    let (nx, _) = dns_server(3, Duration::ZERO).await;
    let (refused, _) = dns_server(5, Duration::ZERO).await;
    let (servfail, _) = dns_server(2, Duration::ZERO).await;
    let spec = dns_spec_with(
        vec![udp_up(ok), udp_up(nx), udp_up(refused), udp_up(servfail)],
        Balance::Fastest,
        None,
        notifier,
    );
    for _ in 0..3 {
        spec.check_all().await;
    }
    let states: Vec<_> = spec
        .upstreams
        .items
        .iter()
        .map(|(_, m)| m.health().state)
        .collect();
    use health::State::{Down, Up};
    assert_eq!(states, vec![Up, Up, Down, Down]);
    assert_eq!(
        ok_count.load(Ordering::SeqCst),
        3,
        "one real query per check"
    );
    let error = spec.upstreams.items[2].1.health().last_error.unwrap();
    assert_eq!(error, "answered REFUSED for example.com");
    let mut got = [alerts.try_recv().unwrap(), alerts.try_recv().unwrap()];
    got.sort();
    assert!(got[0].starts_with("🔴 DNS forward :test: up2 is down: answered REFUSED"));
    assert!(got[1].starts_with("🔴 DNS forward :test: up3 is down: answered SERVFAIL"));

    // An upstream's SERVFAIL answer goes to the client when no other
    // upstream answers better.
    let spec = dns_spec(vec![udp_up(servfail)], Balance::Fastest, None);
    let port = serve_dns(spec, guard()).await;
    let a = ask_udp(port, &q(8)).await.unwrap();
    assert_eq!(a[3] & 0x0F, 2);
}

#[tokio::test]
async fn dns_forward_passes_over_servfail_and_refused() {
    let (refused, _) = dns_server(5, Duration::ZERO).await;
    let (servfail, _) = dns_server(2, Duration::ZERO).await;
    let (ok, ok_count) = dns_server(0, Duration::ZERO).await;
    let spec = dns_spec(
        vec![udp_up(refused), udp_up(servfail), udp_up(ok)],
        Balance::Failover,
        None,
    );
    let port = serve_dns(spec.clone(), guard()).await;
    for id in 1..=3 {
        let a = ask_udp(port, &q(id)).await.unwrap();
        assert_eq!((a[3] & 0x0F, answers(&a)), (0, 1));
    }
    assert_eq!(ok_count.load(Ordering::SeqCst), 3);
    let health: Vec<_> = spec
        .upstreams
        .items
        .iter()
        .map(|(_, m)| m.health())
        .collect();
    // REFUSED counts against the upstream; SERVFAIL is left to the checks.
    assert_eq!(health[0].state, health::State::Down);
    assert_eq!(health[0].last_error.as_deref(), Some("refused a query"));
    assert_eq!(
        (health[1].state, health[1].failures),
        (health::State::Unknown, 0)
    );
    assert_eq!(health[2].requests, 3);

    // Nothing better: the first such answer goes back.
    let spec = dns_spec(
        vec![udp_up(servfail), udp_up(refused)],
        Balance::Failover,
        None,
    );
    let port = serve_dns(spec, guard()).await;
    assert_eq!(ask_udp(port, &q(9)).await.unwrap()[3] & 0x0F, 2);
}

#[tokio::test]
async fn manager_runs_health_checks_and_keeps_stats() {
    let m = test_manager().await;
    let a = tagged_echo(b"A").await;
    let dead = closed_target();
    let port = free_port();
    let config = StreamConfig {
        listen_port: port,
        check_secs: Some(3600),
        ..tcp_config(vec![dead.clone(), t(a)], vec![])
    };
    m.replace_stream(None, Some(&config)).await.unwrap();
    let spec = m.stream(config.key()).unwrap();
    // The first check runs at once.
    for _ in 0..100 {
        if spec.member(&dead).unwrap().health().last_check.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(spec.member(&dead).unwrap().health().last_check.is_some());
    assert!(spec.member(&t(a)).unwrap().health().last_check.is_some());
    assert_eq!(tag_of(port, b"x").await.unwrap(), b"A");

    // Replacing the stream starts afresh; deleting it removes its state.
    m.replace_stream(Some(&config), Some(&config))
        .await
        .unwrap();
    let fresh = m.stream(config.key()).unwrap();
    assert!(!Arc::ptr_eq(&spec, &fresh));
    m.replace_stream(Some(&config), None).await.unwrap();
    assert!(m.stream(config.key()).is_none());

    // DNS: checks start with the forward and stop with it.
    let (up, count) = dns_server(0, Duration::ZERO).await;
    let dns_port = free_port();
    let dns = DnsForwardConfig {
        listen_port: dns_port,
        listen_udp: true,
        listen_tcp: false,
        upstreams: vec![UpstreamConfig::Udp {
            host: "127.0.0.1".into(),
            port: up.port(),
        }],
        balance: Balance::Fastest,
        check_name: "example.com".into(),
        check_secs: Some(3600),
        access_list_id: None,
    };
    m.replace_dns(None, Some(&dns)).await.unwrap();
    for _ in 0..100 {
        if count.load(Ordering::SeqCst) > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(count.load(Ordering::SeqCst), 1);
    let running = m.dns(dns_port).unwrap();
    assert_eq!(
        running.upstreams.items[0].1.health().state,
        health::State::Up
    );
    m.replace_dns(Some(&dns), None).await.unwrap();
    assert!(m.dns(dns_port).is_none());
}
