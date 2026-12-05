//! TLS inspection: connects to a server, completes the handshake whatever the
//! certificate, and reports the protocol, cipher and certificate chain, and
//! whether a browser would trust it.

use super::port::{connect, error_kind, ms, resolve};
use crate::forward::dns::upstream::load_system_roots;
use openssl::asn1::{Asn1Time, Asn1TimeRef};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::Id;
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
use openssl::x509::{X509NameRef, X509Ref, X509VerifyResult};
use serde::Serialize;
use std::fmt::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout};
use tokio_openssl::SslStream;

#[derive(Debug, Clone, Serialize)]
pub struct CertInfo {
    pub subject: String,
    pub common_name: Option<String>,
    pub issuer: String,
    pub issuer_common_name: Option<String>,
    pub sans: Vec<String>,
    /// Unix seconds
    pub not_before: i64,
    pub not_after: i64,
    /// Whole days until it expires; negative once expired.
    pub days_left: i64,
    pub serial: String,
    pub signature_algorithm: String,
    pub key: String,
    pub sha256: String,
    pub is_ca: bool,
    pub self_signed: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct TlsReport {
    pub host: String,
    pub port: u16,
    /// The server name sent (none for an IP address).
    pub sni: Option<String>,
    pub address: String,
    pub resolve_ms: Option<f64>,
    pub connect_ms: f64,
    pub handshake_ms: f64,
    pub protocol: String,
    pub cipher: String,
    pub alpn: Option<String>,
    /// Trusted by the system CA store and valid for the name.
    pub trusted: bool,
    /// Why it is not trusted (OpenSSL's text), when it is not.
    pub verify_error: Option<String>,
    /// The certificate is valid for the name checked (`sni` or the IP).
    pub name_matches: bool,
    pub chain: Vec<CertInfo>,
}

/// Unix seconds of an ASN.1 time.
pub fn unix_time(t: &Asn1TimeRef) -> Option<i64> {
    let epoch = Asn1Time::from_unix(0).ok()?;
    let d = epoch.diff(t).ok()?;
    Some(i64::from(d.days) * 86_400 + i64::from(d.secs))
}

fn now_unix() -> i64 {
    chrono::Utc::now().timestamp()
}

fn name_line(name: &X509NameRef) -> String {
    name.entries()
        .map(|e| {
            let key = e.object().nid().short_name().unwrap_or("?");
            let value = e
                .data()
                .to_string()
                .unwrap_or_else(|_| String::from_utf8_lossy(e.data().as_slice()).into_owned());
            format!("{key}={value}")
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn common_name(name: &X509NameRef) -> Option<String> {
    name.entries_by_nid(Nid::COMMONNAME)
        .next()
        .and_then(|e| e.data().to_string().ok())
}

fn colon_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 3);
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 {
            out.push(':');
        }
        let _ = write!(out, "{b:02X}");
    }
    out
}

/// DNS names and IP addresses the certificate is for.
pub fn sans(cert: &X509Ref) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(names) = cert.subject_alt_names() {
        for n in &names {
            if let Some(dns) = n.dnsname() {
                out.push(dns.to_string());
            } else if let Some(ip) = n.ipaddress() {
                let ip = match ip.len() {
                    4 => IpAddr::from(<[u8; 4]>::try_from(ip).unwrap_or_default()),
                    16 => IpAddr::from(<[u8; 16]>::try_from(ip).unwrap_or_default()),
                    _ => continue,
                };
                out.push(ip.to_string());
            }
        }
    }
    out
}

fn key_text(cert: &X509Ref) -> String {
    let Ok(key) = cert.public_key() else {
        return "unknown".into();
    };
    match key.id() {
        Id::RSA => format!("RSA {}", key.bits()),
        Id::EC => {
            let curve = key
                .ec_key()
                .ok()
                .and_then(|k| k.group().curve_name())
                .and_then(|n| n.short_name().ok())
                .unwrap_or("EC");
            format!("ECDSA {curve} ({} bits)", key.bits())
        }
        Id::ED25519 => "Ed25519".into(),
        Id::ED448 => "Ed448".into(),
        Id::DSA => format!("DSA {}", key.bits()),
        _ => format!("{} bits", key.bits()),
    }
}

pub fn cert_info(cert: &X509Ref) -> CertInfo {
    let not_before = unix_time(cert.not_before()).unwrap_or(0);
    let not_after = unix_time(cert.not_after()).unwrap_or(0);
    let is_ca = cert
        .to_der()
        .ok()
        .and_then(|der| {
            x509_parser::parse_x509_certificate(&der)
                .ok()
                .map(|(_, c)| c.is_ca())
        })
        .unwrap_or(false);
    CertInfo {
        subject: name_line(cert.subject_name()),
        common_name: common_name(cert.subject_name()),
        issuer: name_line(cert.issuer_name()),
        issuer_common_name: common_name(cert.issuer_name()),
        sans: sans(cert),
        not_before,
        not_after,
        days_left: (not_after - now_unix()).div_euclid(86_400),
        serial: cert
            .serial_number()
            .to_bn()
            .ok()
            .and_then(|b| b.to_hex_str().ok().map(|s| s.to_string()))
            .unwrap_or_default(),
        signature_algorithm: cert
            .signature_algorithm()
            .object()
            .nid()
            .long_name()
            .unwrap_or("unknown")
            .to_string(),
        key: key_text(cert),
        sha256: cert
            .digest(MessageDigest::sha256())
            .map(|d| colon_hex(&d))
            .unwrap_or_default(),
        is_ca,
        self_signed: cert.issued(cert) == X509VerifyResult::OK,
    }
}

/// Whether a certificate with these subject alternative names (and common
/// name, used only when there are no SANs) is valid for `name`. Wildcards
/// cover one label on the left, as browsers apply them.
pub fn name_matches(sans: &[String], common_name: Option<&str>, name: &str) -> bool {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    if let Ok(ip) = name.parse::<IpAddr>() {
        return sans
            .iter()
            .any(|s| s.parse::<IpAddr>().is_ok_and(|s| s == ip));
    }
    let matches = |pattern: &str| {
        let pattern = pattern.trim_end_matches('.').to_ascii_lowercase();
        if let Some(rest) = pattern.strip_prefix("*.") {
            // "*.example.com" covers "a.example.com", not "example.com" or "a.b.example.com".
            name.split_once('.')
                .is_some_and(|(first, parent)| !first.is_empty() && parent == rest)
                && rest.contains('.')
        } else {
            pattern == name
        }
    };
    let dns: Vec<&String> = sans
        .iter()
        .filter(|s| s.parse::<IpAddr>().is_err())
        .collect();
    if dns.is_empty() && sans.is_empty() {
        common_name.is_some_and(matches)
    } else {
        dns.iter().any(|s| matches(s))
    }
}

/// A TLS connector that completes the handshake with any certificate and
/// leaves the verdict in `verify_result`. `alpn` is in wire format.
pub fn connector(alpn: &[u8]) -> Result<SslConnector, String> {
    let mut builder = SslConnector::builder(SslMethod::tls_client())
        .map_err(|e| format!("TLS setup failed: {e}"))?;
    load_system_roots(&mut builder);
    builder.set_verify(SslVerifyMode::NONE);
    if !alpn.is_empty() {
        builder
            .set_alpn_protos(alpn)
            .map_err(|e| format!("TLS setup failed: {e}"))?;
    }
    Ok(builder.build())
}

/// Runs a TLS handshake on `tcp`. `name` is sent as SNI (unless it is an IP
/// address) and the certificate is checked against it.
pub async fn handshake(
    connector: &SslConnector,
    tcp: TcpStream,
    name: &str,
) -> Result<SslStream<TcpStream>, String> {
    let ssl = connector
        .configure()
        .and_then(|c| c.into_ssl(name))
        .map_err(|e| format!("TLS setup failed: {e}"))?;
    let mut stream = SslStream::new(ssl, tcp).map_err(|e| e.to_string())?;
    Pin::new(&mut stream)
        .connect()
        .await
        .map_err(|e| format!("TLS handshake failed: {e}"))?;
    Ok(stream)
}

/// The verdict on the handshake: (trusted, error text, name matches, chain).
pub fn verdict(
    stream: &SslStream<TcpStream>,
    name: &str,
) -> (bool, Option<String>, bool, Vec<CertInfo>) {
    let ssl = stream.ssl();
    let chain: Vec<CertInfo> = match ssl.peer_cert_chain() {
        Some(stack) if !stack.is_empty() => stack.iter().map(cert_info).collect(),
        _ => ssl
            .peer_certificate()
            .iter()
            .map(|c| cert_info(c))
            .collect(),
    };
    let name_ok = chain
        .first()
        .is_some_and(|leaf| name_matches(&leaf.sans, leaf.common_name.as_deref(), name));
    let result = ssl.verify_result();
    let trusted = result == X509VerifyResult::OK && name_ok && !chain.is_empty();
    let error = if result != X509VerifyResult::OK {
        Some(result.error_string().to_string())
    } else if !name_ok {
        Some(format!("certificate is not valid for {name}"))
    } else {
        None
    };
    (trusted, error, name_ok, chain)
}

pub async fn inspect(
    host: &str,
    port: u16,
    sni: Option<&str>,
    limit: Duration,
) -> Result<TlsReport, String> {
    let (addrs, resolve_time) = resolve(host, port, limit).await?;
    // The name sent and checked: the given SNI, else the host.
    let name = sni.unwrap_or(host).to_string();
    let connector = connector(b"\x02h2\x08http/1.1")?;
    let mut last_error = String::new();
    for addr in addrs.into_iter().take(super::port::MAX_ADDRESSES) {
        let (tcp, connect_time) = connect(addr, limit).await;
        let tcp = match tcp {
            Ok(t) => t,
            Err(e) => {
                last_error = format!("{addr}: {} ({})", e, error_kind(&e));
                continue;
            }
        };
        let started = Instant::now();
        let stream = timeout(limit, handshake(&connector, tcp, &name))
            .await
            .map_err(|_| format!("{addr}: the TLS handshake took too long"))?
            .map_err(|e| format!("{addr}: {e}"))?;
        let handshake_time = started.elapsed();
        let (trusted, verify_error, name_matches, chain) = verdict(&stream, &name);
        let ssl = stream.ssl();
        return Ok(TlsReport {
            host: host.to_string(),
            port,
            sni: (name.parse::<IpAddr>().is_err()).then(|| name.clone()),
            address: show_addr(addr),
            resolve_ms: resolve_time.map(ms),
            connect_ms: ms(connect_time),
            handshake_ms: ms(handshake_time),
            protocol: ssl.version_str().to_string(),
            cipher: ssl
                .current_cipher()
                .map(|c| c.name().to_string())
                .unwrap_or_default(),
            alpn: ssl
                .selected_alpn_protocol()
                .map(|p| String::from_utf8_lossy(p).into_owned()),
            trusted,
            verify_error,
            name_matches,
            chain,
        });
    }
    Err(format!("Could not connect: {last_error}"))
}

fn show_addr(addr: SocketAddr) -> String {
    addr.to_string()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use openssl::asn1::Asn1Time;
    use openssl::bn::BigNum;
    use openssl::ec::{EcGroup, EcKey};
    use openssl::pkey::{PKey, Private};
    use openssl::ssl::{SslAcceptor, SslMethod};
    use openssl::x509::extension::SubjectAlternativeName;
    use openssl::x509::{X509, X509NameBuilder};
    use tokio::net::TcpListener;

    /// A self-signed certificate for `names` (DNS names or IPs), valid for `days`.
    pub(crate) fn self_signed(names: &[&str], days: u32) -> (X509, PKey<Private>) {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_nid(Nid::COMMONNAME, names[0]).unwrap();
        name.append_entry_by_nid(Nid::ORGANIZATIONNAME, "Test")
            .unwrap();
        let name = name.build();
        let mut b = X509::builder().unwrap();
        b.set_version(2).unwrap();
        b.set_serial_number(&BigNum::from_u32(4660).unwrap().to_asn1_integer().unwrap())
            .unwrap();
        b.set_subject_name(&name).unwrap();
        b.set_issuer_name(&name).unwrap();
        b.set_pubkey(&key).unwrap();
        b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        b.set_not_after(&Asn1Time::days_from_now(days).unwrap())
            .unwrap();
        let mut san = SubjectAlternativeName::new();
        for n in names {
            if n.parse::<IpAddr>().is_ok() {
                san.ip(n);
            } else {
                san.dns(n);
            }
        }
        let san = san.build(&b.x509v3_context(None, None)).unwrap();
        b.append_extension(san).unwrap();
        b.sign(&key, MessageDigest::sha256()).unwrap();
        (b.build(), key)
    }

    /// A TLS server answering every connection with `cert`; returns its port.
    pub(crate) async fn tls_server(cert: X509, key: PKey<Private>) -> u16 {
        let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        acceptor.set_certificate(&cert).unwrap();
        acceptor.set_private_key(&key).unwrap();
        acceptor.set_alpn_select_callback(|_, client| {
            openssl::ssl::select_next_proto(b"\x08http/1.1", client)
                .ok_or(openssl::ssl::AlpnError::NOACK)
        });
        let acceptor = acceptor.build();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let ssl = openssl::ssl::Ssl::new(acceptor.context()).unwrap();
                tokio::spawn(async move {
                    let mut s = SslStream::new(ssl, tcp).unwrap();
                    if Pin::new(&mut s).accept().await.is_ok() {
                        use tokio::io::{AsyncReadExt, AsyncWriteExt};
                        let mut buf = [0u8; 4096];
                        let n = s.read(&mut buf).await.unwrap_or(0);
                        if n > 0 {
                            let _ = s
                                .write_all(
                                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                                )
                                .await;
                        }
                        let _ = s.shutdown().await;
                    }
                });
            }
        });
        port
    }

    #[test]
    fn wildcard_and_ip_matching() {
        let sans = vec![
            "*.example.com".to_string(),
            "example.com".into(),
            "10.0.0.1".into(),
        ];
        assert!(name_matches(&sans, None, "a.example.com"));
        assert!(name_matches(&sans, None, "Example.COM."));
        assert!(!name_matches(&sans, None, "a.b.example.com"));
        assert!(!name_matches(&sans, None, "example.org"));
        assert!(name_matches(&sans, None, "10.0.0.1"));
        assert!(!name_matches(&sans, None, "10.0.0.2"));
        // "*.com" covers nothing.
        assert!(!name_matches(&["*.com".into()], None, "example.com"));
        // The CN only counts without SANs.
        assert!(name_matches(&[], Some("legacy.example"), "legacy.example"));
        assert!(!name_matches(
            &["other.example".into()],
            Some("legacy.example"),
            "legacy.example"
        ));
    }

    #[test]
    fn certificate_details() {
        let (cert, _) = self_signed(&["test.example", "127.0.0.1"], 30);
        let info = cert_info(&cert);
        assert_eq!(info.common_name.as_deref(), Some("test.example"));
        assert_eq!(info.subject, "CN=test.example, O=Test");
        assert_eq!(info.sans, vec!["test.example", "127.0.0.1"]);
        assert!((29..=30).contains(&info.days_left), "{}", info.days_left);
        assert!(info.not_after > info.not_before);
        assert_eq!(info.serial, "1234");
        assert!(info.self_signed);
        assert!(!info.is_ca);
        assert!(info.key.starts_with("ECDSA prime256v1"), "{}", info.key);
        assert_eq!(info.sha256.len(), 32 * 3 - 1);
        assert_eq!(info.signature_algorithm, "ecdsa-with-SHA256");
    }

    #[tokio::test]
    async fn inspects_a_server() {
        let (cert, key) = self_signed(&["test.example"], 10);
        let port = tls_server(cert, key).await;
        let limit = Duration::from_secs(3);

        let r = inspect("127.0.0.1", port, Some("test.example"), limit)
            .await
            .unwrap();
        assert_eq!(r.sni.as_deref(), Some("test.example"));
        assert!(r.protocol.starts_with("TLSv1."), "{}", r.protocol);
        assert!(!r.cipher.is_empty());
        assert_eq!(r.alpn.as_deref(), Some("http/1.1"));
        assert_eq!(r.chain.len(), 1);
        assert!(r.name_matches);
        // Self-signed: not trusted, and OpenSSL says why.
        assert!(!r.trusted);
        assert!(
            r.verify_error.as_deref().unwrap().contains("self-signed"),
            "{:?}",
            r.verify_error
        );

        let r = inspect("127.0.0.1", port, Some("other.example"), limit)
            .await
            .unwrap();
        assert!(!r.name_matches);
        assert!(!r.trusted);

        // Without SNI the name checked is the IP, which this certificate lacks.
        let r = inspect("127.0.0.1", port, None, limit).await.unwrap();
        assert_eq!(r.sni, None);
        assert!(!r.name_matches);
    }

    #[tokio::test]
    async fn plain_server_fails_cleanly() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut tcp, _)) = listener.accept().await {
                use tokio::io::AsyncWriteExt;
                let _ = tcp.write_all(b"SSH-2.0-OpenSSH_9.6\r\n").await;
            }
        });
        let e = inspect("127.0.0.1", port, None, Duration::from_secs(3))
            .await
            .unwrap_err();
        assert!(e.contains("TLS handshake failed"), "{e}");
    }
}
