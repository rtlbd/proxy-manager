//! Let's Encrypt pre-flight: the checks that most often explain a failed
//! certificate request, run before asking for one.

use super::dns::{Lookup, Server, lookup};
use super::http::{self, ConnectTo, HttpRequest};
use crate::acme::{HTTP01_WEBROOT, http01_token_path};
use crate::forward::UpstreamConfig;
use serde::Serialize;
use serde_json::{Value, json};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::time::Duration;

/// Public resolvers asked, so local overrides (/etc/hosts, split DNS) do not
/// change the answer. The second is asked when the first fails.
const RESOLVERS: [&str; 2] = ["1.1.1.1", "8.8.8.8"];
/// OpenDNS answers `myip.opendns.com` with the address the query came from.
const MYIP_NAME: &str = "myip.opendns.com";
const MYIP_V4: &str = "208.67.222.222";
const MYIP_V6: &str = "2620:119:35::35";
const LETS_ENCRYPT: &str = "letsencrypt.org";

const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;
const TYPE_CAA: u16 = 257;

#[derive(Debug, Clone, Serialize)]
pub struct Check {
    /// "name", "dns", "server_ip", "points_here", "caa", "http01",
    /// "certificate" or "host"
    pub id: &'static str,
    /// "pass", "warn", "fail", "info" or "skip"
    pub status: &'static str,
    pub detail: Value,
}

#[derive(Debug, Clone, Serialize)]
pub struct PreflightReport {
    pub domain: String,
    pub wildcard: bool,
    /// No check failed.
    pub ready: bool,
    pub checks: Vec<Check>,
}

fn check(id: &'static str, status: &'static str, detail: Value) -> Check {
    Check { id, status, detail }
}

fn udp(host: &str) -> Server {
    Server::Upstream(UpstreamConfig::Udp {
        host: host.to_string(),
        port: 53,
    })
}

/// Asks the public resolvers in turn until one answers.
async fn ask(name: &str, qtype: u16, limit: Duration) -> Lookup {
    let mut last = None;
    for resolver in RESOLVERS {
        let l = lookup(&udp(resolver), name, qtype, true, false, limit).await;
        if l.answer.is_some() {
            return l;
        }
        last = Some(l);
    }
    last.expect("at least one resolver")
}

/// Data of the answer records of one type.
fn records(l: &Lookup, rtype: &str) -> Vec<String> {
    l.answer
        .as_ref()
        .map(|a| {
            a.answer
                .iter()
                .filter(|r| r.rtype == rtype)
                .map(|r| r.data.clone())
                .collect()
        })
        .unwrap_or_default()
}

fn rcode(l: &Lookup) -> Option<String> {
    l.answer.as_ref().map(|a| a.rcode.clone())
}

/// Checks the name typed: a public domain name, possibly `*.` wildcard.
/// Returns (name without `*.`, wildcard) or why it cannot get a certificate.
pub fn domain_name(input: &str) -> Result<(String, bool), &'static str> {
    let raw = input.trim().trim_end_matches('.').to_ascii_lowercase();
    let (name, wildcard) = match raw.strip_prefix("*.") {
        Some(rest) => (rest.to_string(), true),
        None => (raw.clone(), false),
    };
    if name.parse::<IpAddr>().is_ok() {
        return Err("ip");
    }
    let (ascii, reverse) = super::dns::normalize_name(&name).map_err(|_| "invalid")?;
    if reverse || ascii.contains('*') || ascii.contains('_') {
        return Err("invalid");
    }
    if !ascii.contains('.') {
        return Err("not_public");
    }
    let tld = ascii.rsplit('.').next().unwrap_or_default();
    if [
        "local",
        "localhost",
        "lan",
        "internal",
        "home",
        "test",
        "invalid",
        "example",
        "arpa",
    ]
    .contains(&tld)
    {
        return Err("not_public");
    }
    Ok((ascii, wildcard))
}

/// Whether CAA records allow Let's Encrypt. `issuewild` decides for a
/// wildcard when there is one; otherwise `issue` does. No issue tags at all
/// allows any CA.
pub fn caa_allows(records: &[String], wildcard: bool) -> bool {
    // "0 issue \"letsencrypt.org; validationmethods=...\""
    let tagged = |tag: &str| -> Vec<String> {
        records
            .iter()
            .filter_map(|r| {
                let mut parts = r.splitn(3, ' ');
                let _flags = parts.next()?;
                let t = parts.next()?;
                let value = parts.next()?.trim().trim_matches('"');
                t.eq_ignore_ascii_case(tag).then(|| value.to_string())
            })
            .collect()
    };
    let wild = tagged("issuewild");
    let values = if wildcard && !wild.is_empty() {
        wild
    } else {
        tagged("issue")
    };
    if values.is_empty() {
        return true;
    }
    values.iter().any(|v| {
        v.split(';')
            .next()
            .is_some_and(|issuer| issuer.trim().eq_ignore_ascii_case(LETS_ENCRYPT))
    })
}

/// The CAA records that apply: those of the name, else of the closest
/// parent that has some (RFC 8659). Returns (where found, records).
async fn caa(name: &str, limit: Duration) -> Result<Option<(String, Vec<String>)>, String> {
    let labels: Vec<&str> = name.split('.').collect();
    // Up to, not including, the top-level domain.
    for start in 0..labels.len().saturating_sub(1) {
        let candidate = labels[start..].join(".");
        let l = ask(&candidate, TYPE_CAA, limit).await;
        let Some(answer) = &l.answer else {
            return Err(l.error.unwrap_or_default());
        };
        if answer.rcode == "SERVFAIL" {
            return Err(format!("{candidate}: SERVFAIL"));
        }
        let found = records(&l, "CAA");
        if !found.is_empty() {
            return Ok(Some((candidate, found)));
        }
    }
    Ok(None)
}

/// This server's public addresses as OpenDNS sees them.
async fn public_ips(limit: Duration) -> (Option<String>, Option<String>) {
    let (s4, s6) = (udp(MYIP_V4), udp(MYIP_V6));
    let v4 = lookup(&s4, MYIP_NAME, TYPE_A, true, false, limit);
    let v6 = lookup(&s6, MYIP_NAME, TYPE_AAAA, true, false, limit);
    let (v4, v6) = tokio::join!(v4, v6);
    (
        records(&v4, "A").into_iter().next(),
        records(&v6, "AAAA").into_iter().next(),
    )
}

/// The certificate served for the domain now, if there is one besides the default.
fn current_certificate(cert_dir: &Path, domain: &str) -> Check {
    let c = super::route::certificate_for(cert_dir, domain);
    if c.name == "default" {
        return check("certificate", "info", json!({ "found": false }));
    }
    let status = match c.days_left {
        Some(d) if d < 0 => "warn",
        _ => "info",
    };
    check(
        "certificate",
        status,
        json!({
            "found": true,
            "name": c.name,
            "days_left": c.days_left,
            "not_after": c.not_after,
            "covers_host": c.covers_host,
        }),
    )
}

/// Serves a token through the ACME webroot and fetches it from the domain,
/// as Let's Encrypt would (port 80, redirects followed, any certificate).
async fn http01(domain: &str, addrs: &[IpAddr], limit: Duration) -> Check {
    let token: String = {
        use rand::RngExt as _;
        let mut rng = rand::rng();
        (0..32)
            .map(|_| {
                const CHARS: &[u8] =
                    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
                CHARS[rng.random_range(0..CHARS.len())] as char
            })
            .collect()
    };
    let content = format!("{token}.proxy-manager-preflight");
    let Some(path) = http01_token_path(&token) else {
        return check("http01", "fail", json!({ "error": "invalid token" }));
    };
    if let Some(dir) = path.parent()
        && let Err(e) = tokio::fs::create_dir_all(dir).await
    {
        return check(
            "http01",
            "fail",
            json!({ "error": format!("Could not write to {HTTP01_WEBROOT}: {e}") }),
        );
    }
    if let Err(e) = tokio::fs::write(&path, &content).await {
        return check(
            "http01",
            "fail",
            json!({ "error": format!("Could not write to {HTTP01_WEBROOT}: {e}") }),
        );
    }
    let url = format!("http://{domain}/.well-known/acme-challenge/{token}");
    let report = http::run(HttpRequest {
        url: reqwest::Url::parse(&url).expect("valid URL"),
        method: ::http::Method::GET,
        headers: Vec::new(),
        body: bytes::Bytes::new(),
        connect_to: Some(ConnectTo {
            host: domain.to_string(),
            port: Some(80),
            addrs: addrs.iter().map(|ip| SocketAddr::new(*ip, 80)).collect(),
        }),
        follow_redirects: true,
        verify_tls: false,
        timeout: limit,
    })
    .await;
    let _ = tokio::fs::remove_file(&path).await;

    let last = report.hops.last();
    let got = last.and_then(|h| h.body.as_deref()).map(str::trim);
    let ok = last.is_some_and(|h| h.status == Some(200)) && got == Some(content.as_str());
    let detail = json!({
        "url": url,
        "status": last.and_then(|h| h.status),
        "address": report.hops.first().and_then(|h| h.address.clone()),
        "final_url": last.map(|h| h.url.clone()),
        "redirects": report.hops.len().saturating_sub(1),
        "error": last.and_then(|h| h.error.clone()),
        "error_kind": last.and_then(|h| h.error_kind.clone()),
        // Something answered, but not this proxy-manager.
        "other_server": last.is_some_and(|h| h.status.is_some()) && !ok,
    });
    check("http01", if ok { "pass" } else { "fail" }, detail)
}

pub async fn run(
    input: &str,
    host_exists: bool,
    dns_providers: usize,
    cert_dir: &Path,
    limit: Duration,
) -> PreflightReport {
    let mut checks = Vec::new();
    let (domain, wildcard) = match domain_name(input) {
        Ok(v) => v,
        Err(reason) => {
            checks.push(check("name", "fail", json!({ "reason": reason })));
            return PreflightReport {
                domain: input.trim().to_string(),
                wildcard: false,
                ready: false,
                checks,
            };
        }
    };
    let shown = if wildcard {
        format!("*.{domain}")
    } else {
        domain.clone()
    };
    checks.push(check(
        "name",
        if wildcard && dns_providers == 0 {
            "warn"
        } else {
            "pass"
        },
        json!({ "wildcard": wildcard, "dns_providers": dns_providers }),
    ));

    // CAA and this server's addresses do not depend on the rest; ask at once.
    let addresses = async {
        if wildcard {
            return None;
        }
        let (a, aaaa) = tokio::join!(ask(&domain, TYPE_A, limit), ask(&domain, TYPE_AAAA, limit));
        Some((a, aaaa))
    };
    let (caa_result, server, addresses) =
        tokio::join!(caa(&domain, limit), public_ips(limit), addresses);

    let mut ips: Vec<IpAddr> = Vec::new();
    if let Some((a, aaaa)) = addresses {
        let v4 = records(&a, "A");
        let v6 = records(&aaaa, "AAAA");
        let cname: Vec<String> = a
            .answer
            .as_ref()
            .map(|ans| {
                ans.answer
                    .iter()
                    .filter(|r| r.rtype == "CNAME")
                    .map(|r| format!("{} → {}", r.name, r.data))
                    .collect()
            })
            .unwrap_or_default();
        ips = v4
            .iter()
            .chain(v6.iter())
            .filter_map(|s| s.parse().ok())
            .collect();
        let error = a.error.clone().or_else(|| aaaa.error.clone());
        let status = if ips.is_empty() { "fail" } else { "pass" };
        checks.push(check(
            "dns",
            status,
            json!({
                "ipv4": v4, "ipv6": v6, "cname": cname,
                "rcode": rcode(&a), "error": error, "resolver": a.server,
            }),
        ));

        let (my_v4, my_v6) = server;
        checks.push(check(
            "server_ip",
            if my_v4.is_none() && my_v6.is_none() {
                "warn"
            } else {
                "info"
            },
            json!({ "ipv4": my_v4, "ipv6": my_v6 }),
        ));
        if !ips.is_empty() {
            let v4_match = my_v4.as_ref().map(|ip| v4.contains(ip));
            let v6_match =
                (!v6.is_empty()).then(|| my_v6.as_ref().is_some_and(|ip| v6.contains(ip)));
            // Let's Encrypt tries IPv6 first: an AAAA record elsewhere is a common failure.
            let status = match (v4_match, v6_match) {
                (_, Some(false)) => "warn",
                (Some(false), _) if v4.is_empty() => "info",
                (Some(false), _) => "warn",
                (None, None) => "skip",
                _ => "pass",
            };
            checks.push(check(
                "points_here",
                status,
                json!({ "ipv4_match": v4_match, "ipv6_match": v6_match }),
            ));
        }
    }

    checks.push(match caa_result {
        Ok(None) => check(
            "caa",
            "pass",
            json!({ "found_at": null, "records": [], "allows": true }),
        ),
        Ok(Some((at, records))) => {
            let allows = caa_allows(&records, wildcard);
            check(
                "caa",
                if allows { "pass" } else { "fail" },
                json!({ "found_at": at, "records": records, "allows": allows }),
            )
        }
        Err(e) => check("caa", "warn", json!({ "error": e })),
    });

    if wildcard {
        checks.push(check("http01", "skip", json!({ "reason": "wildcard" })));
    } else if ips.is_empty() {
        checks.push(check("http01", "skip", json!({ "reason": "no_address" })));
    } else {
        checks.push(http01(&domain, &ips, limit).await);
    }

    checks.push(current_certificate(cert_dir, &shown));
    checks.push(check("host", "info", json!({ "exists": host_exists })));

    PreflightReport {
        ready: !checks.iter().any(|c| c.status == "fail"),
        domain: shown,
        wildcard,
        checks,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(
            domain_name("Example.COM.").unwrap(),
            ("example.com".into(), false)
        );
        assert_eq!(
            domain_name("*.example.com").unwrap(),
            ("example.com".into(), true)
        );
        assert_eq!(domain_name("1.2.3.4"), Err("ip"));
        assert_eq!(domain_name("localhost"), Err("not_public"));
        assert_eq!(domain_name("nas.local"), Err("not_public"));
        assert_eq!(domain_name("a b.com"), Err("invalid"));
        assert_eq!(domain_name("*.*.example.com"), Err("invalid"));
        assert_eq!(domain_name("_acme.example.com"), Err("invalid"));
        assert_eq!(domain_name("bücher.de").unwrap().0, "xn--bcher-kva.de");
    }

    #[test]
    fn caa_rules() {
        let le = "0 issue \"letsencrypt.org\"".to_string();
        let other = "0 issue \"digicert.com\"".to_string();
        let none = "0 issue \";\"".to_string();
        let wild_other = "0 issuewild \"sectigo.com\"".to_string();
        let iodef = "0 iodef \"mailto:a@example.com\"".to_string();
        assert!(caa_allows(&[], false));
        assert!(caa_allows(std::slice::from_ref(&le), false));
        assert!(caa_allows(
            &["0 issue \"LetsEncrypt.org; validationmethods=dns-01\"".into()],
            false
        ));
        assert!(!caa_allows(std::slice::from_ref(&other), false));
        assert!(caa_allows(&[other.clone(), le.clone()], false));
        assert!(!caa_allows(&[none], false));
        assert!(caa_allows(&[iodef], false), "no issue tag: any CA");
        // issuewild decides for wildcards when present.
        assert!(!caa_allows(&[le.clone(), wild_other.clone()], true));
        assert!(caa_allows(&[le.clone(), wild_other], false));
        assert!(caa_allows(&[le], true));
    }
}
