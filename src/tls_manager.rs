use crate::constants;
use async_trait::async_trait;
use openssl::asn1::Asn1Time;
use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::rsa::Rsa;
use openssl::x509::X509;
use parking_lot::RwLock;
use pingora::listeners::TlsAccept;
use pingora::tls::ssl::{NameType, SslRef};
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::fs as tokio_fs;

/// How long a cached certificate is served before it is re-read from disk.
/// Renewed certificates are picked up within this time, without a restart.
const CERT_CACHE_TTL: Duration = Duration::from_secs(constants::cert::CACHE_TTL_SECS);

/// TLS manager that dynamically loads per-domain certificates.
/// Selects the right certificate based on SNI (Server Name Indication).
pub struct DynamicCertManager {
    /// Certificate cache: domain -> (certificate PEM, key PEM, load time)
    cert_cache: Arc<RwLock<HashMap<String, CachedCert>>>,
    /// Certificate directory path
    cert_dir: String,
    /// Default certificate (used when there is no SNI or no matching certificate)
    default_cert: CertKeyPair,
    /// How long a cached certificate is served before being re-read from disk
    cache_ttl: Duration,
}

#[derive(Clone, PartialEq)]
struct CertKeyPair {
    cert_pem: Vec<u8>,
    key_pem: Vec<u8>,
}

struct CachedCert {
    pair: CertKeyPair,
    loaded_at: Instant,
}

impl CachedCert {
    fn new(pair: CertKeyPair) -> Self {
        Self {
            pair,
            loaded_at: Instant::now(),
        }
    }

    fn is_fresh(&self, ttl: Duration) -> bool {
        self.loaded_at.elapsed() < ttl
    }
}

/// The certificate names tried for a server name, in order: the name itself,
/// then the wildcard for its parent (`*.example.com` for `a.example.com`).
/// When none of their files exist, the default certificate is served.
pub fn cert_names(domain: &str) -> Vec<String> {
    let mut names = vec![domain.to_string()];
    if let Some((_, parent)) = domain.split_once('.') {
        names.push(format!("*.{parent}"));
    }
    names
}

/// Rejects names that could escape the certificate directory (SNI is client input).
pub fn is_safe_cert_name(name: &str) -> bool {
    !name.is_empty() && !name.contains(['/', '\\']) && !name.contains("..")
}

/// Checks that the default certificate exists and generates one if it does not.
fn ensure_default_cert(cert_path: &str, key_path: &str) -> Result<(), Box<dyn std::error::Error>> {
    let cert_path = Path::new(cert_path);
    let key_path = Path::new(key_path);

    if cert_path.exists() && key_path.exists() {
        return Ok(());
    }

    tracing::warn!("⚠️ Default certificate not found. Generating a new self-signed certificate...");

    // Create the directory
    if let Some(parent) = cert_path.parent() {
        fs::create_dir_all(parent)?;
    }

    // 1. Generate an RSA key
    let rsa = Rsa::generate(constants::cert::RSA_BITS)?;
    let pkey = PKey::from_rsa(rsa)?;

    // 2. Build the X509 certificate
    let mut x509 = X509::builder()?;
    x509.set_version(2)?;
    x509.set_pubkey(&pkey)?;

    let not_before = Asn1Time::days_from_now(0)?;
    let not_after = Asn1Time::days_from_now(constants::cert::VALIDITY_DAYS)?; // Valid for 10 years
    x509.set_not_before(&not_before)?;
    x509.set_not_after(&not_after)?;

    // Set the subject
    let mut name = openssl::x509::X509Name::builder()?;
    name.append_entry_by_text("CN", "proxy-manager Default")?;
    let name = name.build();
    x509.set_subject_name(&name)?;
    x509.set_issuer_name(&name)?;

    // Sign
    x509.sign(&pkey, MessageDigest::sha256())?;

    let cert_pem = x509.build().to_pem()?;
    let key_pem = pkey.private_key_to_pem_pkcs8()?;

    // Write the files
    fs::write(cert_path, cert_pem)?;
    fs::write(key_path, key_pem)?;

    tracing::info!("✅ Generated new default certificate at {:?}", cert_path);

    Ok(())
}

impl DynamicCertManager {
    /// Creates a new DynamicCertManager.
    ///
    /// # Arguments
    /// * `cert_dir` - Directory where certificates are stored (e.g. "data/certs")
    /// * `default_cert_path` - Path to the default certificate
    /// * `default_key_path` - Path to the default key
    pub fn new(
        cert_dir: &str,
        default_cert_path: &str,
        default_key_path: &str,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        // Check for the default certificate and generate it if needed
        ensure_default_cert(default_cert_path, default_key_path)?;

        let default_cert = CertKeyPair {
            cert_pem: fs::read(default_cert_path)?,
            key_pem: fs::read(default_key_path)?,
        };

        Ok(Self {
            cert_cache: Arc::new(RwLock::new(HashMap::new())),
            cert_dir: cert_dir.to_string(),
            default_cert,
            cache_ttl: CERT_CACHE_TTL,
        })
    }

    /// Initializes the certificate cache.
    /// Loads every .crt/.key file from the directory.
    pub fn preload_certs(&self) -> Result<usize, Box<dyn std::error::Error>> {
        let cert_path = Path::new(&self.cert_dir);
        if !cert_path.exists() {
            return Ok(0);
        }

        let mut count = 0;
        let mut cache = self.cert_cache.write();

        for entry in fs::read_dir(cert_path)? {
            let entry = entry?;
            let path = entry.path();

            if let Some(ext) = path.extension()
                && ext == "crt"
                && let Some(stem) = path.file_stem()
            {
                let domain = stem.to_string_lossy().to_string();

                // Skip the default certificate
                if domain == "default" {
                    continue;
                }

                let key_path = cert_path.join(format!("{}.key", domain));

                if key_path.exists() {
                    match (fs::read(&path), fs::read(&key_path)) {
                        (Ok(cert_pem), Ok(key_pem)) => {
                            cache.insert(
                                domain.clone(),
                                CachedCert::new(CertKeyPair { cert_pem, key_pem }),
                            );
                            tracing::info!("🔐 Loaded certificate for: {}", domain);
                            count += 1;
                        }
                        (Err(e), _) => {
                            tracing::warn!("⚠️ Failed to load cert for {}: {}", domain, e);
                        }
                        (_, Err(e)) => {
                            tracing::warn!("⚠️ Failed to load key for {}: {}", domain, e);
                        }
                    }
                }
            }
        }

        tracing::info!("✅ Preloaded {} certificates", count);
        Ok(count)
    }

    /// Gets a domain's certificate: exact match, then wildcard, then the default.
    async fn get_cert_for_domain(&self, domain: &str) -> CertKeyPair {
        for name in cert_names(domain) {
            if let Some(pair) = self.cached_or_load(&name).await {
                if name != domain {
                    tracing::debug!("🔐 Using wildcard certificate for: {} -> {}", domain, name);
                }
                return pair;
            }
        }

        tracing::debug!("🔒 Using default certificate for: {}", domain);
        self.default_cert.clone()
    }

    /// Returns the certificate stored under `name` (a domain or `*.domain`).
    /// Cache entries older than [`CERT_CACHE_TTL`] are re-read from disk, so
    /// renewed certificates are served and deleted ones stop being served.
    async fn cached_or_load(&self, name: &str) -> Option<CertKeyPair> {
        if !is_safe_cert_name(name) {
            return None;
        }

        let previous = {
            let cache = self.cert_cache.read();
            match cache.get(name) {
                Some(entry) if entry.is_fresh(self.cache_ttl) => return Some(entry.pair.clone()),
                Some(entry) => Some(entry.pair.clone()),
                None => None,
            }
        };

        let cert_path = Path::new(&self.cert_dir).join(format!("{}.crt", name));
        let key_path = Path::new(&self.cert_dir).join(format!("{}.key", name));

        let (Ok(cert_pem), Ok(key_pem)) = (
            tokio_fs::read(&cert_path).await,
            tokio_fs::read(&key_path).await,
        ) else {
            if previous.is_some() {
                self.cert_cache.write().remove(name);
                tracing::info!("🗑️ Certificate files removed, no longer serving: {}", name);
            }
            return None;
        };

        let pair = CertKeyPair { cert_pem, key_pem };
        match &previous {
            None => tracing::info!("🔐 Dynamically loaded certificate for: {}", name),
            Some(old) if *old != pair => {
                tracing::info!("🔄 Reloaded updated certificate for: {}", name)
            }
            Some(_) => {}
        }

        self.cert_cache
            .write()
            .insert(name.to_string(), CachedCert::new(pair.clone()));
        Some(pair)
    }
}

#[async_trait]
impl TlsAccept for DynamicCertManager {
    async fn certificate_callback(&self, ssl: &mut SslRef) {
        // 1. Extract the domain name from SNI
        let sni = ssl
            .servername(NameType::HOST_NAME)
            .unwrap_or("default")
            .to_string();

        tracing::debug!("🔍 TLS SNI callback for: {}", sni);

        // 2. Get the certificate for the domain
        let pair = self.get_cert_for_domain(&sni).await;

        // 3. Parse and apply the X509 certificate and key
        match openssl::x509::X509::from_pem(&pair.cert_pem) {
            Ok(cert) => {
                if let Err(e) = ssl.set_certificate(&cert) {
                    tracing::error!("❌ Failed to set certificate for {}: {}", sni, e);
                }
            }
            Err(e) => {
                tracing::error!("❌ Failed to parse certificate for {}: {}", sni, e);
            }
        }

        match openssl::pkey::PKey::private_key_from_pem(&pair.key_pem) {
            Ok(key) => {
                if let Err(e) = ssl.set_private_key(&key) {
                    tracing::error!("❌ Failed to set private key for {}: {}", sni, e);
                }
            }
            Err(e) => {
                tracing::error!("❌ Failed to parse private key for {}: {}", sni, e);
            }
        }
    }
}

/// Arc wrapper type (works around the orphan rule)
pub struct SharedCertManager(pub Arc<DynamicCertManager>);

impl SharedCertManager {
    pub fn new(manager: DynamicCertManager) -> Self {
        Self(Arc::new(manager))
    }
}

impl Clone for SharedCertManager {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

#[async_trait]
impl TlsAccept for SharedCertManager {
    async fn certificate_callback(&self, ssl: &mut SslRef) {
        self.0.certificate_callback(ssl).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manager(dir: &Path, ttl: Duration) -> DynamicCertManager {
        let certs = dir.join("certs");
        fs::create_dir_all(&certs).unwrap();
        let mut manager = DynamicCertManager::new(
            certs.to_str().unwrap(),
            dir.join("default.crt").to_str().unwrap(),
            dir.join("default.key").to_str().unwrap(),
        )
        .unwrap();
        manager.cache_ttl = ttl;
        manager
    }

    fn write_cert(dir: &Path, name: &str, contents: &str) {
        let certs = dir.join("certs");
        fs::write(
            certs.join(format!("{name}.crt")),
            format!("{contents}-cert"),
        )
        .unwrap();
        fs::write(certs.join(format!("{name}.key")), format!("{contents}-key")).unwrap();
    }

    #[tokio::test]
    async fn serves_renewed_certificate_after_ttl() {
        let dir = tempfile::tempdir().unwrap();
        let manager = manager(dir.path(), Duration::ZERO);

        write_cert(dir.path(), "example.com", "old");
        assert_eq!(
            manager.get_cert_for_domain("example.com").await.cert_pem,
            b"old-cert"
        );

        write_cert(dir.path(), "example.com", "new");
        assert_eq!(
            manager.get_cert_for_domain("example.com").await.cert_pem,
            b"new-cert"
        );
    }

    #[tokio::test]
    async fn keeps_cached_certificate_within_ttl() {
        let dir = tempfile::tempdir().unwrap();
        let manager = manager(dir.path(), Duration::from_secs(3600));

        write_cert(dir.path(), "example.com", "old");
        manager.get_cert_for_domain("example.com").await;

        write_cert(dir.path(), "example.com", "new");
        assert_eq!(
            manager.get_cert_for_domain("example.com").await.cert_pem,
            b"old-cert"
        );
    }

    #[tokio::test]
    async fn stops_serving_deleted_certificate() {
        let dir = tempfile::tempdir().unwrap();
        let manager = manager(dir.path(), Duration::ZERO);

        write_cert(dir.path(), "example.com", "old");
        manager.get_cert_for_domain("example.com").await;

        fs::remove_file(dir.path().join("certs/example.com.crt")).unwrap();
        let pair = manager.get_cert_for_domain("example.com").await;
        assert!(pair == manager.default_cert);
    }

    #[tokio::test]
    async fn falls_back_to_wildcard_certificate() {
        let dir = tempfile::tempdir().unwrap();
        let manager = manager(dir.path(), Duration::ZERO);

        write_cert(dir.path(), "*.example.com", "wild");
        assert_eq!(
            manager
                .get_cert_for_domain("api.example.com")
                .await
                .cert_pem,
            b"wild-cert"
        );
    }

    #[test]
    fn rejects_unsafe_sni_names() {
        assert!(is_safe_cert_name("example.com"));
        assert!(is_safe_cert_name("*.example.com"));
        assert!(!is_safe_cert_name(""));
        assert!(!is_safe_cert_name("../../etc/passwd"));
        assert!(!is_safe_cert_name("a/b"));
        assert!(!is_safe_cert_name("a\\b"));
    }
}
