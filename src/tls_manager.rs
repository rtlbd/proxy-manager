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
use tokio::fs as tokio_fs;

/// TLS manager that dynamically loads per-domain certificates.
/// Selects the right certificate based on SNI (Server Name Indication).
pub struct DynamicCertManager {
    /// Certificate cache: domain -> (certificate PEM, key PEM)
    cert_cache: Arc<RwLock<HashMap<String, CertKeyPair>>>,
    /// Certificate directory path
    cert_dir: String,
    /// Default certificate (used when there is no SNI or no matching certificate)
    default_cert: CertKeyPair,
}

#[derive(Clone)]
struct CertKeyPair {
    cert_pem: Vec<u8>,
    key_pem: Vec<u8>,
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
                            cache.insert(domain.clone(), CertKeyPair { cert_pem, key_pem });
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

    /// Gets a domain's certificate from the cache, or loads it from disk.
    async fn get_cert_for_domain(&self, domain: &str) -> CertKeyPair {
        // 1. Look in the cache first
        {
            let cache = self.cert_cache.read();
            if let Some(pair) = cache.get(domain) {
                return pair.clone();
            }
        }

        // 2. Try loading from disk
        let cert_path = Path::new(&self.cert_dir).join(format!("{}.crt", domain));
        let key_path = Path::new(&self.cert_dir).join(format!("{}.key", domain));

        if tokio_fs::try_exists(&cert_path).await.unwrap_or(false)
            && tokio_fs::try_exists(&key_path).await.unwrap_or(false)
            && let (Ok(cert_pem), Ok(key_pem)) = (
                tokio_fs::read(&cert_path).await,
                tokio_fs::read(&key_path).await,
            )
        {
            let pair = CertKeyPair {
                cert_pem: cert_pem.clone(),
                key_pem: key_pem.clone(),
            };

            // Store in the cache
            {
                let mut cache = self.cert_cache.write();
                cache.insert(domain.to_string(), CertKeyPair { cert_pem, key_pem });
            }

            tracing::info!("🔐 Dynamically loaded certificate for: {}", domain);
            return pair;
        }

        // 3. Look for a wildcard certificate (e.g. *.example.com)
        if let Some(parent_domain) = domain.split_once('.').map(|(_, parent)| parent) {
            let wildcard = format!("*.{}", parent_domain);

            {
                let cache = self.cert_cache.read();
                if let Some(pair) = cache.get(&wildcard) {
                    return pair.clone();
                }
            }

            let cert_path = Path::new(&self.cert_dir).join(format!("{}.crt", wildcard));
            let key_path = Path::new(&self.cert_dir).join(format!("{}.key", wildcard));

            if tokio_fs::try_exists(&cert_path).await.unwrap_or(false)
                && tokio_fs::try_exists(&key_path).await.unwrap_or(false)
                && let (Ok(cert_pem), Ok(key_pem)) = (
                    tokio_fs::read(&cert_path).await,
                    tokio_fs::read(&key_path).await,
                )
            {
                let pair = CertKeyPair {
                    cert_pem: cert_pem.clone(),
                    key_pem: key_pem.clone(),
                };

                {
                    let mut cache = self.cert_cache.write();
                    cache.insert(wildcard.clone(), CertKeyPair { cert_pem, key_pem });
                }

                tracing::info!(
                    "🔐 Loaded wildcard certificate for: {} -> {}",
                    domain,
                    wildcard
                );
                return pair;
            }
        }

        // 4. Return the default certificate
        tracing::debug!("🔒 Using default certificate for: {}", domain);
        self.default_cert.clone()
    }

    /// Invalidates the cached certificate for a domain.
    /// Must be called after a certificate is renewed.
    pub fn invalidate_cert(&self, domain: &str) {
        let mut cache = self.cert_cache.write();
        cache.remove(domain);
        tracing::info!("🔄 Certificate cache invalidated for: {}", domain);
    }

    /// Clears the whole certificate cache.
    pub fn clear_cache(&self) {
        let mut cache = self.cert_cache.write();
        cache.clear();
        tracing::info!("🔄 All certificate cache cleared");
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

    pub fn inner(&self) -> &Arc<DynamicCertManager> {
        &self.0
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
