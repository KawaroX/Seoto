//! TLS for HTTP, SOCKS and mixed listeners. Resolve all credentials before
//! publishing the listener; handshakes only need the shared acceptor.
use crate::tuic_server::tls::material;
use anyhow::{Context, Result, anyhow, bail, ensure};
use sha2::{Digest, Sha256};
use std::{path::Path, sync::Arc};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        self, RootCertStore, ServerConfig,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
        server::{ParsedCertificate, WebPkiClientVerifier},
    },
};

pub(crate) struct Tls {
    pub(crate) acceptor: TlsAcceptor,
    identity: [u8; 32],
}

impl PartialEq for Tls {
    fn eq(&self, other: &Self) -> bool {
        self.identity == other.identity
    }
}
impl Eq for Tls {}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Auth {
    None,
    Optional,
    Required,
}

impl Auth {
    fn parse(kind: &str, ca: &str) -> Result<Self> {
        let mode = match kind {
            "" if ca.is_empty() => return Ok(Self::None),
            "" | "require-and-verify" => Self::Required,
            "verify-if-given" => Self::Optional,
            "request" | "require-any" => {
                bail!("unverified TLS client certificates are unsupported")
            }
            _ => bail!("unsupported TLS client-auth-type"),
        };
        ensure!(
            !ca.trim().is_empty(),
            "TLS client verification requires client-auth-cert"
        );
        Ok(mode)
    }
}

fn identity(cert: &[u8], key: &[u8], ca: &[u8], mode: Auth) -> [u8; 32] {
    // Compare effective policies and file contents, not paths or timestamps.
    let mut hash = Sha256::new();
    for value in [cert, key, ca, &[mode as u8]] {
        hash.update((value.len() as u64).to_be_bytes());
        hash.update(value);
    }
    hash.finalize().into()
}

fn client_roots(pem: &[u8]) -> Result<RootCertStore> {
    // No system fallback or best-effort partial loading of an invalid CA set.
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(pem) {
        let cert = cert.map_err(|_| anyhow!("invalid TLS client CA bundle"))?;
        roots
            .add(cert)
            .map_err(|_| anyhow!("invalid TLS client CA certificate"))?;
    }
    ensure!(!roots.is_empty(), "missing TLS client CA certificate");
    Ok(roots)
}

pub(crate) fn load(
    root: &Path,
    certificate: &str,
    key: &str,
    auth_type: &str,
    auth_cert: &str,
) -> Result<Option<Arc<Tls>>> {
    if certificate.is_empty() && key.is_empty() && auth_type.is_empty() && auth_cert.is_empty() {
        return Ok(None);
    }
    let auth = Auth::parse(auth_type, auth_cert)?;
    ensure!(
        !certificate.trim().is_empty() && !key.trim().is_empty(),
        "TLS listener requires certificate and private-key"
    );
    let cert_pem =
        material(certificate, root).map_err(|_| anyhow!("invalid TLS certificate source"))?;
    let key_pem = material(key, root).map_err(|_| anyhow!("invalid TLS private key source"))?;
    let ca_pem = if auth == Auth::None {
        None
    } else {
        Some(material(auth_cert, root).map_err(|_| anyhow!("invalid TLS client CA source"))?)
    };
    let fingerprint = identity(
        &cert_pem,
        &key_pem,
        ca_pem.as_deref().unwrap_or_default(),
        auth,
    );

    let chain = CertificateDer::pem_slice_iter(&cert_pem)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|_| anyhow!("invalid TLS certificate chain"))?;
    ensure!(!chain.is_empty(), "missing TLS listener certificate");
    for intermediate in chain.iter().skip(1) {
        ParsedCertificate::try_from(intermediate)
            .map_err(|_| anyhow!("invalid TLS intermediate certificate"))?;
    }
    let mut keys = PrivateKeyDer::pem_slice_iter(&key_pem);
    let key = keys
        .next()
        .context("missing TLS private key")?
        .map_err(|_| anyhow!("invalid TLS private key"))?;
    ensure!(keys.next().is_none(), "ambiguous TLS private key");

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|_| anyhow!("cannot configure listener TLS versions"))?;
    let builder = if let Some(pem) = ca_pem {
        let roots = Arc::new(client_roots(&pem)?);
        let mut verifier = WebPkiClientVerifier::builder_with_provider(roots, provider);
        if auth == Auth::Optional {
            verifier = verifier.allow_unauthenticated();
        }
        builder.with_client_cert_verifier(
            verifier
                .build()
                .map_err(|_| anyhow!("cannot configure TLS client verification"))?,
        )
    } else {
        builder.with_no_client_auth()
    };
    // No ALPN negotiation: mixed listeners inspect the decrypted first byte.
    let server = builder
        .with_single_cert(chain, key)
        .map_err(|_| anyhow!("invalid or mismatched TLS certificate and key"))?;
    Ok(Some(Arc::new(Tls {
        acceptor: TlsAcceptor::from(Arc::new(server)),
        identity: fingerprint,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    const CERT: &str = "-----BEGIN CERTIFICATE-----\nYQ==\n-----END CERTIFICATE-----\n";
    const KEY: &str = "-----BEGIN PRIVATE KEY-----\nYg==\n-----END PRIVATE KEY-----\n";

    #[test]
    fn only_an_absent_tls_declaration_is_plaintext() {
        let root = Path::new(".");
        assert!(load(root, "", "", "", "").unwrap().is_none());
        for (cert, key, mode, ca) in [
            (CERT, "", "", ""),
            ("", KEY, "", ""),
            (" ", " ", "", ""),
            ("", "", "", CERT),
            ("", "", "require-and-verify", CERT),
            (CERT, KEY, "", ""),
            (CERT, KEY, "", CERT),
            (CERT, KEY, "verify-if-given", ""),
            (CERT, KEY, "require-and-verify", " "),
            ("../private-name", KEY, "", ""),
            (CERT, "https://private-name/key", "", ""),
            (CERT, KEY, "private-name", ""),
            (CERT, KEY, "verify-if-given", "../private-name"),
        ] {
            let error = load(root, cert, key, mode, ca)
                .err()
                .expect("invalid TLS accepted");
            let message = format!("{error:#}");
            for secret in ["private-name", "-----BEGIN", "Yg==", "YQ=="] {
                assert!(!message.contains(secret));
            }
        }
    }

    #[test]
    fn client_verification_never_defaults_to_optional() {
        assert!(Auth::parse("", "").unwrap() == Auth::None);
        for kind in ["", "require-and-verify"] {
            assert!(Auth::parse(kind, CERT).unwrap() == Auth::Required);
        }
        assert!(Auth::parse("verify-if-given", CERT).unwrap() == Auth::Optional);
        for kind in ["request", "require-any", "unknown"] {
            assert!(Auth::parse(kind, CERT).is_err());
            assert!(Auth::parse(kind, "").is_err());
        }
        for pem in ["", "not a certificate", KEY, CERT] {
            assert!(client_roots(pem.as_bytes()).is_err());
        }
    }

    #[test]
    fn identity_is_length_delimited_and_includes_the_auth_policy() {
        let expected = identity(b"ab", b"cd", b"ef", Auth::Required);
        for changed in [
            identity(b"a", b"bcd", b"ef", Auth::Required),
            identity(b"ab", b"c", b"def", Auth::Required),
            identity(b"ab", b"cd", b"eg", Auth::Required),
            identity(b"ab", b"cd", b"ef", Auth::Optional),
            identity(b"ab", b"ce", b"ef", Auth::Required),
            identity(b"ac", b"cd", b"ef", Auth::Required),
        ] {
            assert_ne!(expected, changed);
        }
    }
}
