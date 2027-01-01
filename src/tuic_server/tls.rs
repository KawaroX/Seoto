//! TLS and QUIC settings for a single TUIC listener. Loading happens only
//! during staging. No certificate watcher, polling task or global TLS provider.
use crate::listeners::tuic::Settings;
use anyhow::{Context, Result, anyhow, bail, ensure};
use quinn::{
    ServerConfig, TransportConfig,
    congestion::{BbrConfig, ControllerFactory, CubicConfig, NewRenoConfig},
    crypto::rustls::QuicServerConfig,
    rustls::{
        self,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    },
};
use sha2::{Digest, Sha256};
use std::{borrow::Cow, path::Path, sync::Arc};

const MAX_PEM: usize = 1024 * 1024;
// TUIC counts initial packets; Quinn's controllers take a byte count.
const INITIAL_MTU: u16 = 1200;

fn relative<'a>(path: &'a Path, root: &Path) -> Option<&'a Path> {
    if !path.is_absolute() {
        return Some(path);
    }
    if let Ok(name) = path.strip_prefix(root) {
        return Some(name);
    }
    // Do not canonicalize an untrusted child or traverse symlinks. macOS
    // exposes the system temporary directory under both of these spellings.
    #[cfg(target_os = "macos")]
    {
        fn temporary(path: &Path) -> Option<&Path> {
            path.strip_prefix("/private/tmp")
                .or_else(|_| path.strip_prefix("/tmp"))
                .ok()
        }
        temporary(path)?.strip_prefix(temporary(root)?).ok()
    }
    #[cfg(not(target_os = "macos"))]
    None
}

pub(crate) fn material<'a>(value: &'a str, root: &Path) -> Result<Cow<'a, [u8]>> {
    ensure!(value.len() <= MAX_PEM, "TUIC TLS input exceeds size limit");
    let pem = value.trim_start();
    if pem.starts_with("-----BEGIN ") {
        return Ok(Cow::Borrowed(pem.as_bytes()));
    }
    ensure!(
        !value.trim().is_empty()
            && !value.contains([':', '\n', '\r', '\0'])
            && !value.starts_with("//"),
        "invalid TUIC TLS file reference"
    );
    let path = relative(Path::new(value), root).context("TUIC TLS file outside profile")?;
    // The shared reader uses openat with O_NOFOLLOW on every component,
    // permits only regular files and applies the limit even if a file grows.
    let data = crate::providers::read_local(root, path, MAX_PEM as u64)
        .map_err(|_| anyhow!("cannot read TUIC TLS file"))?;
    Ok(Cow::Owned(data))
}

fn identity(cert: &[u8], key: &[u8]) -> [u8; 32] {
    // Length-delimit both inputs. Track replacements at a stable path even
    // when the file size and modification timestamp have not changed.
    let mut hash = Sha256::new();
    for bytes in [cert, key] {
        hash.update((bytes.len() as u64).to_be_bytes());
        hash.update(bytes);
    }
    hash.finalize().into()
}

fn congestion(name: &str, cwnd: u32) -> Result<Arc<dyn ControllerFactory + Send + Sync>> {
    ensure!(cwnd != 0, "invalid TUIC congestion window");
    let bytes = u64::from(cwnd) * u64::from(INITIAL_MTU);
    match name {
        "cubic" => {
            let mut config = CubicConfig::default();
            config.initial_window(bytes);
            Ok(Arc::new(config))
        }
        "new_reno" => {
            let mut config = NewRenoConfig::default();
            config.initial_window(bytes);
            Ok(Arc::new(config))
        }
        "bbr" => {
            let mut config = BbrConfig::default();
            config.initial_window(bytes);
            Ok(Arc::new(config))
        }
        _ => bail!("unsupported TUIC congestion controller"),
    }
}

pub(super) fn load(settings: &Settings, root: &Path) -> Result<(ServerConfig, [u8; 32])> {
    let cert_pem = material(&settings.certificate, root)?;
    let key_pem = material(&settings.private_key, root)?;
    let fingerprint = identity(&cert_pem, &key_pem);
    let chain = CertificateDer::pem_slice_iter(&cert_pem)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|_| anyhow!("invalid TUIC certificate chain"))?;
    ensure!(!chain.is_empty(), "missing TUIC certificate");
    let mut keys = PrivateKeyDer::pem_slice_iter(&key_pem);
    let key = keys
        .next()
        .context("missing TUIC private key")?
        .map_err(|_| anyhow!("invalid TUIC private key"))?;
    ensure!(keys.next().is_none(), "ambiguous TUIC private key");

    // The transport authenticates the server. TUIC v5 authenticates each
    // client using the TLS exporter only after the handshake completes.
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| anyhow!("cannot configure TUIC TLS 1.3"))?
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .map_err(|_| anyhow!("invalid or mismatched TUIC certificate and key"))?;
    tls.max_early_data_size = 0;
    tls.alpn_protocols.clone_from(&settings.alpn);
    let crypto = QuicServerConfig::try_from(tls)
        .map_err(|_| anyhow!("cannot configure TUIC QUIC encryption"))?;
    let mut transport = TransportConfig::default();
    transport
        .initial_mtu(INITIAL_MTU)
        .max_idle_timeout(Some(
            settings
                .idle
                .try_into()
                .context("invalid TUIC idle timeout")?,
        ))
        .congestion_controller_factory(congestion(&settings.congestion, settings.cwnd)?);
    let mut server = ServerConfig::with_crypto(Arc::new(crypto));
    server
        .migration(false)
        .max_incoming(512)
        .incoming_buffer_size(128 * 1024)
        .incoming_buffer_size_total(16 * 1024 * 1024)
        .transport_config(Arc::new(transport));
    Ok((server, fingerprint))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{DirBuilderExt, symlink},
        path::PathBuf,
        time::Instant,
    };

    struct Directory(PathBuf);
    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn local_material_is_bounded_confined_and_redacted() {
        let path = std::env::temp_dir().join(format!("seoto-tuic-tls-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        let dir = Directory(path);
        let root = dir.0.as_path();
        fs::create_dir(root.join("certs")).unwrap();
        fs::write(root.join("certs/item"), b"sample").unwrap();
        symlink("certs/item", root.join("key-link")).unwrap();
        symlink("certs", root.join("dir-link")).unwrap();
        fs::File::create(root.join("oversize"))
            .unwrap()
            .set_len(MAX_PEM as u64 + 1)
            .unwrap();
        let absolute = root.join("certs/item");
        for path in ["certs/item", "./certs/item", absolute.to_str().unwrap()] {
            assert_eq!(material(path, root).unwrap().as_ref(), b"sample");
        }
        for path in [
            "https://private.invalid/key",
            "file:///private-key",
            "../certs/item",
            "/outside/private-key",
            "key-link",
            "dir-link/item",
            "certs",
            "oversize",
            "missing-private-key",
        ] {
            let error = material(path, root).err().expect("accepted unsafe file");
            assert!(!format!("{error:#}").contains(path));
        }
        let fake = "-----BEGIN CERTIFICATE-----\nYQ==\n-----END CERTIFICATE-----";
        assert!(matches!(material(fake, root), Ok(Cow::Borrowed(_))));
        let huge = format!("{fake}{}", " ".repeat(MAX_PEM));
        assert!(material(&huge, root).is_err());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_temporary_root_alias_is_component_scoped() {
        for (input, root) in [
            ("/private/tmp/a/x", "/tmp/a"),
            ("/tmp/a/x", "/private/tmp/a"),
        ] {
            assert_eq!(
                relative(Path::new(input), Path::new(root)),
                Some(Path::new("x"))
            );
        }
        assert!(relative(Path::new("/tmp/ab/x"), Path::new("/private/tmp/a")).is_none());
    }

    #[test]
    fn reload_identity_covers_both_inputs_and_the_boundary() {
        let before = identity(b"ab", b"c");
        for changed in [
            identity(b"ac", b"c"),
            identity(b"ab", b"d"),
            identity(b"a", b"bc"),
        ] {
            assert_ne!(before, changed);
        }
    }

    #[test]
    fn invalid_inline_material_never_reaches_the_error_chain() {
        let mut settings = Settings {
            addr: "127.0.0.1:12345".parse().unwrap(),
            users: vec![([1; 16], "test-password".into())],
            certificate: "-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n".into(),
            private_key: "-----BEGIN PRIVATE KEY-----\nZGVm\n-----END PRIVATE KEY-----\n".into(),
            alpn: vec![b"h3".to_vec()],
            idle: std::time::Duration::from_secs(15),
            auth_timeout: std::time::Duration::from_secs(1),
            max_udp: 1373,
            cwnd: 32,
            congestion: "cubic".into(),
        };
        for _ in 0..2 {
            let error = load(&settings, Path::new("."))
                .err()
                .expect("invalid TLS material accepted");
            let text = format!("{error:#}");
            for private in ["-----BEGIN", "YWJj", "ZGVm", "test-password"] {
                assert!(!text.contains(private));
            }
            settings.private_key = settings.private_key.repeat(2);
        }
    }

    #[test]
    fn transport_window_counts_packets_for_each_supported_controller() {
        for name in ["cubic", "new_reno", "bbr"] {
            let controller = congestion(name, 32)
                .unwrap()
                .build(Instant::now(), INITIAL_MTU);
            assert_eq!(controller.initial_window(), 32 * u64::from(INITIAL_MTU));
        }
        assert!(congestion("other", 32).is_err());
        assert!(congestion("cubic", 0).is_err());
    }
}
