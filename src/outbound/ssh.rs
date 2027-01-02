//! An authenticated, lazily shared direct-tcpip session. Never open a shell.
use super::{Dialer, Endpoint, required, string};
use anyhow::{Result, anyhow, ensure};
use async_trait::async_trait;
use meow_common::{
    AdapterType, MeowError, Metadata, Proxy, ProxyAdapter, ProxyConn, ProxyHealth, ProxyPacketConn,
};
use russh::{
    client,
    keys::{self, PrivateKeyWithHashAlg, PublicKeyOrCertificate},
};
use serde_json::Value;
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

#[derive(Clone)]
struct Host {
    server: String,
    port: u16,
    pins: Arc<[keys::PublicKey]>,
}
impl client::Handler for Host {
    type Error = russh::Error;
    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let key = key.public_key();
        if !self.pins.is_empty() {
            return Ok(self.pins.iter().any(|pin| pin.key_data() == key.key_data()));
        }
        let host = self.server.clone();
        let port = self.port;
        Ok(tokio::task::spawn_blocking(move || {
            keys::check_known_hosts(&host, port, &key).unwrap_or(false)
        })
        .await
        .unwrap_or(false))
    }
}

type Session = Arc<client::Handle<Host>>;
struct Ssh {
    name: String,
    addr: String,
    host: Host,
    dialer: Dialer,
    health: ProxyHealth,
    user: String,
    password: Option<String>,
    key: Option<Arc<keys::PrivateKey>>,
    config: Arc<client::Config>,
    session: Mutex<(u64, Option<Session>)>,
    connecting: tokio::sync::Mutex<()>,
}

pub(super) fn build(v: &Value, e: Endpoint<'_>) -> Result<Arc<dyn ProxyAdapter>> {
    let pins = match v.get("host-key") {
        Some(Value::String(s)) => vec![s.to_owned()],
        Some(v) if !v.is_null() => serde_json::from_value::<Vec<String>>(v.clone())
            .map_err(|_| anyhow!("invalid SSH host-key"))?,
        _ => vec![],
    };
    let pins = pins
        .iter()
        .map(|s| {
            keys::PublicKey::from_openssh(s.trim())
                .or_else(|_| keys::parse_public_key_base64(s.trim()))
                .map_err(|_| anyhow!("invalid SSH host key"))
        })
        .collect::<Result<Vec<_>>>()?;
    let password = string(v, "password")?
        .filter(|v| !v.is_empty())
        .map(String::from);
    let pass = string(v, "private-key-passphrase")?;
    let key = string(v, "private-key")?
        .filter(|s| !s.is_empty())
        .map(|key| {
            keys::decode_secret_key(key, pass)
                .map(Arc::new)
                .map_err(|_| anyhow!("invalid inline SSH private key"))
        })
        .transpose()?;
    ensure!(
        key.is_some() || password.is_some(),
        "missing SSH credentials"
    );
    let mut config = client::Config::default();
    if let Some(v) = v.get("host-key-algorithms") {
        let names = serde_json::from_value::<Vec<String>>(v.clone())
            .map_err(|_| anyhow!("invalid SSH host key algorithms"))?;
        let algs = names
            .iter()
            .map(|s| {
                config
                    .preferred
                    .key
                    .iter()
                    .find(|a| a.as_str() == s)
                    .cloned()
                    .ok_or_else(|| anyhow!("unsupported SSH host key algorithm"))
            })
            .collect::<Result<Vec<_>>>()?;
        ensure!(!algs.is_empty(), "empty SSH host key algorithms");
        config.preferred.key = algs.into();
    }
    Ok(Arc::new(Ssh {
        name: e.name.to_owned(),
        addr: format!("{}:{}", e.server, e.port),
        host: Host {
            server: e.server.to_owned(),
            port: e.port,
            pins: pins.into(),
        },
        dialer: e.dialer,
        health: ProxyHealth::new(),
        user: required(v, "username")?.into(),
        key,
        password,
        config: Arc::new(config),
        session: Mutex::new((0, None)),
        connecting: tokio::sync::Mutex::new(()),
    }))
}

fn failure() -> MeowError {
    MeowError::Proxy("SSH transport or authentication failed".into())
}
impl Ssh {
    async fn connection(&self) -> meow_common::Result<Session> {
        let _connecting = self.connecting.lock().await;
        let generation = {
            let s = self.session.lock().unwrap();
            if let Some(session) = &s.1
                && !session.is_closed()
            {
                return Ok(session.clone());
            }
            s.0
        };
        let stream = self
            .dialer
            .dial(&self.host.server, self.host.port, false)
            .await?;
        let mut c = client::connect_stream(self.config.clone(), stream, self.host.clone())
            .await
            .map_err(|_| failure())?;
        let mut ok = false;
        if let Some(key) = &self.key {
            let hash = if key.algorithm().is_rsa() {
                c.best_supported_rsa_hash()
                    .await
                    .map_err(|_| failure())?
                    .flatten()
            } else {
                None
            };
            ok = c
                .authenticate_publickey(
                    self.user.clone(),
                    PrivateKeyWithHashAlg::new(key.clone(), hash),
                )
                .await
                .map_err(|_| failure())?
                .success();
        }
        if !ok && let Some(password) = &self.password {
            ok = c
                .authenticate_password(self.user.clone(), password.clone())
                .await
                .map_err(|_| failure())?
                .success();
        }
        if !ok {
            return Err(failure());
        }
        let c = Arc::new(c);
        let mut s = self.session.lock().unwrap();
        if s.0 != generation {
            return Err(failure());
        }
        s.1 = Some(c.clone());
        Ok(c)
    }
}

#[async_trait]
impl ProxyAdapter for Ssh {
    fn name(&self) -> &str {
        &self.name
    }
    fn addr(&self) -> &str {
        &self.addr
    }
    fn adapter_type(&self) -> AdapterType {
        AdapterType::Ssh
    }
    fn health(&self) -> &ProxyHealth {
        &self.health
    }
    fn support_udp(&self) -> bool {
        false
    }
    fn has_configured_dialer(&self) -> bool {
        self.dialer.is_proxy()
    }
    fn dialer_front(&self) -> Option<Arc<dyn Proxy>> {
        self.dialer.front_proxy()
    }
    fn reset_sessions(&self) {
        let mut s = self.session.lock().unwrap();
        s.0 = s.0.wrapping_add(1);
        s.1 = None
    }
    async fn dial_tcp(&self, m: &Metadata) -> meow_common::Result<Box<dyn ProxyConn>> {
        let dst = if m.host.is_empty() {
            m.dst_ip.ok_or_else(failure)?.to_string()
        } else {
            m.host.to_string()
        };
        tokio::time::timeout(Duration::from_secs(30), async {
            let conn = self.connection().await?;
            let ch = conn
                .channel_open_direct_tcpip(dst, u32::from(m.dst_port), "127.0.0.1", 0)
                .await
                .map_err(|_| failure())?;
            Ok(meow_proxy::StreamConn::boxed(Box::new(ch.into_stream())))
        })
        .await
        .map_err(|_| failure())?
    }
    async fn dial_udp(&self, _: &Metadata) -> meow_common::Result<Box<dyn ProxyPacketConn>> {
        Err(MeowError::Proxy("SSH is TCP only".into()))
    }
}
