//! Classic Shadowsocks AEAD ingress. The listener owns the socket and can
//! select a new server for the next datagram without rebinding its UDP port.

use anyhow::{Result, anyhow, ensure};
use bytes::BytesMut;
use meow_common::{is_valid_host, metadata_ip_literal};
use meow_proxy::shadowsocks_adapter::normalize_ss_cipher;
use shadowsocks::{
    ServerConfig,
    config::{ReplayAttackPolicy, ServerType},
    context::{Context, SharedContext},
    crypto::CipherKind,
    relay::{
        socks5::Address,
        tcprelay::proxy_stream::ProxyServerStream,
        udprelay::crypto_io::{decrypt_client_payload, encrypt_server_payload},
    },
};
use smol_str::SmolStr;
use std::{fmt, net::SocketAddr, sync::OnceLock};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpStream, UdpSocket},
};

pub(crate) struct Server {
    config: ServerConfig,
    // The native server replay filter is sizeable. Validation and unused
    // listeners need no filter. Once in use it lives across both protocols.
    context: OnceLock<SharedContext>,
}

impl PartialEq for Server {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self, other)
    }
}
impl Eq for Server {}

impl fmt::Debug for Server {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Server").finish_non_exhaustive()
    }
}

fn cipher(method: &str) -> Option<CipherKind> {
    match normalize_ss_cipher(method).as_ref() {
        "aes-128-gcm" => Some(CipherKind::AES_128_GCM),
        "aes-256-gcm" => Some(CipherKind::AES_256_GCM),
        "chacha20-ietf-poly1305" => Some(CipherKind::CHACHA20_POLY1305),
        _ => None,
    }
}

fn destination(address: Address) -> Result<(SmolStr, u16)> {
    match address {
        Address::SocketAddress(a) => {
            let ip = a.ip().to_canonical();
            ensure!(
                a.port() != 0 && !ip.is_unspecified(),
                "invalid Shadowsocks destination"
            );
            Ok((smol_str::format_smolstr!("{ip}"), a.port()))
        }
        Address::DomainNameAddress(name, port) => {
            ensure!(
                port != 0
                    && is_valid_host(&name)
                    && !metadata_ip_literal(&name)
                        .is_some_and(|ip| ip.to_canonical().is_unspecified()),
                "invalid Shadowsocks destination"
            );
            Ok((SmolStr::from(name), port))
        }
    }
}

impl Server {
    pub(crate) fn new(addr: SocketAddr, method: &str, password: &str) -> Result<Self> {
        let method =
            cipher(method).ok_or_else(|| anyhow!("unsupported Shadowsocks inbound cipher"))?;
        ensure!(!password.trim().is_empty(), "empty Shadowsocks credential");
        let config = ServerConfig::new(addr, password, method)
            .map_err(|_| anyhow!("invalid Shadowsocks credentials"))?;
        Ok(Self {
            config,
            context: OnceLock::new(),
        })
    }

    pub(crate) fn matches(&self, method: &str, password: &str) -> bool {
        cipher(method) == Some(self.config.method())
            && bool::from(self.config.password().as_bytes().ct_eq(password.as_bytes()))
    }

    fn context(&self) -> &SharedContext {
        self.context.get_or_init(|| {
            let mut context = Context::new(ServerType::Server);
            context.set_replay_attack_policy(ReplayAttackPolicy::Reject);
            SharedContext::new(context)
        })
    }

    pub(crate) async fn accept(
        &self,
        stream: TcpStream,
    ) -> Result<(ProxyServerStream<TcpStream>, SmolStr, u16)> {
        self.handshake(stream).await
    }

    async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: S,
    ) -> Result<(ProxyServerStream<S>, SmolStr, u16)> {
        // ProxyServerStream records its outgoing salt itself and checks the
        // incoming salt only after authenticating the first data chunk.
        let mut stream = ProxyServerStream::from_stream(
            self.context().clone(),
            stream,
            self.config.method(),
            self.config.key(),
        );
        let address = stream
            .handshake()
            .await
            .map_err(|_| anyhow!("invalid Shadowsocks request"))?;
        let (host, port) = destination(address)?;
        Ok((stream, host, port))
    }

    /// The returned length covers the plaintext at the start of `packet`.
    /// An error invalidates the entire buffer, including any decoded bytes.
    pub(crate) fn decrypt_udp(&self, packet: &mut [u8]) -> Result<(usize, SmolStr, u16)> {
        let method = self.config.method();
        let n = method.salt_len();
        // The shortest valid address is a one-byte domain, type, length and port.
        ensure!(
            packet.len() >= n + method.tag_len() + 5,
            "invalid Shadowsocks datagram"
        );
        // In 1.24 the UDP codec moves the payload over the salt and does
        // not check replays. Retain just the salt until authentication
        // succeeds so forged datagrams cannot poison the shared filter.
        let mut salt = [0_u8; 32];
        salt[..n].copy_from_slice(&packet[..n]);
        let context = self.context();
        let (len, address, _) =
            decrypt_client_payload(context, method, self.config.key(), packet, None)
                .map_err(|_| anyhow!("invalid Shadowsocks datagram"))?;
        context
            .check_nonce_replay(method, &salt[..n])
            .map_err(|_| anyhow!("invalid Shadowsocks datagram"))?;
        let (host, port) = destination(address)?;
        Ok((len, host, port))
    }

    fn udp_reply(&self, host: &str, port: u16, payload: &[u8]) -> Result<BytesMut> {
        ensure!(
            port != 0 && is_valid_host(host),
            "invalid Shadowsocks reply address"
        );
        let address = if let Some(ip) = metadata_ip_literal(host) {
            ensure!(
                !ip.to_canonical().is_unspecified(),
                "invalid Shadowsocks reply address"
            );
            Address::SocketAddress(SocketAddr::new(ip, port))
        } else {
            Address::DomainNameAddress(host.to_owned(), port)
        };
        let method = self.config.method();
        let overhead = method.salt_len() + address.serialized_len() + method.tag_len();
        ensure!(
            payload.len() <= 65_527 - overhead,
            "oversized Shadowsocks datagram"
        );
        let mut packet = BytesMut::with_capacity(payload.len() + overhead);
        let context = self.context();
        encrypt_server_payload(
            context,
            method,
            self.config.key(),
            &address,
            &Default::default(),
            payload,
            &mut packet,
        );
        // Unlike TCP, the native classic UDP encoder generates its salt
        // with unique=false. Register exactly once, before sending, so a
        // reflected response cannot be accepted as a new client request.
        context
            .check_nonce_replay(method, &packet[..method.salt_len()])
            .map_err(|_| anyhow!("cannot send Shadowsocks datagram"))?;
        Ok(packet)
    }

    pub(crate) async fn send_udp(
        &self,
        socket: &UdpSocket,
        client: SocketAddr,
        host: &str,
        port: u16,
        payload: &[u8],
    ) -> Result<()> {
        let packet = self.udp_reply(host, port, payload)?;
        let sent = socket.send_to(&packet, client).await?;
        ensure!(sent == packet.len(), "incomplete Shadowsocks datagram");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shadowsocks::{
        ProxyClientStream,
        relay::udprelay::crypto_io::{decrypt_server_payload, encrypt_client_payload},
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    const SECRET: &str = "local fixture passphrase";

    fn server(method: &str) -> Server {
        Server::new("127.0.0.1:8080".parse().unwrap(), method, SECRET).unwrap()
    }

    #[test]
    fn credentials_are_checked_without_logging_or_initializing_a_filter() {
        let addr = "127.0.0.1:8080".parse().unwrap();
        for method in [
            "",
            "dummy",
            "none",
            "aes-128-cfb",
            "2022-blake3-aes-128-gcm",
            SECRET,
        ] {
            let err = Server::new(addr, method, SECRET).unwrap_err();
            assert!(!format!("{err:?}").contains(SECRET));
        }
        assert!(Server::new(addr, "aes-128-gcm", "  ").is_err());
        let s = server("chacha20-poly1305");
        assert!(s.matches("CHACHA20-IETF-POLY1305", SECRET));
        assert!(!s.matches("aes-256-gcm", SECRET));
        assert!(!s.matches("chacha20-poly1305", "changed"));
        assert!(!format!("{s:?}").contains(SECRET));
        assert_ne!(s, server("chacha20-poly1305"));
        assert!(s.decrypt_udp(&mut [0; 4]).is_err());
        assert!(s.context.get().is_none());
    }

    #[test]
    fn udp_roundtrip_requires_authentication_and_rejects_replays_and_reflections() {
        let client = Context::new(ServerType::Local);
        for method in ["aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"] {
            let s = server(method);
            let config = &s.config;
            let mut packet = BytesMut::new();
            let addr = Address::DomainNameAddress("example.test".into(), 53);
            encrypt_client_payload(
                &client,
                config.method(),
                config.key(),
                &addr,
                &Default::default(),
                &[],
                b"query",
                &mut packet,
            );
            let mut damaged = packet.clone();
            *damaged.last_mut().unwrap() ^= 1;
            assert!(s.decrypt_udp(&mut damaged).is_err());
            let mut replay = packet.clone();
            let (n, host, port) = s.decrypt_udp(&mut packet).unwrap();
            assert_eq!(
                (&packet[..n], host.as_str(), port),
                (&b"query"[..], "example.test", 53)
            );
            assert!(s.decrypt_udp(&mut replay).is_err());
            let mut response = s.udp_reply(&host, port, b"answer").unwrap();
            assert!(s.decrypt_udp(&mut response.clone()).is_err());
            let (n, from, _) =
                decrypt_server_payload(&client, config.method(), config.key(), &mut response)
                    .unwrap();
            assert_eq!(from, addr);
            assert_eq!(&response[..n], b"answer");
        }
    }

    #[tokio::test]
    async fn tcp_preserves_initial_payload_and_shares_the_native_replay_filter() {
        let s = server("aes-128-gcm");
        let (origin, mut wire) = duplex(4096);
        let mut client = ProxyClientStream::from_stream(
            Context::new_shared(ServerType::Local),
            origin,
            &s.config,
            Address::SocketAddress("[2001:db8::1]:443".parse().unwrap()),
        );
        client.write_all(b"hello").await.unwrap();
        client.shutdown().await.unwrap();
        let mut request = Vec::new();
        wire.read_to_end(&mut request).await.unwrap();

        let (mut outbound, inbound) = duplex(4096);
        outbound.write_all(&request).await.unwrap();
        outbound.shutdown().await.unwrap();
        let (mut stream, host, port) = s.handshake(inbound).await.unwrap();
        assert_eq!((host.as_str(), port), ("2001:db8::1", 443));
        let mut data = [0; 5];
        stream.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"hello");
        let method = s.config.method();
        assert!(
            s.context()
                .check_nonce_replay(method, &request[..method.salt_len()])
                .is_err()
        );

        stream.write_all(b"reply").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut response = Vec::new();
        outbound.read_to_end(&mut response).await.unwrap();
        wire.write_all(&response).await.unwrap();
        client.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"reply");

        let (mut replay, inbound) = duplex(4096);
        replay.write_all(&request).await.unwrap();
        replay.shutdown().await.unwrap();
        assert!(s.handshake(inbound).await.is_err());
    }

    #[test]
    fn both_protocols_validate_the_authenticated_destination() {
        for bad in [
            Address::SocketAddress("[::]:80".parse().unwrap()),
            Address::SocketAddress("127.0.0.1:0".parse().unwrap()),
            Address::DomainNameAddress("".into(), 80),
            Address::DomainNameAddress("example.test".into(), 0),
            Address::DomainNameAddress("name/path".into(), 443),
        ] {
            assert!(destination(bad).is_err());
        }
    }
}
