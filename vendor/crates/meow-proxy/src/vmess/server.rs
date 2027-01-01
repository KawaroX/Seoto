//! VMess AEAD inbound for TCP and fixed-destination UDP over a stream.
//!
//! One Server per credential, shared across accepts and listener reloads.
//! The caller bounds the handshake time and the number of in-flight accepts.

use std::collections::BTreeSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::UNIX_EPOCH;

use aes::cipher::{BlockDecrypt, KeyInit};
use aes::Aes128;
use parking_lot::Mutex;
use shake::{ExtendableOutput, Shake128, Shake128Reader, Update, XofReader};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};

use super::body::{record_nonce, server_aead};
use super::header::{
    self, Security, ADDR_DOMAIN, ADDR_IPV4, ADDR_IPV6, CMD_TCP, CMD_UDP, OPT_STANDARD,
};
use super::kdf::{kdf12, kdf16};
use crate::aead::{Aead, TAG_LEN};

const SKEW: u64 = 120;
const MAX_REQUESTS: usize = 65_536;
const MASK_LENGTH: u8 = 0x04;
// 38 fixed bytes, port and type, domain length and name, padding, checksum.
const MAX_HEADER: usize = 38 + 2 + 1 + 1 + 255 + 15 + 4;
const MIN_HEADER: usize = 38 + 2 + 1 + 1 + 1 + 4;

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid VMess frame")
}

fn now() -> io::Result<u64> {
    meow_common::protocol_now()
        .duration_since(UNIX_EPOCH)
        .map(|time| time.as_secs())
        .map_err(|_| invalid())
}

#[derive(Default)]
struct Replay {
    // The authenticated timestamp and random suffix uniquely identify a
    // verified auth ID under this credential. Sort by expiry, not arrival.
    ids: BTreeSet<(u64, u32)>,
    latest: u64,
}

impl Replay {
    fn claim(&mut self, id: (u64, u32), time: u64) -> io::Result<()> {
        // A backward clock correction must not re-open an expired window.
        let latest = self.latest.max(time);
        let oldest = latest.saturating_sub(SKEW);
        if id.0 < oldest || id.0.abs_diff(time) > SKEW {
            return Err(invalid());
        }
        self.latest = latest;
        while self.ids.first().is_some_and(|(stamp, _)| *stamp < oldest) {
            self.ids.pop_first();
        }
        // Never evict a still-valid ID under load.
        if self.ids.len() >= MAX_REQUESTS || !self.ids.insert(id) {
            return Err(invalid());
        }
        Ok(())
    }
}

pub struct Server {
    command: [u8; 16],
    auth: Aes128,
    replay: Mutex<Replay>,
}

pub struct Accepted<S> {
    pub host: String,
    pub port: u16,
    pub udp: bool,
    pub reader: Reader<S>,
    pub writer: Writer<S>,
}

impl Server {
    pub fn new(uuid: [u8; 16]) -> Self {
        let command = header::cmd_key(&uuid);
        let auth_key = kdf16(&command, &[b"AES Auth ID Encryption"]);
        Self {
            command,
            auth: Aes128::new((&auth_key).into()),
            replay: Mutex::default(),
        }
    }

    fn identify(&self, mut block: [u8; 16], time: u64) -> io::Result<(u64, u32)> {
        self.auth
            .decrypt_block(aes::Block::from_mut_slice(&mut block));
        let stamp = u64::from_be_bytes(block[..8].try_into().unwrap());
        if crc32fast::hash(&block[..12]).to_be_bytes() != block[12..] || stamp.abs_diff(time) > SKEW
        {
            return Err(invalid());
        }
        Ok((stamp, u32::from_be_bytes(block[8..12].try_into().unwrap())))
    }

    pub async fn accept<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        mut stream: S,
    ) -> io::Result<Accepted<S>> {
        let mut auth_id = [0; 16];
        stream.read_exact(&mut auth_id).await?;
        let id = self.identify(auth_id, now()?)?;

        let mut length = [0; 2 + TAG_LEN];
        let mut nonce = [0; 8];
        stream.read_exact(&mut length).await?;
        stream.read_exact(&mut nonce).await?;
        let open = |key: &[u8], iv: &[u8], block: &mut [u8]| {
            let (data, tag) = block.split_at_mut(block.len() - TAG_LEN);
            Aead::aes_128_gcm(&kdf16(&self.command, &[key, &auth_id, &nonce]))
                .open_detached(
                    &kdf12(&self.command, &[iv, &auth_id, &nonce]),
                    &auth_id,
                    data,
                    tag,
                )
                .map_err(|_| invalid())
        };
        open(
            b"VMess Header AEAD Key_Length",
            b"VMess Header AEAD Nonce_Length",
            &mut length,
        )?;
        let len = usize::from(u16::from_be_bytes([length[0], length[1]]));
        if !(MIN_HEADER..=MAX_HEADER).contains(&len) {
            return Err(invalid());
        }
        let mut header_bytes = [0; MAX_HEADER + TAG_LEN];
        let sealed = &mut header_bytes[..len + TAG_LEN];
        stream.read_exact(sealed).await?;
        open(b"VMess Header AEAD Key", b"VMess Header AEAD Nonce", sealed)?;
        let request = Request::parse(&sealed[..len])?;
        // Only authenticated and supported headers may consume replay slots.
        // Recheck time after all reads and claim atomically before handoff.
        self.replay.lock().claim(id, now()?)?;
        let (key, iv) = header::response_body_keys(&request.key, &request.iv);
        let (read, write) = tokio::io::split(stream);
        Ok(Accepted {
            host: request.host,
            port: request.port,
            udp: request.udp,
            reader: Reader {
                stream: read,
                records: Records::new(request.security, &request.key, request.iv, request.mask)?,
                state: State::Open,
                prefix: [0; 2],
                filled: 0,
                frame: Vec::new(),
            },
            writer: Writer {
                stream: write,
                records: Records::new(request.security, &key, iv, request.mask)?,
                state: State::Open,
                frame: response(&key, &iv, request.verification)?,
            },
        })
    }
}

struct Request {
    host: String,
    port: u16,
    udp: bool,
    security: Security,
    mask: bool,
    verification: u8,
    key: [u8; 16],
    iv: [u8; 16],
}

impl Request {
    fn parse(bytes: &[u8]) -> io::Result<Self> {
        if !(MIN_HEADER..=MAX_HEADER).contains(&bytes.len()) {
            return Err(invalid());
        }
        let (fields, checksum) = bytes.split_at(bytes.len() - 4);
        if header::fnv1a32(fields).to_be_bytes() != checksum
            || fields[0] != 1
            || fields[36] != 0
            || !matches!(fields[37], CMD_TCP | CMD_UDP)
        {
            return Err(invalid());
        }
        let mask = match fields[34] {
            OPT_STANDARD => false,
            n if n == (OPT_STANDARD | MASK_LENGTH) => true,
            _ => return Err(invalid()),
        };
        let security = match fields[35] & 15 {
            3 => Security::Aes128Gcm,
            4 => Security::ChaCha20Poly1305,
            _ => return Err(invalid()),
        };
        let port = u16::from_be_bytes([fields[38], fields[39]]);
        let padding = usize::from(fields[35] >> 4);
        let addr = fields.get(41..fields.len() - padding).ok_or_else(invalid)?;
        let ip = match fields[40] {
            ADDR_IPV4 => Some(IpAddr::V4(Ipv4Addr::from(
                <[u8; 4]>::try_from(addr).map_err(|_| invalid())?,
            ))),
            ADDR_IPV6 => Some(IpAddr::V6(Ipv6Addr::from(
                <[u8; 16]>::try_from(addr).map_err(|_| invalid())?,
            ))),
            ADDR_DOMAIN => None,
            _ => return Err(invalid()),
        };
        let host = if let Some(ip) = ip {
            ip.to_canonical().to_string()
        } else {
            let (&size, name) = addr.split_first().ok_or_else(invalid)?;
            let name = std::str::from_utf8(name).map_err(|_| invalid())?;
            if usize::from(size) != name.len() || !meow_common::is_valid_host(name) {
                return Err(invalid());
            }
            let name = name.trim_end_matches('.');
            // Do not pass packet-address, multiplex or UoT signalling names
            // as ordinary fixed destinations to DNS or routing.
            if [
                "sp.packet-addr.v2fly.arpa",
                "sp.mux.sing-box.arpa",
                "sp.udp-over-tcp.arpa",
                "sp.v2.udp-over-tcp.arpa",
                "v1.mux.cool",
            ]
            .iter()
            .any(|special| name.eq_ignore_ascii_case(special))
            {
                return Err(invalid());
            }
            name.to_owned()
        };
        if port == 0
            || meow_common::metadata_ip_literal(&host)
                .is_some_and(|ip| ip.to_canonical().is_unspecified())
        {
            return Err(invalid());
        }
        Ok(Self {
            host,
            port,
            udp: fields[37] == CMD_UDP,
            security,
            mask,
            verification: fields[33],
            key: fields[17..33].try_into().unwrap(),
            iv: fields[1..17].try_into().unwrap(),
        })
    }
}

// Prepare the response directly in the buffer that will carry the first record.
fn response(key: &[u8; 16], iv: &[u8; 16], verification: u8) -> io::Result<Vec<u8>> {
    let mut frame = vec![0; 2 + TAG_LEN + 4 + TAG_LEN];
    let (length, head) = frame.split_at_mut(2 + TAG_LEN);
    let (data, tag) = length.split_at_mut(2);
    data.copy_from_slice(&4u16.to_be_bytes());
    Aead::aes_128_gcm(&kdf16(key, &[b"AEAD Resp Header Len Key"]))
        .seal_detached(&kdf12(iv, &[b"AEAD Resp Header Len IV"]), &[], data, tag)
        .map_err(|_| invalid())?;
    let (data, tag) = head.split_at_mut(4);
    data[0] = verification;
    Aead::aes_128_gcm(&kdf16(key, &[b"AEAD Resp Header Key"]))
        .seal_detached(&kdf12(iv, &[b"AEAD Resp Header IV"]), &[], data, tag)
        .map_err(|_| invalid())?;
    Ok(frame)
}

struct Records {
    cipher: Aead,
    iv: [u8; 16],
    index: u32,
    mask: Option<Box<Shake128Reader>>,
}

impl Records {
    fn new(security: Security, key: &[u8; 16], iv: [u8; 16], mask: bool) -> io::Result<Self> {
        let mask = mask.then(|| {
            let mut shake = Shake128::default();
            shake.update(&iv);
            Box::new(shake.finalize_xof())
        });
        Ok(Self {
            cipher: server_aead(security, key)?,
            iv,
            index: 0,
            mask,
        })
    }

    fn length(&mut self, value: u16) -> u16 {
        if let Some(mask) = &mut self.mask {
            let mut bytes = [0; 2];
            mask.read(&mut bytes);
            value ^ u16::from_be_bytes(bytes)
        } else {
            value
        }
    }

    fn nonce(&mut self) -> io::Result<[u8; 12]> {
        // Never reuse a nonce: this wire format has no rekey operation.
        let index = u16::try_from(self.index).map_err(|_| invalid())?;
        self.index += 1;
        Ok(record_nonce(&self.iv, index))
    }
}

#[derive(PartialEq)]
enum State {
    Open,
    Eof,
    Failed,
}

pub struct Reader<S> {
    stream: ReadHalf<S>,
    records: Records,
    state: State,
    prefix: [u8; 2],
    filled: usize,
    frame: Vec<u8>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Reader<S> {
    /// Returns false for an authenticated terminator or FIN between frames.
    /// All partial reads are retained across cancellation. Only authenticated
    /// plaintext is handed to the caller, reusing its Vec allocation.
    pub async fn read_record(&mut self, out: &mut Vec<u8>) -> io::Result<bool> {
        out.clear();
        match self.state {
            State::Failed => return Err(invalid()),
            State::Eof => return Ok(false),
            State::Open => {}
        }
        match self.read_next(out).await {
            Ok(true) => Ok(true),
            Ok(false) => {
                self.state = State::Eof;
                Ok(false)
            }
            Err(err) => {
                self.state = State::Failed;
                Err(err)
            }
        }
    }

    async fn read_next(&mut self, out: &mut Vec<u8>) -> io::Result<bool> {
        if self.frame.is_empty() {
            while self.filled < 2 {
                let n = self.stream.read(&mut self.prefix[self.filled..]).await?;
                if n == 0 {
                    return if self.filled == 0 {
                        Ok(false)
                    } else {
                        Err(io::ErrorKind::UnexpectedEof.into())
                    };
                }
                self.filled += n;
            }
            let len = usize::from(self.records.length(u16::from_be_bytes(self.prefix)));
            if len < TAG_LEN || self.records.index > u32::from(u16::MAX) {
                return Err(invalid());
            }
            self.frame = std::mem::take(out);
            self.frame.resize(len, 0);
            self.filled = 0;
        }
        while self.filled < self.frame.len() {
            let n = self.stream.read(&mut self.frame[self.filled..]).await?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            self.filled += n;
        }
        let nonce = self.records.nonce()?;
        self.records
            .cipher
            .open_trailing(&nonce, &[], &mut self.frame)
            .map_err(|_| invalid())?;
        *out = std::mem::take(&mut self.frame);
        self.filled = 0;
        Ok(!out.is_empty())
    }
}

pub struct Writer<S> {
    stream: WriteHalf<S>,
    records: Records,
    state: State,
    frame: Vec<u8>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Writer<S> {
    /// Each nonempty write is one record (one datagram in UDP mode).
    /// Cancelling an in-progress write permanently closes this direction.
    pub async fn write_record(&mut self, data: &[u8]) -> io::Result<()> {
        if data.is_empty() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.send(data).await
    }

    async fn send(&mut self, data: &[u8]) -> io::Result<()> {
        if self.state != State::Open {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        if data.len() > usize::from(u16::MAX) - TAG_LEN {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.state = State::Failed;
        let nonce = self.records.nonce()?;
        let length = self.records.length((data.len() + TAG_LEN) as u16);
        let offset = self.frame.len() + 2;
        self.frame.reserve(2 + data.len() + TAG_LEN);
        self.frame.extend_from_slice(&length.to_be_bytes());
        self.frame.extend_from_slice(data);
        self.frame.resize(offset + data.len() + TAG_LEN, 0);
        let (plain, tag) = self.frame[offset..].split_at_mut(data.len());
        self.records
            .cipher
            .seal_detached(&nonce, &[], plain, tag)
            .map_err(|_| invalid())?;
        self.stream.write_all(&self.frame).await?;
        self.stream.flush().await?;
        self.frame.clear();
        self.state = State::Open;
        Ok(())
    }

    /// Emit an authenticated EOF record and half-close the transport.
    pub async fn shutdown(&mut self) -> io::Result<()> {
        if self.state == State::Eof {
            return Ok(());
        }
        self.send(&[]).await?;
        self.state = State::Failed;
        self.stream.shutdown().await?;
        self.state = State::Eof;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vmess::body::BodyCipher;
    use crate::vmess::header::{self, tests::seal_response_header, SealedHeader};
    use futures::FutureExt;
    use meow_common::Metadata;
    use std::io::Cursor;
    use tokio::io::{duplex, DuplexStream};

    const USER: [u8; 16] = [0x87; 16];

    fn request(security: Security, udp: bool) -> SealedHeader {
        let target = Metadata {
            host: "test.example".into(),
            dst_port: 1234,
            ..Default::default()
        };
        header::seal_request_header(&header::cmd_key(&USER), security, &target, udp).unwrap()
    }

    // The in-tree client sends plain lengths. Independently encode masked
    // header fixtures using RustCrypto and a separate connection nonce.
    fn change_options(req: &mut SealedHeader, options: u8) {
        use aes_gcm::aead::{Aead as _, Payload};
        use aes_gcm::{Aes128Gcm, Nonce};

        let command = header::cmd_key(&USER);
        let mut fields = header::tests::server_open_request_header(&command, &req.bytes).unwrap();
        fields[34] = options;
        let checksum_offset = fields.len() - 4;
        let (head, check) = fields.split_at_mut(checksum_offset);
        check.copy_from_slice(&header::fnv1a32(head).to_be_bytes());
        let id = &req.bytes[..16];
        let mut nonce: [u8; 8] = req.bytes[34..42].try_into().unwrap();
        nonce[0] ^= 1;
        let encrypt = |key: &[u8], iv: &[u8], msg: &[u8]| {
            let aes = Aes128Gcm::new_from_slice(&kdf16(&command, &[key, id, &nonce])).unwrap();
            let iv = kdf12(&command, &[iv, id, &nonce]);
            aes.encrypt(Nonce::from_slice(&iv), Payload { msg, aad: id })
                .unwrap()
        };
        let length = encrypt(
            b"VMess Header AEAD Key_Length",
            b"VMess Header AEAD Nonce_Length",
            &(fields.len() as u16).to_be_bytes(),
        );
        let body = encrypt(
            b"VMess Header AEAD Key",
            b"VMess Header AEAD Nonce",
            &fields,
        );
        req.bytes = [id, &length, &nonce, &body].concat();
    }

    async fn handshake(
        req: &SealedHeader,
        capacity: usize,
    ) -> (DuplexStream, Accepted<DuplexStream>) {
        let (mut client, stream) = duplex(capacity);
        client.write_all(&req.bytes).await.unwrap();
        let accepted = Server::new(USER).accept(stream).await.unwrap();
        (client, accepted)
    }

    #[tokio::test]
    async fn first_response_carries_header_once_and_request_fin_is_half_close() {
        for security in [Security::Aes128Gcm, Security::ChaCha20Poly1305] {
            for udp in [false, true] {
                let req = request(security, udp);
                let (mut client, mut accepted) = handshake(&req, 2048).await;
                assert_eq!(accepted.host, "test.example");
                assert_eq!(accepted.port, 1234);
                assert_eq!(accepted.udp, udp);
                assert!(client.read_u8().now_or_never().is_none());
                let mut peer = BodyCipher::new(security, &req.req_key, &req.req_iv, req.resp_v);
                peer.write_record(&mut client, b"ping").await.unwrap();
                client.shutdown().await.unwrap();
                let mut data = Vec::new();
                assert!(accepted.reader.read_record(&mut data).await.unwrap());
                assert_eq!(data, b"ping");
                assert!(!accepted.reader.read_record(&mut data).await.unwrap());

                accepted.writer.write_record(b"pong").await.unwrap();
                accepted.writer.write_record(b"two").await.unwrap();
                accepted.writer.shutdown().await.unwrap();
                accepted.writer.shutdown().await.unwrap();
                assert!(accepted.writer.write_record(b"more").await.is_err());
                let mut prefix = [0u8; 38];
                client.read_exact(&mut prefix).await.unwrap();
                assert_eq!(
                    prefix.as_slice(),
                    seal_response_header(&req.req_key, &req.req_iv, req.resp_v)
                );
                assert_eq!(
                    peer.read_record(&mut client).await.unwrap().unwrap(),
                    b"pong"
                );
                assert_eq!(
                    peer.read_record(&mut client).await.unwrap().unwrap(),
                    b"two"
                );
                assert!(peer.read_record(&mut client).await.unwrap().is_none());
                assert_eq!(client.read(&mut [0u8; 1]).await.unwrap(), 0);
            }
        }
    }

    #[tokio::test]
    async fn masked_records_resume_after_cancel_and_response_fin_keeps_reader_open() {
        let mut req = request(Security::Aes128Gcm, true);
        change_options(&mut req, OPT_STANDARD | MASK_LENGTH);
        let (mut client, mut accepted) = handshake(&req, 2048).await;
        let (key, iv) = header::response_body_keys(&req.req_key, &req.req_iv);
        accepted.writer.shutdown().await.unwrap();
        header::read_aead_response_header(&mut client, &key, &iv, req.resp_v)
            .await
            .unwrap();
        let mut peer = BodyCipher::new(Security::Aes128Gcm, &req.req_key, &req.req_iv, req.resp_v);
        let masks = |seed: &[u8]| {
            let mut xof = Shake128::default();
            xof.update(seed);
            let mut bytes = [0; 6];
            xof.finalize_xof().read(&mut bytes);
            bytes
        };
        let mut eof = Vec::new();
        client.read_to_end(&mut eof).await.unwrap();
        assert_eq!(eof.len(), 2 + TAG_LEN);
        let mask = masks(&iv);
        eof[0] ^= mask[0];
        eof[1] ^= mask[1];
        assert!(peer
            .read_record(&mut eof.as_slice())
            .await
            .unwrap()
            .is_none());

        let mask = masks(&req.req_iv);
        let mut data = Vec::new();
        for (i, value) in [b"one".as_slice(), b"second", b""].into_iter().enumerate() {
            let mut wire = Vec::new();
            peer.write_record(&mut wire, value).await.unwrap();
            wire[0] ^= mask[i * 2];
            wire[1] ^= mask[i * 2 + 1];
            for piece in [&wire[..1], &wire[1..5]] {
                client.write_all(piece).await.unwrap();
                assert!(accepted
                    .reader
                    .read_record(&mut data)
                    .now_or_never()
                    .is_none());
                assert!(data.is_empty());
            }
            client.write_all(&wire[5..]).await.unwrap();
            assert_eq!(
                accepted.reader.read_record(&mut data).await.unwrap(),
                !value.is_empty()
            );
            assert_eq!(data, value);
        }
    }

    #[tokio::test]
    async fn authentication_is_required_before_claim_and_only_one_accept_wins() {
        let server = Server::new(USER);
        let req = request(Security::Aes128Gcm, false);
        assert!(Server::new([0x21; 16])
            .accept(Cursor::new(req.bytes.clone()))
            .await
            .is_err());
        for offset in [0, 16, 34, 42, req.bytes.len() - 1] {
            let mut bad = req.bytes.clone();
            bad[offset] ^= 1;
            assert!(server.accept(Cursor::new(bad)).await.is_err());
        }
        assert!(server.replay.lock().ids.is_empty());
        let (left, right) = tokio::join!(
            server.accept(Cursor::new(req.bytes.clone())),
            server.accept(Cursor::new(req.bytes))
        );
        assert_ne!(left.is_ok(), right.is_ok());
        assert_eq!(server.replay.lock().ids.len(), 1);
    }

    #[tokio::test]
    async fn rejects_unsupported_modes_and_invalid_destinations() {
        let server = Server::new(USER);
        let none = request(Security::None, false);
        assert!(server.accept(Cursor::new(none.bytes)).await.is_err());
        let mux = header::seal_mux_request_header(&server.command, Security::Aes128Gcm).unwrap();
        assert!(server.accept(Cursor::new(mux.bytes)).await.is_err());
        for opts in [0, 2, 4, 0x0d, 0x11, 0x15, 0x81] {
            let mut req = request(Security::Aes128Gcm, false);
            change_options(&mut req, opts);
            assert!(server.accept(Cursor::new(req.bytes)).await.is_err());
        }
        for (name, port) in [
            ("a.example", 0),
            ("bad/host", 53),
            ("0.0.0.0", 53),
            ("SP.Packet-Addr.V2Fly.Arpa.", 53),
            ("sp.mux.sing-box.arpa", 444),
        ] {
            let target = Metadata {
                host: name.into(),
                dst_port: port,
                ..Default::default()
            };
            let req =
                header::seal_request_header(&server.command, Security::Aes128Gcm, &target, true)
                    .unwrap();
            assert!(server.accept(Cursor::new(req.bytes)).await.is_err());
        }
        assert!(server.replay.lock().ids.is_empty());
        for addr in ["192.0.2.3", "2001:db8::3"] {
            let target = Metadata {
                dst_ip: Some(addr.parse().unwrap()),
                dst_port: 53,
                ..Default::default()
            };
            let req =
                header::seal_request_header(&server.command, Security::Aes128Gcm, &target, true)
                    .unwrap();
            assert_eq!(
                server.accept(Cursor::new(req.bytes)).await.unwrap().host,
                addr
            );
        }
    }

    #[tokio::test]
    async fn failed_or_truncated_record_never_yields_plaintext_or_resumes() {
        let req = request(Security::ChaCha20Poly1305, false);
        let mut body =
            BodyCipher::new_writer(Security::ChaCha20Poly1305, &req.req_key, &req.req_iv);
        let mut wire = Vec::new();
        body.write_record(&mut wire, b"payload").await.unwrap();
        *wire.last_mut().unwrap() ^= 1;
        for bytes in [&wire[..1], &wire[..3], &wire[..], &[0, 0], &[0, 15]] {
            let (mut client, mut accepted) = handshake(&req, 2048).await;
            client.write_all(bytes).await.unwrap();
            client.shutdown().await.unwrap();
            let mut data = b"old".to_vec();
            assert!(accepted.reader.read_record(&mut data).await.is_err());
            assert!(data.is_empty());
            assert!(accepted.reader.read_record(&mut data).await.is_err());
        }
    }

    #[tokio::test]
    async fn cancellation_or_nonce_exhaustion_prevents_any_further_write() {
        let req = request(Security::Aes128Gcm, false);
        let (mut client, mut accepted) = handshake(&req, 512).await;
        assert!(accepted
            .writer
            .write_record(&[1; 1024])
            .now_or_never()
            .is_none());
        let mut partial = [0; 512];
        client.read_exact(&mut partial).await.unwrap();
        assert!(accepted.writer.write_record(b"x").await.is_err());
        assert!(accepted.writer.shutdown().await.is_err());
        assert!(client.read_u8().now_or_never().is_none());

        let (mut client, mut accepted) = handshake(&req, 2048).await;
        assert!(accepted.writer.write_record(&[]).await.is_err());
        assert!(accepted
            .writer
            .write_record(&vec![0; 65_520])
            .await
            .is_err());
        accepted.writer.records.index = u32::from(u16::MAX);
        accepted.writer.write_record(b"last").await.unwrap();
        assert!(accepted.writer.write_record(b"overflow").await.is_err());
        accepted.reader.records.index = u32::from(u16::MAX) + 1;
        client.write_all(&16u16.to_be_bytes()).await.unwrap();
        assert!(accepted.reader.read_record(&mut Vec::new()).await.is_err());
    }

    #[test]
    fn clock_window_and_replay_capacity_expire_by_timestamp_without_polling() {
        let server = Server::new(USER);
        let req = request(Security::Aes128Gcm, false);
        let auth = req.bytes[..16].try_into().unwrap();
        let (stamp, _) = server.identify(auth, now().unwrap()).unwrap();
        for delta in [SKEW, SKEW + 1] {
            assert_eq!(server.identify(auth, stamp + delta).is_ok(), delta == SKEW);
            assert_eq!(server.identify(auth, stamp - delta).is_ok(), delta == SKEW);
        }

        let mut replay = Replay::default();
        replay.claim((1120, 1), 1000).unwrap();
        replay.claim((1000, 2), 1000).unwrap();
        assert!(replay.claim((1120, 1), 1240).is_err());
        assert_eq!(replay.ids.len(), 1);
        replay.claim((1241, 1), 1241).unwrap();
        assert_eq!(replay.ids.len(), 1);
        assert!(replay.claim((1120, 1), 1120).is_err());
        replay
            .ids
            .extend((2..=MAX_REQUESTS as u32).map(|n| (1241, n)));
        assert!(replay.claim((1241, 0), 1241).is_err());
        assert!(replay.ids.contains(&(1241, 1)));
        replay.claim((1362, 0), 1362).unwrap();
        assert_eq!(replay.ids.len(), 1);
    }
}
