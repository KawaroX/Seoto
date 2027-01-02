//! Split transports share only the XHTTP session identifier. They have
//! independent endpoint, TLS, stream-credit and pooled-connection state.
use super::*;
use std::{
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::io::{AsyncRead, ReadBuf};

pub type XhttpConnector = Arc<
    dyn Fn(bool) -> Pin<Box<dyn std::future::Future<Output = Result<Box<dyn Stream>>> + Send>>
        + Send
        + Sync,
>;

#[async_trait]
pub trait Download: Send + Sync {
    async fn open(&self, id: &str, internal: bool) -> Result<Reader>;
    fn reset(&self);
}

pub struct Reader {
    inner: Option<Box<dyn AsyncRead + Send + Sync + Unpin>>,
    lease: Option<Box<dyn Send + Sync>>,
}
impl Reader {
    pub fn new(inner: impl AsyncRead + Send + Sync + Unpin + 'static) -> Self {
        Self {
            inner: Some(Box::new(inner)),
            lease: None,
        }
    }
    pub fn reserved<S: Send + Sync + 'static>(
        mut self,
        lease: Option<reuse::Reservation<S>>,
    ) -> Self {
        self.lease = lease.map(|active| active.hold());
        self
    }
}
impl AsyncRead for Reader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.inner.as_mut() {
            Some(reader) => Pin::new(reader).poll_read(cx, buf),
            None => Poll::Ready(Ok(())),
        }
    }
}
impl XhttpDownlink for Reader {
    fn cancel(&mut self) {
        self.inner.take();
        self.lease.take();
    }
}

const HEAD_TIMEOUT: Duration = Duration::from_secs(15);

pub struct TcpDownload {
    pub layer: XhttpLayer,
    pub connector: XhttpConnector,
    pub http1: bool,
    pub share: bool,
}

async fn get_h1(mut raw: Box<dyn Stream>, factory: &RequestFactory, id: &str) -> Result<Reader> {
    crate::enable_bulk_read(&mut *raw);
    let request = factory.build(http::Method::GET, Some(id), None, false)?;
    let head = h1::encode_request_head(&request, h1::BodyMode::None, true)?;
    h1::write_request_head(&mut raw, &head).await?;
    Ok(Reader::new(h1::H1BodyReader::with_timeout(
        raw,
        HEAD_TIMEOUT,
    )))
}

#[async_trait]
impl Download for TcpDownload {
    async fn open(&self, id: &str, internal: bool) -> Result<Reader> {
        let factory = RequestFactory::with_random_host(self.layer.config.clone());
        if self.http1 {
            return get_h1((self.connector)(internal).await?, &factory, id).await;
        }
        let request = factory.build(http::Method::GET, Some(id), None, false)?;
        let share = self.share && !internal;
        let direct = SharedH2Slot::default();
        let lease = self
            .layer
            .pool
            .as_ref()
            .filter(|_| share)
            .map(|pool| pool.reserve());
        let slot = if share {
            lease
                .as_ref()
                .map_or(&self.layer.session, |active| active.slot())
        } else {
            &direct
        };
        let guard = slot.dial.lock().await;
        let session = match slot.live().await {
            Some(active) => active,
            None => {
                let generation = slot.generation();
                let mut raw = (self.connector)(internal).await?;
                crate::enable_bulk_read(&mut *raw);
                let (sender, conn) = tokio::time::timeout(
                    crate::h2_common::OPEN_TIMEOUT,
                    crate::h2_common::client_builder().handshake::<_, bytes::Bytes>(raw),
                )
                .await
                .map_err(|_| TransportError::Timeout("XHTTP download handshake".into()))?
                .map_err(|e| crate::h2_common::h2_to_transport(e, TransportError::Xhttp))?;
                let session = SharedH2::spawn_with_keepalive(sender, conn, self.layer.keepalive);
                session.wait_ready(TransportError::Xhttp).await?;
                if let Some(generation) = generation {
                    if slot.generation() != Some(generation) {
                        return Err(TransportError::Xhttp("download interface changed".into()));
                    }
                    slot.set(session.clone(), generation);
                }
                session
            }
        };
        drop(guard);
        let (response, send, credit) = session
            .send_request(request, true, true, TransportError::Xhttp)
            .await?;
        Ok(Reader::new(downlink_h2_stream(response, send, credit)).reserved(lease))
    }
    fn reset(&self) {
        self.layer.reset();
    }
}

impl XhttpLayer {
    pub fn with_http1(mut self, connector: XhttpConnector) -> Self {
        self.http1 = Some(connector);
        self
    }
    pub fn with_download(mut self, download: Arc<dyn Download>) -> Self {
        self.download = Some(download);
        self
    }

    pub(super) async fn open_http1(
        &self,
        mut raw: Box<dyn Stream>,
        connector: &XhttpConnector,
        internal: bool,
    ) -> Result<Box<dyn Stream>> {
        crate::enable_bulk_read(&mut *raw);
        validate_config(&self.config)?;
        let mode = XhttpMode::parse(&self.config.mode)?;
        let factory = RequestFactory::with_random_host(self.config.clone());
        let failure = FailureState::new();
        if mode == XhttpMode::StreamOne {
            let request = factory.build(http::Method::POST, None, None, true)?;
            let head = h1::encode_request_head(&request, h1::BodyMode::Chunked, true)?;
            h1::write_request_head(&mut raw, &head).await?;
            let (rx, tx) = tokio::io::split(raw);
            return Ok(split_stream(
                Reader::new(h1::H1BodyReader::with_timeout(rx, HEAD_TIMEOUT)),
                Box::new(h1_stream::H1ChunkedWriter::new(tx)),
                failure,
            ));
        }
        let id = generate_session_id();
        // When a separate downlink is requested, retain the authenticated
        // upload socket for the first POST instead of redialling it.
        let (down, post) = if let Some(dl) = &self.download {
            let first = std::sync::Mutex::new(Some(raw));
            let dial = connector.clone();
            let post: XhttpConnector = Arc::new(move |internal| {
                if let Some(raw) = first
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take()
                {
                    Box::pin(async move { Ok(raw) })
                } else {
                    dial(internal)
                }
            });
            (dl.open(&id, internal).await?, post)
        } else {
            (get_h1(raw, &factory, &id).await?, connector.clone())
        };
        if mode == XhttpMode::StreamUp {
            let request = factory.build(http::Method::POST, Some(&id), None, true)?;
            let head = h1::encode_request_head(&request, h1::BodyMode::Chunked, true)?;
            let mut raw = post(internal).await?;
            crate::enable_bulk_read(&mut *raw);
            let writer = h1_stream::H1StreamUpUpload::start(raw, &head, failure.clone()).await?;
            return Ok(split_stream(down, Box::new(writer), failure));
        }
        let sender = Arc::new(h1_stream::H1PacketSender::new(
            post,
            internal,
            failure.clone(),
        ));
        packet_stream_external(down, &self.config, factory, sender, id, failure)
    }
}
