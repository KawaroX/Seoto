//! Live controller logs. No callback formatting, retained history, polling
//! task or channel allocation is needed when no dashboard has subscribed.
use super::*;
use axum::body::Body;
use std::{
    convert::Infallible,
    sync::{OnceLock, atomic::AtomicU8},
    time::SystemTime,
};
use tokio::sync::broadcast;

static LEVEL: AtomicU8 = AtomicU8::new(1);
static CHANNEL: OnceLock<broadcast::Sender<Arc<Event>>> = OnceLock::new();

fn severity(level: &str) -> Option<u8> {
    match level {
        "debug" => Some(0),
        "info" => Some(1),
        "warning" | "warn" => Some(2),
        "error" => Some(3),
        "silent" => Some(4),
        _ => None,
    }
}

pub fn set_log_level(level: &str) {
    LEVEL.store(severity(&level.to_ascii_lowercase()).unwrap_or(1), Relaxed);
}

pub fn log(level: &'static str, message: impl FnOnce() -> String) {
    let Some(tx) = CHANNEL.get() else { return };
    let Some(level) = severity(level) else { return };
    if level < LEVEL.load(Relaxed) || level == 4 || tx.receiver_count() == 0 {
        return;
    }
    let _ = tx.send(Arc::new(Event {
        level,
        at: SystemTime::now(),
        message: message(),
    }));
}

#[derive(Debug)]
struct Event {
    level: u8,
    at: SystemTime,
    message: String,
}

fn time(at: SystemTime) -> String {
    let seconds = at
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    #[cfg(unix)]
    {
        let raw = seconds as libc::time_t;
        let mut local = std::mem::MaybeUninit::<libc::tm>::uninit();
        // SAFETY: localtime_r writes exactly one tm on success, and neither
        // pointer escapes this invocation.
        unsafe {
            if !libc::localtime_r(&raw, local.as_mut_ptr()).is_null() {
                let tm = local.assume_init();
                return format!("{:02}:{:02}:{:02}", tm.tm_hour, tm.tm_min, tm.tm_sec);
            }
        }
    }
    format!(
        "{:02}:{:02}:{:02}",
        seconds / 3600 % 24,
        seconds / 60 % 60,
        seconds % 60
    )
}

impl Event {
    fn render(&self, structured: bool) -> String {
        let level = ["debug", "info", "warning", "error"][self.level as usize];
        if structured {
            let level = if level == "warning" { "warn" } else { level };
            json!({"time":time(self.at),"level":level,"message":self.message,"fields":[]})
                .to_string()
        } else {
            json!({"type":level,"payload":self.message}).to_string()
        }
    }
}

#[derive(Deserialize)]
pub(super) struct Options {
    level: Option<String>,
    format: Option<String>,
}

struct Stream {
    receiver: broadcast::Receiver<Arc<Event>>,
    minimum: u8,
    structured: bool,
}
impl Stream {
    async fn next(&mut self) -> Option<String> {
        loop {
            match self.receiver.recv().await {
                Ok(entry) if entry.level >= self.minimum => {
                    return Some(entry.render(self.structured));
                }
                Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => return None,
            }
        }
    }
    async fn watch(mut self, mut socket: WebSocket) {
        loop {
            tokio::select! {
                incoming = socket.recv() => if matches!(incoming,None | Some(Err(_)) | Some(Ok(Message::Close(_)))) { break; },
                event = self.next() => {
                    let Some(line)=event else {break};
                    if !send(&mut socket,line).await {break}
                }
            }
        }
    }
}

pub(super) async fn subscribe(Query(options): Query<Options>, ws: Upgrade) -> Response {
    let level = options
        .level
        .as_deref()
        .unwrap_or("info")
        .to_ascii_lowercase();
    let Some(minimum) = severity(&level) else {
        return error(StatusCode::BAD_REQUEST, "invalid log level").into_response();
    };
    let stream = Stream {
        receiver: CHANNEL
            .get_or_init(|| broadcast::channel(512).0)
            .subscribe(),
        minimum,
        structured: options.format.as_deref() == Some("structured"),
    };
    match ws {
        Ok(ws) => prepare(ws).on_upgrade(move |socket| stream.watch(socket)),
        Err(_) => {
            let body = futures::stream::unfold(stream, |mut stream| async move {
                let mut line = stream.next().await?;
                line.push('\n');
                Some((Ok::<_, Infallible>(line), stream))
            });
            (
                [
                    (header::CONTENT_TYPE, "application/json"),
                    (header::CACHE_CONTROL, "no-store"),
                ],
                Body::from_stream(body),
            )
                .into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn log_formats_and_severity_are_compatible() {
        let (tx, receiver) = broadcast::channel(2);
        let mut stream = Stream {
            receiver,
            minimum: 2,
            structured: false,
        };
        for level in [1, 2] {
            tx.send(Arc::new(Event {
                level,
                at: SystemTime::now(),
                message: "example".into(),
            }))
            .unwrap();
        }
        let entry: Value = serde_json::from_str(&stream.next().await.unwrap()).unwrap();
        assert_eq!(entry, json!({"type":"warning","payload":"example"}));
        let event = Event {
            level: 2,
            at: SystemTime::now(),
            message: "example".into(),
        };
        let structured: Value = serde_json::from_str(&event.render(true)).unwrap();
        assert_eq!(structured["level"], "warn");
        assert_eq!(structured["time"].as_str().unwrap().len(), 8);
        assert_eq!(severity("warn"), severity("warning"));
    }
}
