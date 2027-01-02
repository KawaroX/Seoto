//! Windows local IPC. Each instance gets the protected DACL at creation.
//! Never follow a remote pipe or attach to a pre-existing server.
use axum::Router;
use meow_common::fs_util::OwnerSecurity;
use std::{io, path::PathBuf};
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};

struct Pipes {
    path: PathBuf,
    security: OwnerSecurity,
    waiting: NamedPipeServer,
    failure: Option<tokio::sync::oneshot::Sender<io::Error>>,
}

fn create(path: &PathBuf, security: &OwnerSecurity, first: bool) -> io::Result<NamedPipeServer> {
    // SAFETY: Tokio uses the borrowed SECURITY_ATTRIBUTES for CreateNamedPipeW
    // synchronously. The descriptor stays alive for the entire listener.
    unsafe {
        ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(path, security.as_raw())
    }
}

impl axum::serve::Listener for Pipes {
    type Io = NamedPipeServer;
    type Addr = PathBuf;
    fn local_addr(&self) -> io::Result<Self::Addr> {
        Ok(self.path.clone())
    }
    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let result = self.waiting.connect().await;
            match create(&self.path, &self.security, false) {
                Ok(next) => {
                    let active = std::mem::replace(&mut self.waiting, next);
                    match result {
                        Ok(()) => return (active, self.path.clone()),
                        Err(e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::BrokenPipe
                                    | io::ErrorKind::ConnectionReset
                                    | io::ErrorKind::ConnectionAborted
                            ) =>
                        {
                            continue;
                        }
                        Err(e) => {
                            if let Some(tx) = self.failure.take() {
                                let _ = tx.send(e);
                            }
                        }
                    }
                }
                Err(e) => {
                    if let Some(tx) = self.failure.take() {
                        let _ = tx.send(e);
                    }
                }
            }
            return std::future::pending().await;
        }
    }
}

pub(super) async fn serve(path: PathBuf, router: Router) -> anyhow::Result<()> {
    let security = OwnerSecurity::new()?;
    let waiting = create(&path, &security, true)?;
    let (tx, rx) = tokio::sync::oneshot::channel();
    let listener = Pipes {
        path,
        security,
        waiting,
        failure: Some(tx),
    };
    tokio::select! {
        result=async {axum::serve(listener,router).await}=>result?,
        failure=rx=>return Err(failure?.into()),
    }
    Ok(())
}
