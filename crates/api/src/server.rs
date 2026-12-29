//! The routes, the token check and the limits (SPEC-api §2, §7; ADR-009).

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::Json;
use axum::extract::{DefaultBodyLimit, Query, Request as HttpRequest, State};
use axum::http::{StatusCode, header::AUTHORIZATION};
use axum::middleware::{Next, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::serve::Listener;
use fenrir_store::Managed;
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};
use tokio::time::{Sleep, sleep};

use crate::*;

/// Open connections; further ones wait in the kernel's queue.
const MAX_CONNECTIONS: usize = 16;
/// One rule against slow headers, slow bodies and idle connections.
const LIFETIME: Duration = Duration::from_secs(30);
/// Largest request body in bytes.
const MAX_BODY: usize = 64 * 1024;

#[derive(Clone)]
struct Api {
    token: Arc<str>,
    requests: mpsc::Sender<Request>,
}

/// Serves the API on `listener` until dropped. Every request needs `token`; the daemon answers
/// `requests`. Runs on the DNS thread (ADR-001), so nothing here may block.
pub async fn serve(
    listener: TcpListener,
    token: String,
    requests: mpsc::Sender<Request>,
) -> io::Result<()> {
    let token = token.into();
    let api = Api { token, requests };
    let router = axum::Router::new()
        .route("/api/status", get(status))
        .route("/api/state", get(state))
        .route("/api/edit", post(edit))
        .route("/api/gravity", post(gravity))
        .route("/api/blocking", post(blocking))
        .route("/api/explain", get(explain))
        .route("/api/log", get(log))
        .route("/api/history", get(history))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        // Last, so it runs first, also for unknown paths.
        .layer(from_fn_with_state(api.clone(), authorize))
        .with_state(api);
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    axum::serve(Limited { listener, slots }, router).await
}

async fn authorize(State(api): State<Api>, request: HttpRequest, next: Next) -> Response {
    let given = request.headers().get(AUTHORIZATION);
    let given = given.and_then(|v| v.as_bytes().strip_prefix(b"Bearer "));
    if given.is_some_and(|given| same(given, api.token.as_bytes())) {
        next.run(request).await
    } else {
        Error::new(401, "no valid token").into_response()
    }
}

/// Compares in constant time, so response times don't reveal how much of a guess was right.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0, |diff, (a, b)| diff | (a ^ b)) == 0
}

async fn status(State(api): State<Api>) -> Result<Json<Status>, Error> {
    api.ask(Request::Status).await.map(Json)
}

async fn state(State(api): State<Api>) -> Result<Json<Managed>, Error> {
    api.ask(Request::State).await.map(Json)
}

async fn edit(State(api): State<Api>, Json(edit): Json<Edit>) -> Result<Json<Value>, Error> {
    let changed = api.ask(|reply| Request::Edit(edit, reply)).await?;
    Ok(Json(json!({ "changed": changed })))
}

async fn blocking(
    State(api): State<Api>,
    Json(wanted): Json<Blocking>,
) -> Result<Json<Blocking>, Error> {
    let now = api.ask(|reply| Request::Blocking(wanted, reply)).await;
    now.map(Json)
}

async fn explain(
    State(api): State<Api>,
    Query(question): Query<Question>,
) -> Result<Json<Explanation>, Error> {
    let explained = api.ask(|reply| Request::Explain(question, reply)).await;
    explained.map(Json)
}

async fn log(
    State(api): State<Api>,
    Query(query): Query<LogQuery>,
) -> Result<Json<LogPage>, Error> {
    api.ask(|reply| Request::Log(query, reply)).await.map(Json)
}

async fn history(
    State(api): State<Api>,
    Query(query): Query<HistoryQuery>,
) -> Result<Json<HistoryPage>, Error> {
    let page = api.ask(|reply| Request::History(query, reply)).await;
    page.map(Json)
}

async fn gravity(State(api): State<Api>) -> Result<(StatusCode, Json<Value>), Error> {
    let run = api.ask(Request::Gravity).await?;
    Ok((StatusCode::ACCEPTED, Json(json!({ "run": run }))))
}

impl Api {
    async fn ask<T>(&self, request: impl FnOnce(Reply<T>) -> Request) -> Result<T, Error> {
        let (reply, answer) = oneshot::channel();
        let sent = self.requests.try_send(request(reply));
        let busy = || Error::new(503, "Fenrir is busy or stopping; try again");
        sent.map_err(|_| busy())?;
        answer.await.unwrap_or_else(|_| Err(busy()))
    }
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.status);
        let status = status.unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        (status, Json(json!({ "error": self.message }))).into_response()
    }
}

/// Accepts at most [`MAX_CONNECTIONS`] at once and ends each after [`LIFETIME`].
struct Limited {
    listener: TcpListener,
    slots: Arc<Semaphore>,
}

impl Listener for Limited {
    type Io = Connection;
    type Addr = <TcpListener as Listener>::Addr;

    async fn accept(&mut self) -> (Connection, Self::Addr) {
        // Never closed, so there's always a permit.
        let slot = self.slots.clone().acquire_owned().await.ok();
        // axum's own implementation waits a moment after errors like "too many open files".
        let (stream, addr) = Listener::accept(&mut self.listener).await;
        let connection = Connection {
            stream,
            end: Box::pin(sleep(LIFETIME)),
            _slot: slot,
        };
        (connection, addr)
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.listener.local_addr()
    }
}

struct Connection {
    stream: TcpStream,
    end: Pin<Box<Sleep>>,
    _slot: Option<OwnedSemaphorePermit>,
}

impl Connection {
    /// The stream, or an error once the lifetime is over.
    fn stream(&mut self, cx: &mut Context<'_>) -> io::Result<Pin<&mut TcpStream>> {
        match self.end.as_mut().poll(cx) {
            Poll::Ready(()) => Err(io::ErrorKind::TimedOut.into()),
            Poll::Pending => Ok(Pin::new(&mut self.stream)),
        }
    }
}

impl AsyncRead for Connection {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.stream(cx)?.poll_read(cx, buf)
    }
}

impl AsyncWrite for Connection {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.stream(cx)?.poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.stream(cx)?.poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
