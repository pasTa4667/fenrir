//! A scriptable DoH server on loopback: TLS with a test certificate, then HTTP/2
//! (SPEC-encrypted-upstream). It answers like [`FakeUpstream`](crate::FakeUpstream), and pads.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::State as Shared;
use axum::http::{HeaderMap, Response, header};
use axum::{Router, body::Body, routing::post, serve::Listener};
use hickory_proto::op::{Message, Query};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::rdata::opt::EdnsOption;
use hickory_proto::rr::{Name, RecordType};
use rustls::ServerConfig;
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio_rustls::{TlsAcceptor, server::TlsStream};

use crate::fake_upstream::{answer_with, qname};

const MEDIA_TYPE: &str = "application/dns-message";

/// The certificate the server shows (`fixtures/README.md`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Cert {
    /// For `localhost`, valid now.
    #[default]
    Valid,
    /// Expired in 2021.
    Expired,
    /// Valid from 2100 on.
    Early,
    /// For another name.
    OtherName,
}

/// How the server answers a query for a name. The default is an A record `192.0.2.1`, TTL 300.
#[derive(Clone, Copy, Debug)]
pub enum DohScript {
    /// This address instead.
    Address(Ipv4Addr),
    /// The answer after this long.
    Delay(Duration),
    /// The answer with this HTTP status.
    Status(u16),
    /// The answer with this content type.
    ContentType(&'static str),
    /// The answer with an `Age` header.
    Age(u32),
    /// A body of this many bytes: cut off, or too long.
    Length(usize),
    /// An answer to another question.
    WrongQuestion,
    /// A redirect to another path of this server that would answer.
    Redirect,
}

#[derive(Default)]
struct State {
    cert: Cert,
    handshake_delay: Duration,
    connections: usize,
    scripts: HashMap<String, DohScript>,
    received: Vec<Vec<u8>>,
}

/// A fake DoH server. Stops accepting when dropped.
pub struct FakeDoh {
    addr: SocketAddr,
    state: Arc<Mutex<State>>,
    restart: Arc<Notify>,
    task: JoinHandle<()>,
}

impl FakeDoh {
    /// Serves `https://localhost:PORT/dns-query` on a free port of 127.0.0.1.
    pub async fn start() -> Self {
        let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        let addr = socket.local_addr().unwrap();
        let state = Arc::new(Mutex::new(State::default()));
        let restart = Arc::new(Notify::new());
        let (shared, stop) = (state.clone(), restart.clone());
        let task = tokio::spawn(async move {
            loop {
                let tcp = TcpListener::from_std(socket.try_clone().unwrap()).unwrap();
                let listener = Tls {
                    tcp,
                    state: shared.clone(),
                };
                let router = Router::new()
                    .route("/dns-query", post(reply))
                    .route("/elsewhere", post(reply))
                    .with_state(shared.clone());
                let stop = stop.clone();
                let stop = async move { stop.notified().await };
                let _ = axum::serve(listener, router)
                    .with_graceful_shutdown(stop)
                    .await;
            }
        });
        Self {
            addr,
            state,
            restart,
            task,
        }
    }

    /// The CA that signed every certificate here, DER.
    pub fn ca() -> Vec<u8> {
        include_bytes!("../fixtures/ca.der").to_vec()
    }

    /// Where it listens.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// The server's URL, without the address.
    pub fn url(&self) -> String {
        format!("https://localhost:{}/dns-query", self.addr.port())
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    /// Shows this certificate from the next handshake on.
    pub fn set_cert(&self, cert: Cert) {
        self.state().cert = cert;
    }

    /// Waits this long before each handshake.
    pub fn set_handshake_delay(&self, delay: Duration) {
        self.state().handshake_delay = delay;
    }

    /// Answers queries for `name` (lowercase, no trailing dot) with `script`.
    pub fn script(&self, name: &str, script: DohScript) {
        self.state().scripts.insert(name.to_owned(), script);
    }

    /// Every DNS message received, in arrival order.
    pub fn received(&self) -> Vec<Vec<u8>> {
        self.state().received.clone()
    }

    /// TCP connections accepted so far.
    pub fn connections(&self) -> usize {
        self.state().connections
    }

    /// Closes the connections that are idle, as servers do after a while.
    pub fn close_connections(&self) {
        self.restart.notify_one();
    }
}

impl Drop for FakeDoh {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct Tls {
    tcp: TcpListener,
    state: Arc<Mutex<State>>,
}

impl Listener for Tls {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, SocketAddr) {
        loop {
            let (stream, addr) = self.tcp.accept().await.unwrap();
            let (cert, delay) = {
                let mut state = self.state.lock().unwrap();
                state.connections += 1;
                (state.cert, state.handshake_delay)
            };
            tokio::time::sleep(delay).await;
            if let Ok(stream) = TlsAcceptor::from(config(cert)).accept(stream).await {
                return (stream, addr);
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.tcp.local_addr()
    }
}

fn config(cert: Cert) -> Arc<ServerConfig> {
    let cert = match cert {
        Cert::Valid => &include_bytes!("../fixtures/valid.der")[..],
        Cert::Expired => include_bytes!("../fixtures/expired.der"),
        Cert::Early => include_bytes!("../fixtures/early.der"),
        Cert::OtherName => include_bytes!("../fixtures/other.der"),
    };
    let key = PrivatePkcs8KeyDer::from(&include_bytes!("../fixtures/key.der")[..]);
    let provider = Arc::new(aws_lc_rs::default_provider());
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(cert)], PrivateKeyDer::from(key))
        .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec()];
    Arc::new(config)
}

async fn reply(
    Shared(state): Shared<Arc<Mutex<State>>>,
    uri: axum::http::Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response<Body> {
    let query = Message::from_vec(&body).unwrap();
    assert_eq!(headers[header::CONTENT_TYPE], MEDIA_TYPE);
    assert_eq!(headers[header::ACCEPT], MEDIA_TYPE);
    let script = {
        let mut state = state.lock().unwrap();
        state.received.push(body.to_vec());
        let name = qname(query.queries[0].name());
        state.scripts.get(&name).copied()
    };
    let address = match script {
        Some(DohScript::Address(ip)) => A::from(ip),
        _ => A::new(192, 0, 2, 1),
    };
    let mut message = answer_with(&query, address);
    if let Some(edns) = &mut message.edns {
        let padding = EdnsOption::Unknown(12, vec![0; 300]);
        edns.options_mut().insert(padding);
    }
    if let Some(DohScript::WrongQuestion) = script {
        let other = Name::from_ascii("wrong.invalid.").unwrap();
        message.queries = vec![Query::query(other, RecordType::A)];
    }
    let mut bytes = message.to_vec().unwrap();
    let mut response = Response::builder();
    let mut media_type = MEDIA_TYPE;
    match script {
        Some(DohScript::Delay(delay)) => tokio::time::sleep(delay).await,
        Some(DohScript::Status(status)) => response = response.status(status),
        Some(DohScript::ContentType(other)) => media_type = other,
        Some(DohScript::Age(seconds)) => response = response.header(header::AGE, seconds),
        Some(DohScript::Length(length)) => bytes.resize(length, 0),
        Some(DohScript::Redirect) if uri.path() == "/dns-query" => {
            response = response.status(307).header(header::LOCATION, "/elsewhere");
        }
        _ => {}
    }
    let response = response.header(header::CONTENT_TYPE, media_type);
    response.body(Body::from(bytes)).unwrap()
}
