//! Shared by the end-to-end tests: a daemon with its own temporary data directory.

#![allow(
    clippy::unwrap_used,
    dead_code,
    reason = "test helpers: a panic is a failed test; each test binary uses a subset"
)]

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use arc_swap::ArcSwap;
use fenrir::{Config, Daemon, ManagedStartup, Manager, build_policy, managed_policy, open_managed};
use fenrir_api::{Edit, Error, Request};
use fenrir_blocklist::Blocklist;
use fenrir_pipeline::NoopSink;
use fenrir_store::Managed;
use fenrir_testkit::{FakeUpstream, QueryBuilder};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

/// A fresh, empty directory under the system temp dir, unique per call.
pub fn temp_dir(tag: &str) -> PathBuf {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("fenrir-e2e-{tag}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Compiles the policy into a temporary data dir (unless the config sets one) and binds.
pub fn bind(config: &Config) -> anyhow::Result<Daemon> {
    let mut config = config.clone();
    if config.storage.data_dir == Config::default().storage.data_dir {
        config.storage.data_dir = temp_dir("data");
    }
    let policy = build_policy(&config)?;
    Daemon::bind(&config, policy)
}

/// Asks `server` for `name` A over UDP: the first address in the answer, or the RCODE's name.
pub async fn ask(server: SocketAddr, name: &str) -> String {
    let socket = UdpSocket::bind((server.ip(), 0)).await.unwrap();
    socket.connect(server).await.unwrap();
    let query = QueryBuilder::new(name, 1).build();
    socket.send(&query).await.unwrap();
    let mut reply = [0; 1500];
    let n = tokio::time::timeout(Duration::from_secs(5), socket.recv(&mut reply));
    let n = n.await.unwrap().unwrap();
    let reply = hickory_proto::op::Message::from_vec(&reply[..n]).unwrap();
    match reply.answers.last() {
        Some(record) => record.data.to_string(),
        None => reply.metadata.response_code.to_string(),
    }
}

/// An HTTP server on loopback for adlists: a path without a body answers 500.
#[derive(Clone)]
pub struct ListServer {
    pub addr: SocketAddr,
    pub lists: Rc<RefCell<HashMap<&'static str, &'static str>>>,
    /// How long each answer takes.
    pub delay: Rc<Cell<Duration>>,
    /// Requests received.
    pub hits: Rc<Cell<usize>>,
}

impl ListServer {
    pub async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = Self {
            addr: listener.local_addr().unwrap(),
            lists: Rc::default(),
            delay: Rc::default(),
            hits: Rc::default(),
        };
        let this = server.clone();
        tokio::task::spawn_local(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let this = this.clone();
                tokio::task::spawn_local(async move {
                    let mut request = vec![0; 4096];
                    let n = stream.read(&mut request).await.unwrap_or(0);
                    let request = String::from_utf8_lossy(&request[..n]).into_owned();
                    this.hits.set(this.hits.get() + 1);
                    tokio::time::sleep(this.delay.get()).await;
                    let path = request.split(' ').nth(1).unwrap_or_default();
                    let body = this.lists.borrow().get(path).copied();
                    let (status, body) = body.map_or(("500 Down", ""), |body| ("200 OK", body));
                    let length = body.len();
                    let reply = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n{body}"
                    );
                    let _ = stream.write_all(reply.as_bytes()).await;
                });
            }
        });
        server
    }

    pub fn set(&self, path: &'static str, body: &'static str) {
        self.lists.borrow_mut().insert(path, body);
    }

    pub fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }
}

/// Polls `condition` for up to 5 s.
pub async fn eventually(what: &str, mut condition: impl AsyncFnMut() -> bool) {
    for _ in 0..250 {
        if condition().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("never happened: {what}");
}

/// A daemon and its manager, without the API in between.
pub struct Live {
    pub config: Config,
    pub dns: SocketAddr,
    pub requests: mpsc::Sender<Request>,
    pub startup: ManagedStartup,
    pub tasks: [JoinHandle<()>; 2],
    pub upstream: FakeUpstream,
}

impl Live {
    pub async fn start(dir: PathBuf) -> Self {
        let upstream = FakeUpstream::start().await;
        let mut config = Config::from_toml(&format!(
            "[server]\nlisten=['127.0.0.1:0']\nrate_count=0\n[upstream]\nservers=['{}']",
            upstream.addr()
        ))
        .unwrap();
        config.storage.data_dir = dir;
        let opened = config.clone();
        let startup = tokio::task::spawn_blocking(move || open_managed(&opened));
        let startup = startup.await.unwrap().unwrap();
        let state = startup.state.clone();
        let gravity = Blocklist::open(&config.storage.data_dir.join("gravity.bin"));
        let gravity = Arc::new(gravity.unwrap_or_else(|_| Blocklist::empty()));
        let policy = managed_policy(&config, &state, gravity.clone()).unwrap();
        let policy = Arc::new(ArcSwap::from_pointee(policy));
        let daemon = Daemon::bind_managed(&config, policy.clone(), NoopSink, &state).unwrap();
        let dns = daemon.udp_addrs()[0];
        let writer = startup.writer.handle();
        let manager = Manager::new(config.clone(), state, gravity, policy, writer);
        let (requests, inbox) = mpsc::channel(16);
        let tasks = [
            tokio::task::spawn_local(daemon.run()),
            tokio::task::spawn_local(manager.run(inbox)),
        ];
        Self {
            config,
            dns,
            requests,
            startup,
            tasks,
            upstream,
        }
    }

    pub async fn edit(&self, edit: Edit) -> Result<bool, Error> {
        let (reply, answer) = oneshot::channel();
        self.requests
            .send(Request::Edit(edit, reply))
            .await
            .unwrap();
        answer.await.unwrap()
    }

    pub async fn state(&self) -> Managed {
        let (reply, answer) = oneshot::channel();
        self.requests.send(Request::State(reply)).await.unwrap();
        answer.await.unwrap().unwrap()
    }

    pub async fn stop(self) -> PathBuf {
        for task in self.tasks {
            task.abort();
            let _ = task.await;
        }
        let writer = self.startup.writer;
        let stopped = tokio::task::spawn_blocking(move || writer.shutdown());
        stopped.await.unwrap().unwrap();
        self.config.storage.data_dir
    }
}

pub fn deny(name: &str) -> Edit {
    let name = name.into();
    Edit::SetRule {
        kind: 1,
        name,
        groups: 1,
    }
}

pub fn subscribe(source: String) -> Edit {
    Edit::AddAdlist {
        source,
        allow: false,
        groups: 1,
    }
}

pub const FORWARDED: &str = "192.0.2.1";
pub const BLOCKED: &str = "0.0.0.0";
