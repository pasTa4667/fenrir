//! Shared by the end-to-end tests: a daemon with its own temporary data directory.

#![allow(
    clippy::unwrap_used,
    dead_code,
    reason = "test helpers: a panic is a failed test; each test binary uses a subset"
)]

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use arc_swap::ArcSwap;
use fenrir::{
    Config, Daemon, ManagedStartup, Manager, Resolver, managed_policy, open_managed, update_gravity,
};
use fenrir_api::{Edit, Error, Reply, Request, Status};
use fenrir_pipeline::NoopSink;
use fenrir_policy::PolicySnapshot;
use fenrir_query_log::{Limits, Log, Read};
use fenrir_store::Managed;
use fenrir_testkit::{FakeUpstream, QueryBuilder};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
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

/// The config's lists and rules, compiled like on a first start, on a daemon without a manager.
/// Uses a temporary data dir unless the config sets one.
pub async fn bind(config: &Config) -> anyhow::Result<Daemon<NoopSink>> {
    let mut config = config.clone();
    if config.storage.data_dir == Config::default().storage.data_dir {
        config.storage.data_dir = temp_dir("data");
    }
    let opened = config.clone();
    let state = tokio::task::spawn_blocking(move || -> anyhow::Result<Managed> {
        let startup = open_managed(&opened)?;
        startup.writer.shutdown()?;
        Ok(startup.state)
    });
    let state = state.await??;
    let dir = config.storage.data_dir.clone();
    // These lists are files, so nobody answers lookups.
    let update = update_gravity(dir, state.adlists.clone(), mpsc::channel(1).0).await?;
    let gravity = update.gravity.unwrap();
    let policy = ArcSwap::from_pointee(managed_policy(&config, &state, gravity)?);
    let resolver = Resolver::new(&config.upstream, &state.routes).await?;
    bind_daemon(&config, &Arc::new(policy), &resolver)
}

/// With port 0, the UDP port that the system picks may be taken for TCP: then try another.
pub fn bind_daemon(
    config: &Config,
    policy: &Arc<ArcSwap<PolicySnapshot>>,
    resolver: &Resolver,
) -> anyhow::Result<Daemon<NoopSink>> {
    let bind = || Daemon::bind(config, policy.clone(), NoopSink, resolver.clone());
    (0..10).fold(bind(), |daemon, _| daemon.or_else(|_| bind()))
}

/// A port for a daemon in another process. It's below the range that systems give to clients, and
/// no two calls return the same. Trying it out here with a listener would be a mistake: on macOS a
/// process started at the same moment by another test can inherit that listener, which then takes
/// connections and never answers.
pub fn free_port() -> u16 {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let n = std::process::id().wrapping_mul(97) + NEXT.fetch_add(1, Ordering::Relaxed);
    20_000 + u16::try_from(n % 12_000).unwrap()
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
        Self::start_with(dir, "").await
    }

    /// `extra` is appended to the config.
    pub async fn start_with(dir: PathBuf, extra: &str) -> Self {
        let upstream = FakeUpstream::start().await;
        let config = Config::from_toml(&format!(
            "[server]\nlisten=['127.0.0.1:0']\nrate_count=0\n[upstream]\nservers=['{}']\n{extra}",
            upstream.addr()
        ))
        .unwrap();
        Self::start_config(dir, config, upstream).await
    }

    /// `upstream` is only kept alive.
    pub async fn start_config(dir: PathBuf, mut config: Config, upstream: FakeUpstream) -> Self {
        config.storage.data_dir = dir;
        let opened = config.clone();
        let startup = tokio::task::spawn_blocking(move || open_managed(&opened));
        let startup = startup.await.unwrap().unwrap();

        let writer = startup.writer.handle();
        // No query log here, only what `status` reads from it.
        let (log, mut reads) = mpsc::channel::<Read>(16);
        tokio::task::spawn_local(async move {
            let (_sink, log) = Log::new(Limits::default()).unwrap();
            while let Some(read) = reads.recv().await {
                read(&log);
            }
        });
        let manager = Manager::new(config.clone(), startup.state.clone(), writer, log).await;
        let manager = manager.unwrap();
        let daemon = bind_daemon(&config, &manager.policy(), &manager.resolver()).unwrap();
        let dns = daemon.udp_addrs()[0];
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

    /// Sends a request to the manager and waits for the answer.
    pub async fn call<T>(&self, request: impl FnOnce(Reply<T>) -> Request) -> Result<T, Error> {
        let (reply, answer) = oneshot::channel();
        self.requests.send(request(reply)).await.unwrap();
        answer.await.unwrap()
    }

    pub async fn edit(&self, edit: Edit) -> Result<bool, Error> {
        self.call(|reply| Request::Edit(edit, reply)).await
    }

    pub async fn state(&self) -> Managed {
        self.call(Request::State).await.unwrap()
    }

    pub async fn status(&self) -> Status {
        self.call(Request::Status).await.unwrap()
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

/// Waits until gravity update number `run` is done.
pub async fn finished(live: &Live, run: u64) {
    eventually("the update ends", async || {
        live.status().await.gravity.run >= run
    })
    .await;
}

pub fn has_v6() -> bool {
    std::net::UdpSocket::bind("[::1]:0").is_ok()
}

/// The real binary, serving on free ports until dropped.
pub struct Fenrir {
    process: Child,
    pub dir: PathBuf,
    pub dns: SocketAddr,
    pub api: SocketAddr,
}

impl Fenrir {
    /// Writes a config into `dir` (`extra` appended) and waits until DNS and the API answer.
    pub async fn start(dir: PathBuf, upstream: SocketAddr, extra: &str) -> Self {
        let dns: SocketAddr = ([127, 0, 0, 1], free_port()).into();
        let api: SocketAddr = ([127, 0, 0, 1], free_port()).into();
        // Also on ::1, as a second client, where the machine has it.
        let v6 = match has_v6() {
            true => format!(",'[::1]:{}'", dns.port()),
            false => String::new(),
        };
        let config = format!(
            "[server]\nlisten=['{dns}'{v6}]\nrate_count=0\n[api]\nport={}\n\
             [storage]\ndata_dir='.'\n[upstream]\nservers=['{upstream}']\n{extra}\n",
            api.port()
        );
        std::fs::write(dir.join("fenrir.toml"), config).unwrap();
        let process = Self::command(&dir, &["serve"])
            .stderr(std::fs::File::create(dir.join("log")).unwrap())
            .spawn()
            .unwrap();
        let this = Self {
            process,
            dir,
            dns,
            api,
        };
        // The API is bound last, after every DNS socket.
        eventually("the daemon starts", async || {
            TcpStream::connect(api).await.is_ok()
        })
        .await;
        this
    }

    fn command(dir: &Path, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_fenrir"));
        command
            .args(args)
            .arg("--config")
            .arg(dir.join("fenrir.toml"));
        command
    }

    /// Runs a CLI command: its output, or its error text.
    pub async fn cli(&self, args: &[&str]) -> Result<String, String> {
        let mut command = Self::command(&self.dir, args);
        let output = tokio::task::spawn_blocking(move || command.output());
        let output = output.await.unwrap().unwrap();
        let text = |bytes: Vec<u8>| String::from_utf8(bytes).unwrap();
        match output.status.success() {
            true => Ok(text(output.stdout)),
            false => Err(text(output.stderr)),
        }
    }

    /// Starts a command that doesn't end by itself; see [`Self::output`].
    pub fn spawn(&self, args: &[&str]) -> Child {
        let mut command = Self::command(&self.dir, args);
        command.stdout(Stdio::piped()).spawn().unwrap()
    }

    /// Ends such a command and returns what it printed.
    pub fn output(mut child: Child) -> String {
        child.kill().unwrap();
        String::from_utf8(child.wait_with_output().unwrap().stdout).unwrap()
    }

    pub fn token(&self) -> String {
        std::fs::read_to_string(self.dir.join("cli.token")).unwrap()
    }

    pub fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("log")).unwrap()
    }

    pub fn signal(&self, name: &str) {
        let pid = self.process.id().to_string();
        let mut kill = Command::new("sh");
        kill.args(["-c", "kill -$1 $2", "sh", name, &pid]);
        assert!(kill.status().unwrap().success());
    }

    /// Stops it like systemd does and returns the data directory.
    pub async fn stop(mut self) -> PathBuf {
        self.signal("TERM");
        eventually("it stops", async || {
            self.process.try_wait().unwrap().is_some()
        })
        .await;
        assert!(self.process.wait().unwrap().success(), "{}", self.log());
        self.dir.clone()
    }
}

impl Drop for Fenrir {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

/// Jumps ahead, in tokio's clock only.
pub async fn skip(seconds: u64) {
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(seconds)).await;
    tokio::time::resume();
}
