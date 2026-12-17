//! A scriptable upstream DNS server on loopback (SPEC-upstream §9).
//!
//! It records every query it receives and answers by script, chosen per qname. Bad replies
//! (wrong ID, wrong question, wrong port, oversize) are always followed by the correct one,
//! so a test can check that the transport ignored the bad one and kept waiting.

use std::cell::RefCell;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::rc::Rc;
use std::time::Duration;

use hickory_proto::op::{Edns, Message, Query, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Name, RData, Record, RecordType};
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;

/// How the fake answers a query (SPEC-upstream §9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Script {
    /// Same ID and question, one A record `192.0.2.1`, TTL 300.
    Answer,
    /// `Answer` after this long (tokio time, so `tokio::time::pause` applies).
    Delay(Duration),
    /// Never answers.
    Silent,
    /// A reply with a different ID, then the correct one. Forged replies say `192.0.2.66`.
    WrongId,
    /// A reply for another name, then the correct one.
    WrongQuestion,
    /// A reply from a second socket (wrong source port), then the correct one.
    OtherPort,
    /// A matching 5,000-byte reply, then the correct one.
    Oversize,
    /// A response with this RCODE (4 bits) and no answers.
    Rcode(u8),
    /// UDP: TC=1 with no answers.
    Truncate,
}

/// One query as the fake received it.
#[derive(Clone, Debug)]
pub struct Received {
    /// The datagram, verbatim.
    pub bytes: Vec<u8>,
    /// Where it came from.
    pub from: SocketAddr,
}

#[derive(Default)]
struct State {
    scripts: RefCell<HashMap<String, Script>>,
    received: RefCell<Vec<Received>>,
}

impl State {
    fn script_for(&self, query: &Message) -> Script {
        let name = query.queries.first().map(|q| qname(q.name()));
        name.and_then(|n| self.scripts.borrow().get(&n).copied())
            .unwrap_or(Script::Answer)
    }
}

/// A fake upstream serving UDP on `127.0.0.1`. Stops when dropped.
pub struct FakeUpstream {
    addr: SocketAddr,
    state: Rc<State>,
    task: JoinHandle<()>,
}

impl FakeUpstream {
    /// Binds `127.0.0.1:0` and serves in a local task. Call it inside a `LocalRuntime`
    /// (`#[tokio::test(flavor = "local")]`).
    pub async fn start() -> Self {
        let socket = Rc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let other = Rc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = socket.local_addr().unwrap();
        let state = Rc::new(State::default());
        let task = tokio::task::spawn_local(serve_udp(socket, other, Rc::clone(&state)));
        Self { addr, state, task }
    }

    /// The address to send queries to.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Answers queries for `name` (lowercase, no trailing dot) with `script`.
    pub fn script(&self, name: &str, script: Script) {
        self.state
            .scripts
            .borrow_mut()
            .insert(name.to_owned(), script);
    }

    /// Every query received so far, in arrival order.
    pub fn received(&self) -> Vec<Received> {
        self.state.received.borrow().clone()
    }

    /// Waits until at least `n` queries have arrived; panics after ~5 s of real time.
    ///
    /// Waits in *real* time, so it works with a paused clock: there, tokio advances time as
    /// soon as the runtime is idle, while a loopback datagram may still be in the kernel
    /// (delivery is asynchronous on macOS).
    pub async fn wait_for_queries(&self, n: usize) {
        for _ in 0..5_000 {
            if self.state.received.borrow().len() >= n {
                return;
            }
            std::thread::sleep(Duration::from_millis(1));
            tokio::task::yield_now().await;
        }
        panic!("FakeUpstream: fewer than {n} queries arrived");
    }
}

impl Drop for FakeUpstream {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn serve_udp(socket: Rc<UdpSocket>, other: Rc<UdpSocket>, state: Rc<State>) {
    let mut buf = vec![0; 65_535];
    loop {
        let Ok((len, from)) = socket.recv_from(&mut buf).await else {
            continue;
        };
        let bytes = buf[..len].to_vec();
        let Ok(query) = Message::from_vec(&bytes) else {
            continue;
        };
        state.received.borrow_mut().push(Received { bytes, from });
        let script = state.script_for(&query);
        let (socket, other) = (Rc::clone(&socket), Rc::clone(&other));
        // A task per query, so a `Delay` doesn't hold up other queries.
        tokio::task::spawn_local(async move {
            for reply in replies(script, &query).await {
                let from_socket = if reply.other_port { &other } else { &socket };
                let _ = from_socket.send_to(&reply.bytes, from).await;
            }
        });
    }
}

struct Reply {
    bytes: Vec<u8>,
    other_port: bool,
}

impl Reply {
    fn of(m: &Message) -> Self {
        Self {
            bytes: m.to_vec().unwrap(),
            other_port: false,
        }
    }
}

async fn replies(script: Script, query: &Message) -> Vec<Reply> {
    let correct = Reply::of(&answer(query));
    match script {
        Script::Answer => vec![correct],
        Script::Delay(d) => {
            tokio::time::sleep(d).await;
            vec![correct]
        }
        Script::Silent => Vec::new(),
        Script::WrongId => {
            let mut m = spoofed(query);
            m.metadata.id = m.metadata.id.wrapping_add(1);
            vec![Reply::of(&m), correct]
        }
        Script::WrongQuestion => {
            let mut m = spoofed(query);
            let other = Name::from_ascii("wrong.invalid.").unwrap();
            m.queries = vec![Query::query(other, RecordType::A)];
            vec![Reply::of(&m), correct]
        }
        Script::OtherPort => {
            let mut bad = Reply::of(&spoofed(query));
            bad.other_port = true;
            vec![bad, correct]
        }
        Script::Oversize => {
            let mut bad = Reply::of(&spoofed(query));
            bad.bytes.resize(5_000, 0);
            vec![bad, correct]
        }
        Script::Rcode(rcode) => {
            let mut m = response(query);
            m.metadata.response_code = ResponseCode::from(0, rcode);
            vec![Reply::of(&m)]
        }
        Script::Truncate => {
            let mut m = response(query);
            m.metadata.truncation = true;
            vec![Reply::of(&m)]
        }
    }
}

/// A response echoing the query's ID, opcode, RD, CD and question; RA=1. Echoes an OPT
/// (payload 1232, DO copied) when the query had one, as real upstreams do.
fn response(query: &Message) -> Message {
    let mut m = Message::response(query.metadata.id, query.metadata.op_code);
    m.metadata.recursion_desired = query.metadata.recursion_desired;
    m.metadata.recursion_available = true;
    m.metadata.checking_disabled = query.metadata.checking_disabled;
    m.add_queries(query.queries.clone());
    if let Some(edns) = &query.edns {
        let mut opt = Edns::new();
        opt.set_max_payload(1232);
        opt.set_dnssec_ok(edns.flags().dnssec_ok);
        m.set_edns(opt);
    }
    m
}

/// The correct answer: A `192.0.2.1`.
fn answer(query: &Message) -> Message {
    answer_with(query, A::new(192, 0, 2, 1))
}

/// A forged answer that matches the question but says `192.0.2.66`, so a test can tell
/// whether it was accepted.
fn spoofed(query: &Message) -> Message {
    answer_with(query, A::new(192, 0, 2, 66))
}

fn answer_with(query: &Message, a: A) -> Message {
    let mut m = response(query);
    if let Some(q) = query.queries.first() {
        m.add_answer(Record::from_rdata(q.name().clone(), 300, RData::A(a)));
    }
    m
}

/// Lowercase dotted name without the trailing dot, the form scripts are keyed by.
fn qname(name: &Name) -> String {
    name.to_ascii().trim_end_matches('.').to_ascii_lowercase()
}
