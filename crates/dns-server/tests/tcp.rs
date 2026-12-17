//! TCP listener over loopback (SPEC-dns-server §4, §6, §11 M1.18; RFC 7766).
//!
//! Timeouts use real time with short limits: a paused clock would advance past them while
//! a loopback segment is still in flight (decision log #5).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "test-only crate: a panic is a failed test, as clippy.toml allows in #[test] fns"
)]

mod common;

use std::net::SocketAddr;
use std::rc::Rc;
use std::time::{Duration, Instant};

use common::{State, TestHandler};
use fenrir_dns_server::{Protocol, Server, ServerOptions};
use fenrir_testkit::QueryBuilder;
use hickory_proto::op::{Message, ResponseCode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

struct Harness {
    server: Server<TestHandler>,
    state: Rc<State>,
    addr: SocketAddr,
}

impl Harness {
    async fn start(options: ServerOptions) -> Self {
        let state = Rc::new(State::default());
        let server = Server::new(TestHandler(Rc::clone(&state)), options);
        let listener = server.bind_tcp("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = listener.local_addr();
        tokio::task::spawn_local(listener.run());
        Self {
            server,
            state,
            addr,
        }
    }

    async fn default() -> Self {
        Self::start(ServerOptions::default()).await
    }

    async fn connect(&self) -> TcpStream {
        TcpStream::connect(self.addr).await.unwrap()
    }
}

/// Writes one length-prefixed message (RFC 7766 §8).
async fn send(stream: &mut TcpStream, message: &[u8]) {
    let mut frame = u16::try_from(message.len()).unwrap().to_be_bytes().to_vec();
    frame.extend_from_slice(message);
    stream.write_all(&frame).await.unwrap();
}

/// Reads one length-prefixed reply within 5 s.
async fn recv(stream: &mut TcpStream) -> (Message, usize) {
    timeout(Duration::from_secs(5), async {
        let mut len = [0; 2];
        stream.read_exact(&mut len).await.unwrap();
        let mut body = vec![0; usize::from(u16::from_be_bytes(len))];
        stream.read_exact(&mut body).await.unwrap();
        (Message::from_vec(&body).unwrap(), body.len())
    })
    .await
    .expect("no reply within 5 s")
}

/// Asserts the server closes the connection (EOF or reset) within 5 s, without a reply.
async fn assert_closed(stream: &mut TcpStream) {
    let mut buf = [0; 1];
    let read = timeout(Duration::from_secs(5), stream.read(&mut buf))
        .await
        .expect("connection still open after 5 s");
    assert!(matches!(read, Ok(0) | Err(_)), "unexpected data: {read:?}");
}

#[tokio::test(flavor = "local")]
async fn two_queries_on_one_connection_are_answered_in_order() {
    let h = Harness::default().await;
    let mut s = h.connect().await;
    send(&mut s, &QueryBuilder::new("one.test", 1).id(1).build()).await;
    send(&mut s, &QueryBuilder::new("two.test", 1).id(2).build()).await;
    let (first, _) = recv(&mut s).await;
    let (second, _) = recv(&mut s).await;
    assert_eq!((first.metadata.id, second.metadata.id), (1, 2));
    assert_eq!(second.queries[0].name().to_ascii(), "two.test.");
    assert_eq!(h.state.protocol.get(), Some(Protocol::Tcp));
    assert_eq!(h.server.stats().tcp_accepted, 1);
}

#[tokio::test(flavor = "local")]
async fn large_reply_is_never_truncated() {
    let h = Harness::default().await;
    let mut s = h.connect().await;
    send(&mut s, &QueryBuilder::new("big2000.test", 16).id(3).build()).await;
    let (reply, len) = recv(&mut s).await;
    assert_eq!(len, 2000);
    assert!(!reply.metadata.truncation && reply.answers.len() == 1);
}

fn short_idle() -> ServerOptions {
    ServerOptions {
        tcp_idle_timeout: Duration::from_millis(200),
        ..ServerOptions::default()
    }
}

#[tokio::test(flavor = "local")]
async fn idle_connection_is_closed() {
    let h = Harness::start(short_idle()).await;
    let mut s = h.connect().await;
    let start = Instant::now();
    assert_closed(&mut s).await;
    assert!(start.elapsed() >= Duration::from_millis(150));
    assert_eq!(h.server.stats().tcp_idle_closed, 1);
}

#[tokio::test(flavor = "local")]
async fn idle_timer_restarts_after_each_reply() {
    let h = Harness::start(short_idle()).await;
    let mut s = h.connect().await;
    for id in 0..3 {
        tokio::time::sleep(Duration::from_millis(120)).await;
        send(&mut s, &QueryBuilder::new("a.test", 1).id(id).build()).await;
        assert_eq!(recv(&mut s).await.0.metadata.id, id);
    }
}

#[tokio::test(flavor = "local")]
async fn partial_frame_times_out() {
    let h = Harness::start(short_idle()).await;
    let mut s = h.connect().await;
    // A slow-loris client: length 29, then only a few bytes, then nothing.
    s.write_all(&[0, 29, 0x12, 0x34]).await.unwrap();
    assert_closed(&mut s).await;
    assert_eq!(h.state.calls.get(), 0);
    assert_eq!(h.server.stats().tcp_idle_closed, 1);
}

#[tokio::test(flavor = "local")]
async fn connection_cap_is_enforced() {
    let options = ServerOptions {
        tcp_connections: 1,
        ..ServerOptions::default()
    };
    let h = Harness::start(options).await;
    let mut first = h.connect().await;
    send(&mut first, &QueryBuilder::new("a.test", 1).id(1).build()).await;
    recv(&mut first).await; // the first connection is surely being served
    let mut second = h.connect().await;
    assert_closed(&mut second).await;
    assert_eq!(h.server.stats().tcp_rejected, 1);
    // The first one still works; once it's closed, a new one is accepted.
    send(&mut first, &QueryBuilder::new("a.test", 1).id(2).build()).await;
    assert_eq!(recv(&mut first).await.0.metadata.id, 2);
    drop(first);
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let mut third = h.connect().await;
        send(&mut third, &QueryBuilder::new("a.test", 1).id(3).build()).await;
        let mut len = [0; 2];
        if timeout(Duration::from_secs(1), third.read_exact(&mut len))
            .await
            .is_ok_and(|r| r.is_ok())
        {
            break;
        }
        assert!(Instant::now() < deadline, "slot never freed");
    }
}

#[tokio::test(flavor = "local")]
async fn bad_lengths_and_responses_close_the_connection() {
    let h = Harness::default().await;
    let mut response = QueryBuilder::new("a.test", 1).build();
    response[2] |= 0x80; // QR=1
    let cases: [&[u8]; 3] = [&[0, 11], &[0x10, 0x01], &[]];
    for (i, prefix) in cases.into_iter().enumerate() {
        let mut s = h.connect().await;
        if i == 2 {
            send(&mut s, &response).await;
        } else {
            s.write_all(prefix).await.unwrap(); // length 11, length 4097
        }
        assert_closed(&mut s).await;
    }
    assert_eq!(h.state.calls.get(), 0);
    let stats = h.server.stats();
    assert_eq!((stats.short_or_oversize, stats.response_dropped), (2, 1));
}

#[tokio::test(flavor = "local")]
async fn formerr_keeps_the_connection_open() {
    let h = Harness::default().await;
    let mut s = h.connect().await;
    send(
        &mut s,
        &[0x42, 0x42, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0, 3, b'a'],
    )
    .await;
    let (formerr, _) = recv(&mut s).await;
    assert_eq!(formerr.metadata.response_code, ResponseCode::FormErr);
    send(&mut s, &QueryBuilder::new("a.test", 1).id(5).build()).await;
    assert_eq!(recv(&mut s).await.0.metadata.id, 5);
}
