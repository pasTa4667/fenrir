//! Blocking end to end (SPEC-daemon §10.4): list files and config → `gravity.bin` → policy
//! → pipeline, with a real daemon on loopback and `FakeUpstream` for everything allowed.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "test-only crate: a panic is a failed test, as clippy.toml allows in #[test] fns"
)]

mod common;

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::time::Duration;

use fenrir::{Config, build_policy};
use fenrir_testkit::{FakeUpstream, QueryBuilder};
use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::RData;
use hickory_proto::rr::rdata::opt::{EdnsCode, EdnsOption};
use hickory_proto::rr::rdata::{A, AAAA};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

const BLOCK_LIST: &str = "\
# dev blocklist
ads.example.com
||tracker.test^
||cdn.test^
not a domain
";
const ALLOW_LIST: &str = "@@||good.cdn.test^\n";

/// Writes the two list files into `dir` and returns the config text using them.
fn config_text(dir: &Path, upstream: SocketAddr, extra: &str) -> String {
    std::fs::write(dir.join("block.txt"), BLOCK_LIST).unwrap();
    std::fs::write(dir.join("allow.txt"), ALLOW_LIST).unwrap();
    format!(
        r#"
        [server]
        listen = ["127.0.0.1:0"]
        [upstream]
        servers = ["{upstream}"]
        [storage]
        data_dir = "{data}"
        [blocking]
        deny = ["denied.example.com"]
        deny_regex = ['(^|\.)regex-blocked\.test$']
        {extra}
        [[blocking.adlists]]
        path = "{block}"
        [[blocking.adlists]]
        path = "{allow}"
        kind = "allow"
        "#,
        data = dir.join("data").display(),
        block = dir.join("block.txt").display(),
        allow = dir.join("allow.txt").display(),
    )
}

struct Running {
    udp: UdpSocket,
    tcp: SocketAddr,
    upstream: FakeUpstream,
}

async fn start(extra: &str) -> Running {
    let upstream = FakeUpstream::start().await;
    let dir = common::temp_dir("blocking");
    let config = Config::from_toml(&config_text(&dir, upstream.addr(), extra)).unwrap();
    let daemon = common::bind(&config).unwrap();
    assert!(dir.join("data/gravity.bin").exists());
    let (udp_addr, tcp) = (daemon.udp_addrs()[0], daemon.tcp_addrs()[0]);
    tokio::task::spawn_local(daemon.run());
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    udp.connect(udp_addr).await.unwrap();
    Running { udp, tcp, upstream }
}

impl Running {
    async fn ask(&self, packet: &[u8]) -> Message {
        self.udp.send(packet).await.unwrap();
        let mut buf = vec![0; 65_535];
        let len = timeout(Duration::from_secs(5), self.udp.recv(&mut buf))
            .await
            .expect("no reply within 5 s")
            .unwrap();
        Message::from_vec(&buf[..len]).unwrap()
    }

    async fn a(&self, name: &str) -> Message {
        self.ask(&QueryBuilder::new(name, 1).build()).await
    }
}

fn is_null_a(m: &Message) -> bool {
    m.answers.len() == 1 && m.answers[0].data == RData::A(A(Ipv4Addr::UNSPECIFIED))
}

fn ede_text(m: &Message) -> Option<String> {
    match m.edns.as_ref()?.options().get(EdnsCode::from(15))? {
        EdnsOption::Unknown(15, data) => Some(String::from_utf8_lossy(&data[2..]).into_owned()),
        _ => None,
    }
}

#[tokio::test(flavor = "local")]
async fn a_listed_domain_gets_null_addresses_and_ede_gravity() {
    let d = start("").await;
    let m = d
        .ask(
            &QueryBuilder::new("ads.example.com", 1)
                .edns(1232, false)
                .build(),
        )
        .await;
    assert!(is_null_a(&m), "{m:?}");
    assert!(m.metadata.authoritative && m.metadata.recursion_available);
    assert_eq!(ede_text(&m).as_deref(), Some("gravity"));
    let m = d
        .ask(&QueryBuilder::new("ads.example.com", 28).build())
        .await;
    assert_eq!(m.answers[0].data, RData::AAAA(AAAA(Ipv6Addr::UNSPECIFIED)));
    assert!(
        d.upstream.received().is_empty(),
        "blocked queries never go upstream"
    );
}

#[tokio::test(flavor = "local")]
async fn abp_entries_block_subdomains_and_the_allow_list_wins() {
    let d = start("").await;
    assert!(is_null_a(&d.a("tracker.test").await));
    assert!(is_null_a(&d.a("a.b.tracker.test").await));
    assert!(is_null_a(&d.a("img.cdn.test").await));
    // `@@||good.cdn.test^` in the allow list beats `||cdn.test^`.
    let m = d.a("x.good.cdn.test").await;
    assert_eq!(
        m.answers[0].data,
        RData::A(A::new(192, 0, 2, 1)),
        "forwarded"
    );
    // An exact entry doesn't block subdomains.
    let m = d.a("www.ads.example.com").await;
    assert_eq!(m.answers[0].data, RData::A(A::new(192, 0, 2, 1)));
    assert_eq!(d.upstream.received().len(), 2);
}

#[tokio::test(flavor = "local")]
async fn exact_and_regex_deny_from_the_config() {
    let d = start("").await;
    let m = d
        .ask(
            &QueryBuilder::new("denied.example.com", 1)
                .edns(1232, true)
                .build(),
        )
        .await;
    assert!(is_null_a(&m));
    assert_eq!(ede_text(&m).as_deref(), Some("denylist"));
    let m = d
        .ask(
            &QueryBuilder::new("x.regex-blocked.test", 1)
                .edns(1232, true)
                .build(),
        )
        .await;
    assert!(is_null_a(&m));
    assert_eq!(ede_text(&m).as_deref(), Some("regex"));
}

#[tokio::test(flavor = "local")]
async fn unlisted_domains_are_still_forwarded() {
    let d = start("").await;
    let m = d
        .ask(&QueryBuilder::new("Example.COM", 1).id(0x77).build())
        .await;
    assert_eq!(
        (m.metadata.id, m.metadata.response_code),
        (0x77, ResponseCode::NoError)
    );
    assert_eq!(m.answers[0].data, RData::A(A::new(192, 0, 2, 1)));
    assert_eq!(d.upstream.received().len(), 1);
}

#[tokio::test(flavor = "local")]
async fn the_mozilla_canary_gets_nxdomain() {
    let d = start("").await;
    let m = d
        .ask(
            &QueryBuilder::new("use-application-dns.net", 1)
                .edns(1232, false)
                .build(),
        )
        .await;
    assert_eq!(m.metadata.response_code, ResponseCode::NXDomain);
    assert_eq!(ede_text(&m).as_deref(), Some("special"));
}

#[tokio::test(flavor = "local")]
async fn a_blocked_answer_over_tcp() {
    let d = start("").await;
    let mut stream = TcpStream::connect(d.tcp).await.unwrap();
    let query = QueryBuilder::new("ads.example.com", 1).id(5).build();
    let mut frame = u16::try_from(query.len()).unwrap().to_be_bytes().to_vec();
    frame.extend_from_slice(&query);
    stream.write_all(&frame).await.unwrap();
    let mut len = [0; 2];
    timeout(Duration::from_secs(5), stream.read_exact(&mut len))
        .await
        .unwrap()
        .unwrap();
    let mut body = vec![0; usize::from(u16::from_be_bytes(len))];
    stream.read_exact(&mut body).await.unwrap();
    let m = Message::from_vec(&body).unwrap();
    assert!(m.metadata.id == 5 && is_null_a(&m));
}

#[tokio::test(flavor = "local")]
async fn the_mode_and_switches_come_from_the_config() {
    let d = start("mode = \"NXDOMAIN\"\nede = \"none\"").await;
    let m = d
        .ask(
            &QueryBuilder::new("ads.example.com", 1)
                .edns(1232, false)
                .build(),
        )
        .await;
    assert_eq!(m.metadata.response_code, ResponseCode::NXDomain);
    assert_eq!(ede_text(&m), None);
    let d = start("enabled = false").await;
    let m = d.a("ads.example.com").await;
    assert_eq!(
        m.answers[0].data,
        RData::A(A::new(192, 0, 2, 1)),
        "blocking off: forwarded"
    );
}

#[test]
fn startup_fails_on_a_missing_list_or_a_bad_entry() {
    let dir = common::temp_dir("missing");
    let upstream: SocketAddr = "127.0.0.1:53".parse().unwrap();
    let mut config = Config::from_toml(&config_text(&dir, upstream, "")).unwrap();
    config.blocking.adlists[0].path = dir.join("nope.txt");
    let e = format!("{:#}", build_policy(&config).unwrap_err());
    assert!(e.contains("nope.txt"), "{e}");
    let mut config = Config::from_toml(&config_text(&dir, upstream, "")).unwrap();
    config.blocking.deny_regex.push(r"(a)\1".into());
    let e = format!("{:#}", build_policy(&config).unwrap_err());
    assert!(
        e.contains("blocking.deny_regex") && e.contains("back-reference"),
        "{e}"
    );
}
