//! DoH upstreams on a running daemon (SPEC-daemon §14, SPEC-encrypted-upstream).

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "test helpers: a panic is a failed test"
)]

mod common;

use std::net::SocketAddr;
use std::time::Duration;

use common::{
    BLOCKED, FORWARDED, Fenrir, ListServer, Live, ask, deny, eventually, skip, subscribe, temp_dir,
};
use fenrir::Config;
use fenrir_testkit::{Cert, DohScript, FakeDoh, FakeUpstream, QueryBuilder};
use hickory_proto::op::Message;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

/// A daemon that forwards to these DoH servers and trusts only their test CA.
async fn start(tag: &str, servers: &[&FakeDoh]) -> Live {
    let servers: Vec<String> = servers.iter().map(|s| s.url() + "#127.0.0.1").collect();
    let mut config = Config::from_toml(&format!(
        "[server]\nlisten=['127.0.0.1:0']\nrate_count=0\n[upstream]\nservers={servers:?}"
    ))
    .unwrap();
    config.upstream.roots = vec![FakeDoh::ca()];
    Live::start_config(temp_dir(tag), config, FakeUpstream::start().await).await
}

/// The whole reply to an EDNS query over TCP.
async fn ask_tcp(server: SocketAddr, name: &str) -> Message {
    let mut stream = TcpStream::connect(server).await.unwrap();
    let query = QueryBuilder::new(name, 1).edns(1232, false).build();
    let length = u16::try_from(query.len()).unwrap().to_be_bytes();
    stream
        .write_all(&[&length[..], &query].concat())
        .await
        .unwrap();
    let length = stream.read_u16().await.unwrap();
    let mut reply = vec![0; length.into()];
    stream.read_exact(&mut reply).await.unwrap();
    Message::from_vec(&reply).unwrap()
}

#[tokio::test(flavor = "local")]
async fn answers_reach_udp_and_tcp_clients_and_are_cached_without_padding() {
    let doh = FakeDoh::start().await;
    let live = start("doh", &[&doh]).await;
    assert_eq!(ask(live.dns, "a.test").await, FORWARDED);
    // The second answer comes from the cache.
    let reply = ask_tcp(live.dns, "a.test").await;
    assert_eq!(reply.answers[0].data.to_string(), FORWARDED);
    assert!(reply.edns.unwrap().options().as_ref().is_empty());
    assert_eq!((doh.received().len(), doh.connections()), (1, 1));
    live.edit(deny("a.test")).await.unwrap();
    assert_eq!(ask(live.dns, "a.test").await, BLOCKED);

    let upstream = live.status().await.upstreams.remove(0);
    assert_eq!(upstream.address, doh.url() + "#127.0.0.1");
    assert!(upstream.healthy && upstream.rtt_ms.is_some() && upstream.error.is_none());
    live.stop().await;
}

#[tokio::test(flavor = "local")]
async fn a_bad_certificate_gives_servfail_and_nothing_leaves_in_plaintext() {
    let doh = FakeDoh::start().await;
    doh.set_cert(Cert::OtherName);
    // Whoever listens for plaintext DNS at the same address and port hears nothing.
    let plaintext = UdpSocket::bind(doh.addr()).await.unwrap();
    let live = start("doh-cert", &[&doh]).await;
    for i in 0..5 {
        assert_eq!(ask(live.dns, &format!("n{i}.test")).await, "Server Failure");
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(plaintext.try_recv(&mut [0; 64]).is_err());
    assert!(doh.received().is_empty());
    let upstream = live.status().await.upstreams.remove(0);
    assert!(upstream.error.unwrap().contains("another name"));

    // Not valid yet, as after a boot with the wrong clock. Once the time is right, it recovers.
    doh.set_cert(Cert::Early);
    skip(61).await;
    assert_eq!(ask(live.dns, "early.test").await, "Server Failure");
    let error = live.status().await.upstreams.remove(0).error.unwrap();
    assert!(error.contains("check this machine's clock"), "{error}");
    doh.set_cert(Cert::Valid);
    assert_eq!(ask(live.dns, "now.test").await, FORWARDED);
    assert_eq!(live.status().await.upstreams.remove(0).error, None);
    live.stop().await;
}

#[tokio::test(flavor = "local")]
async fn failover_between_doh_servers_and_back() {
    let (a, b) = (FakeDoh::start().await, FakeDoh::start().await);
    a.set_cert(Cert::Expired);
    let live = start("doh-failover", &[&a, &b]).await;
    for i in 0..20 {
        assert_eq!(ask(live.dns, &format!("n{i}.test")).await, FORWARDED);
    }
    assert_eq!((a.received().len(), b.received().len()), (0, 20));
    assert!(!live.status().await.upstreams[0].healthy);

    a.set_cert(Cert::Valid);
    b.set_cert(Cert::Expired);
    b.close_connections();
    skip(61).await;
    for i in 20..40 {
        assert_eq!(ask(live.dns, &format!("n{i}.test")).await, FORWARDED);
    }
    assert!(a.received().len() >= 18, "{}", a.received().len());
    live.stop().await;
}

#[tokio::test(flavor = "local")]
async fn adlist_hosts_are_found_through_the_encrypted_upstream() {
    let (doh, lists) = (FakeDoh::start().await, ListServer::start().await);
    lists.set("/ads", "ads.test\n");
    // Only this server knows the host, and Fenrir's own rules block it.
    let loopback = std::net::Ipv4Addr::LOCALHOST;
    doh.script("lists.test", DohScript::Address(loopback));
    let live = start("doh-lists", &[&doh]).await;
    live.edit(deny("lists.test")).await.unwrap();
    let url = format!("http://lists.test:{}/ads", lists.addr.port());
    live.edit(subscribe(url)).await.unwrap();
    eventually("the list applies", async || {
        ask(live.dns, "ads.test").await == BLOCKED
    })
    .await;
    assert_eq!(ask(live.dns, "lists.test").await, BLOCKED);

    // On a route, the route's server is asked instead.
    let router = FakeUpstream::start().await;
    let route = fenrir_api::Edit::SetRoute {
        suffix: "lan.test".into(),
        servers: router.addr().to_string(),
    };
    live.edit(route).await.unwrap();
    let url = "http://nas.lan.test:1/ads".to_owned();
    live.edit(subscribe(url)).await.unwrap();
    router.wait_for_queries(2).await;
    let nas = |query: &Vec<u8>| query.windows(4).any(|w| w == b"\x03nas");
    assert!(!doh.received().iter().any(nas));
    live.stop().await;
}

#[tokio::test(flavor = "local")]
async fn the_real_binary_switches_to_doh_and_trusts_only_the_system() -> Result<(), String> {
    let (plain, doh) = (FakeUpstream::start().await, FakeDoh::start().await);
    let f = Fenrir::start(temp_dir("doh-binary"), plain.addr(), "").await;
    assert_eq!(ask(f.dns, "before.test").await, FORWARDED);
    let status = f.cli(&["status"]).await?;
    assert!(
        status.contains(&format!("{}, not encrypted", plain.addr())),
        "{status}"
    );

    let path = f.dir.join("fenrir.toml");
    let config = std::fs::read_to_string(&path).unwrap();
    let server = doh.url() + "#127.0.0.1";
    std::fs::write(&path, config.replace(&plain.addr().to_string(), &server)).unwrap();
    f.cli(&["check-config"]).await?;
    f.signal("HUP");
    eventually("reload", async || f.log().contains("config reloaded")).await;
    let asked = plain.received().len();
    // The test CA isn't one of the system's: no query, no fallback, and a reason.
    assert_eq!(ask(f.dns, "after.test").await, "Server Failure");
    assert_eq!((plain.received().len(), doh.received().len()), (asked, 0));
    let status = f.cli(&["status"]).await?;
    assert!(
        status.contains(&format!("{server}, last error: TLS: ")),
        "{status}"
    );
    assert!(f.log().contains("no encrypted connection to the upstream"));

    let error = f
        .cli(&["route", "add", "lan.test", &server])
        .await
        .unwrap_err();
    assert!(error.contains("expected IP or IP:port"), "{error}");
    Ok(())
}

#[tokio::test(flavor = "local")]
#[ignore = "uses the internet: DoH to Quad9 with the system's certificates"]
async fn quad9_answers_over_doh() {
    let config = "[server]\nlisten=['127.0.0.1:0']\n\
        [upstream]\nservers=['https://dns.quad9.net/dns-query#9.9.9.9']";
    let config = Config::from_toml(config).unwrap();
    let upstream = FakeUpstream::start().await;
    let live = Live::start_config(temp_dir("doh-quad9"), config, upstream).await;
    let answer: std::net::IpAddr = ask(live.dns, "dns.quad9.net").await.parse().unwrap();
    assert!(["9.9.9.9", "149.112.112.112"].contains(&answer.to_string().as_str()));
    live.stop().await;
}
