//! Real UDP clients of different families, source-IP groups and conditional routes.
use arc_swap::ArcSwap;
use fenrir::{Config, Daemon, Resolver, managed_policy};
use fenrir_blocklist::{AdlistId, Blocklist, BlocklistBuilder, EntryKind};
use fenrir_dns_wire::QueryView;
use fenrir_pipeline::NoopSink;
use fenrir_store::{Adlist, Client, Domain, Group, LocalRecord, Managed, Route};
use fenrir_testkit::{FakeUpstream, QueryBuilder};
use hickory_proto::{
    op::{Message, OpCode, Query},
    rr::{
        Name, RData, Record, RecordType,
        rdata::{A, CNAME},
    },
};
use std::{cell::RefCell, collections::HashMap, rc::Rc, sync::Arc, time::Duration};
use tokio::net::UdpSocket;
#[tokio::test(flavor = "local")]
async fn grouped_clients_local_records_routes_and_cname_cache_are_isolated() -> anyhow::Result<()> {
    if std::net::UdpSocket::bind("[::1]:0").is_err() {
        eprintln!("IPv6 loopback unavailable; pure client-group tests still cover both families");
        return Ok(());
    }
    let upstream = UdpSocket::bind("127.0.0.1:0").await?;
    let upstream_addr = upstream.local_addr()?;
    let received = Rc::new(RefCell::new(HashMap::<String, u32>::new()));
    let counter = received.clone();
    let task = tokio::task::spawn_local(async move {
        let mut bytes = [0; 4096];
        while let Ok((n, peer)) = upstream.recv_from(&mut bytes).await {
            let Ok(q) = QueryView::parse(bytes.get(..n).unwrap_or_default()) else {
                continue;
            };
            let owner = Name::from_ascii(q.qname().as_str()).unwrap();
            *counter
                .borrow_mut()
                .entry(q.qname().as_str().to_owned())
                .or_default() += 1;
            let mut reply = Message::response(q.header().id, OpCode::Query);
            reply.add_query(Query::query(owner.clone(), RecordType::A));
            if q.qname().as_str() == "alias.test" {
                let target = Name::from_ascii("ads.test").unwrap();
                reply.add_answer(Record::from_rdata(
                    owner,
                    60,
                    RData::CNAME(CNAME(target.clone())),
                ));
                reply.add_answer(Record::from_rdata(
                    target,
                    60,
                    RData::A(A::new(192, 0, 2, 1)),
                ));
            } else {
                reply.add_answer(Record::from_rdata(
                    owner,
                    60,
                    RData::A(A::new(192, 0, 2, 1)),
                ));
            }
            upstream
                .send_to(&reply.to_vec().unwrap(), peer)
                .await
                .unwrap();
        }
    });
    let conditional = FakeUpstream::start().await;
    let c = Config::from_toml(&format!(
        "[server]\nlisten=['127.0.0.1:0','[::1]:0']\n[upstream]\nservers=['{upstream_addr}']"
    ))?;
    let mut state = Managed::default();
    state.groups.push(Group {
        id: 1,
        name: "kids".into(),
        enabled: true,
    });
    state.clients.push(Client {
        network: "127.0.0.1".into(),
        groups: 2,
    });
    state.adlists.push(Adlist {
        id: 7,
        source: "fixture".into(),
        allow: false,
        groups: 2,
        enabled: true,
    });
    state.domains.push(Domain {
        id: 0,
        kind: 1,
        name: "manual.test".into(),
        groups: 1,
    });
    state.records.push(LocalRecord {
        id: 0,
        name: "local.test".into(),
        rrtype: 1,
        value: "192.0.2.88".into(),
        ttl: 60,
    });
    state.routes.push(Route {
        id: 3,
        suffix: "internal.test".into(),
        servers: conditional.addr().to_string(),
    });
    let mut builder = BlocklistBuilder::new();
    builder.add("ads.test", EntryKind::Exact, AdlistId(7))?;
    let gravity = Arc::new(Blocklist::from_bytes(builder.build()?)?);
    let policy = Arc::new(ArcSwap::from_pointee(managed_policy(&c, &state, gravity)?));
    let daemon = Daemon::bind_managed(
        &c,
        policy,
        NoopSink,
        Resolver::new(&c.upstream, &state.routes)?,
    )?;
    let addrs = daemon.udp_addrs();
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let service = tokio::task::spawn_local(daemon.run_until(async {
        let _ = stopped.await;
    }));
    for (index, bind) in ["127.0.0.1:0", "[::1]:0"].into_iter().enumerate() {
        let socket = UdpSocket::bind(bind).await?;
        socket.connect(addrs[index]).await?;
        for (name, expected) in [
            ("ads.test", if index == 0 { "0.0.0.0" } else { "192.0.2.1" }),
            (
                "manual.test",
                if index == 0 { "192.0.2.1" } else { "0.0.0.0" },
            ),
            ("local.test", "192.0.2.88"),
            (
                "alias.test",
                if index == 0 { "0.0.0.0" } else { "192.0.2.1" },
            ),
            ("host.internal.test", "192.0.2.1"),
        ] {
            socket.send(&QueryBuilder::new(name, 1).build()).await?;
            let mut wire = [0; 4096];
            let n = tokio::time::timeout(Duration::from_secs(3), socket.recv(&mut wire)).await??;
            let reply = Message::from_vec(&wire[..n])?;
            let answer = reply
                .answers
                .last()
                .ok_or_else(|| anyhow::anyhow!("no answer for {name}"))?;
            match &answer.data {
                RData::A(a) => assert_eq!(a.to_string(), expected, "{name} / client {index}"),
                _ => panic!("expected A"),
            }
        }
    }
    assert_eq!(received.borrow().get("alias.test"), Some(&1));
    assert_eq!(conditional.received().len(), 2);
    let _ = stop.send(());
    service.await?;
    task.abort();
    Ok(())
}
