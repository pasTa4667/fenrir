use arc_swap::ArcSwap;
use fenrir::{Config, Daemon, managed_policy, update_gravity};
use fenrir_blocklist::Blocklist;
use fenrir_store::{Adlist, Managed};
use fenrir_testkit::QueryBuilder;
use std::sync::Arc;
use tokio::net::UdpSocket;
#[tokio::test(flavor = "local")]
async fn atomic_update_keeps_answering_and_bad_source_keeps_last_policy() {
    let dir = std::env::temp_dir().join(format!("fenrir-gravity-live-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let source = dir.join("list.txt");
    std::fs::write(&source, "stable.test\nold.test").unwrap();
    let mut c = Config::from_toml("[server]\nlisten=['127.0.0.1:0']").unwrap();
    c.storage.data_dir = dir.clone();
    let mut state = Managed::default();
    state.adlists.push(Adlist {
        id: 7,
        source: source.to_string_lossy().into_owned(),
        allow: false,
        groups: 1,
        enabled: true,
    });
    let policy = Arc::new(ArcSwap::from_pointee(
        managed_policy(&c, &state, Arc::new(Blocklist::empty())).unwrap(),
    ));
    update_gravity(c.clone(), state.clone(), Some(policy.clone()))
        .await
        .unwrap();
    let daemon = Daemon::bind(&c, policy.clone()).unwrap();
    let address = daemon.udp_addrs()[0];
    let task = tokio::task::spawn_local(daemon.run());
    let queries = tokio::task::spawn_local(async move {
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(address).await.unwrap();
        for _ in 0..100 {
            client
                .send(&QueryBuilder::new("stable.test", 1).build())
                .await
                .unwrap();
            let mut reply = [0; 512];
            let n =
                tokio::time::timeout(std::time::Duration::from_secs(2), client.recv(&mut reply))
                    .await
                    .unwrap()
                    .unwrap();
            assert!(n > 12);
            assert_eq!(reply.get(3).unwrap() & 15, 0);
        }
    });
    std::fs::write(&source, "stable.test\nnew.test").unwrap();
    update_gravity(c.clone(), state.clone(), Some(policy.clone()))
        .await
        .unwrap();
    queries.await.unwrap();
    std::fs::write(&source, "<html>not an adlist").unwrap();
    assert!(
        update_gravity(c, state, Some(policy.clone()))
            .await
            .is_err()
    );
    assert!(matches!(
        policy.load().decide(
            "127.0.0.1".parse().unwrap(),
            &fenrir_dns_wire::NameBuf::from_text("new.test").unwrap(),
            1
        ),
        fenrir_policy::Decision::Block(_)
    ));
    task.abort();
    std::fs::remove_dir_all(dir).unwrap();
}
