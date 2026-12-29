//! Gravity updates on a running daemon (SPEC-daemon §13.3, SPEC-gravity).

mod common;

use std::time::Duration;

use common::{BLOCKED, ListServer, Live, ask, eventually, subscribe, temp_dir};

#[tokio::test(flavor = "local")]
async fn queries_keep_getting_answers_during_updates() {
    let lists = ListServer::start().await;
    lists.set("/list", "stable.test\nold.test\n");
    let live = Live::start(temp_dir("gravity-load")).await;
    live.edit(subscribe(lists.url("/list"))).await.unwrap();
    eventually("first version", async || {
        ask(live.dns, "old.test").await == BLOCKED
    })
    .await;

    lists.set("/list", "stable.test\nnew.test\n");
    live.edit(subscribe(lists.url("/list?2"))).await.unwrap();
    lists.set("/list?2", "stable.test\nnew.test\n");
    for _ in 0..200 {
        assert_eq!(ask(live.dns, "stable.test").await, BLOCKED);
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    eventually("second version", async || {
        ask(live.dns, "new.test").await == BLOCKED
    })
    .await;
    assert_ne!(ask(live.dns, "old.test").await, BLOCKED);
    live.stop().await;
}
