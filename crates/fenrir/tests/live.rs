//! Live state (SPEC-daemon §13.1–13.2): edits, gravity updates and DNS on one running daemon.

mod common;

use std::time::Duration;

use common::{BLOCKED, FORWARDED, ListServer, Live, ask, deny, eventually, subscribe, temp_dir};
use fenrir_api::{Edit, Request};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

#[tokio::test(flavor = "local")]
async fn an_edit_during_a_gravity_update_survives_it_and_a_restart() {
    let lists = ListServer::start().await;
    lists.set("/ads", "ads.test\n");
    lists.delay.set(Duration::from_millis(300));
    let live = Live::start(temp_dir("live-edit")).await;
    assert_eq!(live.edit(subscribe(lists.url("/ads"))).await, Ok(true));
    // The download is under way; edits don't wait for it.
    assert_eq!(live.edit(deny("manual.test")).await, Ok(true));
    assert_eq!(ask(live.dns, "ads.test").await, FORWARDED);
    eventually("the list applies", async || {
        ask(live.dns, "ads.test").await == BLOCKED
    })
    .await;
    assert_eq!(ask(live.dns, "manual.test").await, BLOCKED);
    assert_eq!(live.edit(deny("manual.test")).await, Ok(false));

    let live = Live::start(live.stop().await).await;
    assert_eq!(live.state().await.domains[0].name, "manual.test");
    assert_eq!(ask(live.dns, "manual.test").await, BLOCKED);
    assert_eq!(ask(live.dns, "ads.test").await, BLOCKED);
    live.stop().await;
}

#[tokio::test(flavor = "local")]
async fn a_failed_edit_changes_neither_the_policy_nor_the_store() {
    let live = Live::start(temp_dir("live-failed")).await;
    live.edit(deny("kept.test")).await.unwrap();
    let before = live.state().await;
    // Only the policy build knows that this isn't a valid regex.
    let broken = Edit::SetRule {
        kind: 3,
        name: "(".into(),
        groups: 1,
    };
    let refused = live.edit(broken).await.unwrap_err();
    assert_eq!(refused.status, 400);
    assert!(refused.message.contains("invalid regex"), "{refused:?}");
    assert_eq!(live.state().await, before);
    let live = Live::start(live.stop().await).await;
    assert_eq!(live.state().await, before);

    // Saving fails once the writer is gone: the live policy must not have the rule either.
    let Live {
        startup,
        requests,
        dns,
        tasks,
        ..
    } = live;
    tokio::task::spawn_blocking(move || startup.writer.shutdown())
        .await
        .unwrap()
        .unwrap();
    let (reply, answer) = oneshot::channel();
    let edit = Request::Edit(deny("unsaved.test"), reply);
    requests.send(edit).await.unwrap();
    assert_eq!(answer.await.unwrap().unwrap_err().status, 503);
    assert_eq!(ask(dns, "kept.test").await, BLOCKED);
    assert_ne!(ask(dns, "unsaved.test").await, BLOCKED);
    tasks.iter().for_each(JoinHandle::abort);
}

#[tokio::test(flavor = "local")]
async fn a_new_adlist_never_inherits_a_removed_lists_entries() {
    let lists = ListServer::start().await;
    lists.set("/old", "old.test\n");
    lists.set("/new", "new.test\n");
    let live = Live::start(temp_dir("live-ids")).await;
    live.edit(subscribe(lists.url("/old"))).await.unwrap();
    eventually("old list", async || {
        ask(live.dns, "old.test").await == BLOCKED
    })
    .await;
    live.edit(Edit::RemoveAdlist { id: 0 }).await.unwrap();
    assert_eq!(ask(live.dns, "old.test").await, FORWARDED);

    // Also after a restart: gravity.bin still has the removed list's entries.
    let live = Live::start(live.stop().await).await;
    lists.delay.set(Duration::from_millis(200));
    live.edit(subscribe(lists.url("/new"))).await.unwrap();
    assert_eq!(live.state().await.adlists[0].id, 1);
    assert_eq!(ask(live.dns, "old.test").await, FORWARDED);
    eventually("new list", async || {
        ask(live.dns, "new.test").await == BLOCKED
    })
    .await;
    assert_eq!(ask(live.dns, "old.test").await, FORWARDED);
    live.stop().await;
}

#[tokio::test(flavor = "local")]
async fn a_list_added_during_an_update_gets_one_more() {
    let lists = ListServer::start().await;
    lists.set("/a", "a.test\n");
    lists.set("/b", "b.test\n");
    lists.delay.set(Duration::from_millis(100));
    let live = Live::start(temp_dir("live-rerun")).await;
    live.edit(subscribe(lists.url("/a"))).await.unwrap();
    live.edit(subscribe(lists.url("/b"))).await.unwrap();
    eventually("both lists", async || {
        ask(live.dns, "a.test").await == BLOCKED && ask(live.dns, "b.test").await == BLOCKED
    })
    .await;
    assert_eq!(lists.hits.get(), 3, "/a alone, then both");
    live.stop().await;
}

#[tokio::test(flavor = "local")]
async fn a_steady_query_load_gets_every_answer_across_100_edits() {
    let live = Live::start(temp_dir("live-load")).await;
    let (dns, done) = (live.dns, std::rc::Rc::new(std::cell::Cell::new(false)));
    let stop = done.clone();
    let load = tokio::task::spawn_local(async move {
        let mut answers = 0;
        while !stop.get() {
            // `ask` panics on a lost query.
            assert_eq!(ask(dns, "steady.test").await, FORWARDED);
            answers += 1;
        }
        answers
    });
    for i in 0..50 {
        let name = format!("n{i}.test");
        assert_eq!(live.edit(deny(&name)).await, Ok(true));
        assert_eq!(ask(live.dns, &name).await, BLOCKED);
        let remove = Edit::RemoveRule { kind: 1, name };
        assert_eq!(live.edit(remove).await, Ok(true));
    }
    done.set(true);
    assert!(load.await.unwrap() >= 50);
    live.stop().await;
}
