//! Live state (SPEC-daemon §13.1–13.2): edits, gravity updates and DNS on one running daemon.

mod common;

use std::{cell::Cell, rc::Rc, time::Duration};

use common::{
    BLOCKED, FORWARDED, ListServer, Live, ask, deny, eventually, finished, skip, subscribe,
    temp_dir,
};
use fenrir_api::{Blocking, Edit, HistoryQuery, Request};
use fenrir_store::HistoryRow;
use fenrir_testkit::FakeUpstream;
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
    finished(&live, 1).await;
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
    let (dns, done) = (live.dns, Rc::new(Cell::new(false)));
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

#[tokio::test(flavor = "local")]
async fn routes_change_under_load_without_a_failed_query() {
    let live = Live::start(temp_dir("live-routes")).await;
    let (a, b) = (FakeUpstream::start().await, FakeUpstream::start().await);
    let (dns, done) = (live.dns, Rc::new(Cell::new(false)));
    let stop = done.clone();
    let load = tokio::task::spawn_local(async move {
        for i in 0.. {
            if stop.get() {
                return i;
            }
            // Never SERVFAIL, whichever upstream answers.
            assert_eq!(ask(dns, &format!("h{i}.lan.test")).await, FORWARDED);
        }
        0
    });
    let route = |servers: String| Edit::SetRoute {
        suffix: "lan.test".into(),
        servers,
    };
    // The load's own queries may still be on their way, so only this name counts.
    let asked = |upstream: &FakeUpstream| {
        let received = upstream.received();
        let now = |bytes: &[u8]| bytes.windows(4).any(|w| w == b"\x03now");
        received.iter().filter(|r| now(&r.bytes)).count()
    };
    for _ in 0..20 {
        for upstream in [&a, &b] {
            let before = asked(upstream);
            assert_eq!(
                live.edit(route(upstream.addr().to_string())).await,
                Ok(true)
            );
            assert_eq!(ask(live.dns, "now.lan.test").await, FORWARDED);
            assert_eq!(asked(upstream), before + 1, "the next query uses the route");
        }
        let suffix = "lan.test".into();
        assert_eq!(live.edit(Edit::RemoveRoute { suffix }).await, Ok(true));
        let before = (asked(&a), asked(&b));
        assert_eq!(ask(live.dns, "now.lan.test").await, FORWARDED);
        assert_eq!((asked(&a), asked(&b)), before);
    }
    done.set(true);
    assert!(load.await.unwrap() > 0);
    assert_eq!(
        live.edit(route("nas:53".into())).await.unwrap_err().status,
        400
    );
    live.stop().await;
}

#[tokio::test(flavor = "local")]
async fn only_one_history_search_runs_at_a_time() {
    let live = Live::start(temp_dir("live-search")).await;
    // Enough rows without a match that a search takes a while.
    let row = |at_ms| HistoryRow {
        at_ms,
        client: "192.0.2.1".into(),
        domain: "a.test".into(),
        qtype: 1,
        status: 0,
        rcode: 0,
        upstream: None,
        duration_us: 1,
        protocol: 0,
    };
    let rows = (0..50_000).map(row).collect();
    let written = live.startup.writer.handle().history(rows, 0).unwrap();
    written.await.unwrap().unwrap();
    let query = HistoryQuery {
        since: Some(0),
        domain: Some("nowhere".into()),
        ..HistoryQuery::default()
    };
    let search = || live.call(|reply| Request::History(query.clone(), reply));
    let (first, second) = tokio::join!(search(), search());
    assert!(first.unwrap().complete);
    assert_eq!(second.unwrap_err().status, 503);
    // The slot is free a moment after the answer.
    eventually("another search runs", async || search().await.is_ok()).await;
    live.stop().await;
}

#[tokio::test(flavor = "local")]
async fn a_pause_ends_by_itself_and_survives_edits_and_updates() {
    let lists = ListServer::start().await;
    lists.set("/ads", "ads.test\n");
    let live = Live::start(temp_dir("live-pause")).await;
    finished(&live, 1).await;
    live.edit(deny("denied.test")).await.unwrap();
    let switch = async |enabled, for_secs| {
        let wanted = Blocking { enabled, for_secs };
        live.call(|reply| Request::Blocking(wanted, reply))
            .await
            .unwrap()
    };
    assert!(!switch(false, Some(300)).await.enabled);
    let left = live.status().await.blocking.for_secs.unwrap();
    assert!((298..=300).contains(&left), "{left}");
    assert_eq!(ask(live.dns, "denied.test").await, FORWARDED);

    // Neither an edit nor an update ends it; local records and routes keep working.
    live.edit(subscribe(lists.url("/ads"))).await.unwrap();
    finished(&live, 2).await;
    let record = Edit::AddRecord {
        name: "nas.home".into(),
        rrtype: 1,
        value: "192.0.2.77".into(),
        ttl: 60,
    };
    live.edit(record).await.unwrap();
    assert_eq!(ask(live.dns, "ads.test").await, FORWARDED);
    assert_eq!(ask(live.dns, "nas.home").await, "192.0.2.77");

    // A second pause replaces the first one.
    skip(200).await;
    switch(false, Some(300)).await;
    skip(200).await;
    assert_eq!(ask(live.dns, "denied.test").await, FORWARDED);
    skip(101).await;
    eventually("blocking is back", async || {
        live.status().await.blocking.enabled
    })
    .await;
    assert_eq!(live.status().await.blocking.for_secs, None);
    assert_eq!(ask(live.dns, "denied.test").await, BLOCKED);
    assert_eq!(ask(live.dns, "ads.test").await, BLOCKED);

    // Without a time it stays off until it's switched on.
    assert_eq!(switch(false, None).await, live.status().await.blocking);
    skip(100_000).await;
    assert_eq!(ask(live.dns, "denied.test").await, FORWARDED);
    switch(true, None).await;
    assert_eq!(ask(live.dns, "denied.test").await, BLOCKED);
    live.stop().await;
}
