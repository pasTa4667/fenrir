//! Gravity updates on a running daemon (SPEC-daemon §13.3, SPEC-gravity).

mod common;

use std::time::{Duration, Instant};

use common::{BLOCKED, FORWARDED, ListServer, Live, ask, eventually, subscribe, temp_dir};
use fenrir_api::{Edit, Outcome};

/// The last update's outcomes, in list order.
async fn outcomes(live: &Live) -> Vec<Outcome> {
    let lists = live.status().await.gravity.lists;
    lists.iter().map(|l| l.outcome).collect()
}

async fn finished(live: &Live, run: u64) {
    eventually("the update ends", async || {
        live.status().await.gravity.run >= run
    })
    .await;
}

/// Jumps past a retry's wait, in tokio's clock only.
async fn skip(seconds: u64) {
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(seconds)).await;
    tokio::time::resume();
}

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

#[tokio::test(flavor = "local")]
async fn first_start_with_dead_lists_serves_dns_and_loads_them_later() {
    let lists = ListServer::start().await;
    let dir = temp_dir("gravity-first");
    let live = Live::start_with(dir.clone(), "[blocking]\ndeny=['manual.test']").await;
    live.edit(subscribe(lists.url("/ads"))).await.unwrap();
    live.stop().await;
    std::fs::remove_file(dir.join("gravity.bin")).unwrap_or_default();

    // The list's server accepts connections and never answers.
    lists.delay.set(Duration::from_secs(3600));
    let start = Instant::now();
    let live = Live::start(dir).await;
    assert_eq!(ask(live.dns, "manual.test").await, BLOCKED);
    assert_eq!(ask(live.dns, "ads.test").await, FORWARDED);
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "{:?}",
        start.elapsed()
    );
    assert!(live.status().await.gravity.running);

    // It times out, is tried again a minute later, and loads by itself once it's there.
    lists.delay.set(Duration::ZERO);
    skip(31).await;
    finished(&live, 1).await;
    assert_eq!(outcomes(&live).await, [Outcome::Skipped]);
    lists.set("/ads", "ads.test\n");
    skip(61).await;
    eventually("the list applies", async || {
        ask(live.dns, "ads.test").await == BLOCKED
    })
    .await;
    assert_eq!(outcomes(&live).await, [Outcome::Updated]);
    live.stop().await;
}

#[tokio::test(flavor = "local")]
async fn one_dead_list_does_not_stop_the_others() {
    let lists = ListServer::start().await;
    lists.set("/a", "a.test\n");
    lists.set("/html", "<html>not a list</html>");
    lists.set("/c", "c.test\n");
    let live = Live::start(temp_dir("gravity-one")).await;
    finished(&live, 1).await;
    for path in ["/a", "/dead", "/html", "/c"] {
        live.edit(subscribe(lists.url(path))).await.unwrap();
    }
    eventually("c applies", async || {
        ask(live.dns, "c.test").await == BLOCKED
    })
    .await;
    use Outcome::{Skipped, Stale, Unchanged};
    let result = outcomes(&live).await;
    assert_eq!(result[1..3], [Skipped, Skipped]);
    assert_eq!(ask(live.dns, "a.test").await, BLOCKED);
    let status = live.status().await.gravity;
    assert!(
        status.lists[1].error.as_ref().unwrap().contains("500"),
        "{status:?}"
    );
    assert_eq!((status.entries, status.error), (2, None));

    // A list that has a saved copy keeps blocking when its server dies.
    lists.lists.borrow_mut().remove("/a");
    let run = live.status().await.gravity.run;
    skip(61).await;
    finished(&live, run + 1).await;
    assert_eq!(outcomes(&live).await[0], Stale);
    assert_eq!(ask(live.dns, "a.test").await, BLOCKED);
    // A page instead of the list doesn't replace the copy either.
    lists.set("/a", "<html>moved</html>");
    skip(121).await;
    finished(&live, run + 2).await;
    assert_eq!(outcomes(&live).await[0], Stale);
    assert_eq!(outcomes(&live).await[3], Unchanged);
    live.stop().await;
}

#[tokio::test(flavor = "local")]
async fn if_every_list_is_skipped_the_active_gravity_stays_and_retries_back_off() {
    let lists = ListServer::start().await;
    lists.set("/a", "a.test\n");
    let dir = temp_dir("gravity-all");
    let live = Live::start(dir.clone()).await;
    live.edit(subscribe(lists.url("/a"))).await.unwrap();
    eventually("a applies", async || {
        ask(live.dns, "a.test").await == BLOCKED
    })
    .await;
    // The saved copies are gone and the server is down.
    std::fs::remove_dir_all(dir.join("lists")).unwrap();
    lists.lists.borrow_mut().clear();
    live.edit(Edit::SetAdlist {
        id: 0,
        enabled: false,
    })
    .await
    .unwrap();
    let run = live.status().await.gravity.run;
    live.edit(Edit::SetAdlist {
        id: 0,
        enabled: true,
    })
    .await
    .unwrap();
    finished(&live, run + 1).await;
    assert_eq!(outcomes(&live).await, [Outcome::Skipped]);
    assert_eq!(ask(live.dns, "a.test").await, BLOCKED);

    // Retries after 1, then 2 minutes.
    let hits = lists.hits.get();
    skip(61).await;
    finished(&live, run + 2).await;
    skip(61).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(lists.hits.get(), hits + 1);
    skip(61).await;
    finished(&live, run + 3).await;
    assert_eq!(lists.hits.get(), hits + 2);
    live.stop().await;
}
