//! The CLI of the real binary against its own daemon (SPEC-api §9): every change shows in the next
//! DNS answer.

#![allow(clippy::unwrap_used, reason = "test helpers: a panic is a failed test")]

mod common;

use std::os::unix::fs::PermissionsExt;

use common::{BLOCKED, FORWARDED, Fenrir, ListServer, ask, temp_dir};
use fenrir_testkit::FakeUpstream;

#[tokio::test(flavor = "local")]
async fn rules_apply_to_the_next_query_and_survive_a_restart() -> Result<(), String> {
    let upstream = FakeUpstream::start().await;
    let f = Fenrir::start(temp_dir("cli-rules"), upstream.addr(), "").await;
    assert_eq!(f.cli(&["deny", "add", "Ads.test"]).await?, "Done.\n");
    assert_eq!(
        f.cli(&["deny", "add", "ads.test"]).await?,
        "Nothing to change.\n"
    );
    assert_eq!(ask(f.dns, "ads.test").await, BLOCKED);
    f.cli(&["deny", "add", "--regex", r"^track[0-9]+\."])
        .await?;
    assert_eq!(ask(f.dns, "track7.test").await, BLOCKED);
    f.cli(&["deny", "add", "--wildcard", "Evil.test"]).await?;
    for name in ["evil.test", "a.b.evil.test"] {
        assert_eq!(ask(f.dns, name).await, BLOCKED);
    }
    assert_eq!(ask(f.dns, "notevil.test").await, FORWARDED);
    f.cli(&["allow", "add", "good.evil.test"]).await?;
    assert_eq!(ask(f.dns, "good.evil.test").await, FORWARDED);

    let list = f.cli(&["deny", "list"]).await?;
    let expected = "ads.test           exact  default\n\
                    ^track[0-9]+\\.     regex  default\n\
                    (^|\\.)evil\\.test$  regex  default\n";
    assert_eq!(list, expected);
    assert_eq!(
        f.cli(&["allow", "list"]).await?,
        "good.evil.test  exact  default\n"
    );

    let f = Fenrir::start(f.stop().await, upstream.addr(), "").await;
    assert_eq!(ask(f.dns, "a.evil.test").await, BLOCKED);
    f.cli(&["deny", "remove", "--wildcard", "evil.test"])
        .await?;
    f.cli(&["deny", "remove", "ads.test"]).await?;
    assert_eq!(ask(f.dns, "a.evil.test").await, FORWARDED);
    assert_eq!(ask(f.dns, "ads.test").await, FORWARDED);
    let state = f.cli(&["--json", "deny", "list"]).await?;
    assert!(state.contains(r#""kind":3,"name":"^track"#), "{state}");
    Ok(())
}

#[tokio::test(flavor = "local")]
async fn refusals_say_why() {
    let upstream = FakeUpstream::start().await;
    let f = Fenrir::start(temp_dir("cli-refusals"), upstream.addr(), "").await;
    for (args, reason) in [
        (&["deny", "add", "not a name"][..], "invalid domain name"),
        (&["deny", "add", "--regex", "("], "invalid regex"),
        (&["deny", "add", "--regex", r"(a)\1"], "back-reference"),
        (
            &["deny", "add", "a.test", "--group", "kids"],
            "no group \"kids\"",
        ),
        (
            &["deny", "add", "--regex", "--wildcard", "a.test"],
            "cannot be used with",
        ),
    ] {
        let error = f.cli(args).await.unwrap_err();
        assert!(error.contains(reason), "{args:?}: {error}");
    }
    assert_eq!(f.cli(&["deny", "list"]).await.unwrap(), "(none)\n");
    assert!(f.cli(&["status"]).await.unwrap().contains("Blocking  on"));

    // Only root and Fenrir's own user can read the token. (Root can always read it.)
    let token = f.dir.join("cli.token");
    std::fs::set_permissions(&token, PermissionsExt::from_mode(0o000)).unwrap();
    if std::fs::read(&token).is_err() {
        let error = f.cli(&["status"]).await.unwrap_err();
        assert!(error.contains("try sudo"), "{error}");
    }
    f.signal("KILL");
    common::eventually("it's gone", async || {
        let result = f.cli(&["status"]).await;
        result.is_err_and(|error| error.contains("isn't running"))
    })
    .await;
}

#[tokio::test(flavor = "local")]
async fn adlists_are_managed_and_updated() -> Result<(), String> {
    let upstream = FakeUpstream::start().await;
    let lists = ListServer::start().await;
    lists.set("/ads", "ads.test\nshared.test\n");
    lists.set("/good", "shared.test\n");
    let f = Fenrir::start(temp_dir("cli-lists"), upstream.addr(), "").await;
    let (ads, good) = (lists.url("/ads"), lists.url("/good"));
    f.cli(&["adlist", "add", &ads]).await?;
    let text = f.cli(&["gravity", "update"]).await?;
    assert!(text.starts_with("0  u") && text.contains(&ads), "{text}");
    assert_eq!(ask(f.dns, "ads.test").await, BLOCKED);
    assert_eq!(ask(f.dns, "shared.test").await, BLOCKED);
    f.cli(&["adlist", "add", "--allow", &good]).await?;
    f.cli(&["gravity", "update"]).await?;
    assert_eq!(ask(f.dns, "shared.test").await, FORWARDED);
    let list = f.cli(&["adlist", "list"]).await?;
    assert_eq!(
        list,
        format!("0  on  block  default  {ads}\n1  on  allow  default  {good}\n")
    );

    f.cli(&["adlist", "disable", "0"]).await?;
    assert_eq!(ask(f.dns, "ads.test").await, FORWARDED);
    f.cli(&["adlist", "enable", "0"]).await?;
    assert_eq!(ask(f.dns, "ads.test").await, BLOCKED);
    f.cli(&["gravity", "update"]).await?;

    // Removed, and another one added: nothing is left over, also not before its first update.
    f.cli(&["adlist", "remove", "0"]).await?;
    let other = lists.url("/other");
    f.cli(&["adlist", "add", &other]).await?;
    assert_eq!(ask(f.dns, "ads.test").await, FORWARDED);
    let error = f.cli(&["gravity", "update"]).await.unwrap_err();
    assert!(error.contains("isn't complete"), "{error}");
    assert!(f.cli(&["status"]).await?.contains("skipped"));
    assert_eq!(ask(f.dns, "ads.test").await, FORWARDED);

    for source in ["/etc/passwd", "file:///etc/passwd", "lists/ads.txt"] {
        let error = f.cli(&["adlist", "add", source]).await.unwrap_err();
        assert!(error.contains("isn't an http"), "{error}");
    }
    let error = f.cli(&["adlist", "add", &good]).await.unwrap_err();
    assert!(error.contains("other type"), "{error}");
    Ok(())
}

#[tokio::test(flavor = "local")]
async fn two_updates_at_once_download_once() -> Result<(), String> {
    let upstream = FakeUpstream::start().await;
    let lists = ListServer::start().await;
    lists.set("/ads", "ads.test\n");
    let f = Fenrir::start(temp_dir("cli-twice"), upstream.addr(), "").await;
    f.cli(&["adlist", "add", &lists.url("/ads")]).await?;
    f.cli(&["gravity", "update"]).await?;
    let before = lists.hits.get();
    lists.delay.set(std::time::Duration::from_secs(1));
    let update = ["gravity", "update"];
    let (a, b) = tokio::join!(f.cli(&update), f.cli(&update));
    assert_eq!(a?, b?);
    assert_eq!(lists.hits.get(), before + 1);
    Ok(())
}
