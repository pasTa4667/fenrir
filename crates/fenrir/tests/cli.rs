//! The CLI of the real binary against its own daemon (SPEC-api §9): every change shows in the next
//! DNS answer.

#![allow(clippy::unwrap_used, reason = "test helpers: a panic is a failed test")]

mod common;

use std::os::unix::fs::PermissionsExt;

use common::{BLOCKED, FORWARDED, Fenrir, ask, temp_dir};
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
