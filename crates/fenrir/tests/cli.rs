//! The CLI of the real binary against its own daemon (SPEC-api §9): every change shows in the next
//! DNS answer.

#![allow(clippy::unwrap_used, reason = "test helpers: a panic is a failed test")]

mod common;

use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

use common::{BLOCKED, FORWARDED, Fenrir, ListServer, ask, has_v6, temp_dir};
use fenrir_testkit::{FakeUpstream, Script};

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
    lists.delay.set(Duration::from_secs(1));
    let update = ["gravity", "update"];
    let (a, b) = tokio::join!(f.cli(&update), f.cli(&update));
    assert_eq!(a?, b?);
    assert_eq!(lists.hits.get(), before + 1);
    Ok(())
}

#[tokio::test(flavor = "local")]
async fn groups_give_clients_their_own_rules() -> Result<(), String> {
    let upstream = FakeUpstream::start().await;
    let f = Fenrir::start(temp_dir("cli-groups"), upstream.addr(), "").await;
    f.cli(&["group", "add", "kids"]).await?;
    f.cli(&["client", "set", "127.0.0.0/8", "--group", "kids"])
        .await?;
    f.cli(&["deny", "add", "games.test", "--group", "kids"])
        .await?;
    assert_eq!(ask(f.dns, "games.test").await, BLOCKED);
    if has_v6() {
        let other = (std::net::Ipv6Addr::LOCALHOST, f.dns.port()).into();
        assert_eq!(ask(other, "games.test").await, FORWARDED);
    }
    f.cli(&["group", "disable", "kids"]).await?;
    assert_eq!(ask(f.dns, "games.test").await, FORWARDED);
    f.cli(&["group", "enable", "kids"]).await?;
    f.cli(&["group", "rename", "kids", "children"]).await?;
    assert_eq!(ask(f.dns, "games.test").await, BLOCKED);
    assert_eq!(
        f.cli(&["group", "list"]).await?,
        "default   on\nchildren  on\n"
    );
    assert_eq!(f.cli(&["client", "list"]).await?, "127.0.0.0/8  children\n");

    let error = f.cli(&["group", "remove", "children"]).await.unwrap_err();
    assert!(
        error.contains("client 127.0.0.0/8, rule games.test"),
        "{error}"
    );
    let error = f.cli(&["group", "remove", "default"]).await.unwrap_err();
    assert!(error.contains("can't be removed"), "{error}");
    f.cli(&["client", "remove", "127.0.0.0/8"]).await?;
    f.cli(&["deny", "remove", "games.test"]).await?;
    f.cli(&["group", "remove", "children"]).await?;
    assert_eq!(ask(f.dns, "games.test").await, FORWARDED);
    Ok(())
}

#[tokio::test(flavor = "local")]
async fn records_and_routes_answer_at_once_and_survive_a_restart() -> Result<(), String> {
    let upstream = FakeUpstream::start().await;
    let router = FakeUpstream::start().await;
    let f = Fenrir::start(temp_dir("cli-records"), upstream.addr(), "").await;
    f.cli(&["record", "add", "NAS.home", "a", "192.168.1.10"])
        .await?;
    f.cli(&[
        "record",
        "add",
        "files.home",
        "CNAME",
        "nas.home",
        "--ttl",
        "60",
    ])
    .await?;
    assert_eq!(ask(f.dns, "files.home").await, "192.168.1.10");
    for (args, reason) in [
        (
            ["nas.home", "A", "192.168.1.11"],
            "conflicting local record",
        ),
        (["nas.home", "AAAA", "192.168.1.11"], "family mismatch"),
        (["x.home", "CNAME", "elsewhere.test"], "target is not local"),
        (["x.home", "CNAME", "x.home"], "cyclic"),
        (["x.home", "MX", "nas.home"], "unsupported local RR type"),
    ] {
        let error = f
            .cli(&[&["record", "add"], &args[..]].concat())
            .await
            .unwrap_err();
        assert!(error.contains(reason), "{args:?}: {error}");
    }
    let server = router.addr().to_string();
    f.cli(&["route", "add", "fritz.box", &server]).await?;
    assert_eq!(ask(f.dns, "tv.fritz.box").await, FORWARDED);
    assert_eq!((router.received().len(), upstream.received().len()), (1, 0));

    let f = Fenrir::start(f.stop().await, upstream.addr(), "").await;
    let records = f.cli(&["record", "list"]).await?;
    let expected = "0  nas.home    A      192.168.1.10  ttl 300\n\
                    1  files.home  CNAME  nas.home      ttl 60\n";
    assert_eq!(records, expected);
    assert_eq!(
        f.cli(&["route", "list"]).await?,
        format!("fritz.box  {server}\n")
    );
    f.cli(&["route", "remove", "fritz.box"]).await?;
    assert_eq!(ask(f.dns, "tv.fritz.box").await, FORWARDED);
    assert_eq!((router.received().len(), upstream.received().len()), (1, 1));
    f.cli(&["record", "remove", "1"]).await?;
    assert_eq!(ask(f.dns, "files.home").await, FORWARDED);
    Ok(())
}

#[tokio::test(flavor = "local")]
async fn query_explains_every_step_and_agrees_with_dns() -> Result<(), String> {
    let upstream = FakeUpstream::start().await;
    let lists = ListServer::start().await;
    let names = "gravity.test\nboth.test\nexact-allow.test\n||wild.test^\n";
    lists.set("/block", names);
    lists.set("/allow", "both.test\ndenied.test\n");
    let f = Fenrir::start(temp_dir("cli-query"), upstream.addr(), "").await;
    let (block, allow) = (lists.url("/block"), lists.url("/allow"));
    f.cli(&["adlist", "add", &block]).await?;
    f.cli(&["adlist", "add", "--allow", &allow]).await?;
    f.cli(&["gravity", "update"]).await?;
    f.cli(&["allow", "add", "exact-allow.test"]).await?;
    f.cli(&["allow", "add", "--regex", "^other"]).await?;
    f.cli(&["allow", "add", "--regex", "^re-allow"]).await?;
    f.cli(&["deny", "add", "denied.test"]).await?;
    f.cli(&["deny", "add", "--regex", "^re-"]).await?;
    let nxdomain = "Non-Existent Domain";
    for (name, dns, verdict, rule) in [
        (
            "exact-allow.test",
            FORWARDED,
            "not blocked: allowed by name",
            "exact-allow.test",
        ),
        (
            "re-allow.test",
            FORWARDED,
            "not blocked: allowed by a regex",
            "^re-allow",
        ),
        ("mask.icloud.com", nxdomain, "blocked: a special domain", ""),
        (
            "denied.test",
            BLOCKED,
            "blocked: denied by name",
            "denied.test",
        ),
        (
            "both.test",
            FORWARDED,
            "not blocked: on an allowlist",
            &allow,
        ),
        ("gravity.test", BLOCKED, "blocked: on a blocklist", &block),
        ("a.wild.test", BLOCKED, "blocked: on a blocklist", &block),
        (
            "re-deny.test",
            BLOCKED,
            "blocked: denied by a regex",
            "^re-",
        ),
        (
            "Other.Test.example",
            FORWARDED,
            "not blocked: allowed by a regex",
            "^other",
        ),
        ("free.test", FORWARDED, "not blocked: on no list", ""),
    ] {
        let asked = upstream.received().len();
        let text = f.cli(&["query", name]).await?;
        assert_eq!(upstream.received().len(), asked, "query sends nothing");
        let mut lines = text.lines();
        assert_eq!(lines.next(), Some(verdict), "{name}");
        if !rule.is_empty() {
            assert_eq!(lines.next().map(str::trim), Some(rule), "{name}");
        }
        assert_eq!(ask(f.dns, name).await, dns, "{name}");
    }
    // For one client, and for everyone else.
    f.cli(&["group", "add", "kids"]).await?;
    f.cli(&["client", "set", "192.0.2.7", "--group", "kids"])
        .await?;
    f.cli(&["deny", "add", "games.test", "--group", "kids"])
        .await?;
    let as_kid = f
        .cli(&["query", "games.test", "--client", "192.0.2.7"])
        .await?;
    assert!(as_kid.starts_with("blocked: denied by name"), "{as_kid}");
    let as_other = f.cli(&["query", "games.test", "--type", "AAAA"]).await?;
    assert!(
        as_other.starts_with("not blocked: on no list"),
        "{as_other}"
    );
    assert!(f.cli(&["query", "not a name"]).await.is_err());
    Ok(())
}

#[tokio::test(flavor = "local")]
async fn status_counts_exactly_what_was_asked() -> Result<(), String> {
    let upstream = FakeUpstream::start().await;
    let f = Fenrir::start(temp_dir("cli-status"), upstream.addr(), "").await;
    let status = async || -> fenrir_api::Status {
        serde_json::from_str(&f.cli(&["status", "--json"]).await.unwrap()).unwrap()
    };
    f.cli(&["deny", "add", "denied.test"]).await?;
    f.cli(&["deny", "add", "--regex", "^re-"]).await?;
    f.cli(&["record", "add", "nas.home", "A", "192.168.1.10"])
        .await?;
    upstream.script("refused.test", Script::Rcode(5));
    // The queries that waited for the start.
    let before = status().await.queries;
    for (name, times) in [
        ("a.test", 3), // forwarded once, then cached
        ("b.test", 1),
        ("denied.test", 4),
        ("re-x.test", 1),
        ("mask.icloud.com", 1),
        ("nas.home", 2),
        ("refused.test", 1),
    ] {
        for _ in 0..times {
            ask(f.dns, name).await;
        }
    }
    f.cli(&["query", "never-asked.test"]).await?;
    let s = status().await;
    let counts: Vec<u64> = s.queries.iter().zip(before).map(|(a, b)| a - b).collect();
    assert_eq!(counts, [2, 2, 0, 4, 1, 1, 2, 0, 0, 0, 1]);
    assert_eq!(
        (s.top_blocked[0].name.as_str(), s.top_blocked[0].count),
        ("denied.test", 4)
    );
    assert!(
        s.top_domains
            .iter()
            .all(|t| t.name != "never-asked.test" && t.error == 0)
    );
    assert_eq!(s.top_clients[0].name, "127.0.0.1");
    assert_eq!(s.log_dropped, 0);
    assert_eq!(s.upstreams[0].address, upstream.addr().to_string());
    assert!(s.upstreams[0].healthy && s.upstreams[0].rtt_ms.is_some());

    let text = f.cli(&["status"]).await?;
    for part in [
        "  blocked (name)     4",
        "Top blocked names (estimates)\ndenied.test",
    ] {
        assert!(text.contains(part), "{text}");
    }
    Ok(())
}

#[tokio::test(flavor = "local")]
async fn log_tail_and_search_show_the_queries_sent() -> Result<(), String> {
    let upstream = FakeUpstream::start().await;
    let config = "[maintenance]\nflush_interval_secs=1\n[blocking]\ndeny=['ads.test']";
    let f = Fenrir::start(temp_dir("cli-log"), upstream.addr(), config).await;
    ask(f.dns, "before.test").await;
    let tail = f.spawn(&["log", "tail", "--domain", ".TEST"]);
    let json = f.spawn(&["log", "tail", "--json", "--blocked"]);
    tokio::time::sleep(Duration::from_millis(500)).await;
    for name in ["ads.test", "free.test", "nas.home"] {
        ask(f.dns, name).await;
    }
    tokio::time::sleep(Duration::from_millis(1800)).await;
    let tail = Fenrir::output(tail);
    let names: Vec<&str> = tail
        .lines()
        .filter_map(|l| l.split_whitespace().nth(4))
        .collect();
    assert_eq!(names, ["before.test", "ads.test", "free.test"], "{tail}");
    assert!(tail.contains("127.0.0.1  A  ads.test") && tail.contains("blocked (name)"));
    let json = Fenrir::output(json);
    assert!(
        json.lines().count() == 1 && json.contains(r#""domain":"ads.test""#),
        "{json}"
    );

    let search = async |args: &[&str]| -> Vec<String> {
        let text = f.cli(&[&["log", "search"], args].concat()).await.unwrap();
        let name = |line: &str| line.split_whitespace().nth(4).map(str::to_owned);
        text.lines().filter_map(name).collect()
    };
    let tests = ["free.test", "ads.test", "before.test"];
    assert_eq!(search(&["--domain", "test"]).await, tests);
    assert_eq!(
        search(&["--domain", "test", "--limit", "1"]).await,
        ["free.test"]
    );
    assert_eq!(
        search(&["--blocked", "--client", "127.0.0.1"]).await,
        ["ads.test"]
    );
    assert!(search(&["--client", "192.0.2.1"]).await.is_empty());
    assert!(search(&["--since", "2h", "--until", "1h"]).await.is_empty());
    let error = f.cli(&["log", "search", "--since", "yesterday"]).await;
    assert!(error.unwrap_err().contains("like 5m"));
    Ok(())
}

#[tokio::test(flavor = "local")]
async fn blocking_off_for_a_moment() -> Result<(), String> {
    let upstream = FakeUpstream::start().await;
    let config = "[blocking]\ndeny=['ads.test']";
    let f = Fenrir::start(temp_dir("cli-pause"), upstream.addr(), config).await;
    let text = f.cli(&["blocking", "off", "--for", "5m"]).await?;
    assert!(text.starts_with("Blocking is off for another "), "{text}");
    assert!(f.cli(&["status"]).await?.contains("off for another"));
    assert!(
        f.cli(&["query", "ads.test"])
            .await?
            .contains("blocking is off")
    );
    assert_eq!(ask(f.dns, "ads.test").await, FORWARDED);
    assert_eq!(f.cli(&["blocking", "on"]).await?, "Blocking is on.\n");
    f.cli(&["blocking", "off", "--for", "1s"]).await?;
    assert_eq!(ask(f.dns, "ads.test").await, FORWARDED);
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(ask(f.dns, "ads.test").await, BLOCKED);
    Ok(())
}
