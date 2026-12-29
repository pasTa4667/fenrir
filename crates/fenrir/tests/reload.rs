//! `check-config` and SIGHUP on the real binary (SPEC-daemon §13.4).

#![allow(clippy::unwrap_used, reason = "test helpers: a panic is a failed test")]

mod common;

use std::{cell::Cell, rc::Rc};

use common::{BLOCKED, FORWARDED, Fenrir, ask, eventually, temp_dir};
use fenrir_testkit::FakeUpstream;

/// Replaces text in the config file and sends SIGHUP; returns once `log` shows up.
async fn reload(f: &Fenrir, from: &str, to: &str, log: &str) {
    let path = f.dir.join("fenrir.toml");
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains(from), "{text}");
    std::fs::write(&path, text.replace(from, to)).unwrap();
    let seen = f.log().matches(log).count();
    f.signal("HUP");
    eventually(log, async || f.log().matches(log).count() > seen).await;
}

#[tokio::test(flavor = "local")]
async fn sighup_applies_upstream_and_blocking_without_a_failed_query() -> Result<(), String> {
    let (old, new) = (FakeUpstream::start().await, FakeUpstream::start().await);
    let config = "[blocking]\nmode='NULL'\ndeny=['ads.test']";
    let f = Fenrir::start(temp_dir("reload"), old.addr(), config).await;
    let (dns, done) = (f.dns, Rc::new(Cell::new(false)));
    let stop = done.clone();
    let load = tokio::task::spawn_local(async move {
        let mut i = 0;
        while !stop.get() {
            assert_eq!(ask(dns, &format!("n{i}.test")).await, FORWARDED);
            i += 1;
        }
        i
    });
    let (from, to) = (old.addr().to_string(), new.addr().to_string());
    reload(&f, &from, &to, "config reloaded").await;
    let asked = new.received().len();
    assert_eq!(ask(f.dns, "after.test").await, FORWARDED);
    assert!(new.received().len() > asked);
    assert!(f.cli(&["status"]).await?.contains(&to));

    assert_eq!(ask(f.dns, "ads.test").await, BLOCKED);
    reload(&f, "'NULL'", "'NXDOMAIN'", "config reloaded").await;
    assert_eq!(ask(f.dns, "ads.test").await, "Non-Existent Domain");
    assert!(!f.log().contains("needs a restart"));

    // Another table: nothing but a warning. A broken file: nothing at all.
    reload(&f, "rate_count=0", "rate_count=1", "needs a restart").await;
    reload(&f, "'NXDOMAIN'", "'NOPE'", "nothing changed").await;
    assert_eq!(ask(f.dns, "ads.test").await, "Non-Existent Domain");
    assert!(
        f.cli(&["check-config"])
            .await
            .unwrap_err()
            .contains("unknown variant `NOPE`")
    );
    done.set(true);
    assert!(load.await.unwrap() > 0);
    Ok(())
}

#[tokio::test(flavor = "local")]
async fn check_config_opens_nothing() {
    let dir = temp_dir("check");
    let check = || {
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_fenrir"));
        command
            .arg("check-config")
            .arg("--config")
            .arg(dir.join("c.toml"));
        let output = command.output().unwrap();
        let error = String::from_utf8(output.stderr).unwrap();
        output.status.success().then_some(()).ok_or(error)
    };
    assert!(check().unwrap_err().contains("c.toml"));
    for (config, reason) in [
        ("[server]\nlisten=[]", "server.listen"),
        ("[log]\nlevel='fenrir=loud'", "log.level"),
        ("[upstream]\nservers=['quad9']", "invalid upstream address"),
    ] {
        std::fs::write(dir.join("c.toml"), config).unwrap();
        let error = check().unwrap_err();
        assert!(error.contains(reason), "{error}");
    }
    std::fs::write(dir.join("c.toml"), "[storage]\ndata_dir='data'").unwrap();
    assert_eq!(check(), Ok(()));
    assert!(!dir.join("data").exists());
}
