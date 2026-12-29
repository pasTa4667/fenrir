//! The command line: each command is one or two requests to the running daemon (SPEC-api §9).

use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, TcpStream};
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, bail};
use clap::{Args, Subcommand};
use fenrir::Config;
use fenrir_api::{Edit, ListResult, Outcome, Status};
use fenrir_store::Managed;
use serde::de::DeserializeOwned;
use serde_json::Value;

/// The commands that talk to the daemon.
#[derive(Subcommand)]
pub enum Command {
    /// Show what Fenrir is doing
    #[command(alias = "stats")]
    Status,
    /// Names that are never blocked
    #[command(subcommand)]
    Allow(Rules),
    /// Names that are always blocked
    #[command(subcommand)]
    Deny(Rules),
    /// Subscribed blocklists and allowlists
    #[command(subcommand)]
    Adlist(Adlists),
    /// The compiled adlists
    #[command(subcommand)]
    Gravity(Gravity),
}

#[derive(Subcommand)]
pub enum Adlists {
    List,
    /// Subscribe to a list, or change its groups
    Add {
        url: String,
        /// Its names are never blocked, instead of blocked
        #[arg(long)]
        allow: bool,
        #[command(flatten)]
        groups: Groups,
    },
    Enable {
        id: u16,
    },
    Disable {
        id: u16,
    },
    Remove {
        id: u16,
    },
}

#[derive(Subcommand)]
pub enum Gravity {
    /// Download the adlists now, and wait for the result
    Update,
}

#[derive(Subcommand)]
pub enum Rules {
    List,
    /// Add a name, or change its groups
    Add {
        #[command(flatten)]
        rule: Rule,
        #[command(flatten)]
        groups: Groups,
    },
    Remove {
        #[command(flatten)]
        rule: Rule,
    },
}

#[derive(Args)]
pub struct Rule {
    name: String,
    /// NAME is a regular expression
    #[arg(long)]
    regex: bool,
    /// Also match every subdomain of NAME
    #[arg(long, conflicts_with = "regex")]
    wildcard: bool,
}

#[derive(Args)]
pub struct Groups {
    /// Only for clients in this group (repeatable; without it: default)
    #[arg(long = "group", value_name = "GROUP")]
    names: Vec<String>,
}

/// Runs one command against the daemon that `config` describes.
pub fn run(command: Command, config: &Config, json: bool) -> anyhow::Result<()> {
    let api = Api {
        port: config.api.port,
        token: config.storage.data_dir.join("cli.token"),
        json,
    };
    match command {
        Command::Status => api.show("/api/status", status),
        Command::Allow(rules) => api.rules(0, rules),
        Command::Deny(rules) => api.rules(1, rules),
        Command::Adlist(command) => api.adlists(command),
        Command::Gravity(Gravity::Update) => api.update(),
    }
}

struct Api {
    port: u16,
    token: PathBuf,
    json: bool,
}

impl Api {
    /// One request over plain HTTP to 127.0.0.1. HTTP/1.0 keeps it this simple: the server sends
    /// the whole body and closes.
    fn call(&self, method: &str, path: &str, body: &str) -> anyhow::Result<String> {
        let port = self.port;
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .with_context(|| format!("Fenrir isn't running: nothing answers on port {port}"))?;
        let token = std::fs::read_to_string(&self.token).with_context(|| {
            let path = self.token.display();
            format!("can't read the token in {path}; try sudo")
        })?;
        stream.set_read_timeout(Some(Duration::from_secs(60)))?;
        let length = body.len();
        let request = format!(
            "{method} {path} HTTP/1.0\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\n\
             Content-Type: application/json\r\nContent-Length: {length}\r\n\r\n{body}"
        );
        stream.write_all(request.as_bytes())?;
        let mut reply = String::new();
        stream.read_to_string(&mut reply)?;
        let (head, body) = reply.split_once("\r\n\r\n").context("invalid answer")?;
        if head.split(' ').nth(1).is_some_and(|s| s.starts_with('2')) {
            return Ok(body.to_owned());
        }
        let error = serde_json::from_str::<Value>(body).unwrap_or_default();
        bail!("{}", error["error"].as_str().unwrap_or(body))
    }

    fn get<T: DeserializeOwned>(&self, path: &str) -> anyhow::Result<T> {
        Ok(serde_json::from_str(&self.call("GET", path, "")?)?)
    }

    /// Prints an answer: as `text` makes it, or as it is with `--json`.
    fn show<T: DeserializeOwned>(
        &self,
        path: &str,
        text: impl FnOnce(T) -> String,
    ) -> anyhow::Result<()> {
        let body = self.call("GET", path, "")?;
        if self.json {
            return print(&body);
        }
        print(&text(serde_json::from_str(&body)?))
    }

    fn edit(&self, edit: &Edit) -> anyhow::Result<()> {
        let body = self.call("POST", "/api/edit", &serde_json::to_string(edit)?)?;
        let changed = serde_json::from_str::<Value>(&body)?["changed"] == true;
        print(match (self.json, changed) {
            (true, _) => &body,
            (_, true) => "Done.",
            (_, false) => "Nothing to change.",
        })
    }

    fn rules(&self, deny: u8, rules: Rules) -> anyhow::Result<()> {
        match rules {
            Rules::List => self.show("/api/state", |state: Managed| {
                let rules = state.domains.iter().filter(|d| d.kind % 2 == deny);
                table(rules.map(|d| {
                    let kind = if d.kind < 2 { "exact" } else { "regex" };
                    [d.name.clone(), kind.into(), group_names(&state, d.groups)]
                }))
            }),
            Rules::Add { rule, groups } => {
                let (kind, name) = rule.parts(deny)?;
                let groups = self.groups(&groups)?;
                self.edit(&Edit::SetRule { kind, name, groups })
            }
            Rules::Remove { rule } => {
                let (kind, name) = rule.parts(deny)?;
                self.edit(&Edit::RemoveRule { kind, name })
            }
        }
    }

    fn adlists(&self, command: Adlists) -> anyhow::Result<()> {
        let edit = match command {
            Adlists::List => {
                return self.show("/api/state", |state: Managed| {
                    table(state.adlists.iter().map(|l| {
                        let kind = if l.allow { "allow" } else { "block" };
                        let enabled = if l.enabled { "on" } else { "off" };
                        let groups = group_names(&state, l.groups);
                        let id = l.id.to_string();
                        [id, enabled.into(), kind.into(), groups, l.source.clone()]
                    }))
                });
            }
            Adlists::Add { url, allow, groups } => Edit::AddAdlist {
                source: url,
                allow,
                groups: self.groups(&groups)?,
            },
            Adlists::Enable { id } => Edit::SetAdlist { id, enabled: true },
            Adlists::Disable { id } => Edit::SetAdlist { id, enabled: false },
            Adlists::Remove { id } => Edit::RemoveAdlist { id },
        };
        self.edit(&edit)
    }

    /// Starts or joins an update and waits for it. Fails if a list couldn't be downloaded.
    fn update(&self) -> anyhow::Result<()> {
        let started: Value = serde_json::from_str(&self.call("POST", "/api/gravity", "")?)?;
        let run = started["run"].as_u64().context("invalid answer")?;
        let gravity = loop {
            let status: Status = self.get("/api/status")?;
            if status.gravity.run >= run {
                break status.gravity;
            }
            std::thread::sleep(Duration::from_millis(300));
        };
        print(&match self.json {
            true => serde_json::to_string(&gravity)?,
            false => lists(&gravity),
        })?;
        let failed = |l: &ListResult| matches!(l.outcome, Outcome::Stale | Outcome::Skipped);
        if gravity.error.is_some() || gravity.lists.iter().any(failed) {
            bail!("the update isn't complete");
        }
        Ok(())
    }

    /// The bit mask of the named groups.
    fn groups(&self, groups: &Groups) -> anyhow::Result<u64> {
        if groups.names.is_empty() {
            return Ok(1);
        }
        let state: Managed = self.get("/api/state")?;
        let mut ids = groups.names.iter().map(|name| group_id(&state, name));
        ids.try_fold(0, |mask, id| Ok(mask | (1 << id?)))
    }
}

impl Rule {
    /// The store's kind and name. A wildcard is stored as Pi-hole's regex (SPEC §1.2).
    fn parts(self, deny: u8) -> anyhow::Result<(u8, String)> {
        if self.wildcard {
            let name = fenrir_gravity::normalize(&self.name)?.replace('.', r"\.");
            return Ok((deny + 2, format!(r"(^|\.){name}$")));
        }
        Ok((if self.regex { deny + 2 } else { deny }, self.name))
    }
}

fn group_id(state: &Managed, name: &str) -> anyhow::Result<u8> {
    let group = state.groups.iter().find(|g| g.name == name);
    let group = group.with_context(|| format!("no group {name:?}; see fenrir group list"))?;
    Ok(group.id)
}

fn group_names(state: &Managed, mask: u64) -> String {
    let groups = state.groups.iter().filter(|g| mask & (1 << g.id) != 0);
    let names: Vec<&str> = groups.map(|g| g.name.as_str()).collect();
    names.join(", ")
}

fn status(s: Status) -> String {
    let blocking = if s.blocking.enabled { "on" } else { "off" };
    let gravity = match s.gravity.running {
        true => "updating now",
        false => "idle",
    };
    let mut text = table([
        [
            "Fenrir".into(),
            format!("{}, up {}", s.version, age(s.uptime_secs)),
        ],
        ["Blocking".into(), blocking.into()],
        [
            "Gravity".into(),
            format!("{} names, {gravity}", s.gravity.entries),
        ],
    ]);
    if s.gravity.run > 0 {
        text += &format!("\n\nLast gravity update\n{}", lists(&s.gravity));
    }
    text
}

/// One line per list of the last update.
fn lists(gravity: &fenrir_api::Gravity) -> String {
    if let Some(error) = &gravity.error {
        return format!("Failed, nothing changed: {error}");
    }
    table(gravity.lists.iter().map(|l| {
        let error = l.error.clone().unwrap_or_default();
        let outcome = match l.outcome {
            Outcome::Updated => "updated",
            Outcome::Unchanged => "unchanged",
            Outcome::Stale => "stale: using the last good copy",
            Outcome::Skipped => "skipped",
        };
        [l.id.to_string(), outcome.into(), l.source.clone(), error]
    }))
}

/// A duration in its largest whole unit.
fn age(seconds: u64) -> String {
    match seconds {
        0..60 => format!("{seconds}s"),
        60..3600 => format!("{}m", seconds / 60),
        3600..86400 => format!("{}h", seconds / 3600),
        _ => format!("{}d", seconds / 86400),
    }
}

/// Rows with aligned columns.
fn table<const N: usize>(rows: impl IntoIterator<Item = [String; N]>) -> String {
    let rows: Vec<[String; N]> = rows.into_iter().collect();
    if rows.is_empty() {
        return "(none)".into();
    }
    let width = |i: usize| rows.iter().map(|r| r[i].chars().count()).max();
    let widths: [usize; N] = std::array::from_fn(|i| width(i).unwrap_or(0));
    let line = |row: &[String; N]| {
        let cells = row.iter().zip(widths).map(|(cell, w)| format!("{cell:w$}"));
        cells.collect::<Vec<_>>().join("  ").trim_end().to_owned()
    };
    rows.iter().map(line).collect::<Vec<_>>().join("\n")
}

/// Prints one block of output. A closed pipe, as after `| head`, isn't an error.
fn print(text: &str) -> anyhow::Result<()> {
    match writeln!(std::io::stdout(), "{text}") {
        Err(e) if e.kind() == ErrorKind::BrokenPipe => std::process::exit(0),
        result => Ok(result?),
    }
}
