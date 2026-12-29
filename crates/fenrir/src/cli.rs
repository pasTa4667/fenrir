//! The command line: each command is one or two requests to the running daemon (SPEC-api §9).

use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpStream};
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, bail};
use clap::{Args, Subcommand};
use fenrir::Config;
use fenrir::config::UpstreamAddr;
use fenrir_api::{
    Blocking, Edit, Explanation, HistoryPage, HistoryQuery, ListResult, LogPage, Outcome, STATUSES,
    Status,
};
use fenrir_store::{HistoryRow, Managed};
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
    /// Groups of clients with their own rules and lists
    #[command(subcommand)]
    Group(GroupCommand),
    /// Which groups a device or network is in
    #[command(subcommand)]
    Client(Clients),
    /// Your own DNS names
    #[command(subcommand)]
    Record(Records),
    /// Domains that other DNS servers answer, such as the router
    #[command(subcommand)]
    Route(Routes),
    /// The compiled adlists
    #[command(subcommand)]
    Gravity(Gravity),
    /// Explain why a name is blocked or not
    Query {
        name: String,
        #[arg(long = "type", default_value = "A", value_parser = type_number)]
        qtype: u16,
        /// Ask as this device
        #[arg(long)]
        client: Option<IpAddr>,
    },
    /// The query log
    #[command(subcommand)]
    Log(Logs),
    /// Switch blocking on or off
    #[command(subcommand)]
    Blocking(Switch),
}

#[derive(Subcommand)]
pub enum Switch {
    On,
    Off {
        /// Only for this long, like 5m
        #[arg(long = "for", value_name = "TIME", value_parser = duration)]
        time: Option<u64>,
    },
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
pub enum GroupCommand {
    List,
    Add { name: String },
    Rename { name: String, new: String },
    Enable { name: String },
    Disable { name: String },
    Remove { name: String },
}

#[derive(Subcommand)]
pub enum Clients {
    List,
    /// Put an IP address or network into groups, replacing its old ones
    Set {
        network: String,
        #[command(flatten)]
        groups: Groups,
    },
    Remove {
        network: String,
    },
}

#[derive(Subcommand)]
pub enum Records {
    List,
    /// Add an A, AAAA, CNAME or PTR record
    Add {
        name: String,
        #[arg(value_name = "TYPE", value_parser = type_number)]
        rrtype: u16,
        value: String,
        /// Seconds
        #[arg(long, default_value_t = 300)]
        ttl: u32,
    },
    Remove {
        id: u32,
    },
}

#[derive(Subcommand)]
pub enum Routes {
    List,
    /// Send queries for SUFFIX to these servers (IP or IP:port)
    Add {
        suffix: String,
        #[arg(required = true)]
        servers: Vec<UpstreamAddr>,
    },
    Remove {
        suffix: String,
    },
}

#[derive(Subcommand)]
pub enum Logs {
    /// Show queries as they arrive
    Tail {
        #[command(flatten)]
        filter: Filter,
    },
    /// Search older queries, newest first
    Search {
        #[command(flatten)]
        filter: Filter,
        /// From this long ago
        #[arg(long, default_value = "24h", value_parser = duration)]
        since: u64,
        /// Up to this long ago
        #[arg(long, default_value = "0s", value_parser = duration)]
        until: u64,
        /// At most 1000
        #[arg(long, default_value_t = 100)]
        limit: usize,
    },
}

#[derive(Args)]
pub struct Filter {
    /// Only queries from this device
    #[arg(long)]
    client: Option<IpAddr>,
    /// Only names that contain TEXT
    #[arg(long, value_name = "TEXT")]
    domain: Option<String>,
    /// Only blocked queries
    #[arg(long)]
    blocked: bool,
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
        Command::Group(command) => api.group_command(command),
        Command::Client(command) => api.clients(command),
        Command::Record(command) => api.records(command),
        Command::Route(command) => api.routes(command),
        Command::Gravity(Gravity::Update) => api.update(),
        Command::Query {
            name,
            qtype,
            client,
        } => {
            let client = client.map_or(String::new(), |ip| format!("&client={ip}"));
            let path = format!("/api/explain?name={}&qtype={qtype}{client}", encode(&name));
            api.show(&path, |e: Explanation| {
                let verdict = if e.blocked { "blocked" } else { "not blocked" };
                let rules: String = e.rules.iter().map(|r| format!("\n  {r}")).collect();
                let note = "If it's an alias (CNAME), its target may still be blocked.";
                format!("{verdict}: {}{rules}\n{note}", e.reason)
            })
        }
        Command::Blocking(switch) => {
            let (enabled, for_secs) = match switch {
                Switch::On => (true, None),
                Switch::Off { time } => (false, time),
            };
            let wanted = serde_json::to_string(&Blocking { enabled, for_secs })?;
            let body = api.call("POST", "/api/blocking", &wanted)?;
            if json {
                return print(&body);
            }
            let now = blocking(&serde_json::from_str(&body)?);
            print(&format!("Blocking is {now}."))
        }
        Command::Log(Logs::Tail { filter }) => api.tail(filter),
        Command::Log(Logs::Search {
            filter,
            since,
            until,
            limit,
        }) => api.search(&filter, [since, until], limit),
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

    fn group_command(&self, command: GroupCommand) -> anyhow::Result<()> {
        let change = |old: &str, new: Option<String>, enabled: Option<bool>| {
            let state: Managed = self.get("/api/state")?;
            let id = group_id(&state, old)?;
            let was = state.groups.iter().any(|g| g.id == id && g.enabled);
            self.edit(&Edit::SetGroup {
                id: Some(id),
                name: new.unwrap_or_else(|| old.into()),
                enabled: enabled.unwrap_or(was),
            })
        };
        match command {
            GroupCommand::List => self.show("/api/state", |state: Managed| {
                table(state.groups.into_iter().map(|g| {
                    let enabled = if g.enabled { "on" } else { "off" };
                    [g.name, enabled.into()]
                }))
            }),
            GroupCommand::Add { name } => self.edit(&Edit::SetGroup {
                id: None,
                name,
                enabled: true,
            }),
            GroupCommand::Rename { name, new } => change(&name, Some(new), None),
            GroupCommand::Enable { name } => change(&name, None, Some(true)),
            GroupCommand::Disable { name } => change(&name, None, Some(false)),
            GroupCommand::Remove { name } => {
                let id = group_id(&self.get("/api/state")?, &name)?;
                self.edit(&Edit::RemoveGroup { id })
            }
        }
    }

    fn clients(&self, command: Clients) -> anyhow::Result<()> {
        match command {
            Clients::List => self.show("/api/state", |state: Managed| {
                let clients = state.clients.iter();
                table(clients.map(|c| [c.network.clone(), group_names(&state, c.groups)]))
            }),
            Clients::Set { network, groups } => {
                let groups = self.groups(&groups)?;
                self.edit(&Edit::SetClient { network, groups })
            }
            Clients::Remove { network } => self.edit(&Edit::RemoveClient { network }),
        }
    }

    fn records(&self, command: Records) -> anyhow::Result<()> {
        match command {
            Records::List => self.show("/api/state", |state: Managed| {
                table(state.records.into_iter().map(|r| {
                    let ttl = format!("ttl {}", r.ttl);
                    [r.id.to_string(), r.name, type_name(r.rrtype), r.value, ttl]
                }))
            }),
            Records::Add {
                name,
                rrtype,
                value,
                ttl,
            } => self.edit(&Edit::AddRecord {
                name,
                rrtype,
                value,
                ttl,
            }),
            Records::Remove { id } => self.edit(&Edit::RemoveRecord { id }),
        }
    }

    fn routes(&self, command: Routes) -> anyhow::Result<()> {
        match command {
            Routes::List => self.show("/api/state", |state: Managed| {
                let routes = state.routes.into_iter();
                table(routes.map(|r| [r.suffix, r.servers.replace('\n', " ")]))
            }),
            Routes::Add { suffix, servers } => {
                let servers: Vec<String> = servers.iter().map(|s| s.0.to_string()).collect();
                let servers = servers.join("\n");
                self.edit(&Edit::SetRoute { suffix, servers })
            }
            Routes::Remove { suffix } => self.edit(&Edit::RemoveRoute { suffix }),
        }
    }

    /// Polls once a second, starting with the last ten matching queries.
    fn tail(&self, filter: Filter) -> anyhow::Result<()> {
        let filter = HistoryQuery {
            client: filter.client,
            domain: filter.domain,
            blocked: filter.blocked,
            ..HistoryQuery::default()
        };
        let mut after = String::new();
        loop {
            let page: LogPage = self.get(&format!("/api/log?limit=1000{after}"))?;
            if page.missed > 0 {
                eprintln!("({} queries missed)", page.missed);
            }
            let more = page.events.len() == 1000;
            let mut events = page.events;
            events.retain(|e| filter.matches(e));
            if after.is_empty() {
                events.drain(..events.len().saturating_sub(10));
            }
            if self.json {
                for event in &events {
                    print(&serde_json::to_string(event)?)?;
                }
            } else if !events.is_empty() {
                print(&rows(&events))?;
            }
            after = format!("&after={}", page.next);
            if !more {
                std::thread::sleep(Duration::from_secs(1));
            }
        }
    }

    fn search(&self, filter: &Filter, ages: [u64; 2], limit: usize) -> anyhow::Result<()> {
        let now = now_ms();
        let [since, until] = ages.map(|age| now.saturating_sub(age * 1000));
        let mut path = format!("/api/history?since={since}&until={until}&limit={limit}");
        path += &format!("&blocked={}", filter.blocked);
        if let Some(client) = filter.client {
            path += &format!("&client={client}");
        }
        if let Some(domain) = &filter.domain {
            path += &format!("&domain={}", encode(domain));
        }
        eprintln!("The last minute may be missing here; see fenrir log tail.");
        self.show(&path, |page: HistoryPage| {
            let note = "\nStopped after 5 s, so there may be more. Try a later --until.";
            rows(&page.events) + if page.complete { "" } else { note }
        })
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

fn blocking(b: &Blocking) -> String {
    let now = if b.enabled { "on" } else { "off" };
    match b.for_secs {
        Some(left) => format!("{now} for another {}", age(left)),
        None => now.into(),
    }
}

fn status(s: Status) -> String {
    let updating = if s.gravity.running {
        ", updating now"
    } else {
        ""
    };
    let mut rows = vec![
        [
            "Fenrir".into(),
            format!("{}, up {}", s.version, age(s.uptime_secs)),
        ],
        ["Blocking".into(), blocking(&s.blocking)],
        [
            "Gravity".into(),
            format!("{} names{updating}", s.gravity.entries),
        ],
    ];
    for upstream in s.upstreams {
        let mut text = upstream.address;
        let label = if upstream.conditional {
            "Route"
        } else {
            "Upstream"
        };
        if !upstream.conditional && !text.starts_with("https:") {
            text += ", not encrypted";
        }
        if let Some(ms) = upstream.rtt_ms {
            text += &format!(", {ms} ms");
        }
        if let Some(error) = upstream.error {
            let state = if upstream.healthy {
                "last error"
            } else {
                "failing"
            };
            text += &format!(", {state}: {error}");
        }
        rows.push([label.into(), text]);
    }
    let total: u64 = s.queries.iter().sum();
    rows.push(["Queries".into(), total.to_string()]);
    let counts = STATUSES.iter().zip(s.queries).filter(|(_, n)| *n > 0);
    rows.extend(counts.map(|(name, n)| [format!("  {name}"), n.to_string()]));
    if s.log_dropped > 0 {
        rows.push(["Not logged".into(), s.log_dropped.to_string()]);
    }
    let mut text = table(rows);
    if s.gravity.run > 0 {
        text += &format!("\n\nLast gravity update\n{}", lists(&s.gravity));
    }
    for (title, top) in [
        ("Top names", s.top_domains),
        ("Top blocked names", s.top_blocked),
        ("Top clients", s.top_clients),
    ] {
        let top = table(top.into_iter().map(|t| [t.name, t.count.to_string()]));
        text += &format!("\n\n{title} (estimates)\n{top}");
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

/// Common record types; others are written as their number.
const TYPES: [(&str, u16); 12] = [
    ("A", 1),
    ("NS", 2),
    ("CNAME", 5),
    ("SOA", 6),
    ("PTR", 12),
    ("MX", 15),
    ("TXT", 16),
    ("AAAA", 28),
    ("SRV", 33),
    ("SVCB", 64),
    ("HTTPS", 65),
    ("ANY", 255),
];

fn type_number(text: &str) -> Result<u16, String> {
    let known = TYPES.iter().find(|t| t.0.eq_ignore_ascii_case(text));
    let number = known.map(|t| t.1).or_else(|| text.parse().ok());
    number.ok_or_else(|| "expected a type like A or AAAA, or its number".into())
}

fn type_name(number: u16) -> String {
    let known = TYPES.iter().find(|t| t.1 == number);
    known.map_or_else(|| number.to_string(), |t| t.0.into())
}

/// Queries, one per line.
fn rows(events: &[HistoryRow]) -> String {
    let now = now_ms();
    table(events.iter().map(|e| {
        let at = u64::try_from(e.at_ms).unwrap_or_default();
        let status = STATUSES.get(usize::from(e.status)).unwrap_or(&"?");
        [
            format!("{} ago", age(now.saturating_sub(at) / 1000)),
            e.client.clone(),
            type_name(e.qtype),
            e.domain.clone(),
            (*status).into(),
        ]
    }))
}

fn now_ms() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    u64::try_from(now.unwrap_or_default().as_millis()).unwrap_or(u64::MAX)
}

/// `90s`, `5m`, `24h` or `7d`, in seconds.
fn duration(text: &str) -> Result<u64, String> {
    let units = [('s', 1), ('m', 60), ('h', 3600), ('d', 86400)];
    let parsed = units.iter().find_map(|(unit, seconds)| {
        let number: u32 = text.strip_suffix(*unit)?.parse().ok()?;
        Some(u64::from(number) * seconds)
    });
    parsed.ok_or_else(|| "expected a number with s, m, h or d, like 5m".into())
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

/// Percent-encodes any text for a query string.
fn encode(text: &str) -> String {
    text.bytes().map(|b| format!("%{b:02X}")).collect()
}

/// Prints one block of output. A closed pipe, as after `| head`, isn't an error.
fn print(text: &str) -> anyhow::Result<()> {
    match writeln!(std::io::stdout(), "{text}") {
        Err(e) if e.kind() == ErrorKind::BrokenPipe => std::process::exit(0),
        result => Ok(result?),
    }
}
