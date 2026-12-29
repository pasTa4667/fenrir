//! Applying one [`Edit`] to the managed state: a pure function (SPEC-api §3, SPEC-daemon §13.1).
//!
//! It checks what needs the state (references, conflicts, free IDs) and normalizes names. Whether
//! records, routes, regexes and networks make sense is checked by the policy build that follows.

use std::net::IpAddr;

use fenrir_api::{Edit, Error};
use fenrir_blocklist::{AdlistId, AdlistSet, MAX_ADLISTS};
use fenrir_dns_server::IpNet;
use fenrir_store::{Adlist, Client, Domain, Group, LocalRecord, Managed, Route};

/// Applies `edit` and returns whether anything changed. New adlists avoid the IDs in `taken`:
/// those still have entries in a gravity file (SPEC-daemon §13.2). On error, discard `state`.
pub(crate) fn apply(state: &mut Managed, edit: Edit, taken: &AdlistSet) -> Result<bool, Error> {
    let before = state.clone();
    match edit {
        Edit::SetRule { kind, name, groups } => {
            check_groups(state, groups)?;
            let name = rule_name(kind, &name)?;
            match state.domains.iter_mut().find(|d| is_rule(d, kind, &name)) {
                Some(rule) => rule.groups = groups,
                None => {
                    let id = free(0.., |id| state.domains.iter().any(|d| d.id == id))?;
                    state.domains.push(Domain {
                        id,
                        kind,
                        name,
                        groups,
                    });
                    state.domains.sort_by_key(|d| d.id);
                }
            }
        }
        Edit::RemoveRule { kind, name } => {
            let name = rule_name(kind, &name)?;
            state.domains.retain(|d| !is_rule(d, kind, &name));
        }
        Edit::AddAdlist {
            source,
            allow,
            groups,
        } => {
            check_groups(state, groups)?;
            if !fenrir_gravity::is_list_url(&source) {
                return Err(invalid(format!(
                    "{source:?} isn't an http:// or https:// URL without a password"
                )));
            }
            match state.adlists.iter_mut().find(|l| l.source == source) {
                Some(list) if list.allow != allow => {
                    return Err(conflict(format!(
                        "adlist {} has this URL with the other type; remove it first",
                        list.id
                    )));
                }
                Some(list) => list.groups = groups,
                None => {
                    let id = free(0..MAX_ADLISTS, |id| {
                        taken.contains(AdlistId(id)) || state.adlists.iter().any(|l| l.id == id)
                    })?;
                    state.adlists.push(Adlist {
                        id,
                        source,
                        allow,
                        groups,
                        enabled: true,
                    });
                    state.adlists.sort_by_key(|l| l.id);
                }
            }
        }
        Edit::SetAdlist { id, enabled } => {
            let list = state.adlists.iter_mut().find(|l| l.id == id);
            list.ok_or_else(|| missing(format!("no adlist {id}")))?
                .enabled = enabled;
        }
        Edit::RemoveAdlist { id } => state.adlists.retain(|l| l.id != id),
        Edit::SetGroup { id, name, enabled } => {
            if name.trim().is_empty() {
                return Err(invalid("a group needs a name"));
            }
            let named = state.groups.iter().find(|g| g.name == name).map(|g| g.id);
            match (id, named) {
                (Some(id), Some(other)) if id != other => {
                    return Err(conflict(format!("there already is a group {name:?}")));
                }
                (Some(id), _) | (None, Some(id)) => {
                    let group = state.groups.iter_mut().find(|g| g.id == id);
                    let group = group.ok_or_else(|| missing(format!("no group {id}")))?;
                    (group.name, group.enabled) = (name, enabled);
                }
                (None, None) => {
                    let id = free(0..63, |id| state.groups.iter().any(|g| g.id == id))?;
                    state.groups.push(Group { id, name, enabled });
                    state.groups.sort_by_key(|g| g.id);
                }
            }
        }
        Edit::RemoveGroup { id: 0 } => {
            return Err(conflict("the default group can't be removed"));
        }
        Edit::RemoveGroup { id } => {
            let users = group_users(state, id);
            if !users.is_empty() {
                return Err(conflict(format!(
                    "the group is still used by {}",
                    users.join(", ")
                )));
            }
            state.groups.retain(|g| g.id != id);
        }
        Edit::SetClient { network, groups } => {
            check_groups(state, groups)?;
            let network = canonical(&network)
                .ok_or_else(|| invalid(format!("{network:?} isn't an IP address or network")))?;
            match state.clients.iter_mut().find(|c| is_client(c, &network)) {
                Some(client) => client.groups = groups,
                None => {
                    state.clients.push(Client { network, groups });
                    state.clients.sort_by(|a, b| a.network.cmp(&b.network));
                }
            }
        }
        Edit::RemoveClient { network } => {
            let network = canonical(&network).unwrap_or(network);
            state.clients.retain(|c| !is_client(c, &network));
        }
        Edit::AddRecord {
            name,
            rrtype,
            value,
            ttl,
        } => {
            let name = domain(&name)?;
            let same = |r: &&mut LocalRecord| {
                r.name == name && r.rrtype == rrtype && r.value.eq_ignore_ascii_case(&value)
            };
            match state.records.iter_mut().find(same) {
                Some(record) => record.ttl = ttl,
                None => {
                    let id = free(0.., |id| state.records.iter().any(|r| r.id == id))?;
                    state.records.push(LocalRecord {
                        id,
                        name,
                        rrtype,
                        value,
                        ttl,
                    });
                    state.records.sort_by_key(|r| r.id);
                }
            }
        }
        Edit::RemoveRecord { id } => state.records.retain(|r| r.id != id),
        Edit::SetRoute { suffix, servers } => {
            let suffix = domain(&suffix)?;
            match state.routes.iter_mut().find(|r| r.suffix == suffix) {
                Some(route) => route.servers = servers,
                None => {
                    let id = free(1..=u8::MAX, |id| state.routes.iter().any(|r| r.id == id))?;
                    state.routes.push(Route {
                        id,
                        suffix,
                        servers,
                    });
                    state.routes.sort_by_key(|r| r.id);
                }
            }
        }
        Edit::RemoveRoute { suffix } => {
            let suffix = domain(&suffix)?;
            state.routes.retain(|r| r.suffix != suffix);
        }
    }
    Ok(*state != before)
}

/// The first ID in `ids` that isn't `used`.
fn free<T: Copy>(ids: impl IntoIterator<Item = T>, used: impl Fn(T) -> bool) -> Result<T, Error> {
    let id = ids.into_iter().find(|&id| !used(id));
    id.ok_or_else(|| conflict("no free ID left; remove something first"))
}

fn check_groups(state: &Managed, groups: u64) -> Result<(), Error> {
    let known = state.groups.iter().fold(0, |mask, g| mask | (1 << g.id));
    if groups & !known == 0 {
        Ok(())
    } else {
        Err(invalid("unknown group"))
    }
}

/// Who still refers to group `id`, for the refusal's text.
fn group_users(state: &Managed, id: u8) -> Vec<String> {
    let used = |groups: u64| groups & (1 << id) != 0;
    let lists = state.adlists.iter().filter(|l| used(l.groups));
    let clients = state.clients.iter().filter(|c| used(c.groups));
    let rules = state.domains.iter().filter(|d| used(d.groups));
    lists
        .map(|l| format!("adlist {}", l.id))
        .chain(clients.map(|c| format!("client {}", c.network)))
        .chain(rules.map(|d| format!("rule {}", d.name)))
        .collect()
}

pub(crate) fn domain(name: &str) -> Result<String, Error> {
    fenrir_gravity::normalize(name).map_err(|_| invalid(format!("invalid domain name {name:?}")))
}

fn rule_name(kind: u8, name: &str) -> Result<String, Error> {
    match kind {
        0 | 1 => domain(name),
        2 | 3 if !name.is_empty() => Ok(name.to_owned()),
        _ => Err(invalid("invalid rule")),
    }
}

/// Seeded names may not be normalized, so both sides are.
fn is_rule(rule: &Domain, kind: u8, name: &str) -> bool {
    rule.kind == kind && rule_name(kind, &rule.name).is_ok_and(|n| n == name)
}

/// One spelling per address or network: `FD00:0::1` and `fd00::1` are the same client.
fn canonical(network: &str) -> Option<String> {
    let ip = network.parse().map(|ip: IpAddr| ip.to_string());
    ip.or_else(|_| network.parse().map(|net: IpNet| net.to_string()))
        .ok()
}

fn is_client(client: &Client, network: &str) -> bool {
    client.network == network || canonical(&client.network).as_deref() == Some(network)
}

fn invalid(message: impl Into<String>) -> Error {
    Error::new(400, message)
}

fn missing(message: impl Into<String>) -> Error {
    Error::new(404, message)
}

fn conflict(message: impl Into<String>) -> Error {
    Error::new(409, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(state: &mut Managed, edit: Edit) -> Result<bool, Error> {
        apply(state, edit, &AdlistSet::EMPTY)
    }

    /// The edit changes something once; repeating it is harmless.
    fn changes(state: &mut Managed, edit: Edit) {
        assert_eq!(run(state, edit.clone()), Ok(true), "{edit:?}");
        assert_eq!(run(state, edit.clone()), Ok(false), "again: {edit:?}");
    }

    fn refused(state: &Managed, edit: Edit) -> (u16, String) {
        let e = run(&mut state.clone(), edit).unwrap_err();
        (e.status, e.message)
    }

    fn rule(kind: u8, name: &str, groups: u64) -> Edit {
        let name = name.into();
        Edit::SetRule { kind, name, groups }
    }

    fn list(source: &str, allow: bool) -> Edit {
        Edit::AddAdlist {
            source: source.into(),
            allow,
            groups: 1,
        }
    }

    fn group(id: Option<u8>, name: &str) -> Edit {
        Edit::SetGroup {
            id,
            name: name.into(),
            enabled: true,
        }
    }

    #[test]
    fn rules_are_normalized_and_keep_the_lowest_free_id() {
        let mut s = Managed::default();
        changes(&mut s, rule(1, "Ads.Example.COM.", 1));
        changes(&mut s, rule(3, r"(^|\.)Ads\.test$", 1));
        assert_eq!(s.domains[0].name, "ads.example.com");
        assert_eq!(s.domains[1].name, r"(^|\.)Ads\.test$");
        changes(&mut s, group(None, "kids"));
        changes(&mut s, rule(1, "ads.example.com", 2));
        assert_eq!((s.domains.len(), s.domains[0].groups), (2, 2));
        // The same name as an allow rule is another rule.
        changes(&mut s, rule(0, "ads.example.com", 1));
        let remove = Edit::RemoveRule {
            kind: 1,
            name: "ADS.example.com".into(),
        };
        changes(&mut s, remove);
        assert_eq!(s.domains.iter().map(|d| d.id).collect::<Vec<_>>(), [1, 2]);
        changes(&mut s, rule(1, "new.test", 1));
        assert_eq!(
            (s.domains[0].id, s.domains[0].name.as_str()),
            (0, "new.test")
        );

        assert_eq!(refused(&s, rule(1, "not a name", 1)).0, 400);
        assert_eq!(refused(&s, rule(3, "", 1)).0, 400);
        assert_eq!(refused(&s, rule(4, "a.test", 1)).0, 400);
        assert_eq!(
            refused(&s, rule(1, "a.test", 4)),
            (400, "unknown group".into())
        );
    }

    #[test]
    fn a_seeded_rule_is_found_in_any_spelling() {
        let mut s = Managed::default();
        s.domains.push(Domain {
            id: 0,
            kind: 1,
            name: "Seeded.Test.".into(),
            groups: 1,
        });
        let name = "seeded.test".into();
        changes(&mut s, Edit::RemoveRule { kind: 1, name });
        assert!(s.domains.is_empty());
    }

    #[test]
    fn adlists_avoid_taken_ids_and_refuse_files_and_type_changes() {
        let mut s = Managed::default();
        let taken = [AdlistId(0), AdlistId(2)].into_iter().collect();
        for url in ["https://a.test/", "https://b.test/"] {
            assert_eq!(apply(&mut s, list(url, false), &taken), Ok(true));
        }
        assert_eq!(s.adlists.iter().map(|l| l.id).collect::<Vec<_>>(), [1, 3]);
        assert_eq!(
            apply(&mut s, list("https://a.test/", false), &taken),
            Ok(false)
        );
        changes(
            &mut s,
            Edit::SetAdlist {
                id: 3,
                enabled: false,
            },
        );
        for url in [
            "/etc/passwd",
            "file:///etc/passwd",
            "http://u:p@a.test/",
            "",
        ] {
            assert_eq!(refused(&s, list(url, false)).0, 400, "{url:?}");
        }
        assert_eq!(refused(&s, list("https://a.test/", true)).0, 409);
        assert_eq!(
            refused(
                &s,
                Edit::SetAdlist {
                    id: 9,
                    enabled: true
                }
            )
            .0,
            404
        );
        changes(&mut s, Edit::RemoveAdlist { id: 1 });
        let all = (0..MAX_ADLISTS).map(AdlistId).collect();
        let full = apply(&mut s, list("https://c.test/", false), &all).unwrap_err();
        assert_eq!(full.status, 409);
    }

    #[test]
    fn groups_are_unique_and_stay_while_used() {
        let mut s = Managed::default();
        changes(&mut s, group(None, "kids"));
        changes(&mut s, group(Some(1), "teens"));
        assert_eq!(s.groups[1].name, "teens");
        assert_eq!(refused(&s, group(Some(1), "default")).0, 409);
        assert_eq!(refused(&s, group(Some(7), "x")).0, 404);
        assert_eq!(refused(&s, group(None, " ")).0, 400);
        assert_eq!(refused(&s, Edit::RemoveGroup { id: 0 }).0, 409);

        let client = |groups| Edit::SetClient {
            network: "192.168.1.5".into(),
            groups,
        };
        changes(&mut s, client(2));
        changes(&mut s, rule(1, "a.test", 3));
        let (status, text) = refused(&s, Edit::RemoveGroup { id: 1 });
        assert_eq!(status, 409);
        assert!(text.contains("client 192.168.1.5, rule a.test"), "{text}");
        changes(&mut s, client(1));
        changes(&mut s, rule(1, "a.test", 1));
        changes(&mut s, Edit::RemoveGroup { id: 1 });
        for i in 1..63 {
            changes(&mut s, group(None, &format!("g{i}")));
        }
        assert_eq!(refused(&s, group(None, "one too many")).0, 409);
    }

    #[test]
    fn clients_have_one_spelling() {
        let mut s = Managed::default();
        for network in ["FD00:0::1", "10.0.0.0/8"] {
            let network = network.into();
            changes(&mut s, Edit::SetClient { network, groups: 1 });
        }
        let names: Vec<_> = s.clients.iter().map(|c| c.network.as_str()).collect();
        assert_eq!(names, ["10.0.0.0/8", "fd00::1"]);
        let network = "laptop".into();
        assert_eq!(refused(&s, Edit::SetClient { network, groups: 1 }).0, 400);
        let network = "fd00:0:0::1".into();
        changes(&mut s, Edit::RemoveClient { network });
    }

    #[test]
    fn records_and_routes_are_added_changed_and_removed() {
        let mut s = Managed::default();
        let record = |ttl| Edit::AddRecord {
            name: "NAS.home".into(),
            rrtype: 1,
            value: "192.0.2.1".into(),
            ttl,
        };
        changes(&mut s, record(60));
        changes(&mut s, record(300));
        assert_eq!((s.records.len(), s.records[0].ttl), (1, 300));
        changes(&mut s, Edit::RemoveRecord { id: 0 });

        let route = |servers: &str| Edit::SetRoute {
            suffix: "Fritz.box".into(),
            servers: servers.into(),
        };
        changes(&mut s, route("192.0.2.1:53"));
        changes(&mut s, route("192.0.2.2:53"));
        assert_eq!((s.routes.len(), s.routes[0].id), (1, 1));
        let suffix = "fritz.box.".into();
        changes(&mut s, Edit::RemoveRoute { suffix });
        assert!(s.routes.is_empty());
    }
}
