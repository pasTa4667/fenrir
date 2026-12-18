//! Hosts/plain/ABP-subset parsing; invalid entries are counted, never broadened.

use crate::Error;
use fenrir_blocklist::EntryKind;
use std::net::IpAddr;

/// Maximum uncompressed bytes of one adlist.
pub const MAX_SOURCE_BYTES: usize = 64 << 20;
/// Maximum input entries across a compilation.
pub const MAX_ENTRIES: usize = 4_000_000;

/// Parsed, deduplicated entries and invalid-row diagnostics.
#[derive(Debug)]
pub struct Parsed {
    /// Normalized name and exact/suffix semantics.
    pub entries: Vec<(String, EntryKind)>,
    /// Invalid names or unsupported rows skipped.
    pub invalid: usize,
}

/// Normalize an administrator/adlist hostname to bounded lower-case ASCII (UTS46).
pub fn normalize(name: &str) -> Result<String, Error> {
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.is_empty() || name.parse::<IpAddr>().is_ok() {
        return Err(Error::Name);
    }
    let ascii = idna::domain_to_ascii(name)
        .map_err(|_| Error::Name)?
        .to_ascii_lowercase();
    if ascii.len() > 253
        || ascii.split('.').any(|l| {
            l.is_empty()
                || l.len() > 63
                || !l
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        })
    {
        return Err(Error::Name);
    }
    Ok(ascii)
}

/// Parse a bounded source. `allow` selects the antigravity ABP marker.
pub fn parse(text: &str, allow: bool) -> Result<Parsed, Error> {
    if text.len() > MAX_SOURCE_BYTES {
        return Err(Error::Limit);
    }
    let mut result = Parsed {
        entries: Vec::new(),
        invalid: 0,
    };
    for line in text.lines() {
        if line.len() > 4096 {
            return Err(Error::Limit);
        }
        let line = line.trim();
        if line.is_empty() || line.starts_with(['#', '!', ';', '[']) {
            continue;
        }
        let line = line.split('#').next().unwrap_or("").trim();
        let abp = if allow { "@@||" } else { "||" };
        if let Some(domain) = line.strip_prefix(abp).and_then(|s| s.strip_suffix('^')) {
            add(&mut result, domain, EntryKind::Suffix);
        } else {
            let mut fields = line.split_whitespace();
            let first = fields.next().unwrap_or("");
            if first.parse::<IpAddr>().is_ok() {
                let mut count = 0;
                for name in fields {
                    if matches!(
                        name,
                        "localhost"
                            | "localhost.localdomain"
                            | "broadcasthost"
                            | "ip6-localhost"
                            | "ip6-loopback"
                    ) {
                        continue;
                    }
                    add(&mut result, name, EntryKind::Exact);
                    count += 1;
                }
                if count == 0
                    && !line.contains("localhost")
                    && !line.contains("loopback")
                    && !line.contains("broadcasthost")
                {
                    result.invalid += 1;
                }
            } else if fields.next().is_none() {
                add(&mut result, first, EntryKind::Exact);
            } else {
                result.invalid += 1;
            }
        }
        if result.entries.len() > MAX_ENTRIES {
            return Err(Error::Limit);
        }
    }
    if result.entries.is_empty() && result.invalid > 0 {
        return Err(Error::EmptyInvalid);
    }
    result.entries.sort_unstable_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| (a.1 == EntryKind::Suffix).cmp(&(b.1 == EntryKind::Suffix)))
    });
    result.entries.dedup();
    Ok(result)
}

fn add(out: &mut Parsed, name: &str, kind: EntryKind) {
    match normalize(name) {
        Ok(name) => out.entries.push((name, kind)),
        Err(_) => out.invalid += 1,
    }
}
