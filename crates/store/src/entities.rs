//! Typed managed rows, also the API's JSON types; policy validates DNS/network semantics before
//! publication.

/// One group; IDs 0–62 map to bits in membership masks.
#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct Group {
    /// Stable group bit.
    pub id: u8,
    /// Unique display name.
    pub name: String,
    /// Disabled groups do not apply rules.
    pub enabled: bool,
}
/// One persistent adlist, with the same stable ID as gravity.bin.
#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct Adlist {
    /// ID in 0..1024.
    pub id: u16,
    /// HTTP(S) URL or local file path.
    pub source: String,
    /// Antigravity rather than gravity.
    pub allow: bool,
    /// Group membership bit mask.
    pub groups: u64,
    /// Whether this source is active.
    pub enabled: bool,
}
/// Socket-source network assigned to groups.
#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct Client {
    /// Exact IP or CIDR.
    pub network: String,
    /// Group membership bit mask.
    pub groups: u64,
}
/// One ordered manual rule.
#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct Domain {
    /// Stable ID, also list order.
    pub id: u32,
    /// Exact allow/deny or regex allow/deny (0/1/2/3).
    pub kind: u8,
    /// Domain or regex.
    pub name: String,
    /// Group membership bit mask.
    pub groups: u64,
}
/// Local DNS record.
#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct LocalRecord {
    /// Stable ID.
    pub id: u32,
    /// Owner name.
    pub name: String,
    /// A/CNAME/PTR/AAAA (1/5/12/28).
    pub rrtype: u16,
    /// Address or target name.
    pub value: String,
    /// TTL in seconds.
    pub ttl: u32,
}
/// Conditional-forwarding zone (reverse zones use their DNS suffix).
#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    /// Stable non-default route ID (1..=255).
    pub id: u8,
    /// Domain suffix.
    pub suffix: String,
    /// Newline-separated numeric socket addresses.
    pub servers: String,
}
/// Transactionally replaced managed state, loaded before building a policy snapshot.
#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Managed {
    /// Group definitions, including ID 0.
    pub groups: Vec<Group>,
    /// Download/local list sources.
    pub adlists: Vec<Adlist>,
    /// Client identities.
    pub clients: Vec<Client>,
    /// Ordered manual entries.
    pub domains: Vec<Domain>,
    /// Local records.
    pub records: Vec<LocalRecord>,
    /// Conditional routes.
    pub routes: Vec<Route>,
}
impl Default for Managed {
    fn default() -> Self {
        Self {
            groups: vec![Group {
                id: 0,
                name: "default".into(),
                enabled: true,
            }],
            adlists: Vec::new(),
            clients: Vec::new(),
            domains: Vec::new(),
            records: Vec::new(),
            routes: Vec::new(),
        }
    }
}
