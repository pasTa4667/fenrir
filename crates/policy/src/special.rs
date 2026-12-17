//! Special domains: names Pi-hole answers itself to steer client behavior (SPEC §1.2,
//! D1 §4).

/// QTYPEs the Mozilla canary applies to (RFC 1035 §3.2.2, RFC 3596 §2.1).
const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;

/// A special domain that matched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpecialDomain {
    /// `use-application-dns.net` (A/AAAA): NXDOMAIN tells Firefox not to switch to its own
    /// DNS-over-HTTPS resolver, which would bypass the sinkhole.
    MozillaCanary,
    /// `mask.icloud.com`, `mask-h2.icloud.com`: NXDOMAIN turns off iCloud Private Relay, which
    /// would also bypass it.
    ICloudPrivateRelay,
    /// `resolver.arpa` and below: NODATA says there is no Designated Resolver to upgrade to
    /// (RFC 9462 §4), so clients keep using plain DNS.
    DesignatedResolver,
}

/// Which special domains are active. All are on by default, as in Pi-hole.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpecialDomains {
    /// `use-application-dns.net`.
    pub mozilla_canary: bool,
    /// `mask.icloud.com`, `mask-h2.icloud.com`.
    pub icloud_private_relay: bool,
    /// `resolver.arpa` and its subdomains.
    pub designated_resolver: bool,
}

impl Default for SpecialDomains {
    fn default() -> Self {
        Self {
            mozilla_canary: true,
            icloud_private_relay: true,
            designated_resolver: true,
        }
    }
}

impl SpecialDomains {
    /// The special domain `name` + `qtype` is, if any (SPEC-policy §5).
    pub(crate) fn matching(&self, name: &str, qtype: u16) -> Option<SpecialDomain> {
        if self.mozilla_canary
            && name == "use-application-dns.net"
            && matches!(qtype, TYPE_A | TYPE_AAAA)
        {
            return Some(SpecialDomain::MozillaCanary);
        }
        if self.icloud_private_relay && matches!(name, "mask.icloud.com" | "mask-h2.icloud.com") {
            return Some(SpecialDomain::ICloudPrivateRelay);
        }
        // At a label boundary: `notresolver.arpa` isn't covered.
        if self.designated_resolver && (name == "resolver.arpa" || name.ends_with(".resolver.arpa"))
        {
            return Some(SpecialDomain::DesignatedResolver);
        }
        None
    }
}
