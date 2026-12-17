//! Special domains, the blocking switch and reply selection (SPEC-policy §4, §5, §7 M2.11).

#![allow(
    clippy::unwrap_used,
    reason = "test-only crate: a panic is a failed test"
)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use fenrir_dns_wire::{BlockedAnswer, EDE_BLOCKED, Ede, NameBuf};
use fenrir_policy::{
    BlockReason, BlockingMode, Decision, EdeSetting, ForwardReason, PolicyBuilder, PolicySnapshot,
    ReplySettings, SpecialDomain, SpecialDomains,
};

const A: u16 = 1;
const AAAA: u16 = 28;
const ANY: u16 = 255;
const TXT: u16 = 16;
const HTTPS: u16 = 65;

const LOCAL4: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2));
const LOCAL6: IpAddr = IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2));

fn decide(s: &PolicySnapshot, name: &str, qtype: u16) -> Decision {
    s.decide(LOCAL4, &NameBuf::from_text(name).unwrap(), qtype)
}

fn with_mode(mode: BlockingMode) -> PolicySnapshot {
    let mut b = PolicyBuilder::new();
    b.reply(ReplySettings {
        mode,
        ..ReplySettings::default()
    });
    b.build().unwrap()
}

fn addr(v4: Option<Ipv4Addr>, v6: Option<Ipv6Addr>) -> BlockedAnswer {
    BlockedAnswer::Address { v4, v6 }
}

#[test]
fn every_row_of_the_mode_table() {
    use BlockedAnswer::{NoData, NxDomain};
    let z4 = Some(Ipv4Addr::UNSPECIFIED);
    let z6 = Some(Ipv6Addr::UNSPECIFIED);
    let l4 = Some(Ipv4Addr::new(192, 168, 1, 2));
    // (mode, [A, AAAA, ANY, TXT, HTTPS]) for a query that arrived over IPv4.
    let table = [
        (
            BlockingMode::Null,
            [addr(z4, None), addr(None, z6), addr(z4, z6), NoData, NoData],
        ),
        // IP over IPv4: no IPv6 address to give, so AAAA has no records (NODATA).
        (
            BlockingMode::Ip,
            [
                addr(l4, None),
                addr(None, None),
                addr(l4, None),
                NoData,
                NoData,
            ],
        ),
        (
            BlockingMode::IpNodataAaaa,
            [addr(l4, None), NoData, NoData, NoData, NoData],
        ),
        (BlockingMode::NxDomain, [NxDomain; 5]),
        (BlockingMode::NoData, [NoData; 5]),
    ];
    for (mode, answers) in table {
        let s = with_mode(mode);
        for (qtype, want) in [A, AAAA, ANY, TXT, HTTPS].into_iter().zip(answers) {
            let got = s.blocked_answer(BlockReason::Gravity, qtype, LOCAL4);
            assert_eq!(got, want, "{mode:?} qtype {qtype}");
        }
    }
}

#[test]
fn ip_mode_uses_the_arrival_address_of_each_family_or_the_fixed_one() {
    let s = with_mode(BlockingMode::Ip);
    let l6 = Some(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2));
    assert_eq!(
        s.blocked_answer(BlockReason::Gravity, AAAA, LOCAL6),
        addr(None, l6)
    );
    assert_eq!(
        s.blocked_answer(BlockReason::Gravity, A, LOCAL6),
        addr(None, None)
    );
    assert_eq!(
        s.blocked_answer(BlockReason::Gravity, ANY, LOCAL6),
        addr(None, l6)
    );
    let mut b = PolicyBuilder::new();
    let f4 = Some(Ipv4Addr::new(10, 0, 0, 1));
    let f6 = Some(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0x53));
    b.reply(ReplySettings {
        mode: BlockingMode::Ip,
        force4: f4,
        force6: f6,
        ..ReplySettings::default()
    });
    let s = b.build().unwrap();
    assert_eq!(
        s.blocked_answer(BlockReason::Gravity, ANY, LOCAL4),
        addr(f4, f6)
    );
    assert_eq!(
        s.blocked_answer(BlockReason::Gravity, ANY, LOCAL6),
        addr(f4, f6)
    );
}

#[test]
fn special_domains_and_their_type_rules() {
    let s = PolicyBuilder::new().build().unwrap();
    let canary = Decision::Block(BlockReason::Special(SpecialDomain::MozillaCanary));
    let relay = Decision::Block(BlockReason::Special(SpecialDomain::ICloudPrivateRelay));
    let resolver = Decision::Block(BlockReason::Special(SpecialDomain::DesignatedResolver));
    let not_listed = Decision::Forward(ForwardReason::NotListed);
    let table = [
        ("use-application-dns.net", A, canary),
        ("use-application-dns.net", AAAA, canary),
        ("use-application-dns.net", TXT, not_listed),
        ("use-application-dns.net", HTTPS, not_listed),
        ("x.use-application-dns.net", A, not_listed),
        ("mask.icloud.com", A, relay),
        ("mask-h2.icloud.com", HTTPS, relay),
        ("x.mask.icloud.com", A, not_listed),
        ("resolver.arpa", A, resolver),
        ("_dns.resolver.arpa", 64, resolver),
        ("notresolver.arpa", A, not_listed),
    ];
    for (name, qtype, want) in table {
        assert_eq!(decide(&s, name, qtype), want, "{name} {qtype}");
    }
    // Their fixed replies, whatever the mode.
    for mode in [BlockingMode::Null, BlockingMode::NoData] {
        let s = with_mode(mode);
        let reply = |d| s.blocked_answer(BlockReason::Special(d), A, LOCAL4);
        assert_eq!(reply(SpecialDomain::MozillaCanary), BlockedAnswer::NxDomain);
        assert_eq!(
            reply(SpecialDomain::ICloudPrivateRelay),
            BlockedAnswer::NxDomain
        );
        assert_eq!(
            reply(SpecialDomain::DesignatedResolver),
            BlockedAnswer::NoData
        );
    }
}

#[test]
fn each_special_domain_can_be_switched_off() {
    let off = [
        (
            "use-application-dns.net",
            SpecialDomains {
                mozilla_canary: false,
                ..SpecialDomains::default()
            },
        ),
        (
            "mask.icloud.com",
            SpecialDomains {
                icloud_private_relay: false,
                ..SpecialDomains::default()
            },
        ),
        (
            "resolver.arpa",
            SpecialDomains {
                designated_resolver: false,
                ..SpecialDomains::default()
            },
        ),
    ];
    for (name, special) in off {
        let mut b = PolicyBuilder::new();
        b.special(special);
        let s = b.build().unwrap();
        assert_eq!(
            decide(&s, name, A),
            Decision::Forward(ForwardReason::NotListed),
            "{name}"
        );
        // The others stay on.
        let blocked = [
            "use-application-dns.net",
            "mask.icloud.com",
            "resolver.arpa",
        ]
        .into_iter()
        .filter(|n| matches!(decide(&s, n, A), Decision::Block(_)))
        .count();
        assert_eq!(blocked, 2, "{name}");
    }
}

#[test]
fn allow_entries_override_special_domains_and_deny_comes_after_them() {
    let mut b = PolicyBuilder::new();
    b.allow_exact("mask.icloud.com").unwrap();
    b.allow_regex(r"resolver\.arpa$").unwrap();
    b.deny_exact("use-application-dns.net").unwrap();
    let s = b.build().unwrap();
    assert_eq!(
        decide(&s, "mask.icloud.com", A),
        Decision::Forward(ForwardReason::ExactAllow)
    );
    assert_eq!(
        decide(&s, "resolver.arpa", A),
        Decision::Forward(ForwardReason::RegexAllow(0))
    );
    // Special (step 3) runs before exact deny (step 4): the canary keeps its own reply…
    assert_eq!(
        decide(&s, "use-application-dns.net", A),
        Decision::Block(BlockReason::Special(SpecialDomain::MozillaCanary))
    );
    // …and for other types, which aren't special, exact deny applies.
    assert_eq!(
        decide(&s, "use-application-dns.net", TXT),
        Decision::Block(BlockReason::ExactDeny)
    );
}

#[test]
fn blocking_off_forwards_everything() {
    let mut b = PolicyBuilder::new();
    b.enabled(false).deny_exact("ads.test").unwrap();
    b.deny_regex(".").unwrap();
    let s = b.build().unwrap();
    for name in [
        "ads.test",
        "use-application-dns.net",
        "resolver.arpa",
        "x.test",
    ] {
        assert_eq!(
            decide(&s, name, A),
            Decision::Forward(ForwardReason::Disabled),
            "{name}"
        );
    }
}

#[test]
fn ede_follows_the_setting() {
    let reason = BlockReason::Special(SpecialDomain::DesignatedResolver);
    assert_eq!(reason.ede_text(), "special");
    let settings = |ede| ReplySettings {
        ede,
        ..ReplySettings::default()
    };
    assert_eq!(settings(EdeSetting::None).ede_for(reason), None);
    assert_eq!(
        settings(EdeSetting::Code).ede_for(reason),
        Some(Ede {
            info_code: EDE_BLOCKED,
            text: ""
        })
    );
    assert_eq!(
        settings(EdeSetting::Text).ede_for(BlockReason::Gravity),
        Some(Ede {
            info_code: EDE_BLOCKED,
            text: "gravity"
        })
    );
    let s = PolicyBuilder::new().build().unwrap();
    assert_eq!((s.reply().ttl, s.reply().mode), (2, BlockingMode::Null));
}
