# Module spec: dns-wire

> **Approved by Felix (M1.3).**
> Package `fenrir-dns-wire`, `crates/dns-wire`. Implements SPEC §6; ADR-004 and ADR-008.
> Signatures below are contracts, not code to add ahead of its task.

## 1. Scope and invariants

M1: bounded names, header/question views, shared query key, small reply writers, EDNS0,
response-question matching and safe OPT removal. No sockets, clocks, policy or resolver.
M1.4–M1.7 implement the core; M1.15 adds the RR walker/EDNS; M1.17 adds OPT removal.
M2 adds blocked answers (§5a) and names from text (§5b); local answers come in M4. M3 adds TTL/CNAME/SOA metadata for caching. Those later
APIs are deliberately not fixed here; their module specs precede implementation.

All parsing is allocation-free, iterative and bounds-checked. Header/query entry points
reject input over 65,535 bytes; individual name reads are bounded independently (§2).
Writers reuse caller-owned `Vec<u8>` capacity; callers reserve sufficient space when a
zero-allocation path is required. No unchecked indexing, unsafe code, panics or recursion.
On writer failure, `out` is empty; in-place operations leave the packet unchanged on error.
Numeric fields use network byte order. Unknown QTYPE/QCLASS values remain numeric.

## 2. Names (M1.4)

```rust
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct NameBuf { /* private bytes: [u8; 255], len: u8 */ }
impl NameBuf {
    pub fn read(packet: &[u8], offset: usize) -> Result<(Self, usize), NameError>;
    pub fn as_str(&self) -> &str;
}
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum NameError {
    Truncated, NameTooLong, NonBackwardPointer, TooManyPointers,
    ReservedLabelType(u8), UnsupportedLabelByte(u8),
}
```

Approved layout: lowercase **dotted ASCII**, no final dot; root is the empty string.
Only ASCII A–Z fold to a–z (RFC 4343 §§2–3). Equality/hash use only the occupied bytes,
not uninitialized/unused storage. Storage is initialized; cloning never allocates.
Reject literal `.` or `\` inside a label, and bytes outside `0x21..=0x7e`.
Underscores, hyphens, digits and punycode are accepted; no hostname/IDNA validation.
This deliberately restricts DNS's arbitrary-octet labels (RFC 1035 §3.1). Rejection,
rather than ambiguous dotted flattening, prevents distinct wire names sharing a key.
Escaped/binary names require revisiting this representation, not lossy conversion.

Expanded **wire** length includes every length octet and the root terminator and is ≤255
(RFC 1035 §§2.3.4, 3.1); thus non-root dotted text is at most 253 bytes. Track wire length
separately, including through pointers. Length bytes `01xxxxxx`/`10xxxxxx` yield
`ReservedLabelType`; ordinary labels have six length bits and cannot exceed 63 bytes.
There is intentionally no unreachable `LabelTooLong` variant on this wire-only API.
This refines M1.4's wording: length-byte 64 is a reserved label type, not a 64-byte label.

Compression (RFC 1035 §4.1.4; RFC 9267 §§2–3): read both pointer octets before use;
target must precede that pointer and be in bounds, and the name read from the target must
end before the pointer (M1.15; a pointer into a later label's middle is rejected). At most **128 pointer jumps** per
name; reject the 129th. The jump cap and expanded-length cap also stop a backward pointer
whose subsequent labels revisit the pointer. No claim that a backward check alone stops
all cycles. `Truncated` covers an absent length/data/pointer byte or invalid start offset.
Return the end offset at the original encoding (after its root or first pointer), never
at the pointer target. No global pointer-target registry is needed in M1.

## 3. Header, query and key (M1.5)

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub id: u16, pub qr: bool, pub opcode: u8,
    pub aa: bool, pub tc: bool, pub rd: bool, pub ra: bool,
    pub ad: bool, pub cd: bool, pub rcode: u8,
    pub qdcount: u16, pub ancount: u16, pub nscount: u16, pub arcount: u16,
}
impl Header { pub fn parse(packet: &[u8]) -> Result<Self, ParseError>; }
#[derive(Debug)]
pub struct QueryView<'a> { /* borrowed packet, header, inline name, offsets, EDNS */ }
impl<'a> QueryView<'a> {
    pub fn parse(packet: &'a [u8]) -> Result<Self, ParseError>;
    pub fn packet(&self) -> &'a [u8];
    pub fn header(&self) -> Header;
    pub fn qname(&self) -> &NameBuf;
    pub fn qtype(&self) -> u16;
    pub fn qclass(&self) -> u16;
    pub fn question_end(&self) -> usize;
    pub fn key(&self) -> QueryKey;
    pub fn edns(&self) -> Option<Edns>; // M1.15
    pub fn is_signed(&self) -> bool;    // M1.15, SPEC-daemon §5
}
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct QueryKey {
    pub qname: NameBuf, pub qtype: u16, pub qclass: u16,
    pub dnssec_ok: bool, pub checking_disabled: bool,
}
```

`Header::parse` requires 12 bytes and exposes flags/counts without semantic rejection
(RFC 1035 §4.1.1); the unassigned Z bit is ignored. Reject overlong messages.
`QueryView::parse` requires exactly one complete lookup question (RFC 1035 §4.1.2).
RFC 9619 §4 forbids QDCOUNT>1 for QUERY but permits zero in other uses; rejecting zero
here is Fenrir's lookup-path restriction, not a general DNS validity rule.
Its first QNAME must be uncompressed: no legitimate preceding name exists before the
first question; pointing into header bytes is not supported. `NameBuf::read` still
supports compression for RR owners and general name reads. `question_end` includes
QTYPE and QCLASS. The view borrows the packet and owns only bounded metadata.
QR/opcode/QCLASS/RD handling belongs to the daemon: parsing is not permission to forward.

Since M1.15 the parser walks all declared sections after the question and requires exact
exhaustion; it exposes EDNS metadata and `key().dnssec_ok` (§4). (M1.5–M1.14 stopped at
`question_end`.)
`key` clones the inline name; includes QTYPE, QCLASS, DO and CD exactly as ADR-008.
It excludes ID, letter case, RD, EDNS size and options: the resolver rebuilds its upstream
query rather than forwarding arbitrary client bytes (SPEC-upstream will define policy).
The daemon must handle unsupported query semantics before entering this shared-key path.

## 4. EDNS and record walking (M1.15)

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Edns {
    pub udp_payload_size: u16, pub dnssec_ok: bool,
    pub version: u8, pub extended_rcode: u8,
}
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    Truncated, MessageTooLong, QuestionCount(u16), CompressedQuestion,
    Name(#[from] NameError), TrailingData,
    OptOutsideAdditional, NonRootOpt, DuplicateOpt, MalformedOption,
}
```

The first four errors and `Name` exist at M1.5; the remainder arrive with M1.15.
Each RR: read its bounded owner name, 10-byte fixed fields, then exactly RDLENGTH bytes
(RFC 1035 §4.1.3). Counts never justify reading past the packet; do not allocate by count.
RR walking remains private until another crate needs a stable record-view contract.
Ordinary RDATA stays opaque; RR-envelope validation is not full RDATA validation.
RR owners are bounded wire names, not policy names: skipping them must allow arbitrary
label octets even though conversion to `NameBuf` can reject them (§2).

Recognize TYPE=41 anywhere, but accept it only once, in additional, with an owner encoded
as a literal zero byte (RFC 6891 §§6.1.1–6.1.2). Decode CLASS as the *raw* advertised
payload size and TTL as extended RCODE/version/flags. DO is bit 15; ignore unknown flags.
Options are bounded `(code:u16, length:u16, data)` sequences; reject incomplete headers
or values as `MalformedOption`, skip unknown well-formed options. No option allocations.
Version >0 is structurally valid; dns-server returns BADVERS (RFC 6891 §6.1.3; SPEC-dns-server §4).
While walking, a TSIG (250) or SIG (24) record in the additional section marks the query
as signed: `QueryView::is_signed() -> bool` (RFC 8945, RFC 2931). The daemon refuses
such queries, because the rebuilt upstream query can't carry the signature (SPEC-daemon §5).
Server payload clamping, upstream EDNS policy and option support live in their own specs.

## 5. Reply helpers (M1.6; OPT support M1.15/M1.17)

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rcode { NoError, FormErr, ServFail, NxDomain, NotImp, Refused, BadVers }
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum WriteError { EdnsRequired }
pub fn write_error_response(q: &QueryView<'_>, rcode: Rcode, out: &mut Vec<u8>)
    -> Result<(), WriteError>;
pub fn write_formerr(packet: &[u8], out: &mut Vec<u8>) -> bool;
pub fn patch_id(packet: &mut [u8], id: u16) -> bool;
pub fn restore_question_case(reply: &mut [u8], q: &QueryView<'_>) -> bool;
pub fn response_matches(reply: &[u8], id: u16, key: &QueryKey) -> bool;
pub fn strip_opt(packet: &mut Vec<u8>) -> Result<bool, ParseError>; // M1.17
pub fn write_truncated(q: &QueryView<'_>, out: &mut Vec<u8>); // M1.16, SPEC-dns-server §5
pub fn write_query(key: &QueryKey, out: &mut Vec<u8>); // M1.12, SPEC-upstream §2
pub fn set_opt_payload(packet: &mut [u8], size: u16) -> Result<bool, ParseError>; // M1.17
```

`write_truncated` is `write_error_response(q, Rcode::NoError, out)` with TC=1 added.
`write_query` and `set_opt_payload` are specified in SPEC-upstream §2 and §4.

`Rcode` maps to 0,1,2,3,4,5,16 respectively (RFC 1035 §4.1.1; RFC 6891 §6.1.3).
The error builder clears `out`; copies ID/opcode/RD/CD; sets QR=1 and **RA=1** (recursive
forwarding is available); clears AA/TC/AD/Z. Copies the complete original question;
QDCOUNT=1, ANCOUNT=NSCOUNT=0. ARCOUNT=0 without EDNS, 1 with a generated OPT.
`NoError` is an empty successful answer for truncation/NODATA callers, not recursion.
Before M1.15 the builder emits no OPT. Afterwards, an EDNS query gets one empty OPT,
version=0, payload=1232, DO copied, extended RCODE from `rcode`, other flags/options zero.
No OPT for non-EDNS clients (RFC 6891 §7). BADVERS without EDNS gives `EdnsRequired`.
The 1232 value is M1's local advertised capability; server/upstream specs must agree.

`write_formerr` clears `out`; returns false for <12 or >65,535 bytes, or QR=1 (silent drop).
Otherwise recovers only validated data: header ID/opcode/RD/CD, QR/RA=1, remaining flags
zero. Includes a valid uncompressed single question if available, else QDCOUNT=0.
If the bounded section walk identifies an OPT before an EDNS semantic/option error,
include a minimal version-0 OPT even when the complete query is invalid (RFC 6891 §7).
Do not guess OPT presence from raw byte patterns. If structural truncation prevents
identification, use header/question only. This helper emits FORMERR, not BADVERS.

`patch_id` requires ≥12 bytes; replaces only bytes 0–1; false leaves bytes unchanged.
`restore_question_case` requires a complete, uncompressed, single reply question with
matching normalized name/type/class and QR=1. Copies only the client's encoded QNAME,
never inserts/removes bytes; false leaves reply unchanged. This preserves compression
pointer offsets and handles case-randomizing clients (RFC 4343 §4.1).
`response_matches` requires QR=1, opcode=QUERY, matching ID and one complete matching
question; compares the normalized qname/type/class, not DO/CD in the response flags.
It validates the question, not all response RDATA; transport separately checks source
IP/port (RFC 5452 §9.1). A short TC reply can match and trigger TCP before an RR walk.

`strip_opt` first validates the complete header/question/RR envelopes and OPT rules;
returns false unchanged if absent. **Approved M1 policy:** truncate at OPT's start
and remove that OPT plus any following additional RRs; ARCOUNT becomes the number before
OPT. Never shift remaining wire bytes: opaque RDATA may contain compression pointers.
Answer/authority and preceding additional records stay byte-for-byte, apart from ARCOUNT.
This accepts OPT anywhere (RFC 6891 §6.1.1), at the cost of discarding optional trailing
additional data. Signed transactions (TSIG/SIG(0)) cannot use this rewriting path and
must be rejected before forwarding; settle their daemon response in SPEC-daemon.
Removing only a middle OPT while retaining all later records needs safe re-encoding,
not `Vec::drain`. That extra machinery is out of scope for M1.

## 5a. Blocked answers (M2.7, M2.8)

> Added for M2 under Felix's blanket approval (decision-log); policy picks the answer
> (SPEC-policy §4), this writes the bytes.

```rust
/// How a blocked query is answered. Defined here so policy (which picks it) and pipeline
/// (which writes it) share one type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockedAnswer {
    NxDomain,                                               // RCODE 3, no records
    NoData,                                                 // NOERROR, no records
    Refused,                                                // RCODE 5 (FTL `;reply=REFUSED`, M4)
    Address { v4: Option<Ipv4Addr>, v6: Option<Ipv6Addr> }, // A and/or AAAA records
}
/// An Extended DNS Error option (RFC 8914 §2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ede { pub info_code: u16, pub text: &'static str } // text "" = no EXTRA-TEXT
pub const EDE_BLOCKED: u16 = 15;                                 // RFC 8914 §4.16
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockedReply {
    pub answer: BlockedAnswer,
    pub ttl: u32,             // address records
    pub payload_size: u16,    // our OPT's UDP size (server.max_udp_payload)
    pub ede: Option<Ede>,     // only written when the query has an OPT (M2.8)
}
pub fn write_blocked(q: &QueryView<'_>, reply: &BlockedReply, out: &mut Vec<u8>);
```

**Shape** (D1 §3, SPEC §1.2). `out` is cleared, then:
- **Header:** ID, opcode, RD and CD copied; QR=1, **RA=1**, **AD=0**, TC=0, Z=0;
  **AA=1 only if the reply holds an address record**. RCODE 3 / 0 / 5 by answer.
- **Question:** the client's bytes, letter case and all (`question_bytes`).
- **Answers:** `Address { v4, v6 }` writes one A record if `v4` is `Some` and one AAAA
  record if `v6` is `Some`, in that order, each with owner `0xC00C` (a pointer to the
  question name), CLASS IN, the given TTL, RDLENGTH 4/16. Which ones to include for a
  qtype is policy's choice (SPEC-policy §4); the writer doesn't second-guess it, except:
  **QCLASS ≠ IN gets no address records** (they would be IN records answering another
  class), so such a reply is NODATA. `Address` with neither address is NODATA too.
- **No authority section**: NXDOMAIN and NODATA carry no SOA (FTL does the same), so
  resolvers downstream can't negative-cache a block longer than we want.
- **OPT (M2.8)** only if the query had one (RFC 6891 §7): root owner, CLASS =
  `payload_size`, extended RCODE 0, version 0, DO copied, and, if `ede` is `Some`, one
  EDE option: OPTION-CODE 15, OPTION-LENGTH 2 + text length, INFO-CODE, EXTRA-TEXT (UTF-8,
  no terminator). The EDE setting `none` / `code` / `text` maps to `None` / `Some` with
  `text: ""` / `Some` with the reason text (SPEC-policy §2); that mapping is the pipeline's.
- **Size bound:** ≤ 12 + 259 (question) + 16 (A) + 28 (AAAA) + 11 + 6 + text ≤ ~350 bytes
  for the texts we use, always under 512: a blocked reply is never truncated.
- Infallible: nothing here needs an OPT, and every input is already validated by
  `QueryView::parse`. It writes only into `out` (no other allocation; with enough
  capacity reserved, none at all, for the M3 allocation test).

The OPT payload size is a parameter here (unlike `write_error_response`'s fixed 1232) so a
blocked reply advertises the same size as a forwarded one (SPEC-daemon §6).

## 5b. Names from text (M2.9)

```rust
impl NameBuf {
    /// Normalizes a domain written as text (a list file, the config): ASCII lowercased,
    /// one trailing dot dropped. Same byte rules as wire names (§2).
    pub fn from_text(text: &str) -> Result<Self, TextNameError>;
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TextNameError { Empty, EmptyLabel, LabelTooLong, NameTooLong, UnsupportedByte(u8) }
```

A separate error type, because text has failure modes the wire can't (an empty label
`a..b`, a 64-byte label) and §2 deliberately keeps `NameError` wire-only. The root name
(`""` or `"."`) is `Empty`: no caller wants to list the root. Labels ≤ 63 bytes, dotted
name ≤ 253 bytes (RFC 1035 §2.3.4); bytes outside `0x21..=0x7e`, and `\`, are rejected.
No IDNA: list files hold punycode already (IDNA is gravity's job, M4).

## 5c. Reply walker for the cache (M3.2)

> Added for M3 under Felix's instruction for the autonomous run (decision-log); the cache
> (SPEC-cache §3, ADR-003) is its only user.

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReplyInfo {
    pub header: Header,
    pub edns: Option<Edns>,       // the reply's OPT, if any (extended RCODE)
    pub min_ttl: Option<u32>,     // smallest TTL of any record except OPT; None if there are none
    pub soa_minimum: Option<u32>, // MINIMUM of the first SOA in the authority section
}
/// Walks a whole reply (header, ≤ 1 question, every record) and appends to `ttl_offsets`
/// (cleared first) the offset of each record's TTL field, except OPT's.
pub fn walk_reply(reply: &[u8], ttl_offsets: &mut Vec<u16>) -> Result<ReplyInfo, ParseError>;
```

- Same validation as `strip_opt` (§5): header, QDCOUNT 0 or 1 (the question uncompressed,
  zero-pointer rule), every record envelope, the OPT rules, no trailing data. It shares the
  record walker of §4 (one parser), which reports each record to a visitor.
- It doesn't require QR=1 or look at the RCODE: what is cacheable is the cache's rule.
- A TTL with the top bit set counts as 0 in `min_ttl` (RFC 2181 §8). Offsets fit `u16`
  because a message is ≤ 65,535 bytes.
- **SOA MINIMUM** (RFC 1035 §3.3.13, RFC 2308 §4): only for TYPE 6 in the authority
  section. Its RDATA is MNAME, RNAME (both may be compressed), then five 32-bit fields;
  MINIMUM is the fifth. Both names are skipped with the bounded walker and must end inside
  the RDATA, and exactly 20 bytes must remain, else `ParseError::MalformedSoa`, a new
  variant. MINIMUM is a plain 32-bit value; the top-bit rule applies to it too.
- `ttl_offsets` grows on the caller's allocation (insert path only).

## 5d. Encrypted transports (M7.2)

- `write_padded_query(key, out)` is `write_query` plus one EDNS Padding option (code 12, RFC 7830) of
  zeros, so that the whole message is a multiple of 128 bytes (RFC 8467 §4.1). Encryption hides the
  content but not the length, and the length would hint at the name. `write_query` itself doesn't change.
- `strip_padding(reply)` removes Padding options from a reply's OPT and keeps the other options.
  Plaintext clients shouldn't get it (RFC 7830 §6), and it would waste cache space. It only touches an
  OPT that is the last record, as servers send it: removing bytes in front of other records could break
  compression pointers. `Ok(false)` = nothing removed. On error, the packet is unchanged.
- `age_ttls(reply, seconds)` lowers every TTL except OPT's, not below 0, for a reply that an HTTP cache
  has kept for a while (RFC 8484 §5.1).
- `addresses(reply)` lists the A and AAAA records of the answer section, for Fenrir's own lookups. It
  doesn't check owner names: the reply comes from the resolver Fenrir asked, which follows CNAMEs.

## 6. Verification and review gate

- Unit tests for **every** declared error variant and each false-return path; exact flag,
  count and buffer-mutation assertions; decode all generated replies with hickory-proto.
- Names: root, mixed case, 63-byte label, expanded length 255/256, truncated label/pointer,
  pointer chain at 128/129, self/forward/backward-cycle pointers, both reserved types,
  dot/backslash/non-printable rejection, original-offset return; no allocations.
- Keys: case/ID/size do not differ; QTYPE/QCLASS/DO/CD do. Match failures: ID, question,
  QR, opcode, short data. Case restore preserves length, answer bytes and pointer targets.
- EDNS: no OPT, raw size 0/511/512/1232/65535, DO, nonzero version/extended RCODE,
  duplicate/non-root/wrong-section OPT, malformed options/RDLENGTH/counts/trailing bytes.
  Strip first/middle/last OPT; prove remaining counts and compressed names still decode.
- Differential proptest (M1.7, extended M1.15): valid supported-domain messages agree on
  header/question/EDNS with hickory. Document intentional rejection differences: unusual
  label octets, first-question compression, pointer hardening, single question, trailing
  bytes. Mutations never panic; investigate every unclassified oracle disagreement.
- **M2.7/M2.8 blocked answers:** every `BlockedAnswer` × qtype A, AAAA, ANY, TXT, HTTPS;
  hickory parses each reply and agrees on rcode, flags, records, TTLs; mixed-case question
  echoed byte for byte; QCLASS CH → NODATA; with and without a client OPT; EDE none /
  code / text decoded by hickory; DO echoed; size bound.
- **M2.9 `from_text`:** case folding, trailing dot, each `TextNameError`, 63/64-byte labels,
  253/254-byte names; equals the `NameBuf::read` of the same wire name.
- Fuzz `dns_query_parse` (parse → key → reply) and `dns_response_walk` (match → walk → strip).
  60-second core smoke (M1.7), 600 seconds each before M1 closes (M1.24). Criterion:
  `QueryView::parse` + `key`. Default tests are hermetic; no live DNS lookups.

## 7. Differences from hickory-proto (M1.7, extended M1.15)

`crates/dns-wire/tests/differential.rs` fails on any accept/reject disagreement outside
this list. When both accept, header, question, lowercased name and EDNS fields must agree
(hickory raises payload sizes under 512 to 512; we keep the raw value, §4).

| We reject, hickory accepts | Reason |
|---|---|
| `QuestionCount` (QDCOUNT ≠ 1) | Lookup-path restriction (§3, RFC 9619 §4) |
| `CompressedQuestion` | No name precedes the first question; hickory follows a pointer into the header (§3) |
| `Name(UnsupportedLabelByte)` | Restricted dotted-ASCII representation (§2) |
| `TrailingData` | Hickory ignores bytes after the last declared record; we require exact exhaustion (§3) |
| `NonRootOpt` | An owner that is a pointer to a root byte is the root to hickory; we require the literal zero byte (§4, deterministic test). Other non-root owners: both reject |
| `MalformedOption` | Hickory accepts an option cut off after its code; RFC 6891 §6.1.2 defines complete options |

| We accept, hickory rejects | Reason |
|---|---|
| RDATA contents | We keep RDATA opaque (§4); hickory decodes known types and options, rejects empty RDATA outside UPDATE and records after a TSIG. The test requires hickory to accept the same message with every record type and option code made opaque |

Checked to agree (not differences): names over 255 wire bytes, reserved label types
`0x40`/`0x80`, forward pointers, OPT outside additional, duplicate OPT. Since M1.15 a
pointer's target name must also end before the pointer (RFC 9267 §2), as in hickory; a
pointer into the middle of a label is rejected as `NonBackwardPointer`. Our 128-jump cap
(§2) is stricter than needed for any message hickory produces. Sweeps of 1,000,000 cases
(5 × 200,000) found no other class.

**Approval recorded:** Felix explicitly approved M1.3, including the restricted dotted-name
representation, the reserved-label error refinement, and dropping post-OPT additionals.
M1.3 is complete. Checkpoint A additionally requires the first push and hosted Linux/macOS
CI green before Phase B begins.
