//! Relevant CNAME chains, decoded into bounded stack storage (RFC 1035 §3.3.1).
use crate::query::Question;
use crate::rr::{Section, Sections, walk_with};
use crate::{Header, NameBuf, ParseError};
/// At most 16 relevant targets, with no heap allocation on a cache hit.
pub struct CnameChain {
    targets: [Option<NameBuf>; 16],
}
impl CnameChain {
    /// Reachable targets, in chain order; unrelated records are never included.
    pub fn iter(&self) -> impl Iterator<Item = &NameBuf> {
        self.targets.iter().flatten()
    }
}
/// Validate the relevant answer CNAME chain; reject loops/conflicts/overlong RDATA/chains.
/// Uses at most 17 bounded packet scans, avoiding per-entry expanded-name cache overhead.
pub fn cname_chain(packet: &[u8], origin: &NameBuf) -> Result<CnameChain, ParseError> {
    let header = Header::parse(packet)?;
    if header.qdcount != 1 {
        return Err(ParseError::QuestionCount(header.qdcount));
    }
    let start = Question::read(packet)?.end;
    let mut result = CnameChain {
        targets: std::array::from_fn(|_| None),
    };
    let mut current = origin.clone();
    for depth in 0..=16 {
        let mut next = None;
        walk_with(packet, &header, start, &mut Sections::default(), |r| {
            if r.section != Section::Answer || r.rtype != 5 || r.class != 1 {
                return Ok(());
            }
            let (owner, _) = NameBuf::read(packet, r.owner_at)?;
            if owner != current {
                return Ok(());
            }
            let (target, end) = NameBuf::read(packet, r.rdata_start)?;
            if end != r.end || next.as_ref().is_some_and(|n| n != &target) {
                return Err(ParseError::MalformedCname);
            }
            next = Some(target);
            Ok(())
        })?;
        let Some(target) = next else {
            return Ok(result);
        };
        if depth == 16 || target == *origin || result.iter().any(|n| n == &target) {
            return Err(ParseError::MalformedCname);
        }
        current = target.clone();
        if let Some(slot) = result.targets.get_mut(depth) {
            *slot = Some(target);
        }
    }
    Err(ParseError::MalformedCname)
}
