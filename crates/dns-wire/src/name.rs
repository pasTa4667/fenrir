//! Domain names as they appear on the wire (RFC 1035 §3.1) and their compression (§4.1.4).
//!
//! A wire name is a sequence of labels, each a length octet followed by that many bytes, ended
//! by the zero-length root label. To save space a name may end in a 2-byte *pointer* to an
//! earlier occurrence of the remaining labels. Pointers are where hostile packets attack a
//! parser: forward or self pointers, cycles and long chains (RFC 9267 §§2–3). Every one of
//! them is bounded here.
//!
//! [`NameBuf`] stores the normalized form: lowercase (RFC 4343 §§2–3) dotted ASCII without
//! the trailing dot, inline, so reading a name never allocates.

use core::fmt;
use core::hash::{Hash, Hasher};

/// Maximum expanded wire length of a name, counting every length octet and the root (RFC 1035 §3.1).
const MAX_WIRE_LEN: usize = 255;
/// Maximum compression-pointer jumps per name; the next one is rejected (SPEC-dns-wire §2).
const MAX_POINTER_JUMPS: u32 = 128;
/// Storage for dotted text. A 255-byte wire name is at most 253 dotted bytes, so this always fits.
const CAPACITY: usize = 255;

/// A normalized domain name: lowercase dotted ASCII, no trailing dot, root = `""`.
///
/// Stored inline, so cloning never allocates. Equality and hashing look only at the occupied
/// bytes. Names with label bytes that can't be represented unambiguously as dotted text are
/// rejected by [`NameBuf::read`] instead (SPEC-dns-wire §2).
#[derive(Clone)]
pub struct NameBuf {
    bytes: [u8; CAPACITY],
    len: u8,
}

/// Why a wire name was rejected. Every variant ends the read; no partial name is returned.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum NameError {
    /// A length, label or pointer byte lies past the end of the packet, or the start offset does.
    #[error("name truncated")]
    Truncated,
    /// The expanded wire name is longer than 255 bytes (RFC 1035 §3.1).
    #[error("name longer than 255 bytes")]
    NameTooLong,
    /// A compression pointer targets its own position or a later one, or the name it points
    /// to runs into the pointer itself (RFC 9267 §2).
    #[error("compression pointer does not point backward")]
    NonBackwardPointer,
    /// More than 128 compression pointers were followed for one name (RFC 9267 §3).
    #[error("too many compression pointers")]
    TooManyPointers,
    /// The length octet starts with `01` or `10`: a reserved label type (RFC 6891 §5).
    #[error("reserved label type {0:#04x}")]
    ReservedLabelType(u8),
    /// A label contains `.`, `\` or a byte outside printable ASCII (SPEC-dns-wire §2).
    #[error("unsupported label byte {0:#04x}")]
    UnsupportedLabelByte(u8),
}

/// Why a domain written as text was rejected (SPEC-dns-wire §5b). Separate from
/// [`NameError`], which is about wire encodings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TextNameError {
    /// The name is empty or just `.` (the root).
    #[error("empty name")]
    Empty,
    /// Two dots in a row, or a leading dot.
    #[error("empty label")]
    EmptyLabel,
    /// A label is longer than 63 bytes (RFC 1035 §2.3.4).
    #[error("label longer than 63 bytes")]
    LabelTooLong,
    /// The name is longer than 253 bytes as text (255 on the wire).
    #[error("name longer than 253 bytes")]
    NameTooLong,
    /// A byte that wire names can't hold here: `\` or one outside printable ASCII.
    #[error("unsupported byte {0:#04x}")]
    UnsupportedByte(u8),
}

/// Longest label (RFC 1035 §2.3.4).
const MAX_LABEL_LEN: usize = 63;
/// Longest dotted name: 255 wire bytes minus the first length octet and the root.
const MAX_TEXT_LEN: usize = 253;

impl NameBuf {
    /// Normalizes a domain written as text (a list file, the config): ASCII is lowercased
    /// and one trailing dot dropped. The byte rules are those of wire names (SPEC-dns-wire
    /// §2), so the result equals [`NameBuf::read`] of the same name. No IDNA: `ä` is
    /// rejected, its punycode form `xn--4ca` is fine.
    pub fn from_text(text: &str) -> Result<Self, TextNameError> {
        let text = text.strip_suffix('.').unwrap_or(text);
        if text.is_empty() {
            return Err(TextNameError::Empty);
        }
        for label in text.split('.') {
            if label.is_empty() {
                return Err(TextNameError::EmptyLabel);
            }
            if label.len() > MAX_LABEL_LEN {
                return Err(TextNameError::LabelTooLong);
            }
            if let Some(&b) = label
                .as_bytes()
                .iter()
                .find(|&&b| !(0x21..=0x7e).contains(&b) || b == b'\\')
            {
                return Err(TextNameError::UnsupportedByte(b));
            }
        }
        let len = u8::try_from(text.len())
            .ok()
            .filter(|&l| usize::from(l) <= MAX_TEXT_LEN)
            .ok_or(TextNameError::NameTooLong)?;
        let mut name = Self {
            bytes: [0; CAPACITY],
            len,
        };
        for (d, s) in name.bytes.iter_mut().zip(text.bytes()) {
            *d = s.to_ascii_lowercase();
        }
        Ok(name)
    }

    /// Reads the name that starts at `offset` in `packet`, following compression pointers.
    ///
    /// Returns the normalized name and the offset just past the name's *original* encoding:
    /// after its root label or after its first pointer, never inside a pointer target.
    pub fn read(packet: &[u8], offset: usize) -> Result<(Self, usize), NameError> {
        Self::read_with_jumps(packet, offset, MAX_POINTER_JUMPS)
    }

    /// [`NameBuf::read`] with a custom jump budget. With `max_jumps = 0` any pointer fails with
    /// [`NameError::TooManyPointers`] before it is followed: that's how the first question
    /// rejects compression.
    pub(crate) fn read_with_jumps(
        packet: &[u8],
        offset: usize,
        max_jumps: u32,
    ) -> Result<(Self, usize), NameError> {
        let mut name = Self {
            bytes: [0; CAPACITY],
            len: 0,
        };
        let end = walk(packet, offset, max_jumps, |label| name.push_label(label))?;
        Ok((name, end))
    }

    /// The name as lowercase dotted text without the trailing dot. The root name is `""`.
    pub fn as_str(&self) -> &str {
        // Only printable ASCII and `.` are ever stored, so this never falls back.
        core::str::from_utf8(self.as_bytes()).unwrap_or_default()
    }

    fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..usize::from(self.len)).unwrap_or_default()
    }

    /// Appends one label, preceded by `.` unless it's the first. The caller has checked the
    /// wire length, which bounds the dotted length to 253 bytes.
    fn push_label(&mut self, label: &[u8]) -> Result<(), NameError> {
        let mut len = usize::from(self.len);
        if len > 0 {
            *self.bytes.get_mut(len).ok_or(NameError::NameTooLong)? = b'.';
            len += 1;
        }
        let dest = self
            .bytes
            .get_mut(len..len + label.len())
            .ok_or(NameError::NameTooLong)?;
        for (d, &b) in dest.iter_mut().zip(label) {
            // `.` and `\` would make dotted text ambiguous; the rest isn't printable ASCII.
            if !(0x21..=0x7e).contains(&b) || b == b'.' || b == b'\\' {
                return Err(NameError::UnsupportedLabelByte(b));
            }
            *d = b.to_ascii_lowercase();
        }
        self.len = u8::try_from(len + label.len()).map_err(|_| NameError::NameTooLong)?;
        Ok(())
    }
}

/// Skips the wire name at `offset` and returns the offset just past its original encoding.
///
/// Same bounds as [`NameBuf::read`] (length, pointers, reserved label types), but any label
/// byte is allowed: record owners are opaque wire names, not policy names (SPEC-dns-wire §4).
pub(crate) fn skip_name(packet: &[u8], offset: usize) -> Result<usize, NameError> {
    walk(packet, offset, MAX_POINTER_JUMPS, |_| Ok(()))
}

/// Walks the wire name at `offset`, following compression pointers, and calls `on_label`
/// for each label in order. Returns the offset just past the name's original encoding.
fn walk(
    packet: &[u8],
    offset: usize,
    max_jumps: u32,
    mut on_label: impl FnMut(&[u8]) -> Result<(), NameError>,
) -> Result<usize, NameError> {
    let mut pos = offset;
    // Set at the first pointer: that's where the name's own encoding ends.
    let mut end = None;
    let mut jumps = 0;
    // Wire bytes read so far, excluding the root octet that must still follow.
    let mut wire_len = 0;
    // The last pointer's position: the name it points to must end before it (RFC 9267 §2).
    let mut limit = usize::MAX;
    loop {
        if pos >= limit {
            return Err(NameError::NonBackwardPointer);
        }
        let len_octet = *packet.get(pos).ok_or(NameError::Truncated)?;
        match len_octet >> 6 {
            0b00 if len_octet == 0 => return Ok(end.unwrap_or(pos + 1)),
            0b00 => {
                let label_len = usize::from(len_octet);
                wire_len += 1 + label_len;
                // The root octet still follows, so 254 is the most labels may use.
                if wire_len >= MAX_WIRE_LEN {
                    return Err(NameError::NameTooLong);
                }
                let label = packet
                    .get(pos + 1..pos + 1 + label_len)
                    .ok_or(NameError::Truncated)?;
                on_label(label)?;
                pos += 1 + label_len;
            }
            0b11 => {
                let low = *packet.get(pos + 1).ok_or(NameError::Truncated)?;
                jumps += 1;
                if jumps > max_jumps {
                    return Err(NameError::TooManyPointers);
                }
                let target = usize::from(u16::from_be_bytes([len_octet & 0x3f, low]));
                if target >= pos {
                    return Err(NameError::NonBackwardPointer);
                }
                end.get_or_insert(pos + 2);
                limit = pos;
                pos = target;
            }
            _ => return Err(NameError::ReservedLabelType(len_octet)),
        }
    }
}

impl PartialEq for NameBuf {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl Eq for NameBuf {}

impl Hash for NameBuf {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_bytes().hash(state);
    }
}

impl fmt::Debug for NameBuf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("NameBuf").field(&self.as_str()).finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::hash_map::DefaultHasher;

    #[test]
    fn from_text_normalizes_like_the_wire() {
        let text = NameBuf::from_text("Ads.ExAmple.COM.").unwrap();
        assert_eq!(text.as_str(), "ads.example.com");
        let (wire, _) = NameBuf::read(&wire(&[b"ADS", b"example", b"com"]), 0).unwrap();
        assert_eq!(text, wire);
        assert_eq!(
            NameBuf::from_text("_dmarc.x-1.test").unwrap().as_str(),
            "_dmarc.x-1.test"
        );
    }

    #[test]
    fn from_text_rejects_what_cannot_be_a_name() {
        let l63 = "a".repeat(63);
        let l64 = "a".repeat(64);
        let n253 = format!("{l63}.{l63}.{l63}.{}", "a".repeat(61));
        let n254 = format!("{n253}a");
        assert_eq!(NameBuf::from_text(&l63).unwrap().as_str(), l63);
        assert_eq!(NameBuf::from_text(&n253).unwrap().as_str(), n253);
        let cases = [
            ("", TextNameError::Empty),
            (".", TextNameError::Empty),
            ("a..b", TextNameError::EmptyLabel),
            (".a", TextNameError::EmptyLabel),
            ("a.b..", TextNameError::EmptyLabel),
            (l64.as_str(), TextNameError::LabelTooLong),
            (n254.as_str(), TextNameError::NameTooLong),
            ("a b.test", TextNameError::UnsupportedByte(b' ')),
            ("a\\.test", TextNameError::UnsupportedByte(b'\\')),
            ("ä.test", TextNameError::UnsupportedByte(0xc3)),
        ];
        for (text, error) in cases {
            assert_eq!(NameBuf::from_text(text), Err(error), "{text:?}");
        }
    }

    /// Wire encoding of `labels`, ending in the root label.
    fn wire(labels: &[&[u8]]) -> Vec<u8> {
        let mut out = Vec::new();
        for label in labels {
            out.push(u8::try_from(label.len()).unwrap());
            out.extend_from_slice(label);
        }
        out.push(0);
        out
    }

    /// 12 zero bytes standing in for a DNS header, so offsets look like real packets.
    fn packet(body: &[u8]) -> Vec<u8> {
        let mut p = vec![0; 12];
        p.extend_from_slice(body);
        p
    }

    fn read(p: &[u8], offset: usize) -> Result<(String, usize), NameError> {
        NameBuf::read(p, offset).map(|(n, end)| (n.as_str().to_owned(), end))
    }

    #[test]
    fn name_root_is_empty() {
        assert_eq!(read(&packet(&[0]), 12), Ok((String::new(), 13)));
    }

    #[test]
    fn name_lowercased_without_trailing_dot() {
        let p = packet(&wire(&[b"WwW", b"Example", b"COM"]));
        assert_eq!(read(&p, 12), Ok(("www.example.com".into(), p.len())));
    }

    #[test]
    fn name_accepts_underscore_hyphen_digits_punycode() {
        let p = packet(&wire(&[b"_dmarc", b"xn--bcher-kva", b"a-1"]));
        assert_eq!(read(&p, 12).unwrap().0, "_dmarc.xn--bcher-kva.a-1");
    }

    #[test]
    fn name_63_byte_label() {
        let label = [b'a'; 63];
        let p = packet(&wire(&[&label]));
        assert_eq!(read(&p, 12).unwrap().0.len(), 63);
    }

    /// Labels of 63+63+63+`last` bytes: wire length = 3·64 + (last + 1) + 1 root octet.
    fn long_name(last: usize) -> Vec<u8> {
        let a = [b'a'; 63];
        let b = vec![b'b'; last];
        packet(&wire(&[&a, &a, &a, &b]))
    }

    #[test]
    fn name_wire_length_255_accepted() {
        let (name, _) = read(&long_name(61), 12).unwrap();
        assert_eq!(name.len(), 253);
    }

    #[test]
    fn name_wire_length_256_too_long() {
        assert_eq!(read(&long_name(62), 12), Err(NameError::NameTooLong));
    }

    #[test]
    fn name_compressed_returns_original_end() {
        // 12: example.com, 25: www + pointer to 12, then trailing bytes that must be ignored.
        let mut p = packet(&wire(&[b"example", b"com"]));
        let start = p.len();
        p.extend_from_slice(&[3, b'w', b'w', b'w', 0xc0, 12, 0xff, 0xff]);
        assert_eq!(read(&p, start), Ok(("www.example.com".into(), start + 6)));
    }

    #[test]
    fn name_pointer_only_returns_end_after_pointer() {
        let mut p = packet(&wire(&[b"example"]));
        let start = p.len();
        p.extend_from_slice(&[0xc0, 12]);
        assert_eq!(read(&p, start), Ok(("example".into(), start + 2)));
    }

    #[test]
    fn name_wire_length_counts_through_pointers() {
        // The target (3·63-byte labels, wire 193) is fine on its own. A 62-byte label in
        // front adds 63 wire bytes: 256 in total once expanded through the pointer.
        let a = [b'a'; 63];
        let mut p = packet(&wire(&[&a, &a, &a]));
        let start = p.len();
        p.push(62);
        p.extend_from_slice(&[b'b'; 62]);
        p.extend_from_slice(&[0xc0, 12]);
        assert_eq!(read(&p, start), Err(NameError::NameTooLong));
    }

    /// Root at 12, then `n` pointers each pointing at the previous one. Reading the last
    /// pointer follows `n` jumps.
    fn pointer_chain(n: usize) -> (Vec<u8>, usize) {
        let mut p = packet(&[0]);
        let mut prev = 12_u16;
        for _ in 0..n {
            let here = u16::try_from(p.len()).unwrap();
            p.extend_from_slice(&(0xc000 | prev).to_be_bytes());
            prev = here;
        }
        (p, usize::from(prev))
    }

    #[test]
    fn name_128_pointer_jumps_accepted() {
        let (p, start) = pointer_chain(128);
        assert_eq!(read(&p, start), Ok((String::new(), start + 2)));
    }

    #[test]
    fn name_129_pointer_jumps_rejected() {
        let (p, start) = pointer_chain(129);
        assert_eq!(read(&p, start), Err(NameError::TooManyPointers));
    }

    #[test]
    fn name_pointer_target_must_end_before_the_pointer() {
        // 12: "x-" + root. 16: pointer to 14, the middle of that label: from there `-` (45)
        // reads as a 45-byte label that runs over the pointer at 16.
        let mut p = packet(&[2, b'x', b'-', 0, 0xc0, 14]);
        p.extend_from_slice(&[0; 50]);
        assert_eq!(skip_name(&p, 16), Err(NameError::NonBackwardPointer));
        // 12: "x" + pointer to 18; 16: "y" + root. The target at 18 isn't before 14.
        let p = packet(&[1, b'x', 0xc0, 14, 1, b'y', 0]);
        assert_eq!(read(&p, 12), Err(NameError::NonBackwardPointer));
    }

    #[test]
    fn name_self_pointer_rejected() {
        let p = packet(&[0xc0, 12]);
        assert_eq!(read(&p, 12), Err(NameError::NonBackwardPointer));
    }

    #[test]
    fn name_forward_pointer_rejected() {
        let p = packet(&[0xc0, 14, 0]);
        assert_eq!(read(&p, 12), Err(NameError::NonBackwardPointer));
    }

    #[test]
    fn name_backward_cycle_stopped() {
        // 12: label "a", then a pointer back to 12: the target runs into the pointer.
        let p = packet(&[1, b'a', 0xc0, 12]);
        assert_eq!(read(&p, 12), Err(NameError::NonBackwardPointer));
        // Pure pointer cycle without labels: 14 → 12 → (12: pointer to 14 is forward).
        let p = packet(&[0xc0, 14, 0xc0, 12]);
        assert_eq!(read(&p, 14), Err(NameError::NonBackwardPointer));
    }

    #[test]
    fn name_reserved_label_types_rejected() {
        assert_eq!(
            read(&packet(&[0x40, 0]), 12),
            Err(NameError::ReservedLabelType(0x40))
        );
        assert_eq!(
            read(&packet(&[0xbf, 0]), 12),
            Err(NameError::ReservedLabelType(0xbf))
        );
    }

    #[test]
    fn name_truncated() {
        // Start offset past the end.
        assert_eq!(read(&packet(&[]), 12), Err(NameError::Truncated));
        // Missing label data.
        assert_eq!(
            read(&packet(&[3, b'a', b'b']), 12),
            Err(NameError::Truncated)
        );
        // Missing root octet.
        assert_eq!(read(&packet(&[1, b'a']), 12), Err(NameError::Truncated));
        // Pointer missing its second byte.
        assert_eq!(read(&packet(&[0xc0]), 12), Err(NameError::Truncated));
    }

    #[test]
    fn name_unsupported_label_bytes_rejected() {
        for bad in [b'.', b'\\', b' ', 0x00, 0x7f, 0x80, 0xff] {
            let p = packet(&wire(&[&[b'a', bad, b'b']]));
            assert_eq!(read(&p, 12), Err(NameError::UnsupportedLabelByte(bad)));
        }
    }

    #[test]
    fn name_equality_and_hash_ignore_case() {
        let hash = |n: &NameBuf| {
            let mut h = DefaultHasher::new();
            n.hash(&mut h);
            h.finish()
        };
        let (a, _) = NameBuf::read(&packet(&wire(&[b"Example", b"COM"])), 12).unwrap();
        let (b, _) = NameBuf::read(&packet(&wire(&[b"example", b"com"])), 12).unwrap();
        let (c, _) = NameBuf::read(&packet(&wire(&[b"example", b"co"])), 12).unwrap();
        assert_eq!(a, b);
        assert_eq!(hash(&a), hash(&b));
        assert_ne!(a, c);
        assert_eq!(format!("{a:?}"), r#"NameBuf("example.com")"#);
    }

    #[test]
    fn name_skip_allows_any_label_byte_but_keeps_bounds() {
        let p = packet(&wire(&[&[b'a', b'.', 0x00, 0xff], b"com"]));
        assert_eq!(skip_name(&p, 12), Ok(p.len()));
        let mut p = packet(&wire(&[b"example"]));
        let start = p.len();
        p.extend_from_slice(&[1, b' ', 0xc0, 12]);
        assert_eq!(skip_name(&p, start), Ok(start + 4));
        assert_eq!(
            skip_name(&packet(&[0xc0, 12]), 12),
            Err(NameError::NonBackwardPointer)
        );
        assert_eq!(skip_name(&long_name(62), 12), Err(NameError::NameTooLong));
        assert_eq!(
            skip_name(&packet(&[0x80]), 12),
            Err(NameError::ReservedLabelType(0x80))
        );
        assert_eq!(
            skip_name(&packet(&[2, b'a']), 12),
            Err(NameError::Truncated)
        );
    }

    #[test]
    fn name_owns_no_heap_memory() {
        // No drop glue means no Box/Vec/String inside: storage is inline.
        assert!(!core::mem::needs_drop::<NameBuf>());
    }
}
