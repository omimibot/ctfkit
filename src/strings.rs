//! Printable string extraction and flag detection.
use crate::decode::chain;
/// Match a custom prefix or common CTF prefixes without regard to ASCII case.
pub fn flag(d: &[u8], prefix: Option<&str>) -> bool {
    let matches = |s: &str| {
        !s.is_empty()
            && d.windows(s.len())
                .any(|w| w.eq_ignore_ascii_case(s.as_bytes()))
    };
    prefix.map(matches).unwrap_or_else(|| {
        ["flag{", "ctf{", "htb{", "thm{", "seccon{"]
            .into_iter()
            .any(matches)
    })
}
/// A printable run in a file.
#[derive(Debug)]
pub struct Hit {
    /// Starting byte position.
    pub offset: usize,
    /// Byte encoding.
    pub encoding: &'static str,
    /// Original characters.
    pub text: String,
    /// Direct or decoded flag match.
    pub matched: bool,
    /// Operation and plaintext for a decoded match.
    pub decoded: Option<(String, String)>,
}
/// Find printable runs in ASCII and both byte orders of UTF-16, including unaligned runs.
pub fn extract(
    data: &[u8],
    min: usize,
    encoding: &str,
    prefix: Option<&str>,
    decode_hits: bool,
) -> Vec<Hit> {
    let mut hits = vec![];
    for (name, width) in [("ascii", 1), ("utf16le", 2), ("utf16be", 2)] {
        if encoding != "all" && encoding != name {
            continue;
        }
        for align in 0..width {
            let mut start = align;
            let mut text = String::new();
            let mut i = align;
            loop {
                let unit = |a, b| {
                    if name == "utf16le" {
                        u16::from_le_bytes([a, b])
                    } else {
                        u16::from_be_bytes([a, b])
                    }
                };
                let ch = match data.get(i..i + width) {
                    Some([b]) if b.is_ascii() => Some(*b as char),
                    Some([a, b]) => {
                        let high = unit(*a, *b);
                        if (0xd800..=0xdbff).contains(&high) && i + 4 <= data.len() {
                            let low = unit(data[i + 2], data[i + 3]);
                            let ch = char::decode_utf16([high, low]).next().and_then(Result::ok);
                            if ch.is_some() {
                                i += 2
                            }
                            ch
                        } else {
                            char::from_u32(high as u32)
                        }
                    }
                    _ => None,
                };
                if let Some(c) = ch.filter(|c| !c.is_control()) {
                    text.push(c)
                } else {
                    if !text.is_empty() && text.chars().count() >= min {
                        let mut matched = flag(text.as_bytes(), prefix);
                        let decoded = if decode_hits && !matched {
                            ["b64d", "from_hex", "rot13", "urld"]
                                .into_iter()
                                .find_map(|op| {
                                    let bytes = chain(op, text.as_bytes()).ok()?;
                                    flag(&bytes, prefix).then(|| {
                                        (op.into(), String::from_utf8_lossy(&bytes).into_owned())
                                    })
                                })
                        } else {
                            None
                        };
                        matched |= decoded.is_some();
                        hits.push(Hit {
                            offset: start,
                            encoding: name,
                            text: std::mem::take(&mut text),
                            matched,
                            decoded,
                        })
                    }
                    text.clear();
                    start = i + width
                }
                if i + width > data.len() {
                    break;
                }
                i += width
            }
        }
    }
    hits.sort_by_key(|h| h.offset);
    hits
}
