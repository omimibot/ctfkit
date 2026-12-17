//! Reversible byte transforms and bounded heuristic decoding.
use std::collections::HashSet;
const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B32: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
fn radix(input: &[u8], bits: usize, encode: bool) -> Option<Vec<u8>> {
    let (alphabet, group) = if bits == 6 { (B64, 4) } else { (B32, 8) };
    let mut out = vec![];
    let (mut buf, mut n, mut pad) = (0u32, 0, 0);
    let (take, give) = if encode { (8, bits) } else { (bits, 8) };
    for &b in input {
        let val = if encode {
            b
        } else {
            if b.is_ascii_whitespace() {
                continue;
            }
            if b == b'=' {
                pad += 1;
                continue;
            }
            if pad > 0 {
                return None;
            }
            let b = match b {
                _ if bits == 5 => b.to_ascii_uppercase(),
                b'-' => b'+',
                b'_' => b'/',
                _ => b,
            };
            alphabet.iter().position(|&c| c == b)? as u8
        };
        buf = (buf << take) | val as u32;
        n += take;
        while n >= give {
            n -= give;
            let x = ((buf >> n) & ((1 << give) - 1)) as usize;
            out.push(if encode { alphabet[x] } else { x as u8 })
        }
    }
    if encode {
        if n > 0 {
            out.push(alphabet[((buf << (bits - n)) & ((1 << bits) - 1)) as usize])
        }
        while out.len() % group != 0 {
            out.push(b'=')
        }
    } else if n >= bits
        || buf & ((1 << n) - 1) != 0
        || (pad > 0 && (pad >= group || (out.len() * 8 + n) / bits % group + pad != group))
    {
        return None;
    }
    Some(out)
}
fn pair(b: &[u8]) -> Option<u8> {
    Some(
        ((b.first().copied()? as char).to_digit(16)? * 16 + (*b.get(1)? as char).to_digit(16)?)
            as u8,
    )
}
/// Parse hex with optional spaces, 0x or backslash-x markers.
pub fn unhex(mut s: &[u8]) -> Option<Vec<u8>> {
    let mut out = vec![];
    while !s.is_empty() {
        if s[0].is_ascii_whitespace() {
            s = &s[1..];
            continue;
        }
        if s.starts_with(b"0x") || s.starts_with(b"0X") || s.starts_with(b"\\x") {
            s = &s[2..]
        }
        out.push(pair(s)?);
        s = &s[2..]
    }
    Some(out)
}
fn url(mut s: &[u8], encode: bool) -> Option<Vec<u8>> {
    let mut out = vec![];
    while let Some((&b, rest)) = s.split_first() {
        s = rest;
        if encode && !(b.is_ascii_alphanumeric() || b"-._~".contains(&b)) {
            out.extend(format!("%{b:02X}").bytes())
        } else if !encode && b == b'%' {
            out.push(pair(s)?);
            s = &s[2..]
        } else {
            out.push(b)
        }
    }
    Some(out)
}
fn rotate(data: &[u8], shift: i32) -> Vec<u8> {
    data.iter()
        .map(|&b| {
            let base = match b {
                b'a'..=b'z' => b'a',
                b'A'..=b'Z' => b'A',
                _ => return b,
            };
            let x = b - base;
            base + if shift == -1 {
                25 - x
            } else {
                (x + shift as u8) % 26
            }
        })
        .collect()
}
/// Apply repeating XOR. An empty key is invalid.
pub fn xor(data: &[u8], key: &[u8]) -> Option<Vec<u8>> {
    if key.is_empty() {
        return None;
    }
    Some(
        data.iter()
            .zip(key.iter().cycle())
            .map(|(a, b)| a ^ b)
            .collect(),
    )
}
/// Apply pipe-separated operations from left to right.
pub fn chain(spec: &str, input: &[u8]) -> Result<Vec<u8>, String> {
    let mut d = input.to_vec();
    for op in spec.split('|').map(str::trim) {
        d = match op {
            "b64d" | "b64e" => radix(&d, 6, op.ends_with('e')),
            "b32d" | "b32e" => radix(&d, 5, op.ends_with('e')),
            "to_hex" => Some(crate::hex::encode(&d).into_bytes()),
            "from_hex" => unhex(&d),
            "urle" | "urld" => url(&d, op == "urle"),
            "rot13" => Some(rotate(&d, 13)),
            "atbash" => Some(rotate(&d, -1)),
            "rev" => {
                d.reverse();
                Some(d)
            }
            _ if op.starts_with("rot:") => op[4..]
                .parse::<i32>()
                .ok()
                .map(|n| rotate(&d, n.rem_euclid(26))),
            _ if op.starts_with("xor_hex:") => unhex(&op.as_bytes()[8..]).and_then(|k| xor(&d, &k)),
            _ if op.starts_with("xor:0x") => unhex(&op.as_bytes()[4..])
                .filter(|k| k.len() == 1)
                .and_then(|k| xor(&d, &k)),
            _ if op.starts_with("xor:") => xor(&d, &op.as_bytes()[4..]),
            _ => None,
        }
        .ok_or_else(|| format!("invalid operation or input for {op}"))?
    }
    Ok(d)
}
fn base85(s: &[u8], ascii: bool) -> Option<Vec<u8>> {
    const RFC: &[u8] =
        b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_\x60{|}~";
    let s = if ascii && s.starts_with(b"<~") {
        s[2..].strip_suffix(b"~>")?
    } else {
        s
    };
    let mut out = vec![];
    let (mut v, mut n) = (0u64, 0);
    for &b in s.iter().filter(|b| !b.is_ascii_whitespace()) {
        if ascii && n == 0 && b == b'z' {
            out.extend([0; 4]);
            continue;
        }
        let x = if ascii {
            b.checked_sub(33)?
        } else {
            RFC.iter().position(|&x| x == b)? as u8
        };
        if x >= 85 {
            return None;
        }
        v = v * 85 + x as u64;
        n += 1;
        if n == 5 {
            out.extend(u32::try_from(v).ok()?.to_be_bytes());
            v = 0;
            n = 0
        }
    }
    if n == 1 {
        return None;
    }
    if n > 1 {
        for _ in n..5 {
            v = v * 85 + 84
        }
        out.extend(&u32::try_from(v).ok()?.to_be_bytes()[..n - 1])
    }
    Some(out)
}
fn morse(s: &[u8]) -> Option<Vec<u8>> {
    let codes = concat!(
        ".- -... -.-. -.. . ..-. --. .... .. .--- -.- .-.. -- -. --- ",
        ".--. --.- .-. ... - ..- ...- .-- -..- -.-- --.. ",
        "----- .---- ..--- ...-- ....- ..... -.... --... ---.. ----. /"
    );
    std::str::from_utf8(s)
        .ok()?
        .split_whitespace()
        .map(|x| {
            Some(
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 "
                    [codes.split_whitespace().position(|c| c == x)?],
            )
        })
        .collect()
}
fn numeric(s: &[u8], binary: bool) -> Option<Vec<u8>> {
    let s = std::str::from_utf8(s).ok()?;
    if binary {
        let bits: Vec<_> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        if bits.len() % 8 != 0 {
            return None;
        }
        bits.chunks(8)
            .map(|c| u8::from_str_radix(std::str::from_utf8(c).ok()?, 2).ok())
            .collect()
    } else {
        s.split(|c: char| c == ',' || c.is_ascii_whitespace())
            .filter(|x| !x.is_empty())
            .map(|x| x.parse::<u8>().ok().filter(u8::is_ascii))
            .collect()
    }
}
/// A scored possible plaintext.
#[derive(Clone, Debug)]
pub struct Candidate {
    /// Steps or key and crib offset.
    pub path: String,
    /// Resulting bytes.
    pub data: Vec<u8>,
    /// Larger scores indicate more plausible text.
    pub score: i32,
}
fn score(d: &[u8], prefix: Option<&str>) -> i32 {
    let sum: i64 = d
        .iter()
        .map(|b| match b.to_ascii_lowercase() {
            b' ' => 13,
            b'e' | b't' | b'a' | b'o' | b'i' | b'n' => 11,
            b'r' | b's' | b'h' | b'l' | b'd' => 10,
            b'a'..=b'z' => 7,
            b'0'..=b'9' | b'_' => 5,
            32..=126 | 9 | 10 | 13 => 2,
            _ => -24,
        })
        .sum();
    let pairs = d
        .windows(2)
        .filter(|w| {
            matches!(
                &[w[0].to_ascii_lowercase(), w[1].to_ascii_lowercase()],
                b"th"
                    | b"he"
                    | b"in"
                    | b"er"
                    | b"an"
                    | b"re"
                    | b"on"
                    | b"at"
                    | b"en"
                    | b"nd"
                    | b"ti"
                    | b"es"
                    | b"or"
                    | b"te"
                    | b"of"
                    | b"ed"
                    | b"is"
                    | b"it"
                    | b"al"
                    | b"ar"
                    | b"st"
                    | b"to"
                    | b"nt"
                    | b"ng"
                    | b"se"
                    | b"ha"
                    | b"as"
                    | b"ou"
                    | b"io"
                    | b"le"
                    | b"ve"
                    | b"co"
                    | b"me"
                    | b"de"
                    | b"hi"
                    | b"ri"
                    | b"ro"
                    | b"el"
                    | b"ll"
                    | b"lo"
                    | b"wo"
                    | b"ld"
            )
        })
        .count() as i64;
    ((sum * 100 + pairs * 400) / d.len().max(1) as i64) as i32
        + if crate::strings::flag(d, prefix) {
            10000
        } else {
            0
        }
}
fn best(mut candidates: Vec<Candidate>, limit: usize) -> Vec<Candidate> {
    candidates.sort_by_key(|c| std::cmp::Reverse(c.score));
    candidates.truncate(limit);
    candidates
}
/// Score all 256 single-byte XOR keys.
pub fn brute(d: &[u8], prefix: Option<&str>) -> Vec<Candidate> {
    let mut out = vec![];
    for k in 0..=255 {
        let data = xor(d, &[k]).unwrap();
        out.push(Candidate {
            score: score(&data, prefix),
            data,
            path: format!("xor:0x{k:02x}"),
        });
        if out.len() > 10 {
            out = best(out, 5)
        }
    }
    best(out, 5)
}
/// Try printable repeating keys implied by a known plaintext fragment.
pub fn crib(d: &[u8], known: &[u8]) -> Vec<Candidate> {
    let mut out = vec![];
    if known.is_empty() {
        return out;
    }
    for (i, w) in d.windows(known.len()).enumerate() {
        let mut key = xor(w, known).unwrap();
        if !key.iter().all(|b| (32..127).contains(b)) {
            continue;
        }
        for n in 1..key.len() {
            if key[n..] == key[..key.len() - n] {
                key.truncate(n);
                break;
            }
        }
        let len = key.len();
        key.rotate_right(i % len);
        let data = xor(d, &key).unwrap();
        out.push(Candidate {
            score: score(&data, None),
            data,
            path: format!(
                "offset={i} key={} hex={}",
                String::from_utf8_lossy(&key),
                crate::hex::encode(&key)
            ),
        });
        if out.len() > 10 {
            out = best(out, 5)
        }
    }
    best(out, 5)
}
fn structured(d: &[u8]) -> bool {
    d.len() >= 4
        && (d.iter().all(u8::is_ascii_hexdigit)
            || d.iter()
                .all(|b| b.is_ascii_alphanumeric() || b"+/=_-".contains(b))
                && d.len() % 4 != 1)
}
fn xor_flag(d: &[u8], prefix: Option<&str>) -> bool {
    let test = |p: &str| {
        !p.is_empty()
            && d.windows(p.len()).any(|w| {
                let k = w[0] ^ p.as_bytes()[0];
                w.iter()
                    .zip(p.bytes())
                    .all(|(a, b)| (a ^ k).eq_ignore_ascii_case(&b))
            })
    };
    prefix.map(test).unwrap_or_else(|| {
        ["flag{", "ctf{", "htb{", "thm{", "seccon{"]
            .into_iter()
            .any(test)
    })
}
fn rot_flag(d: &[u8], prefix: Option<&str>) -> bool {
    if prefix.is_none() && !d.contains(&b'{') {
        return false;
    }
    crate::strings::flag(&rotate(d, 13), prefix)
}
/// Search a bounded beam of likely transforms, stopping on a flag.
pub fn decode(input: &[u8], depth: usize, prefix: Option<&str>) -> Vec<Candidate> {
    let root = Candidate {
        path: String::new(),
        data: input.to_vec(),
        score: score(input, prefix),
    };
    if root.score > 5000 || depth == 0 {
        return vec![root];
    }
    let mut beam = vec![root];
    let mut seen = HashSet::from([input.to_vec()]);
    let mut results = vec![];
    for _ in 0..depth {
        let mut next = vec![];
        for c in &beam {
            let d = &c.data;
            let mut push = |op: &str, value: Option<Vec<u8>>, bonus: i32| {
                if let Some(data) = value {
                    if data.is_empty() || seen.contains(&data) {
                        return;
                    }
                    let path = if c.path.is_empty() {
                        op.into()
                    } else {
                        format!("{}|{op}", c.path)
                    };
                    let mut rank = score(&data, prefix) + bonus;
                    // Binary intermediates can hide a single-byte XOR layer.
                    if matches!(
                        op,
                        "from_hex" | "b64d" | "b32d" | "rot13" | "atbash" | "rev"
                    ) && xor_flag(&data, prefix)
                    {
                        rank = rank.max(4500);
                    }
                    if matches!(op, "binary" | "decimal" | "morse") {
                        rank += 1500
                    }
                    if data.len() >= 4
                        && data.iter().all(u8::is_ascii_hexdigit)
                        && !op.starts_with("xor")
                    {
                        rank += 1400;
                    }
                    if op == "rot13" && !c.path.contains("rot") && !c.path.contains("xor") {
                        rank = rank.max(1450);
                    }
                    if op == "from_hex" && !c.path.contains("xor") {
                        rank = rank.max(1800)
                    }
                    if op == "b64d" && !c.path.contains("xor") && !c.path.contains("rot:") {
                        rank = rank.max(1400)
                    }
                    if op.starts_with("xor") && rot_flag(&data, prefix) {
                        rank = rank.max(4500)
                    }
                    next.push(Candidate {
                        path,
                        data,
                        score: rank,
                    });
                    if next.len() > 32 {
                        next.sort_by_key(|c| std::cmp::Reverse(c.score));
                        next.truncate(16)
                    }
                }
            };
            for op in ["from_hex", "b64d", "b32d", "rot13", "atbash", "rev", "urld"] {
                push(
                    op,
                    chain(op, d).ok(),
                    match op {
                        "from_hex" | "urld" => 550,
                        "b64d" | "b32d" => 350,
                        _ => 0,
                    },
                )
            }
            push("binary", numeric(d, true), 500);
            push("decimal", numeric(d, false), 500);
            push("morse", morse(d), 500);
            push("ascii85", base85(d, true), 200);
            push("base85", base85(d, false), 200);
            for n in 0..26 {
                if n != 13 {
                    push(&format!("rot:{n}"), Some(rotate(d, n)), 0)
                }
            }
            for k in 1..=255 {
                let x = xor(d, &[k]).unwrap();
                let bonus = if structured(&x) { 150 } else { 0 };
                push(&format!("xor:0x{k:02x}"), Some(x), bonus);
            }
            next = best(next, 16);
            if next.first().is_some_and(|candidate| candidate.score > 7000) {
                return best(next, 1);
            }
        }
        if next.is_empty() {
            break;
        }

        beam = next
            .into_iter()
            .filter(|c| seen.insert(c.data.clone()))
            .take(10)
            .collect();
        results.extend(beam.iter().cloned().map(|mut c| {
            let step = c.path.rsplit('|').next().unwrap_or_default();
            c.score = score(&c.data, prefix)
                + match step {
                    "from_hex" | "binary" | "decimal" | "morse" | "urld" => 600,
                    "b64d" | "b32d" | "ascii85" | "base85" => 500,
                    _ => 0,
                };
            c
        }));
        results = best(results, 5);
    }
    results
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn transforms() {
        let bytes: Vec<_> = (0..=255).collect();
        for n in 0..=bytes.len() {
            for spec in [
                "b64e|b64d",
                "b32e|b32d",
                "to_hex|from_hex",
                "urle|urld",
                "rev|atbash|atbash|rev",
                "rot:5|rot:-5",
                "xor:AZ|xor_hex:415a",
            ] {
                assert_eq!(chain(spec, &bytes[..n]).unwrap(), bytes[..n])
            }
        }
        assert_eq!(chain("b64d", b"-_8").unwrap(), [251, 255]);
        assert_eq!(chain("b32e", b"foobar").unwrap(), b"MZXW6YTBOI======");
        assert_eq!(unhex(br"0x41 \x42 43").unwrap(), b"ABC");
        for spec in ["xor:", "xor_hex:1", "b64d", "urld", "from_hex"] {
            assert!(chain(spec, b"%").is_err())
        }
    }
    #[test]
    fn short_inputs() {
        for (s, expected) in [
            ("0100100001101001", "Hi"),
            ("72 105", "Hi"),
            ("Khoor Zruog", "Hello World"),
            ("SGVsbG8=", "Hello"),
            (".... . .-.. .-.. ---", "HELLO"),
        ] {
            assert_eq!(
                decode(s.as_bytes(), 8, None)[0].data,
                expected.as_bytes(),
                "{s}"
            )
        }
    }
    #[test]
    fn formats() {
        assert_eq!(base85(b"<~87cURDZ~>", true).unwrap(), b"Hello");
        assert_eq!(base85(b"NM&qnZv", false).unwrap(), b"Hello");
        assert_eq!(morse(b"... --- ...").unwrap(), b"SOS");
        assert_eq!(numeric(b"01000001 01000010", true).unwrap(), b"AB");
        assert_eq!(numeric(b"65, 66", false).unwrap(), b"AB");
    }
    #[test]
    fn layers() {
        for spec in [
            "xor:0x42|rot13|to_hex|b64e",
            "rot13|xor:0x42|to_hex|b64e",
            "xor:0x42|b64e|rot13|to_hex",
            "rot13|to_hex|b64e|xor:0x42",
            "rot:7",
            "atbash",
            "rev",
            "b32e",
            "urle",
        ] {
            let data = chain(spec, b"flag{layers}").unwrap();
            assert_eq!(decode(&data, 4, None)[0].data, b"flag{layers}", "{spec}")
        }
    }
    #[test]
    fn recover() {
        let msg = b"look for flag{the_key_is_short} inside the text";
        let data = xor(msg, b"ICE").unwrap();
        assert!(crib(&data, b"flag{")
            .iter()
            .any(|c| c.data == msg && c.path.contains("offset=9 key=ICE")));
        assert_eq!(brute(&xor(msg, &[255]).unwrap(), None)[0].data, msg);
    }
}
