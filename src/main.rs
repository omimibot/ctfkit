//! Command line front end for ctfkit.
#![forbid(unsafe_code)]
#![deny(missing_docs)]
use ctfkit::{decode, hash, hex, magic, strings};
use std::{
    collections::HashMap,
    env, fs,
    io::{self, Read, Write},
    path::Path,
};
const HELP: &str = "ctfkit 0.1.0
  magic FILE [--extract DIR]
  strings FILE [--min-len 4] [--encoding ascii|utf16le|utf16be|all] [--prefix STR] [--decode-hits]
  decode [INPUT | --file PATH] [--max-depth 8] [--prefix STR]
  chain SPEC [INPUT | --file PATH]
  xor (--key STR | --hex-key HEX | --brute | --crib STR) [INPUT | --file PATH]
  hex FILE [--offset 0] [--length 256] [--width 16]
  entropy FILE [--block 256]
  hash [FILE | --text STR] [--algo all|md5|sha1|sha256|crc32]
Reports accept --format text|json. Use - for stdin.";
fn quote(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c < ' ' => out.push_str(&format!("\\u{:04x}", c as u32)),
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}
fn report(rows: Vec<String>, json: bool) {
    if json {
        println!("[{}]", rows.join(","))
    } else {
        for row in rows {
            println!("{row}")
        }
    }
}
fn read(path: &str) -> io::Result<Vec<u8>> {
    if path == "-" {
        let mut d = vec![];
        io::stdin().read_to_end(&mut d)?;
        Ok(d)
    } else {
        fs::read(path)
    }
}
fn string_row(h: strings::Hit, json: bool) -> String {
    let decoded = h
        .decoded
        .map(|(op, s)| format!("{op} -> {s}"))
        .unwrap_or_default();
    if json {
        format!(
            "{{\"offset\":{},\"encoding\":\"{}\",\"text\":{},\"flag\":{},\"decoded\":{}}}",
            h.offset,
            h.encoding,
            quote(&h.text),
            h.matched,
            quote(&decoded)
        )
    } else {
        let marker = if h.matched { "[FLAG] " } else { "" };
        format!(
            "0x{:08x} {} {marker}{} {decoded}",
            h.offset, h.encoding, h.text
        )
    }
}

fn magic_row(f: magic::Finding, json: bool) -> String {
    if json {
        let details = f
            .details
            .iter()
            .map(|s| quote(s))
            .collect::<Vec<_>>()
            .join(",");
        format!(
            concat!(
                "{{\"offset\":{},\"kind\":\"{}\",\"end\":{},",
                "\"bounded\":{},\"trailing\":{},\"details\":[{}]}}"
            ),
            f.offset, f.kind, f.end, f.bounded, f.trailing, details
        )
    } else {
        let extent = if f.bounded { "" } else { " (to EOF)" };
        let tail = if f.trailing > 0 {
            format!(" trailing bytes: {}", f.trailing)
        } else {
            String::new()
        };
        format!(
            "0x{:08x} {} {} bytes{extent} {}{tail}",
            f.offset,
            f.kind,
            f.end - f.offset,
            f.details.join(" ")
        )
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args().skip(1);
    let cmd = args.next().unwrap_or_default();
    let allowed = match cmd.as_str() {
        "" | "help" | "-h" | "--help" => {
            println!("{HELP}");
            return Ok(());
        }
        "-V" | "--version" => {
            println!("ctfkit {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        "magic" => "extract format",
        "strings" => "min-len encoding prefix decode-hits format",
        "decode" => "file max-depth prefix format",
        "chain" => "file",
        "xor" => "file key hex-key brute crib format",
        "hex" => "offset length width",
        "entropy" => "block format",
        "hash" => "text algo format",
        _ => return Err(format!("unknown command {cmd}\n{HELP}").into()),
    };
    let mut options = HashMap::new();
    let mut pos = vec![];
    while let Some(a) = args.next() {
        if a == "--" {
            pos.extend(args);
            break;
        }
        if a == "--help" || a == "-h" {
            println!("{HELP}");
            return Ok(());
        }
        if let Some(name) = a.strip_prefix("--") {
            if !allowed.split_whitespace().any(|x| x == name) {
                return Err(format!("unexpected option {a}").into());
            }
            let v = if matches!(name, "brute" | "decode-hits") {
                "true".into()
            } else {
                args.next()
                    .ok_or_else(|| format!("missing value for {a}"))?
            };
            if options.insert(name.to_owned(), v).is_some() {
                return Err(format!("duplicate {a}").into());
            }
        } else {
            pos.push(a)
        }
    }
    let opt = |key: &str| options.get(key).map(String::as_str);
    let json = match opt("format").unwrap_or("text") {
        "json" => true,
        "text" => false,
        _ => return Err("invalid format".into()),
    };
    let num = |key: &str, default: usize| -> Result<usize, String> {
        let Some(x) = opt(key) else {
            return Ok(default);
        };
        if let Some(h) = x.strip_prefix("0x") {
            usize::from_str_radix(h, 16)
        } else {
            x.parse()
        }
        .map_err(|_| format!("invalid --{key}"))
    };
    let spec = if cmd == "chain" {
        if pos.is_empty() {
            return Err("missing chain".into());
        }
        pos.remove(0)
    } else {
        String::new()
    };
    if pos.len() + usize::from(opt("file").is_some() || opt("text").is_some()) > 1 {
        return Err("provide only one input".into());
    }
    let input = pos.first().map(String::as_str);
    let d = if let Some(p) = opt("file") {
        read(p)?
    } else if let Some(s) = opt("text") {
        s.as_bytes().to_vec()
    } else if matches!(cmd.as_str(), "chain" | "xor" | "decode")
        && input.is_some()
        && input != Some("-")
    {
        input.unwrap_or_default().as_bytes().to_vec()
    } else if input.is_none() && matches!(cmd.as_str(), "magic" | "hex" | "entropy" | "strings") {
        return Err("missing file".into());
    } else {
        read(input.unwrap_or("-"))?
    };
    let prefix = opt("prefix");
    if prefix == Some("") {
        return Err("empty prefix".into());
    }
    match cmd.as_str() {
        "chain" => io::stdout().write_all(&decode::chain(&spec, &d)?)?,
        "decode" | "xor" => {
            let candidates = if cmd == "decode" {
                decode::decode(&d, num("max-depth", 8)?, prefix)
            } else {
                if ["key", "hex-key", "brute", "crib"]
                    .iter()
                    .filter(|k| opt(k).is_some())
                    .count()
                    != 1
                {
                    return Err("choose exactly one XOR mode".into());
                }
                if let Some(s) = opt("crib") {
                    if s.is_empty() {
                        return Err("empty crib".into());
                    }
                    decode::crib(&d, s.as_bytes())
                } else if opt("brute").is_some() {
                    decode::brute(&d, None)
                } else {
                    let key = if let Some(k) = opt("hex-key") {
                        decode::unhex(k.as_bytes()).ok_or("invalid hex key")?
                    } else {
                        opt("key").unwrap_or_default().as_bytes().to_vec()
                    };
                    let bytes = decode::xor(&d, &key).ok_or("empty key")?;
                    if json {
                        println!("{{\"hex\":\"{}\"}}", hex::encode(&bytes))
                    } else {
                        io::stdout().write_all(&bytes)?
                    }
                    return Ok(());
                }
            };
            report(
                candidates
                    .into_iter()
                    .map(|c| {
                        let text = String::from_utf8_lossy(&c.data);
                        if json {
                            format!(
                                "{{\"path\":{},\"score\":{},\"text\":{},\"hex\":\"{}\"}}",
                                quote(&c.path),
                                c.score,
                                quote(&text),
                                hex::encode(&c.data)
                            )
                        } else {
                            format!("{} [{}] {}", c.path, c.score, text)
                        }
                    })
                    .collect(),
                json,
            )
        }
        "hash" => {
            let algo = opt("algo").unwrap_or("all");
            let mut rows = vec![];
            for name in ["md5", "sha1", "sha256", "crc32"] {
                if algo != "all" && algo != name {
                    continue;
                }
                let digest = match name {
                    "md5" => hash::md5(&d),
                    "sha1" => hash::sha1(&d),
                    "sha256" => hash::sha256(&d),
                    _ => format!("{:08x}", hash::crc32(&d)),
                };
                rows.push(if json {
                    format!("\"{name}\":\"{digest}\"")
                } else {
                    format!("{name}  {digest}")
                })
            }
            if rows.is_empty() {
                return Err("invalid algorithm".into());
            }
            if json {
                println!("{{{}}}", rows.join(","))
            } else {
                report(rows, false)
            }
        }
        "hex" => {
            let start = num("offset", 0)?.min(d.len());
            let end = start.saturating_add(num("length", 256)?).min(d.len());
            let width = num("width", 16)?;
            if !(1..=256).contains(&width) {
                return Err("width must be 1..256".into());
            }
            print!("{}", hex::dump(&d[start..end], start, width))
        }
        "entropy" => {
            let block = num("block", 256)?;
            if block == 0 {
                return Err("block must be positive".into());
            }
            let overall = hex::entropy(&d);
            let values: Vec<_> = d.chunks(block).map(hex::entropy).collect();
            let high: Vec<_> = values
                .iter()
                .enumerate()
                .filter(|(_, v)| **v > 7.2)
                .map(|(i, _)| i * block)
                .collect();
            let plot = hex::sparkline(&values);
            if json {
                println!("{{\"overall\":{overall},\"block\":{block},\"blocks\":{values:?},\"sparkline\":{},\"high_offsets\":{high:?}}}",quote(&plot))
            } else {
                println!("Overall {overall:.4} bits/byte\n{plot}");
                for i in high {
                    println!("High entropy at 0x{i:08x} ({:.4})", values[i / block])
                }
            }
        }
        "strings" => {
            let encoding = opt("encoding").unwrap_or("all");
            if !matches!(encoding, "ascii" | "utf16le" | "utf16be" | "all") {
                return Err("invalid encoding".into());
            }
            let hits = strings::extract(
                &d,
                num("min-len", 4)?,
                encoding,
                prefix,
                opt("decode-hits").is_some(),
            );
            report(
                hits.into_iter().map(|hit| string_row(hit, json)).collect(),
                json,
            )
        }
        "magic" => {
            if let Some(dir) = opt("extract") {
                for p in magic::extract(&d, Path::new(dir))? {
                    eprintln!("wrote {}", p.display())
                }
            }
            report(
                magic::scan(&d)
                    .into_iter()
                    .map(|f| magic_row(f, json))
                    .collect(),
                json,
            )
        }
        _ => unreachable!(),
    }
    Ok(())
}
fn main() {
    if let Err(e) = run() {
        eprintln!("ctfkit: {e}");
        std::process::exit(2)
    }
}
