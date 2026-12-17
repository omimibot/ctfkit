use ctfkit::{hex, magic, strings};
use std::{fs, path::PathBuf, process::Command};
struct Temp(PathBuf);
impl Temp {
    fn new(label: &str) -> Self {
        let p = std::env::temp_dir().join(format!("ctfkit-{}-{label}", std::process::id()));
        fs::create_dir(&p).unwrap();
        Self(p)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap()
    }
}
fn run(args: &[&str]) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_ctfkit"))
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{args:?} {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}
fn chunk(buf: &mut Vec<u8>, name: &[u8], payload: &[u8]) {
    buf.extend((payload.len() as u32).to_be_bytes());
    buf.extend(name);
    buf.extend(payload);
    buf.extend([0; 4])
}
#[test]
fn png() {
    let temp = Temp::new("png");
    let mut d = b"pad\x89PNG\r\n\x1a\n".to_vec();
    chunk(&mut d, b"IHDR", &[0, 0, 0, 3, 0, 0, 0, 5, 8, 2, 0, 0, 0]);
    chunk(&mut d, b"tEXt", b"key\0flag{\"abc\"}");
    chunk(&mut d, b"iTXt", b"title\0\0\0en\0\0hello");
    chunk(&mut d, b"zTXt", b"private\0\0xyz");
    chunk(&mut d, b"IEND", b"");
    let end = d.len();
    d.extend(b"tail");
    let src = temp.0.join("test");
    fs::write(&src, &d).unwrap();
    let dest = temp.0.join("out");
    let json = run(&[
        "magic",
        src.to_str().unwrap(),
        "--extract",
        dest.to_str().unwrap(),
        "--format",
        "json",
    ]);
    for expected in [
        "\"offset\":3",
        "IHDR 3x5",
        "tEXt key=flag{\\\"abc\\\"}",
        "iTXt title=hello",
        "zTXt private=compressed",
        "\"trailing\":4",
    ] {
        assert!(json.contains(expected), "{json}")
    }
    assert_eq!(fs::read(dest.join("00000003.png")).unwrap(), d[3..end]);
    assert_eq!(
        fs::read(dest.join(format!("{end:08x}.trailing.bin"))).unwrap(),
        b"tail"
    );
    assert!(magic::extract(&d, &dest).is_err());
    assert!(magic::extract(&d, &dest.join("../bad")).is_err())
}
#[cfg(unix)]
#[test]
fn symlinks() {
    let t = Temp::new("link");
    let link = t.0.join("link");
    std::os::unix::fs::symlink(&t.0, &link).unwrap();
    assert!(magic::extract(b"GIF89a", &link.join("bad")).is_err());
    assert!(!t.0.join("bad").exists())
}
#[test]
fn zip_jpeg() {
    let mut d = b"PK\x03\x04testPK\x05\x06".to_vec();
    d.extend([0; 16]);
    d.extend(b"\x03\0abcjunk");
    let hits = magic::scan(&d);
    assert_eq!(hits.len(), 2);
    assert!(hits.iter().all(|h| h.trailing == 4));
    let t = Temp::new("zip");
    let files = magic::extract(&d, &t.0).unwrap();
    assert_eq!(files.len(), 2);
    assert_eq!(fs::read(&files[1]).unwrap(), b"junk");
    assert_eq!(magic::scan(b"\xff\xd8data\xff\xd9abc")[0].trailing, 3)
}
#[test]
fn signatures() {
    let mut d = vec![0; 300];
    d[..2].copy_from_slice(b"MZ");
    assert!(magic::scan(&d).is_empty());
    d[60] = 64;
    d[64..68].copy_from_slice(b"PE\0\0");
    d[260..265].copy_from_slice(b"ustar");
    let hits = magic::scan(&d);
    assert_eq!(hits[0].kind, "PE");
    assert_eq!(hits[1].offset, 3);
    for short in [
        b"\x89PNG\r\n\x1a\n\xff\xff\xff\xffIHDR".as_slice(),
        b"PK\x05\x06",
        b"PK\x03\x04",
    ] {
        assert!(!magic::scan(short)[0].bounded)
    }
}
#[test]
fn strings_and_offsets() {
    let mut d = vec![0];
    d.extend("HTB{wide}🎯".encode_utf16().flat_map(u16::to_le_bytes));
    d.extend([0, 0]);
    d.extend(b"ZmxhZ3thYmN9");
    let h = strings::extract(&d, 4, "all", None, true);
    assert!(h
        .iter()
        .any(|x| x.encoding == "utf16le" && x.offset == 1 && x.text == "HTB{wide}🎯" && x.matched));
    assert!(h
        .iter()
        .any(|x| x.decoded.as_ref().is_some_and(|(_, s)| s == "flag{abc}")));
    let be: Vec<_> = "xyz{hello}"
        .encode_utf16()
        .flat_map(u16::to_be_bytes)
        .collect();
    assert!(strings::extract(&be, 4, "utf16be", Some("XYZ{"), false)[0].matched);
    let t = Temp::new("strings");
    let p = t.0.join("input");
    fs::write(&p, d).unwrap();
    assert!(run(&[
        "strings",
        p.to_str().unwrap(),
        "--decode-hits",
        "--format",
        "json"
    ])
    .contains("\"decoded\":\"b64d -> flag{abc}\""))
}
#[test]
fn entropy_and_hex() {
    let mut d = vec![0; 256];
    d.extend(0..=255);
    assert_eq!(hex::entropy(&d[..256]), 0.);
    assert_eq!(hex::entropy(&d[256..]), 8.);
    let t = Temp::new("entropy");
    let p = t.0.join("input");
    fs::write(&p, d).unwrap();
    let file = p.to_str().unwrap();
    assert!(run(&["entropy", file, "--format", "json"]).contains("\"high_offsets\":[256]"));
    assert_eq!(
        run(&["hex", file, "--offset", "0x141", "--length", "3", "--width", "3"]),
        "00000141  41 42 43  |ABC|\n"
    )
}
#[test]
fn commands() {
    assert_eq!(
        run(&["hash", "--text", "abc", "--algo", "md5", "--format", "json"]).trim(),
        r#"{"md5":"900150983cd24fb0d6963f7d28e17f72"}"#
    );
    assert_eq!(run(&["chain", "from_hex|b64d|rot13", "53476b3d"]), "Uv");
    assert!(run(&["decode", "ZmxhZ3thYmN9", "--format", "json"]).contains("\"text\":\"flag{abc}\""));
    assert_eq!(
        run(&["xor", "--hex-key", "42", "ABC", "--format", "json"]).trim(),
        r#"{"hex":"030001"}"#
    )
}
