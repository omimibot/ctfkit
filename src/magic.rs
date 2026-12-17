//! Signature scanning and conservative file carving.
use std::{
    fs,
    io::{self, Write},
    path::{Component, Path, PathBuf},
};
/// One signature and its available extent.
#[derive(Debug)]
pub struct Finding {
    /// Byte offset.
    pub offset: usize,
    /// Recognized format.
    pub kind: &'static str,
    /// Exclusive end, or EOF when unknown.
    pub end: usize,
    /// Whether an end marker or size was found.
    pub bounded: bool,
    /// PNG metadata and other observations.
    pub details: Vec<String>,
    /// Bytes after a recognized terminator.
    pub trailing: usize,
}
const SIGS: &[(&[u8], &str)] = &[
    (b"\x89PNG\r\n\x1a\n", "PNG"),
    (b"\xff\xd8", "JPEG"),
    (b"GIF87a", "GIF"),
    (b"GIF89a", "GIF"),
    (b"%PDF-", "PDF"),
    (b"PK\x03\x04", "ZIP"),
    (b"PK\x05\x06", "EOCD"),
    (b"\x1f\x8b\x08", "GZIP"),
    (b"BZh", "BZIP2"),
    (b"\xfd7zXZ\0", "XZ"),
    (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"ustar", "TAR"),
    (b"\x7fELF", "ELF"),
    (b"MZ", "PE"),
    (b"SQLite format 3\0", "SQLite3"),
    (b"Salted__", "OpenSSL"),
    (b"\xd4\xc3\xb2\xa1", "PCAP"),
    (b"\xa1\xb2\xc3\xd4", "PCAP"),
    (b"\xa1\xb2\x3c\x4d", "PCAP"),
    (b"\x4d\x3c\xb2\xa1", "PCAP"),
    (b"\x0a\x0d\x0d\x0a", "PCAPNG"),
    (b"RIFF", "WAV"),
    (b"OggS", "OGG"),
    (b"Rar!\x1a\x07", "RAR"),
    (b"BM", "BMP"),
    (b"fLaC", "FLAC"),
    (b"\x78\x01", "Zlib"),
    (b"\x78\x5e", "Zlib"),
    (b"\x78\x9c", "Zlib"),
    (b"\x78\xda", "Zlib"),
];
fn le(d: &[u8], i: usize) -> Option<usize> {
    Some(u32::from_le_bytes(d.get(i..i + 4)?.try_into().ok()?) as usize)
}
fn be(d: &[u8]) -> usize {
    u32::from_be_bytes(d[..4].try_into().unwrap()) as usize
}
fn png(d: &[u8], details: &mut Vec<String>) -> Option<usize> {
    let mut i = 8;
    while let Some(h) = d.get(i..i + 8) {
        let n = be(h);
        let end = i.checked_add(n)?.checked_add(12)?;
        let chunk = d.get(i..end)?;
        let payload = &chunk[8..8 + n];
        match &h[4..] {
            b"IHDR" if n >= 8 => {
                details.push(format!("IHDR {}x{}", be(payload), be(&payload[4..])))
            }
            tag @ (b"tEXt" | b"iTXt" | b"zTXt") => {
                let label = String::from_utf8_lossy(tag);
                let mut fields = payload.splitn(2, |&b| b == 0);
                let key = String::from_utf8_lossy(fields.next()?);
                let body = fields.next().unwrap_or_default();
                let text = match tag {
                    b"zTXt" => format!("compressed ({} bytes)", body.len()),
                    b"iTXt" if body.first() == Some(&1) => {
                        format!("compressed ({} bytes)", body.len())
                    }
                    b"iTXt" => String::from_utf8_lossy(
                        body.get(2..)
                            .unwrap_or_default()
                            .splitn(3, |&b| b == 0)
                            .nth(2)
                            .unwrap_or_default(),
                    )
                    .into_owned(),
                    _ => String::from_utf8_lossy(body).into_owned(),
                };
                details.push(format!("{label} {key}={text}"))
            }
            b"IEND" if n == 0 => return Some(end),
            _ => (),
        }
        i = end
    }
    None
}
fn eocd(d: &[u8]) -> Option<usize> {
    let h = d.get(..22)?;
    let n = 22 + u16::from_le_bytes([h[20], h[21]]) as usize;
    (n <= d.len()).then_some(n)
}
/// Locate embedded signatures. A signature alone does not establish validity.
pub fn scan(data: &[u8]) -> Vec<Finding> {
    let mut out = vec![];
    let mut zip_end = 0;
    // Skip most bytes with a single lookup, even on large file images.
    let mut signatures: [Vec<_>; 256] = std::array::from_fn(|_| Vec::new());
    for &(sig, kind) in SIGS {
        signatures[sig[0] as usize].push((sig, kind));
    }
    for i in 0..data.len() {
        let d = &data[i..];
        let Some(&(_, kind)) = signatures[d[0] as usize]
            .iter()
            .find(|(sig, _)| d.starts_with(sig))
        else {
            continue;
        };
        let mut details = vec![];
        let mut offset = i;
        let size = match kind {
            "PNG" => png(d, &mut details),
            "JPEG" => d.windows(2).position(|w| w == b"\xff\xd9").map(|j| j + 2),
            "ZIP" => {
                if i >= zip_end {
                    zip_end = d
                        .windows(4)
                        .enumerate()
                        .find_map(|(j, w)| {
                            if w == b"PK\x05\x06" {
                                eocd(&d[j..]).map(|n| i + j + n)
                            } else {
                                None
                            }
                        })
                        .unwrap_or(data.len() + 1)
                }
                Some(zip_end - i)
            }
            "EOCD" => eocd(d),
            "TAR" => {
                if i < 257 {
                    continue;
                }
                offset -= 257;
                None
            }
            "PE" => {
                if le(d, 60)
                    .and_then(|j| d.get(j..))
                    .filter(|s| s.starts_with(b"PE\0\0"))
                    .is_none()
                {
                    continue;
                }
                None
            }
            "WAV" => {
                if d.get(8..12) != Some(b"WAVE") {
                    continue;
                }
                le(d, 4).and_then(|n| n.checked_add(8)).filter(|&n| n >= 12)
            }
            "BMP" => le(d, 2).filter(|&n| n >= 14),
            "PDF" => d.windows(5).position(|w| w == b"%%EOF").map(|j| j + 5),
            _ => None,
        }
        .filter(|&n| n <= d.len());
        let end = size.map_or(data.len(), |n| offset + n);
        out.push(Finding {
            kind,
            offset,
            end,
            bounded: size.is_some(),
            details,
            trailing: if matches!(kind, "PNG" | "JPEG" | "ZIP" | "EOCD") {
                data.len() - end
            } else {
                0
            },
        })
    }
    out.sort_by_key(|f| f.offset);
    out
}
fn destination(dir: &Path) -> io::Result<()> {
    if dir.components().any(|c| c == Component::ParentDir) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "parent traversal refused",
        ));
    }
    let mut p = PathBuf::new();
    for c in dir.components() {
        p.push(c);
        if matches!(c, Component::Prefix(_) | Component::RootDir) {
            continue;
        }
        if let Err(e) = fs::create_dir(&p) {
            if e.kind() != io::ErrorKind::AlreadyExists {
                return Err(e);
            }
        }
        let m = fs::symlink_metadata(&p)?;
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if m.file_attributes() & 0x400 != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "reparse point refused",
                ));
            }
        }
        if !m.is_dir() || m.is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unsafe destination",
            ));
        }
    }
    if dir.as_os_str().is_empty() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(())
}
/// Carve into a trusted directory tree with no symlinks or concurrent writers.
/// Existing filenames are never overwritten. Unknown extents run to EOF.
pub fn extract(data: &[u8], dir: &Path) -> io::Result<Vec<PathBuf>> {
    destination(dir)?;
    let mut paths = vec![];
    let mut tails = std::collections::HashSet::new();
    let mut archive_end = 0;
    for f in scan(data) {
        if matches!(f.kind, "ZIP" | "EOCD") {
            if f.offset < archive_end {
                continue;
            }
            archive_end = f.end;
        }
        let mut save = |offset: usize, kind: &str, bytes: &[u8]| -> io::Result<()> {
            let path = dir.join(format!("{offset:08x}.{}", kind.to_ascii_lowercase()));
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)?
                .write_all(bytes)?;
            paths.push(path);
            Ok(())
        };
        save(f.offset, f.kind, &data[f.offset..f.end])?;
        if f.trailing > 0 && tails.insert(f.end) {
            save(f.end, "trailing.bin", &data[f.end..])?
        }
    }
    Ok(paths)
}
