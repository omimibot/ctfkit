//! Hexadecimal rendering and Shannon entropy.
use std::fmt::Write;
/// Lowercase hexadecimal.
pub fn encode(data: &[u8]) -> String {
    const DIGITS: &[u8] = b"0123456789abcdef";
    let mut out = String::with_capacity(data.len() * 2);
    for &b in data {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 15) as usize] as char)
    }
    out
}
/// Render rows starting at the given file offset.
pub fn dump(data: &[u8], offset: usize, width: usize) -> String {
    let mut out = String::new();
    let width = width.clamp(1, 256);
    for (i, row) in data.chunks(width).enumerate() {
        write!(out, "{:08x}  ", offset.saturating_add(i * width)).unwrap();
        for b in row {
            write!(out, "{b:02x} ").unwrap()
        }
        out.push_str(&"   ".repeat(width - row.len()));
        out.push_str(" |");
        for &b in row {
            out.push(if (32..127).contains(&b) {
                b as char
            } else {
                '.'
            })
        }
        out.push_str("|\n");
    }
    out
}
/// Empirical bits per byte, defined as zero for empty input.
pub fn entropy(data: &[u8]) -> f64 {
    let mut counts = [0usize; 256];
    for &b in data {
        counts[b as usize] += 1
    }
    counts
        .iter()
        .filter(|&&n| n > 0)
        .map(|&n| {
            let p = n as f64 / data.len() as f64;
            -p * p.log2()
        })
        .sum::<f64>()
        .clamp(0., 8.)
}
/// ASCII plot for block entropies.
pub fn sparkline(values: &[f64]) -> String {
    values
        .iter()
        .map(|v| b" .:-=+*#%@"[(v.clamp(0., 8.) * 9. / 8.).round() as usize] as char)
        .collect()
}
