//! usb-relay — decode USB URB records from capture-usb.bt (eBPF) into
//! fastboot / MediaTek preloader frames.
//!
//! Input line: `USB <ts_ns> dev=<n> ep=<n> <in|out> len=<n> b0 b1 b2 b3 b4 b5 b6 b7`
//! Output:     `<t_us> dev<dev> ep<ep><dir> len=<len> <CLASS> <detail>`

use std::env;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Write};

#[derive(Debug, Clone, PartialEq)]
pub struct Event {
    pub ts_ns: u64,
    pub dev: i32,
    pub ep: u8,
    pub dir: String,
    pub len: u32,
    pub head: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Class {
    FastbootCmd(String),
    FastbootResp(&'static str),
    MtkHandshake,
    MtkBrom,
    Empty,
    Unknown,
}

impl Class {
    pub fn name(&self) -> &'static str {
        match self {
            Class::FastbootCmd(_) => "FB-CMD",
            Class::FastbootResp(_) => "FB-RESP",
            Class::MtkHandshake => "MTK-HANDSHAKE",
            Class::MtkBrom => "MTK-BROM",
            Class::Empty => "EMPTY",
            Class::Unknown => "UNKNOWN",
        }
    }
    pub fn detail(&self) -> String {
        match self {
            Class::FastbootCmd(s) => s.clone(),
            Class::FastbootResp(s) => (*s).to_string(),
            _ => String::new(),
        }
    }
}

pub fn parse_line(line: &str) -> Option<Event> {
    let line = line.trim_end_matches(['\r', '\n']);
    let rest = line.strip_prefix("USB ")?;
    let mut it = rest.split_whitespace();
    let ts_ns: u64 = it.next()?.parse().ok()?;
    let dev: i32 = it.next()?.strip_prefix("dev=")?.parse().ok()?;
    let ep: u8 = it.next()?.strip_prefix("ep=")?.parse().ok()?;
    let dir = it.next()?.to_string();
    if dir != "in" && dir != "out" {
        return None;
    }
    let len: u32 = it.next()?.strip_prefix("len=")?.parse().ok()?;
    let mut head = Vec::new();
    for _ in 0..8 {
        match it.next() {
            Some(t) => head.push(t.parse().ok()?),
            None => break,
        }
    }
    Some(Event { ts_ns, dev, ep, dir, len, head })
}

const FB_CMDS: [&str; 9] = [
    "getvar:", "download:", "flash:", "erase:", "oem ", "reboot", "continue", "powerdown",
    "set_active",
];
const FB_RESP: [&str; 4] = ["OKAY", "FAIL", "DATA", "INFO"];

pub fn classify(ev: &Event) -> Class {
    if ev.head.starts_with(&[0x0a, 0x50, 0x05, 0x00]) {
        return Class::MtkHandshake;
    }
    if ev.head.starts_with(&[0x5f, 0x4c, 0xd5, 0x5f]) {
        return Class::MtkBrom;
    }
    if ev.len == 0 {
        return Class::Empty;
    }
    let ascii: String = ev
        .head
        .iter()
        .take_while(|b| **b >= 0x20 && **b < 0x7f)
        .map(|b| *b as char)
        .collect();
    for r in FB_RESP {
        if ascii.starts_with(r) {
            return Class::FastbootResp(r);
        }
    }
    for c in FB_CMDS {
        if ascii.starts_with(c) {
            return Class::FastbootCmd(ascii);
        }
    }
    Class::Unknown
}

pub fn hex(head: &[u8]) -> String {
    head.iter().map(|b| format!("{:02x}", b)).collect::<Vec<_>>().join(" ")
}

fn json_escape(s: &str) -> String {
    s.chars()
        .flat_map(|c| match c {
            '"' => "\\\"".chars().collect::<Vec<_>>(),
            '\\' => "\\\\".chars().collect(),
            c if (c as u32) < 0x20 => format!("\\u{:04x}", c as u32).chars().collect(),
            c => vec![c],
        })
        .collect()
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let jsonl = args.iter().any(|a| a == "--jsonl");
    let summary = args.iter().any(|a| a == "--summary");
    let out_idx = args.iter().position(|a| a == "-o");
    let out_path = out_idx.and_then(|i| args.get(i + 1)).cloned();
    let input = args
        .iter()
        .enumerate()
        .find(|(i, a)| {
            !a.starts_with('-') && Some(*i) != out_idx.map(|j| j + 1)
        })
        .map(|(_, a)| a.clone());

    let reader: Box<dyn BufRead> = match input {
        Some(p) => match File::open(&p) {
            Ok(f) => Box::new(BufReader::new(f)),
            Err(e) => {
                eprintln!("relay: cannot open {p}: {e}");
                std::process::exit(2);
            }
        },
        None => Box::new(BufReader::new(io::stdin())),
    };

    let mut out: Box<dyn Write> = match out_path {
        Some(p) => match File::create(&p) {
            Ok(f) => Box::new(io::BufWriter::new(f)),
            Err(e) => {
                eprintln!("relay: cannot write {p}: {e}");
                std::process::exit(2);
            }
        },
        None => Box::new(io::stdout()),
    };

    let (mut n, mut fb, mut mtk, mut unknown) = (0u64, 0u64, 0u64, 0u64);
    for line in reader.lines() {
        let Ok(line) = line else { continue };
        let Some(ev) = parse_line(&line) else { continue };
        let cls = classify(&ev);
        n += 1;
        match cls {
            Class::FastbootCmd(_) | Class::FastbootResp(_) => fb += 1,
            Class::MtkHandshake | Class::MtkBrom => mtk += 1,
            Class::Unknown => unknown += 1,
            Class::Empty => {}
        }
        if jsonl {
            let d = cls.detail();
            let _ = writeln!(
                out,
                "{{\"t_us\":{},\"dev\":{},\"ep\":{},\"dir\":\"{}\",\"len\":{},\"class\":\"{}\",\"detail\":\"{}\",\"hex\":\"{}\"}}",
                ev.ts_ns / 1000,
                ev.dev,
                ev.ep,
                ev.dir,
                ev.len,
                cls.name(),
                json_escape(&d),
                hex(&ev.head)
            );
        } else {
            let d = cls.detail();
            let _ = writeln!(
                out,
                "{:>12} dev{} ep{}{:<3} len={:<6} {:<14} {}",
                ev.ts_ns / 1000,
                ev.dev,
                ev.ep,
                ev.dir,
                ev.len,
                cls.name(),
                d
            );
        }
    }
    if summary {
        let _ = writeln!(
            out,
            "summary: {n} urbs, {fb} fastboot, {mtk} mtk, {unknown} unknown"
        );
    }
    let _ = out.flush();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_record() {
        let ev = parse_line("USB 123456789 dev=12 ep=1 out len=9 103 101 116 118 97 114 58 49").unwrap();
        assert_eq!(ev.ts_ns, 123456789);
        assert_eq!(ev.dev, 12);
        assert_eq!(ev.ep, 1);
        assert_eq!(ev.dir, "out");
        assert_eq!(ev.len, 9);
        assert_eq!(ev.head, b"getvar:1".to_vec());
        assert_eq!(classify(&ev), Class::FastbootCmd("getvar:1".into()));
    }

    #[test]
    fn detects_mtk_handshake_even_with_newline_first() {
        let ev = parse_line("USB 5 dev=1 ep=0 out len=4 10 80 5 0 0 0 0 0").unwrap();
        assert_eq!(classify(&ev), Class::MtkHandshake);
    }

    #[test]
    fn detects_brom_and_responses() {
        let brom = parse_line("USB 6 dev=1 ep=0 in len=4 95 76 213 95 0 0 0 0").unwrap();
        assert_eq!(classify(&brom), Class::MtkBrom);
        let okay = parse_line("USB 7 dev=2 ep=1 in len=4 79 75 65 89 0 0 0 0").unwrap();
        assert_eq!(classify(&okay), Class::FastbootResp("OKAY"));
        let empty = parse_line("USB 8 dev=2 ep=1 out len=0 0 0 0 0 0 0 0 0").unwrap();
        assert_eq!(classify(&empty), Class::Empty);
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse_line("garbage").is_none());
        assert!(parse_line("USB x dev=1 ep=0 out len=1 0 0 0 0 0 0 0 0").is_none());
    }

    #[test]
    fn hex_format() {
        assert_eq!(hex(&[0x0a, 0xff, 0x00]), "0a ff 00");
    }
}
