//! Lock-light event queue -> one writer thread -> `events.jsonl` + per-socket streams.
//!
//! Output dir: %TEMP%\air-hook\<pid>-<ts>\  (override with AIR_HOOK_OUT)
//!   events.jsonl      one JSON object per line (status, connect/close, frame, chunk index)
//!   s<handle>-tx.bin  raw bytes sent on socket <handle>, in order
//!   s<handle>-rx.bin  raw bytes received on socket <handle>, in order
//! `off`/`n` in the jsonl cut a .bin back into individual send()/recv() calls.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::frame::Stream;

pub enum Event {
    Status(&'static str, String),
    Connect(usize, String),
    Tx(usize, Vec<u8>),
    Rx(usize, Vec<u8>),
    Close(usize),
}

static TX: OnceLock<Sender<Event>> = OnceLock::new();

pub fn init() {
    let (tx, rx) = channel::<Event>();
    let _ = TX.set(tx);
    let dir = out_dir();
    let _ = std::fs::create_dir_all(&dir);
    let _ = std::thread::Builder::new()
        .name("air-hook-writer".into())
        .spawn(move || writer(dir, rx));
}

pub fn out_dir() -> PathBuf {
    if let Ok(p) = std::env::var("AIR_HOOK_OUT") {
        if !p.trim().is_empty() {
            return PathBuf::from(p.trim());
        }
    }
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    std::env::temp_dir()
        .join("air-hook")
        .join(format!("{}-{}", std::process::id(), ts))
}

/// Enqueue from a hook. Never blocks; drops the event if the writer is gone.
pub fn push(ev: Event) {
    if let Some(tx) = TX.get() {
        let _ = tx.send(ev);
    }
}

pub fn log_status(kind: &'static str, msg: impl Into<String>) {
    push(Event::Status(kind, msg.into()));
}

fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn json_str(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

/// One frame line: jsonl on disk + live UI. The UI also receives the frame bytes as hex
/// (kept server-side, never mixed into the record) for the "raw" view.
fn emit(idx: &mut Option<File>, f: &crate::frame::Frame, dir: &str, s: usize, t: f64) {
    let line = f.to_json(dir, s, t);
    if let Some(file) = idx.as_mut() {
        let _ = file.write_all(line.as_bytes());
    }
    let hex = f
        .wire()
        .map(|w| w.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" "))
        .unwrap_or_default();
    crate::server::publish(&line, hex);
}


fn writer(dir: PathBuf, rx: Receiver<Event>) {
    let _ = std::fs::create_dir_all(&dir);
    let mut idx = OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("events.jsonl"))
        .ok();

    // (socket, is_tx) -> (file, bytes written so far)
    let mut files: HashMap<(String, bool), (File, u64)> = HashMap::new();
    // game-protocol framing state per socket, per direction
    let mut streams: HashMap<(usize, bool), Stream> = HashMap::new();

    while let Ok(ev) = rx.recv() {
        let t = now();
        let line = match ev {
            Event::Status(kind, msg) => {
                format!("{{\"t\":{t:.3},\"ev\":\"status\",\"kind\":\"{kind}\",\"msg\":{}}}\n", json_str(&msg))
            }
            Event::Connect(s, peer) => {
                format!("{{\"t\":{t:.3},\"ev\":\"connect\",\"s\":{s},\"peer\":{}}}\n", json_str(&peer))
            }
            Event::Close(s) => {
                files.remove(&(format!("s{s}"), true));
                files.remove(&(format!("s{s}"), false));
                streams.remove(&(s, true));
                streams.remove(&(s, false));
                format!("{{\"t\":{t:.3},\"ev\":\"close\",\"s\":{s}}}\n")
            }
            Event::Tx(s, data) => {
                // Always feed the framer so pause/resume never desyncs the stream.
                let extra = streams.entry((s, true)).or_insert_with(|| Stream::new(true)).push(&data);
                if extra.iter().any(|f| matches!(f, crate::frame::Frame::Uplink { .. })) {
                    crate::hooks::GAME_SOCK.store(s, std::sync::atomic::Ordering::Release);
                }
                if crate::server::running() {
                    for f in &extra {
                        emit(&mut idx, f, "tx", s, t);
                    }
                    record(&mut files, &dir, "tx", s, data, t)
                } else {
                    String::new()
                }
            }
            Event::Rx(s, data) => {
                let extra = streams.entry((s, false)).or_insert_with(|| Stream::new(false)).push(&data);
                if extra.iter().any(|f| matches!(f, crate::frame::Frame::Downlink { .. })) {
                    crate::hooks::GAME_SOCK.store(s, std::sync::atomic::Ordering::Release);
                }
                if crate::server::running() {
                    for f in &extra { emit(&mut idx, f, "rx", s, t); }
                    record(&mut files, &dir, "rx", s, data, t)
                } else {
                    String::new()
                }
            }
        };
        if let Some(f) = idx.as_mut() {
            let _ = f.write_all(line.as_bytes());
        }
    }
}

/// Append one chunk to s<socket>-tx/rx.bin and return its index line.
fn record(files: &mut HashMap<(String, bool), (File, u64)>, dir: &PathBuf, dir_s: &str, s: usize, data: Vec<u8>, t: f64) -> String {
    let tx = dir_s == "tx";
    let entry = files.entry((format!("s{s}"), tx)).or_insert_with(|| {
        let f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join(format!("s{s}-{dir_s}.bin")))
            .unwrap_or_else(|_| File::create(std::env::temp_dir().join("air-hook-fallback.bin")).unwrap());
        (f, 0)
    });
    let off = entry.1;
    let _ = entry.0.write_all(&data);
    entry.1 += data.len() as u64;
    format!(
        "{{\"t\":{t:.3},\"ev\":\"{dir_s}\",\"s\":{s},\"n\":{},\"off\":{off}}}\n",
        data.len()
    )
}
