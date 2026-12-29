//! Intercept (Burp-style): hold game-protocol plaintext chunks on the game socket until the UI
//! decides. tx (ws2_32 send) can be forwarded or dropped; rx (ws2_32 recv) can additionally be
//! edited frame by frame (downlink cmd 1 = AMF3 object) before it reaches the game.
//!
//! The hooks run on the game's own network thread, so "held" means that thread is parked
//! (the game freezes on that socket) until the UI answers, intercept is switched off, or no
//! UI is connected (then nothing is ever held).

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};

use crate::frame::Frame;

pub static TX_ON: AtomicBool = AtomicBool::new(false);
pub static RX_ON: AtomicBool = AtomicBool::new(false);

pub fn tx_enabled() -> bool {
    TX_ON.load(Ordering::Acquire)
}
pub fn rx_enabled() -> bool {
    RX_ON.load(Ordering::Acquire)
}

#[derive(Clone)]
pub struct FrameView {
    pub start: usize,
    pub end: usize,
    /// frame.rs JSON line (without trailing newline)
    pub json: String,
    /// downlink cmd 1 whose payload decodes as AMF3: editable
    pub amf: Option<String>,
}

pub struct Held {
    pub id: u64,
    pub dir: &'static str,
    pub t: f64,
    pub sock: usize,
    pub raw: Vec<u8>,
    pub head: usize, // bytes before the first complete frame (mid-frame carry)
    pub frames: Vec<FrameView>,
    pub decision: Option<Option<Vec<u8>>>, // None: undecided; Some(None): drop; Some(Some): forward these bytes
}

#[derive(Clone)]
pub struct LogEntry {
    pub id: u64,
    pub dir: &'static str,
    pub action: &'static str,
    pub t: f64,
    pub len: usize,
    pub detail: String,
}

struct St {
    held: Vec<Held>,
    log: VecDeque<LogEntry>,
    next_id: u64,
    stash: HashMap<usize, VecDeque<u8>>,
}

static ST: Mutex<Option<Arc<(Mutex<St>, Condvar)>>> = Mutex::new(None);

fn shared() -> Arc<(Mutex<St>, Condvar)> {
    let mut g = ST.lock().unwrap_or_else(|e| e.into_inner());
    g.get_or_insert_with(|| Arc::new((Mutex::new(St { held: Vec::new(), log: VecDeque::new(), next_id: 1, stash: HashMap::new() }), Condvar::new()))).clone()
}

fn now() -> f64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

fn hex(b: &[u8], max: usize) -> String {
    b.iter().take(max).map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(" ")
}

/// Split a chunk into complete frames. `carry` = bytes at the start that belong to a frame
/// begun in a previous chunk. Returns (frames, new carry for the trailing partial frame).
fn split(uplink: bool, data: &[u8], carry: usize) -> (Vec<(usize, usize, Frame)>, usize) {
    let mut out = Vec::new();
    let mut o = carry.min(data.len());
    if data.first() == Some(&b'<') {
        return (out, 0); // policy file exchange: opaque text
    }
    loop {
        if data.len() - o < 4 {
            break;
        }
        let len = u32::from_be_bytes([data[o], data[o + 1], data[o + 2], data[o + 3]]) as usize;
        let total = 4 + len;
        if len == 0 || len > (16 << 20) || data.len() - o < total {
            break;
        }
        let f = if uplink {
            let rest = &data[o + 4..o + total];
            let key = [rest[0], rest[1], rest[2], rest[3]];
            let body: Vec<u8> = rest[4..].iter().enumerate().map(|(i, b)| b ^ key[i & 3]).collect();
            Frame::Uplink { packet: u32::from_be_bytes(key), body }
        } else {
            Frame::Downlink { body: data[o + 4..o + total].to_vec() }
        };
        out.push((o, o + total, f));
        o += total;
    }
    (out, data.len() - o)
}

static CARRY: Mutex<Option<HashMap<(usize, &'static str), usize>>> = Mutex::new(None);

fn carry_of(sock: usize, dir: &'static str) -> usize {
    let mut g = CARRY.lock().unwrap_or_else(|e| e.into_inner());
    g.get_or_insert_with(HashMap::new).get(&(sock, dir)).copied().unwrap_or(0)
}

fn set_carry(sock: usize, dir: &'static str, n: usize) {
    let mut g = CARRY.lock().unwrap_or_else(|e| e.into_inner());
    g.get_or_insert_with(HashMap::new).insert((sock, dir), n);
}

fn describe(dir: &'static str, sock: usize, raw: &[u8], carry: usize) -> (usize, Vec<FrameView>, usize) {
    let uplink = dir == "tx";
    let (frames, new_carry) = split(uplink, raw, carry);
    let head = frames.first().map(|(s, _, _)| *s).unwrap_or(raw.len());
    let t = now();
    let views = frames
        .into_iter()
        .map(|(s, e, f)| {
            let json = f.to_json(dir, sock, t).trim_end().to_string();
            let amf = match &f {
                Frame::Downlink { body } if body.first() == Some(&1) && body.len() > 1 => {
                    crate::amf3_edit::decode(&body[1..]).ok().map(|(v, _)| crate::amf3_edit::to_json(&v))
                }
                _ => None,
            };
            FrameView { start: s, end: e, json, amf }
        })
        .collect();
    (head, views, new_carry)
}

fn item_json(h: &Held) -> String {
    let frames: Vec<String> = h
        .frames
        .iter()
        .map(|f| {
            format!(
                "{{\"start\":{},\"end\":{},\"json\":{},\"editable\":{},\"amf\":{}}}",
                f.start,
                f.end,
                f.json,
                f.amf.is_some(),
                f.amf.as_ref().map(|a| crate::amf3_edit::json_str(a)).unwrap_or_else(|| "null".into())
            )
        })
        .collect();
    format!(
        "{{\"id\":{},\"dir\":\"{}\",\"t\":{:.3},\"s\":{},\"len\":{},\"head\":{},\"frames\":[{}],\"hex\":\"{}\"}}",
        h.id,
        h.dir,
        h.t,
        h.sock,
        h.raw.len(),
        h.head,
        frames.join(","),
        hex(&h.raw, 512)
    )
}

pub fn state_json() -> String {
    let sh = shared();
    let g = sh.0.lock().unwrap_or_else(|e| e.into_inner());
    let held: Vec<String> = g.held.iter().map(item_json).collect();
    let log: Vec<String> = g
        .log
        .iter()
        .map(|l| format!("{{\"id\":{},\"dir\":\"{}\",\"action\":\"{}\",\"t\":{:.3},\"len\":{},\"detail\":{}}}", l.id, l.dir, l.action, l.t, l.len, crate::amf3_edit::json_str(&l.detail)))
        .collect();
    format!(
        "{{\"tx\":{},\"rx\":{},\"held\":[{}],\"log\":[{}]}}",
        tx_enabled(),
        rx_enabled(),
        held.join(","),
        log.join(",")
    )
}

fn publish() {
    crate::server::publish_intercept(state_json());
}

/// Called by the hook with the plaintext chunk. Returns the bytes to deliver (forward) or
/// None to drop. Blocks until the UI decides.
pub fn hold(dir: &'static str, sock: usize, raw: Vec<u8>) -> Option<Vec<u8>> {
    let on = if dir == "tx" { tx_enabled() } else { rx_enabled() };
    if !on || !crate::server::has_subscribers() {
        return Some(raw);
    }
    let carry = carry_of(sock, dir);
    let (head, frames, new_carry) = describe(dir, sock, &raw, carry);
    // nothing worth stopping for (e.g. only WORLD-channel frames): pass through untouched
    if !frames.iter().any(|f| !crate::server::ignored(&f.json)) {
        set_carry(sock, dir, new_carry);
        return Some(raw);
    }
    let sh = shared();
    let id = {
        let mut g = sh.0.lock().unwrap_or_else(|e| e.into_inner());
        let id = g.next_id;
        g.next_id += 1;
        g.held.push(Held { id, dir, t: now(), sock, raw: raw.clone(), head, frames, decision: None });
        id
    };
    publish();
    let mut g = sh.0.lock().unwrap_or_else(|e| e.into_inner());
    loop {
        let decided = g.held.iter().find(|h| h.id == id).and_then(|h| h.decision.clone());
        if let Some(d) = decided {
            let (orig, mut detail) = g.held.iter().find(|h| h.id == id).map(|h| (h.raw.clone(), String::new())).unwrap_or_default();
            let action = if d.is_none() { "drop" } else { "forward" };
            if let Some(b) = &d {
                if b.len() != orig.len() || b[..] != orig[..] {
                    detail = "edited".into();
                }
            }
            g.held.retain(|h| h.id != id);
            g.log.push_front(LogEntry { id, dir, action, t: now(), len: d.as_ref().map(|b| b.len()).unwrap_or(0), detail });
            while g.log.len() > 200 {
                g.log.pop_back();
            }
            set_carry(sock, dir, new_carry);
            drop(g);
            publish();
            return d;
        }
        let still_on = if dir == "tx" { tx_enabled() } else { rx_enabled() };
        if !still_on || !crate::server::has_subscribers() {
            set_carry(sock, dir, new_carry);
            drop(g);
            publish();
            return Some(raw);
        }
        g = sh.1.wait_timeout(g, std::time::Duration::from_millis(200)).unwrap_or_else(|e| e.into_inner()).0;
    }
}

/// Apply a UI decision. `edits` = (frame index, AMF3 JSON text).
pub fn decide(id: u64, action: &str, edits: &[(usize, String)]) -> Result<(), String> {
    let sh = shared();
    let mut g = sh.0.lock().unwrap_or_else(|e| e.into_inner());
    let h = g.held.iter_mut().find(|h| h.id == id).ok_or("no such held item")?;
    if h.decision.is_some() {
        return Err("already decided".into());
    }
    if action == "drop" {
        h.decision = Some(None);
    } else {
        let mut out: Vec<u8> = Vec::with_capacity(h.raw.len() + 64);
        out.extend_from_slice(&h.raw[..h.head]);
        for (i, f) in h.frames.iter().enumerate() {
            let orig = &h.raw[f.start..f.end];
            let e = edits.iter().find(|(k, _)| *k == i);
            let edited = match (e, &f.amf) {
                (Some((_, json)), Some(_)) => {
                    // downlink: [len][cmd=1][AMF3...]
                    let body = &orig[4..];
                    let p = crate::amf3_edit::reencode(&body[1..], json)?;
                    let mut nb = Vec::with_capacity(1 + p.len());
                    nb.push(1);
                    nb.extend_from_slice(&p);
                    let mut fr = Vec::with_capacity(4 + nb.len());
                    fr.extend_from_slice(&(nb.len() as u32).to_be_bytes());
                    fr.extend_from_slice(&nb);
                    fr
                }
                (Some(_), None) => return Err(format!("frame {i} is not editable")),
                _ => orig.to_vec(),
            };
            out.extend_from_slice(&edited);
        }
        out.extend_from_slice(&h.raw[h.frames.last().map(|f| f.end).unwrap_or(h.head)..]);
        h.decision = Some(Some(out));
    }
    drop(g);
    sh.1.notify_all();
    Ok(())
}

pub fn set_enabled(tx: bool, rx: bool) {
    TX_ON.store(tx, Ordering::Release);
    RX_ON.store(rx, Ordering::Release);
    shared().1.notify_all();
    publish();
}

/// Release every held item unchanged.
pub fn release_all() {
    let sh = shared();
    let mut g = sh.0.lock().unwrap_or_else(|e| e.into_inner());
    for h in g.held.iter_mut() {
        if h.decision.is_none() {
            h.decision = Some(Some(h.raw.clone()));
        }
    }
    drop(g);
    sh.1.notify_all();
}

/// Bytes left over from a previous (grown) edited chunk: serve them before touching the socket.
pub fn serve_stash(sock: usize, buf: *mut u8, len: usize) -> Option<usize> {
    let sh = shared();
    let mut g = sh.0.lock().unwrap_or_else(|e| e.into_inner());
    let q = g.stash.get_mut(&sock)?;
    if q.is_empty() {
        return None;
    }
    let mut n = 0usize;
    while n < len {
        let Some(b) = q.front().copied() else { break };
        unsafe { *buf.add(n) = b };
        q.pop_front();
        n += 1;
    }
    if q.is_empty() {
        g.stash.remove(&sock);
    }
    Some(n)
}

pub fn push_stash(sock: usize, data: &[u8]) {
    if data.is_empty() {
        return;
    }
    let sh = shared();
    let mut g = sh.0.lock().unwrap_or_else(|e| e.into_inner());
    g.stash.entry(sock).or_default().extend(data.iter().copied());
}

pub fn forget_socket(sock: usize) {
    let sh = shared();
    let mut g = sh.0.lock().unwrap_or_else(|e| e.into_inner());
    g.stash.remove(&sock);
    drop(g);
    let mut c = CARRY.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(m) = c.as_mut() {
        m.retain(|(k, _), _| *k != sock);
    }
}
