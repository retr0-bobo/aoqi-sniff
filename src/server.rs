//! Tiny HTTP + SSE server on 127.0.0.1:17890 serving the embedded UI.
//!
//!   GET  /                      -> ui/dist/index.html (built from ui/, embedded at compile time)
//!   GET  /events                -> SSE: snapshot {running,total,items}, then one "item" per frame
//!   GET  /raw?id=N              -> {"id":N,"hex":"..."} bytes of one frame (UI raw view)
//!   POST /control {"running":b} -> start / pause recording
//!   POST /clear                 -> drop the record
//!   GET  /intercept             -> Intercept state {tx,rx,held,log}
//!   POST /intercept/toggle      -> {"tx":b,"rx":b}
//!   POST /intercept/decide      -> {"id":N,"action":"forward"|"drop","edits":[{"frame":i,"amf":"<json>"}]}
//!   POST /intercept/release     -> forward every held item unchanged
//!
//! Pause only stops *recording*: bytes still flow through the framer so the stream stays in
//! sync and resume never lands mid-frame.
//!
//! Frame lines containing an "ignored" substring (world chat etc.) are neither recorded nor
//! held by Intercept.

use std::collections::{HashMap, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc::{channel, Sender};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

pub const PORT: u16 = 17890;
const MAX_ITEMS: usize = 500;

const INDEX_HTML: &str = include_str!("../ui/dist/index.html");

struct State {
    running: bool,
    total: u64,
    skipped: u64,
    items: VecDeque<String>,
    /// Frame bytes as hex, by record id (served by GET /raw, not part of the records).
    raw: HashMap<u64, String>,
    subs: Vec<Sender<String>>,
}

/// Substrings that mark a frame line as noise (world chat): not recorded, not held.
const IGNORE: &[&str] = &["\"channel\":\"WORLD\""];

pub fn ignored(line: &str) -> bool {
    IGNORE.iter().any(|p| line.contains(p))
}

static STATE: OnceLock<Arc<Mutex<State>>> = OnceLock::new();

fn state() -> &'static Arc<Mutex<State>> {
    STATE.get_or_init(|| {
        Arc::new(Mutex::new(State {
            running: true,
            total: 0,
            skipped: 0,
            items: VecDeque::new(),
            raw: HashMap::new(),
            subs: Vec::new(),
        }))
    })
}

/// Number of connected UI event streams (Intercept never holds anything without a UI).
pub fn has_subscribers() -> bool {
    state().lock().map(|s| !s.subs.is_empty()).unwrap_or(false)
}

/// Push an arbitrary SSE message (type "intercept") to every connected UI.
pub fn publish_intercept(msg: String) {
    if let Ok(mut s) = state().lock() {
        let m = format!("{{\"type\":\"intercept\",\"state\":{msg}}}");
        s.subs.retain(|tx| tx.send(m.clone()).is_ok());
    }
}

pub fn running() -> bool {
    state().lock().map(|s| s.running).unwrap_or(true)
}

pub fn set_running(v: bool) {
    if let Ok(mut s) = state().lock() {
        s.running = v;
    }
    publish_control();
}

pub fn clear() {
    if let Ok(mut s) = state().lock() {
        s.items.clear();
        s.raw.clear();
        s.total = 0;
        s.skipped = 0;
    }
    // Tell every connected UI that the list is now empty.
    publish_snapshot();
}

fn publish_snapshot() {
    if let Ok(mut s) = state().lock() {
        let msg = snapshot_json(&s);
        s.subs.retain(|tx| tx.send(msg.clone()).is_ok());
    }
}

fn snapshot_json(s: &State) -> String {
    format!(
        "{{\"type\":\"snapshot\",\"running\":{},\"total\":{},\"items\":[{}]}}",
        s.running,
        s.total,
        s.items.iter().cloned().collect::<Vec<_>>().join(",")
    )
}

/// Called by the logger writer for every recorded frame line (`hex` = its bytes on the wire).
pub fn publish(line: &str, hex: String) {
    let line = line.trim_end();
    if ignored(line) {
        if let Ok(mut s) = state().lock() {
            s.skipped += 1;
            let msg = format!("{{\"type\":\"skipped\",\"n\":{}}}", s.skipped);
            s.subs.retain(|tx| tx.send(msg.clone()).is_ok());
        }
        return;
    }
    if let Ok(mut s) = state().lock() {
        s.total += 1;
        // running number (Burp-style "#"), inserted as the first key
        let line = if line.starts_with('{') { format!("{{\"id\":{},{}", s.total, &line[1..]) } else { line.to_string() };
        s.items.push_back(line.clone());
        let id = s.total;
        s.raw.insert(id, hex);
        while s.items.len() > MAX_ITEMS {
            if let Some(old) = s.items.pop_front() {
                s.raw.remove(&id_of(&old));
            }
        }
        let msg = format!("{{\"type\":\"item\",\"item\":{line}}}");
        s.subs.retain(|tx| tx.send(msg.clone()).is_ok());
    }
}

/// Record id at the start of a frame line (`{"id":N,...`).
fn id_of(line: &str) -> u64 {
    line.strip_prefix("{\"id\":")
        .and_then(|r| r.split(|c: char| !c.is_ascii_digit()).next())
        .and_then(|d| d.parse().ok())
        .unwrap_or(0)
}

/// Hex dump of one recorded frame for the UI's raw view: GET /raw?id=N -> {"id":N,"hex":"..."}
fn raw_json(query: &str) -> String {
    let id = query
        .split("id=")
        .nth(1)
        .and_then(|r| r.split('&').next())
        .and_then(|d| d.parse::<u64>().ok())
        .unwrap_or(0);
    let hex = state().lock().ok().and_then(|s| s.raw.get(&id).cloned()).unwrap_or_default();
    format!("{{\"id\":{id},\"hex\":{}}}", crate::amf3_edit::json_str(&hex))
}

fn publish_control() {
    if let Ok(mut s) = state().lock() {
        let msg = format!("{{\"type\":\"control\",\"running\":{}}}", s.running);
        s.subs.retain(|tx| tx.send(msg.clone()).is_ok());
    }
}

/// Bind and serve on a background thread. Returns the bound address.
pub fn start() -> Option<std::net::SocketAddr> {
    let listener = TcpListener::bind(("127.0.0.1", PORT)).ok()?;
    let addr = listener.local_addr().ok()?;
    std::thread::Builder::new()
        .name("air-hook-http".into())
        .spawn(move || {
            for c in listener.incoming().flatten() {
                let _ = std::thread::Builder::new().name("air-hook-conn".into()).spawn(move || handle(c));
            }
        })
        .ok()?;
    Some(addr)
}

fn handle(mut stream: TcpStream) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3600)));
    let mut reader = BufReader::new(match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    });
    let mut req = String::new();
    if reader.read_line(&mut req).is_err() {
        return;
    }
    let mut content_length = 0usize;
    loop {
        let mut h = String::new();
        if reader.read_line(&mut h).is_err() || h == "\r\n" || h == "\n" || h.is_empty() {
            break;
        }
        if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:") {
            content_length = v.trim().parse().unwrap_or(0);
        }
    }
    let mut body = vec![0u8; content_length.min(1 << 20)];
    if !body.is_empty() && reader.read_exact(&mut body).is_err() {
        return;
    }
    let parts: Vec<&str> = req.split_whitespace().collect();
    let method = parts.first().copied().unwrap_or("");
    let target = parts.get(1).copied().unwrap_or("/");
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, q.to_string()),
        None => (target, String::new()),
    };

    match (method, path) {
        ("GET", "/") => respond(&mut stream, "200 OK", "text/html; charset=utf-8", INDEX_HTML.as_bytes()),
        ("GET", "/events") => sse(stream),
        ("GET", "/raw") => respond(&mut stream, "200 OK", "application/json", raw_json(&query).as_bytes()),
        ("POST", "/control") => {
            set_running(body.windows(4).any(|w| w == b"true"));
            respond(&mut stream, "200 OK", "application/json", b"{\"ok\":true}")
        }
        ("GET", "/intercept") => {
            let body = crate::intercept::state_json();
            respond(&mut stream, "200 OK", "application/json", body.as_bytes())
        }
        ("POST", "/intercept/toggle") => {
            // {"tx":true,"rx":false}
            let text = String::from_utf8_lossy(&body);
            let get = |k: &str| -> Option<bool> {
                let i = text.find(&format!("\"{k}\":" ))?;
                let rest = &text[i + k.len() + 3..];
                if rest.trim_start().starts_with("true") { Some(true) } else if rest.trim_start().starts_with("false") { Some(false) } else { None }
            };
            let tx = get("tx").unwrap_or(crate::intercept::tx_enabled());
            let rx = get("rx").unwrap_or(crate::intercept::rx_enabled());
            crate::intercept::set_enabled(tx, rx);
            let body = crate::intercept::state_json();
            respond(&mut stream, "200 OK", "application/json", body.as_bytes())
        }
        ("POST", "/intercept/release") => {
            crate::intercept::release_all();
            let body = crate::intercept::state_json();
            respond(&mut stream, "200 OK", "application/json", body.as_bytes())
        }
        ("POST", "/intercept/decide") => {
            // {"id":N,"action":"forward"|"drop","edits":[{"frame":i,"amf":"<json>"}]}
            let text = String::from_utf8_lossy(&body).into_owned();
            let (status, msg) = match decide_json(&text) {
                Err(e) => ("400 Bad Request", format!("{{\"ok\":false,\"error\":{}}}", crate::amf3_edit::json_str(&e))),
                Ok(None) => ("400 Bad Request", "{\"ok\":false,\"error\":\"bad request\"}".into()),
                Ok(Some((id, action, edits))) => match crate::intercept::decide(id, &action, &edits) {
                    Ok(()) => ("200 OK", "{\"ok\":true}".into()),
                    Err(e) => ("400 Bad Request", format!("{{\"ok\":false,\"error\":{}}}", crate::amf3_edit::json_str(&e))),
                },
            };
            respond(&mut stream, status, "application/json", msg.as_bytes())
        }
        ("POST", "/clear") => {
            clear();
            respond(&mut stream, "200 OK", "application/json", b"{\"ok\":true}")
        }
        _ => respond(&mut stream, "404 Not Found", "text/plain", b"not found"),
    }
}

fn jnum(j: &crate::amf3_edit::J) -> Option<f64> {
    match j {
        crate::amf3_edit::J::N(n) => Some(*n),
        _ => None,
    }
}

/// Parse an Intercept decision body with the small JSON parser from amf3_edit.
fn decide_json(text: &str) -> Result<Option<(u64, String, Vec<(usize, String)>)>, String> {
    use crate::amf3_edit::J;
    let j = crate::amf3_edit::parse_json(text)?;
    let J::Obj(fields) = j else { return Ok(None) };
    let mut id = None;
    let mut action = None;
    let mut edits = Vec::new();
    for (k, v) in &fields {
        match (k.as_str(), v) {
            ("id", v) => id = jnum(v).map(|n| n as u64),
            ("action", J::S(a)) => action = Some(a.clone()),
            ("edits", J::Arr(items)) => {
                for it in items {
                    let J::Obj(f) = it else { return Err("bad edit".into()) };
                    let mut fr = None;
                    let mut amf = None;
                    for (a, b) in f {
                        match (a.as_str(), b) {
                            ("frame", b) => fr = jnum(b).map(|n| n as usize),
                            ("amf", J::S(t)) => amf = Some(t.clone()),
                            _ => {}
                        }
                    }
                    edits.push((fr.ok_or("edit.frame missing")?, amf.ok_or("edit.amf missing")?));
                }
            }
            _ => {}
        }
    }
    match (id, action) {
        (Some(id), Some(a)) if a == "forward" || a == "drop" => Ok(Some((id, a, edits))),
        _ => Ok(None),
    }
}

fn respond(s: &mut TcpStream, status: &str, ctype: &str, body: &[u8]) {
    let _ = write!(
        s,
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = s.write_all(body);
}

fn sse(mut stream: TcpStream) {
    let _ = write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-store\r\nConnection: keep-alive\r\n\r\n"
    );
    let (tx, rx) = channel::<String>();
    {
        let mut s = match state().lock() {
            Ok(s) => s,
            Err(_) => return,
        };
        let _ = write!(stream, "data: {}\n\n", snapshot_json(&s));
        s.subs.push(tx);
    }
    let _ = stream.flush();
    loop {
        match rx.recv_timeout(Duration::from_secs(15)) {
            Ok(msg) => {
                if write!(stream, "data: {msg}\n\n").is_err() || stream.flush().is_err() {
                    break;
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                if write!(stream, ": ping\n\n").is_err() || stream.flush().is_err() {
                    break;
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
}