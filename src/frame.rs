//! Game protocol framing on top of the raw socket stream, decoded into one JSON line per frame.
//!
//! Wire format (from the game's own `mmo.socketserver.SocketServerClient` / `BinaryMsgWriter`):
//!   connect  : client sends "<policy-file-request/>\0"; server answers an XML policy ending with '\0'
//!   downlink : [int32 BE bodyLen][body]           body[0] = cmd, body[1..] = payload
//!               cmd 1 (xtRes)  -> AMF3 object, e.g. {"_cmd":"logOK", ...}
//!               cmd 43 (xtResB)-> raw bytes
//!               other cmds     -> [u16 action][i32 room]... (system messages, see BinaryMsgReader)
//!   uplink   : [int32 BE bodyLen+4][int32 BE packetNum][body[i] ^ key[i % 4]]  key = packetNum BE
//!   uplink body: [0x01][u16 UpCmd][i32 roomId] then per-command payload:
//!               10016 Login    : UTF user, UTF password, UTF extra
//!               10033 XtReq    : u16 ext, UTF cmd, AMF3 {"data": ByteArray(encryptByteArray(seq, AMF3 params))}
//!               10034 XtReqB   : raw bytes
//!               10012 JoinRoom : UTF, bool, i32, bool, UTF ; 10013 LeaveRoom: i32 ; 10020 PubMsg: UTF
//!               10027 SetRvars : bool, u16 n, n x (UTF, char, UTF, bool, bool)
//!               10028 SetUvars : u16 n, n x (UTF, char, UTF)
//!
//! The parser keeps per-socket state so it works on arbitrary recv()/send() chunking.

use crate::amf3::{self, Val};

pub struct Stream {
    buf: Vec<u8>,
    uplink: bool,
    policy_done: bool,
    tls: bool,
    pub frames: usize,
    pub bad: usize,
}

impl Stream {
    pub fn new(uplink: bool) -> Self {
        Stream { buf: Vec::new(), uplink, policy_done: false, tls: false, frames: 0, bad: 0 }
    }

    pub fn push(&mut self, data: &[u8]) -> Vec<Frame> {
        self.buf.extend_from_slice(data);
        let mut out = Vec::new();
        // HTTPS sockets: first byte is a TLS record type (20..23). Never game protocol.
        if !self.policy_done && matches!(self.buf.first(), Some(0x14..=0x17)) {
            self.tls = true;
        }
        if self.tls {
            self.buf.clear();
            return out;
        }
        loop {
            if !self.policy_done {
                if self.buf.first() == Some(&b'<') {
                    // policy request (uplink) or policy reply (downlink): ends at NUL
                    match self.buf.iter().position(|&b| b == 0) {
                        Some(z) => {
                            out.push(Frame::Policy(self.buf[..z].to_vec()));
                            self.buf.drain(..=z);
                            continue;
                        }
                        None => break,
                    }
                }
                self.policy_done = true;
            }
            match self.next_frame() {
                Some(f) => {
                    out.push(f);
                }
                None => break,
            }
        }
        out
    }

    fn next_frame(&mut self) -> Option<Frame> {
        if self.buf.len() < 4 {
            return None;
        }
        let len = u32::from_be_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]]) as usize;
        if self.uplink {
            // header counts packetNum + body; cap to 16 MiB to survive garbage
            if len < 4 || len > 16 << 20 {
                self.bad += 1;
                self.buf.clear();
                return Some(Frame::Garbage);
            }
            if self.buf.len() < 4 + len {
                return None;
            }
            let rest = self.buf[4..4 + len].to_vec();
            self.buf.drain(..4 + len);
            let key = [rest[0], rest[1], rest[2], rest[3]];
            let body: Vec<u8> = rest[4..].iter().enumerate().map(|(i, b)| b ^ key[i & 3]).collect();
            self.frames += 1;
            return Some(Frame::Uplink { packet: u32::from_be_bytes(key), body });
        }
        if len > 64 << 20 {
            self.bad += 1;
            self.buf.clear();
            return Some(Frame::Garbage);
        }
        if self.buf.len() < 4 + len {
            return None;
        }
        let body = self.buf[4..4 + len].to_vec();
        self.buf.drain(..4 + len);
        self.frames += 1;
        Some(Frame::Downlink { body })
    }
}

#[derive(Debug)]
pub enum Frame {
    Policy(Vec<u8>),
    Downlink { body: Vec<u8> },
    Uplink { packet: u32, body: Vec<u8> },
    Garbage,
}

/// JSON object builder for one frame (keys in a stable order, values pre-rendered as JSON text).
struct Obj {
    parts: Vec<(&'static str, String)>,
}

impl Obj {
    fn new() -> Self {
        Obj { parts: Vec::new() }
    }
    fn raw(&mut self, k: &'static str, v: String) -> &mut Self {
        self.parts.push((k, v));
        self
    }
    fn num(&mut self, k: &'static str, v: impl Into<f64>) -> &mut Self {
        let v = v.into();
        self.raw(k, if v.fract() == 0.0 && v.abs() < 9e15 { format!("{}", v as i64) } else { format!("{v}") })
    }
    fn str(&mut self, k: &'static str, v: &str) -> &mut Self {
        self.raw(k, amf3::json_str(v))
    }
    fn build(self) -> String {
        let mut s = String::from("{");
        for (i, (k, v)) in self.parts.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            s.push_str(&format!("{}:{}", amf3::json_str(k), v));
        }
        s.push('}');
        s
    }
}

fn hex(b: &[u8], max: usize) -> String {
    b[..b.len().min(max)].iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(" ")
}

/// Top-level string field of a flat AMF3 object JSON, e.g. `"_cmd"` -> "logOK".
fn json_field(json: &str, key: &str) -> Option<String> {
    let needle = format!("{}:", amf3::json_str(key));
    let i = json.find(&needle)?;
    let rest = &json[i + needle.len()..];
    if !rest.starts_with('"') {
        return None;
    }
    // unescape a JSON string (same escapes json_str produces)
    let mut out = String::new();
    let mut it = rest[1..].chars();
    while let Some(c) = it.next() {
        match c {
            '"' => break,
            '\\' => match it.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('u') => {
                    let h: String = it.by_ref().take(4).collect();
                    if let Ok(cp) = u32::from_str_radix(&h, 16) {
                        if let Some(ch) = char::from_u32(cp) {
                            out.push(ch);
                        }
                    }
                }
                Some(o) => out.push(o),
                None => break,
            },
            c => out.push(c),
        }
    }
    Some(out)
}

/// Top-level number field of a flat AMF3 object JSON (value is already JSON text).
fn json_num_field(json: &str, key: &str) -> Option<f64> {
    let needle = format!("{}:", amf3::json_str(key));
    let i = json.find(&needle)?;
    let rest = &json[i + needle.len()..];
    let end = rest.find(|c: char| c == ',' || c == '}').unwrap_or(rest.len());
    rest[..end].parse::<f64>().ok()
}

// ---------------------------------------------------------------------------------------------
// Byte reader for the fixed-layout (non-AMF) parts of the protocol
// ---------------------------------------------------------------------------------------------

struct Rd<'a> {
    b: &'a [u8],
    p: usize,
}

impl<'a> Rd<'a> {
    fn u8(&mut self) -> Option<u8> {
        let v = *self.b.get(self.p)?;
        self.p += 1;
        Some(v)
    }
    fn u16(&mut self) -> Option<u16> {
        let v = u16::from_be_bytes([*self.b.get(self.p)?, *self.b.get(self.p + 1)?]);
        self.p += 2;
        Some(v)
    }
    fn i32(&mut self) -> Option<i32> {
        let a = self.b.get(self.p..self.p + 4)?;
        self.p += 4;
        Some(i32::from_be_bytes([a[0], a[1], a[2], a[3]]))
    }
    /// ByteArray.readUTF(): u16 length + UTF-8 bytes
    fn utf(&mut self) -> Option<String> {
        let n = self.u16()? as usize;
        let a = self.b.get(self.p..self.p + n)?;
        self.p += n;
        Some(String::from_utf8_lossy(a).into_owned())
    }
    fn boolean(&mut self) -> Option<bool> {
        Some(self.u8()? == 49)
    }
}

// ---------------------------------------------------------------------------------------------
// encryptByteArray() from mmo.msgseq: XOR with a 4-byte key derived from `seq`, then swap
// bytes 0<->2 / 1<->3 inside every full 4-byte block. Both steps are involutions, so
// decrypting is: undo the swaps, then XOR.
// ---------------------------------------------------------------------------------------------

pub fn key_of(seq: u32) -> [u8; 4] {
    let s = if seq != 0 { (seq & 0x1FFF_FFFC) >> 2 } else { 0 };
    [(s >> 22) as u8 & 0xFF, (s >> 18) as u8 & 0xFF, (s >> 9) as u8 & 0xFF, (s >> 2) as u8 & 0xFF]
}

pub fn decrypt_ext(e: &[u8], key: [u8; 4]) -> Vec<u8> {
    let mut p = e.to_vec();
    let blocks = p.len() / 4;
    for b in 0..blocks {
        let (x, y) = if b & 1 != 0 { (b * 4 + 1, b * 4 + 3) } else { (b * 4, b * 4 + 2) };
        p.swap(x, y);
    }
    for (i, x) in p.iter_mut().enumerate() {
        *x ^= key[i & 3];
    }
    p
}

/// Recover the plaintext of an encrypted XtReq payload. It is `ByteArray.writeObject(Object)`
/// which always starts with `0A 0B 01` (object, inline dynamic traits, empty class name), so three
/// of the four key bytes follow directly from the ciphertext; the remaining bits (< 2^10
/// candidates) are brute forced and validated by decoding the whole AMF3 object to its end and
/// requiring the ":ext_seq;" member the writer always adds.
/// Returns (":ext_seq;" value, 4 XOR key bytes, decoded params).
pub fn crack_ext(e: &[u8]) -> Option<(f64, [u8; 4], Val)> {
    if e.len() < 4 {
        return None;
    }
    // block 0 is even: E[0]=P[2]^k2, E[1]=P[1]^k1, E[2]=P[0]^k0, E[3]=P[3]^k3
    let k0 = e[2] ^ 0x0A;
    let k1 = e[1] ^ 0x0B;
    let k2 = e[0] ^ 0x01;
    // unknown: bits 0,1 of s (not in any key byte... bit 0,1 are below k3), bit 17 (between k1 and k2), bits 2..8 (k3)
    let base = (k0 as u32) << 22 | (k1 as u32) << 18 | (k2 as u32) << 9;
    let mut tried = std::collections::HashSet::new();
    for extra in 0..(1u32 << 10) {
        let s = base | (extra & 3) | ((extra >> 2 & 0x7F) << 2) | ((extra >> 9 & 1) << 17);
        let key = key_of(s << 2);
        if key[0] != k0 || key[1] != k1 || key[2] != k2 || !tried.insert(key) {
            continue;
        }
        let p = decrypt_ext(e, key);
        if let Ok((v, used)) = amf3::decode_one(&p) {
            if used == p.len() && v.json.starts_with("{\":ext_seq;\":") || (used == p.len() && v.json.contains(",\":ext_seq;\":")) {
                let seq = json_num_field(&v.json, ":ext_seq;").unwrap_or(f64::NAN);
                return Some((seq, key, v));
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------------------------
// Frame -> JSON
// ---------------------------------------------------------------------------------------------

pub const UP_NAMES: &[(u16, &str)] = &[
    (10002, "asObj"),
    (10011, "hit"),
    (10012, "joinRoom"),
    (10013, "leaveRoom"),
    (10016, "login"),
    (10017, "logout"),
    (10020, "pubMsg"),
    (10027, "setRvars"),
    (10028, "setUvars"),
    (10033, "xtReq"),
    (10034, "xtReqB"),
];

/// Downlink cmd byte (handleBinaryMessage reads one byte). The 200xx DownCmd values only
/// exist in the legacy XML protocol; the binary protocol uses 0 (control) and 1 (xtRes).
pub const DOWN_NAMES: &[(u8, &str)] = &[(0, "sys"), (1, "xtRes"), (43, "xtResB")];

fn up_name(cmd: u16) -> String {
    UP_NAMES.iter().find(|(c, _)| *c == cmd).map(|(_, n)| n.to_string()).unwrap_or_else(|| format!("{cmd}"))
}

impl Frame {
    /// The bytes of this frame exactly as they went over the socket (None for garbage).
    pub fn wire(&self) -> Option<Vec<u8>> {
        match self {
            Frame::Policy(p) => Some(p.clone()),
            Frame::Downlink { body } => {
                let mut w = Vec::with_capacity(4 + body.len());
                w.extend_from_slice(&(body.len() as u32).to_be_bytes());
                w.extend_from_slice(body);
                Some(w)
            }
            Frame::Uplink { packet, body } => {
                let key = packet.to_be_bytes();
                let mut w = Vec::with_capacity(8 + body.len());
                w.extend_from_slice(&((body.len() + 4) as u32).to_be_bytes());
                w.extend_from_slice(&key);
                w.extend(body.iter().enumerate().map(|(i, b)| b ^ key[i & 3]));
                Some(w)
            }
            Frame::Garbage => None,
        }
    }

    /// One JSON object (one line) describing the frame, with payloads decoded when possible.
    pub fn to_json(&self, dir: &str, socket: usize, t: f64) -> String {
        let mut o = Obj::new();
        o.num("t", t).raw("ev", "\"frame\"".into()).num("s", socket as f64).str("dir", dir);
        match self {
            Frame::Policy(p) => {
                return format!(
                    "{{\"t\":{t:.3},\"ev\":\"policy\",\"s\":{socket},\"dir\":\"{dir}\",\"text\":{}}}\n",
                    amf3::json_str(&String::from_utf8_lossy(p))
                );
            }
            Frame::Garbage => {
                return format!("{{\"t\":{t:.3},\"ev\":\"garbage\",\"s\":{socket},\"dir\":\"{dir}\"}}\n");
            }
            Frame::Downlink { body } => {
                o.num("len", body.len() as f64);
                decode_down(body, &mut o);
            }
            Frame::Uplink { packet, body } => {
                o.num("pkt", *packet as f64).num("len", body.len() as f64);
                decode_up(body, &mut o);
            }
        }
        let mut s = o.build();
        s.push('\n');
        s
    }
}

fn decode_down(body: &[u8], o: &mut Obj) {
    let cmd = body.first().copied().unwrap_or(0);
    o.num("cmd", cmd as f64);
    let name = DOWN_NAMES.iter().find(|(c, _)| *c == cmd).map(|(_, n)| n.to_string());
    match cmd {
        1 if body.len() > 1 => {
            // strict: payload is exactly one AMF3 value
            match amf3::decode_one(&body[1..]) {
                Ok((v, _)) => {
                    o.raw("amf", v.json.clone());
                    let n = json_field(&v.json, "_cmd").or_else(|| json_field(&v.json, "cmd")).or(name);
                    if let Some(n) = n {
                        o.str("name", &n);
                    }
                }
                Err(_) => {
                    o.str("raw", &hex(body, 256));
                }
            }
        }
        42 | 43 => {
            o.str("raw", &hex(body, 256)); // cross-domain policy payload / raw xtResB bytes
        }
        _ => {
            // cmd 0 control frames (e.g. "N1" + len-prefixed "forcelogin"): keep a hex preview
            let text = String::from_utf8_lossy(&body[1..]).chars().filter(|c| !c.is_control()).collect::<String>();
            if !text.trim().is_empty() {
                o.str("text", text.trim());
            }
            o.str("raw", &hex(body, 256));
        }
    }
}

fn decode_up(body: &[u8], o: &mut Obj) {
    let mut r = Rd { b: body, p: 0 };
    let flag = r.u8().unwrap_or(0);
    let cmd = r.u16().unwrap_or(0);
    let room = r.i32().unwrap_or(-1);
    // Numeric UpCmd is "upcmd"; "cmd" is reserved for the xtReq command name (string).
    o.num("flag", flag as f64).num("upcmd", cmd as f64).num("room", room as f64);
    let name = up_name(cmd);
    o.str("name", &name);
    match cmd {
        10016 => {
            let mut a = Obj::new();
            for k in ["user", "pass", "extra"] {
                match r.utf() {
                    // Never publish the password in the UI / SSE stream (raw bytes stay in the *.bin log).
                    Some(v) if k == "pass" => a.str(k, &"*".repeat(v.chars().count().min(16))),
                    Some(v) => a.str(k, &v),
                    None => break,
                };
            }
            o.raw("amf", a.build());
        }
        10033 => {
            let ext = r.u16().unwrap_or(0);
            let cmd_name = r.utf().unwrap_or_default();
            o.num("ext", ext as f64).str("cmd", &cmd_name);
            // AMF3 {"data": ByteArray(encryptByteArray(seq, AMF3 params))}
            let decoded = amf3::decode_one(&body[r.p..]).ok().filter(|(v, _)| v.bytes.is_some());
            match decoded {
                Some((v, _)) => {
                    let enc = v.bytes.unwrap();
                    match crack_ext(&enc) {
                        Some((seq, key, params)) => {
                            o.num("seq", seq).str("key", &hex(&key, 4).replace(' ', "")).raw("amf", params.json);
                        }
                        None => {
                            o.str("enc", &hex(&enc, 256));
                        }
                    }
                }
                None => {
                    o.str("raw", &hex(&body[r.p..], 256));
                }
            }
        }
        10034 => {
            o.str("raw", &hex(&body[r.p..], 256));
        }
        10012 => {
            let mut a = Obj::new();
            if let Some(v) = r.utf() {
                a.str("room", &v);
            }
            if let Some(v) = r.boolean() {
                a.raw("isInit", v.to_string());
            }
            if let Some(v) = r.i32() {
                a.num("roomId", v as f64);
            }
            if let Some(v) = r.boolean() {
                a.raw("spectator", v.to_string());
            }
            if let Some(v) = r.utf() {
                a.str("extra", &v);
            }
            o.raw("amf", a.build());
        }
        10013 => {
            if let Some(v) = r.i32() {
                o.num("target", v as f64);
            }
        }
        10020 => {
            if let Some(v) = r.utf() {
                o.str("msg", &v);
            }
        }
        10027 => {
            let mut a = Obj::new();
            if let Some(v) = r.boolean() {
                a.raw("persistent", v.to_string());
            }
            let n = r.u16().unwrap_or(0) as usize;
            let mut items = Vec::new();
            for _ in 0..n {
                let k = r.utf();
                let ty = r.u8().map(|c| (c as char).to_string());
                let v = r.utf();
                let p = r.boolean();
                let q = r.boolean();
                match (k, ty, v) {
                    (Some(k), Some(ty), Some(v)) => {
                        let mut it = Obj::new();
                        it.str("k", &k).str("t", &ty).str("v", &v);
                        if let Some(p) = p {
                            it.raw("persistent", p.to_string());
                        }
                        if let Some(q) = q {
                            it.raw("priv", q.to_string());
                        }
                        items.push(it.build());
                    }
                    _ => break,
                }
            }
            a.raw("vars", format!("[{}]", items.join(",")));
            o.raw("amf", a.build());
        }
        10028 => {
            let n = r.u16().unwrap_or(0) as usize;
            let mut items = Vec::new();
            for _ in 0..n {
                match (r.utf(), r.u8().map(|c| (c as char).to_string()), r.utf()) {
                    (Some(k), Some(ty), Some(v)) => items.push(format!("{{\"k\":{},\"t\":{},\"v\":{}}}", amf3::json_str(&k), amf3::json_str(&ty), amf3::json_str(&v))),
                    _ => break,
                }
            }
            o.raw("amf", format!("{{\"vars\":[{}]}}", items.join(",")));
        }
        _ => {
            o.str("raw", &hex(&body[r.p..], 256));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame_lines(wire: &[u8], uplink: bool) -> Vec<String> {
        let mut st = Stream::new(uplink);
        st.push(wire).iter().map(|f| f.to_json(if uplink { "tx" } else { "rx" }, 1, 0.0)).collect()
    }

    #[test]
    fn uplink_roundtrip_across_chunks() {
        // login frame: 01 2710 ffffffff "u" "p" "x"
        let mut body = vec![0x01, 0x27, 0x20, 0xff, 0xff, 0xff, 0xff];
        for s in ["u", "p", "x"] {
            body.extend_from_slice(&(s.len() as u16).to_be_bytes());
            body.extend_from_slice(s.as_bytes());
        }
        let pkt: u32 = 0x01020304;
        let key = pkt.to_be_bytes();
        let enc: Vec<u8> = body.iter().enumerate().map(|(i, b)| b ^ key[i & 3]).collect();
        let mut wire = ((body.len() + 4) as u32).to_be_bytes().to_vec();
        wire.extend_from_slice(&key);
        wire.extend_from_slice(&enc);

        let mut st = Stream::new(true);
        let mut got = Vec::new();
        got.extend(st.push(&wire[..3]));
        got.extend(st.push(&wire[3..6]));
        got.extend(st.push(&wire[6..]));
        assert_eq!(got.len(), 1);
        match &got[0] {
            Frame::Uplink { packet, body } => {
                assert_eq!(*packet, pkt);
                let j = got[0].to_json("tx", 1, 0.0);
                assert!(j.contains("\"name\":\"login\""), "{j}");
                assert!(j.contains("\"user\":\"u\""), "{j}");
            }
            _ => panic!("bad frame"),
        }
    }

    #[test]
    fn downlink_policy_then_frame() {
        let mut wire = b"<cross-domain-policy>...</cross-domain-policy>\0".to_vec();
        let body = [0x01u8, 0x0A, 0x0B, 0x01, 0x01]; // cmd 1 + empty object {}
        wire.extend_from_slice(&(body.len() as u32).to_be_bytes());
        wire.extend_from_slice(&body);
        let mut st = Stream::new(false);
        let got = st.push(&wire);
        assert_eq!(got.len(), 2);
        assert!(matches!(got[0], Frame::Policy(_)));
        assert!(matches!(got[1], Frame::Downlink { .. }));
        let j = got[1].to_json("rx", 1, 0.0);
        assert!(j.contains("\"amf\":{}"), "{j}");
    }

    /// Real XtReq captured from the client (pkt 79): ext 13, cmd "13_1", params {"":...,"id":...}
    #[test]
    fn real_uplink_xtreq_is_decrypted() {
        let body: Vec<u8> = vec![
            0x01, 0x27, 0x31, 0xff, 0xff, 0xff, 0xff, 0x00, 0x0d, 0x00, 0x04, 0x31, 0x33, 0x5f, 0x31, 0x0a, 0x0b, 0x01, 0x09, 0x64,
            0x61, 0x74, 0x61, 0x0c, 0x2f, 0x01, 0x0b, 0x0a, 0x17, 0x3a, 0x70, 0x78, 0x65, 0x65, 0x73, 0x5f, 0x75, 0x3b, 0xc4, 0x41,
            0x05, 0x24, 0x00, 0x00, 0x84, 0x00, 0x00, 0x01, 0x01,
        ];
        let f = Frame::Uplink { packet: 79, body };
        let j = f.to_json("tx", 1, 0.0);
        eprintln!("{j}");
        assert!(j.contains("\"cmd\":\"13_1\""), "{j}");
        assert!(j.contains(":ext_seq;"), "{j}");
    }
}

