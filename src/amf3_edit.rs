//! Structural AMF3 decoder/encoder used by Intercept to re-encode an edited downlink payload.
//!
//! The JSON produced for the UI keeps the AMF3 type information:
//!   null / true / false / 123 (int) / 1.5 (double) / "str" / {"$date":ms} / {"$bytes":"hex"}
//!   arrays  -> {"$dense":[...], "key": val, ...}     (ECMA array: dense part + associative part)
//!   objects -> {"key": val, ...}                     (class name and sealed/dynamic layout are
//!                                                      preserved from the original bytes)
//! Re-encoding never uses reference tables (every string/traits is written inline), which is
//! valid AMF3 and accepted by the game's reader.

#[derive(Debug, Clone)]
pub enum AVal {
    Null,
    Bool(bool),
    Int(i32),
    Double(f64),
    Str(String),
    Date(f64),
    Array { assoc: Vec<(String, AVal)>, dense: Vec<AVal> },
    Obj { class: String, sealed: Vec<(String, AVal)>, dynamic: Vec<(String, AVal)>, is_dynamic: bool },
    Bytes(Vec<u8>),
}

struct Dec<'a> {
    b: &'a [u8],
    p: usize,
    strings: Vec<String>,
    objects: Vec<AVal>,
    traits: Vec<(Vec<String>, bool)>,
}

type R<T> = Result<T, String>;

impl<'a> Dec<'a> {
    fn u8(&mut self) -> R<u8> {
        let v = *self.b.get(self.p).ok_or("eof")?;
        self.p += 1;
        Ok(v)
    }
    fn u29(&mut self) -> R<u32> {
        let mut v: u32 = 0;
        for _ in 0..3 {
            let c = self.u8()?;
            v = (v << 7) | (c & 0x7F) as u32;
            if c & 0x80 == 0 {
                return Ok(v);
            }
        }
        let c = self.u8()?;
        Ok((v << 8) | c as u32)
    }
    fn double(&mut self) -> R<f64> {
        let a = self.b.get(self.p..self.p + 8).ok_or("eof")?;
        let mut b = [0u8; 8];
        b.copy_from_slice(a);
        self.p += 8;
        Ok(f64::from_be_bytes(b))
    }
    fn string(&mut self) -> R<String> {
        let h = self.u29()?;
        if h & 1 == 0 {
            return self.strings.get((h >> 1) as usize).cloned().ok_or_else(|| "str-ref".to_string());
        }
        let n = (h >> 1) as usize;
        let a = self.b.get(self.p..self.p + n).ok_or("eof")?;
        let s = String::from_utf8_lossy(a).into_owned();
        self.p += n;
        if n > 0 {
            self.strings.push(s.clone());
        }
        Ok(s)
    }
    fn value(&mut self) -> R<AVal> {
        let m = self.u8()?;
        Ok(match m {
            0x00 | 0x01 => AVal::Null,
            0x02 => AVal::Bool(false),
            0x03 => AVal::Bool(true),
            0x04 => AVal::Int(int29(self.u29()? >> 3)),
            0x05 => AVal::Double(self.double()?),
            0x06 => AVal::Str(self.string()?),
            0x08 => {
                let h = self.u29()?;
                if h & 1 == 0 {
                    self.objects.get((h >> 1) as usize).cloned().ok_or("date-ref")?
                } else {
                    let d = self.double()?;
                    self.objects.push(AVal::Date(d));
                    AVal::Date(d)
                }
            }
            0x09 => {
                let h = self.u29()?;
                if h & 1 == 0 {
                    self.objects.get((h >> 1) as usize).cloned().ok_or("arr-ref")?
                } else {
                    let dense_n = (h >> 1) as usize;
                    let idx = self.objects.len();
                    self.objects.push(AVal::Null);
                    let mut assoc = Vec::new();
                    loop {
                        let k = self.string()?;
                        if k.is_empty() {
                            break;
                        }
                        let v = self.value()?;
                        assoc.push((k, v));
                    }
                    let mut dense = Vec::with_capacity(dense_n.min(1 << 16));
                    for _ in 0..dense_n {
                        dense.push(self.value()?);
                    }
                    let a = AVal::Array { assoc, dense };
                    self.objects[idx] = a.clone();
                    a
                }
            }
            0x0A => self.object()?,
            0x0C => {
                let h = self.u29()?;
                if h & 1 == 0 {
                    self.objects.get((h >> 1) as usize).cloned().ok_or("ba-ref")?
                } else {
                    let n = (h >> 1) as usize;
                    let a = self.b.get(self.p..self.p + n).ok_or("eof")?;
                    let bytes = a.to_vec();
                    self.p += n;
                    let b = AVal::Bytes(bytes);
                    self.objects.push(b.clone());
                    b
                }
            }
            _ => return Err("unsupported marker".into()),
        })
    }
    fn object(&mut self) -> R<AVal> {
        let h = self.u29()?;
        if h & 1 == 0 {
            return self.objects.get((h >> 1) as usize).cloned().ok_or_else(|| "obj-ref".to_string());
        }
        let mut class = String::new();
        let (names, dynamic) = if h & 2 == 0 {
            self.traits.get((h >> 2) as usize).cloned().ok_or("traits-ref")?
        } else {
            if h & 4 != 0 {
                return Err("externalizable".into());
            }
            let dynamic = h & 8 != 0;
            let sealed = (h >> 4) as usize;
            class = self.string()?;
            let mut names = Vec::with_capacity(sealed.min(1 << 16));
            for _ in 0..sealed {
                names.push(self.string()?);
            }
            self.traits.push((names.clone(), dynamic));
            (names, dynamic)
        };
        let idx = self.objects.len();
        self.objects.push(AVal::Null);
        let mut sealed = Vec::new();
        for n in names {
            let v = self.value()?;
            sealed.push((n, v));
        }
        let mut dyna = Vec::new();
        if dynamic {
            loop {
                let k = self.string()?;
                if k.is_empty() {
                    break;
                }
                let v = self.value()?;
                dyna.push((k, v));
            }
        }
        let o = AVal::Obj { class, sealed, dynamic: dyna, is_dynamic: dynamic };
        self.objects[idx] = o.clone();
        Ok(o)
    }
}

/// The client's writer stores ints as value << 3 in a U29 (see amf3.rs), so after the shift the
/// sign bit is bit 25: values are 26-bit two's complement.
fn int29(v: u32) -> i32 {
    if v & 0x0200_0000 != 0 {
        (v | 0xFC00_0000u32) as i32
    } else {
        v as i32
    }
}

/// Decode exactly one AMF3 value, returning it and the number of bytes consumed.
pub fn decode(b: &[u8]) -> R<(AVal, usize)> {
    let mut d = Dec { b, p: 0, strings: Vec::new(), objects: Vec::new(), traits: Vec::new() };
    let v = d.value()?;
    Ok((v, d.p))
}

// ---------------------------------------------------------------------------------------------
// JSON
// ---------------------------------------------------------------------------------------------

pub fn to_json(v: &AVal) -> String {
    match v {
        AVal::Null => "null".into(),
        AVal::Bool(b) => b.to_string(),
        AVal::Int(i) => i.to_string(),
        AVal::Double(d) => {
            if d.fract() == 0.0 && d.abs() < 1e15 {
                format!("{}", *d as i64)
            } else if d.is_finite() {
                format!("{d}")
            } else {
                "null".into()
            }
        }
        AVal::Str(s) => json_str(s),
        AVal::Date(d) => format!("{{\"$date\":{d}}}"),
        AVal::Bytes(b) => {
            let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
            format!("{{\"$bytes\":\"{hex}\"}}")
        }
        AVal::Array { assoc, dense } => {
            let mut parts = Vec::new();
            if !dense.is_empty() {
                parts.push(format!("\"$dense\":[{}]", dense.iter().map(to_json).collect::<Vec<_>>().join(",")));
            }
            for (k, v) in assoc {
                parts.push(format!("{}:{}", json_str(k), to_json(v)));
            }
            format!("{{{}}}", parts.join(","))
        }
        AVal::Obj { sealed, dynamic, .. } => {
            let mut parts = Vec::new();
            for (k, v) in sealed.iter().chain(dynamic.iter()) {
                parts.push(format!("{}:{}", json_str(k), to_json(v)));
            }
            format!("{{{}}}", parts.join(","))
        }
    }
}

pub fn json_str(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

// A tiny JSON parser (no external crates): values are kept as a tree so they can be mapped
// onto the original AMF3 tree while preserving types/layout.
#[derive(Debug, Clone)]
pub enum J {
    N(f64),
    S(String),
    B(bool),
    Null,
    Arr(Vec<J>),
    Obj(Vec<(String, J)>),
}

struct P<'a> {
    b: &'a [u8],
    p: usize,
}

impl<'a> P<'a> {
    fn ws(&mut self) {
        while self.p < self.b.len() && (self.b[self.p] as char).is_ascii_whitespace() {
            self.p += 1;
        }
    }
    fn peek(&mut self) -> Option<u8> {
        self.ws();
        self.b.get(self.p).copied()
    }
    fn expect(&mut self, c: u8) -> R<()> {
        if self.peek() == Some(c) {
            self.p += 1;
            Ok(())
        } else {
            Err(format!("expected '{}' at {}", c as char, self.p))
        }
    }
    fn lit(&mut self, s: &str, v: J) -> R<J> {
        if self.b[self.p..].starts_with(s.as_bytes()) {
            self.p += s.len();
            Ok(v)
        } else {
            Err(format!("bad literal at {}", self.p))
        }
    }
    fn value(&mut self) -> R<J> {
        match self.peek().ok_or("eof")? {
            b'n' => self.lit("null", J::Null),
            b't' => self.lit("true", J::B(true)),
            b'f' => self.lit("false", J::B(false)),
            b'"' => self.string().map(J::S),
            b'[' => {
                self.expect(b'[')?;
                let mut items = Vec::new();
                if self.peek() != Some(b']') {
                    loop {
                        items.push(self.value()?);
                        if self.peek() == Some(b',') {
                            self.p += 1;
                        } else {
                            break;
                        }
                    }
                }
                self.expect(b']')?;
                Ok(J::Arr(items))
            }
            b'{' => {
                self.expect(b'{')?;
                let mut items = Vec::new();
                if self.peek() != Some(b'}') {
                    loop {
                        let k = match self.value()? {
                            J::S(s) => s,
                            _ => return Err("object key must be a string".into()),
                        };
                        self.expect(b':')?;
                        let v = self.value()?;
                        items.push((k, v));
                        if self.peek() == Some(b',') {
                            self.p += 1;
                        } else {
                            break;
                        }
                    }
                }
                self.expect(b'}')?;
                Ok(J::Obj(items))
            }
            _ => {
                let start = self.p;
                if self.peek() == Some(b'-') {
                    self.p += 1;
                }
                while self.p < self.b.len() && matches!(self.b[self.p], b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-') {
                    self.p += 1;
                }
                let txt = std::str::from_utf8(&self.b[start..self.p]).map_err(|_| "bad number")?;
                txt.parse::<f64>().map(J::N).map_err(|_| "bad number".into())
            }
        }
    }
    fn string(&mut self) -> R<String> {
        self.expect(b'"')?;
        let mut out = String::new();
        loop {
            let c = *self.b.get(self.p).ok_or("eof")?;
            self.p += 1;
            match c {
                b'"' => return Ok(out),
                b'\\' => {
                    let e = *self.b.get(self.p).ok_or("eof")?;
                    self.p += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'u' => {
                            let h = self.b.get(self.p..self.p + 4).ok_or("eof")?;
                            let cp = u32::from_str_radix(std::str::from_utf8(h).map_err(|_| "bad \\u")?, 16)
                                .map_err(|_| "bad \\u")?;
                            self.p += 4;
                            out.push(char::from_u32(cp).unwrap_or('\u{fffd}'));
                        }
                        _ => return Err("bad escape".into()),
                    }
                }
                c => {
                    let len = match c {
                        0x00..=0x7F => 1,
                        0xC0..=0xDF => 2,
                        0xE0..=0xEF => 3,
                        _ => 4,
                    };
                    let s = self.b.get(self.p - 1..self.p - 1 + len).ok_or("eof")?;
                    out.push_str(&String::from_utf8_lossy(s));
                    self.p += len - 1;
                }
            }
        }
    }
}

pub fn parse_json(s: &str) -> R<J> {
    let mut p = P { b: s.as_bytes(), p: 0 };
    p.value()
}

/// Map an edited JSON value onto the original AMF3 value, keeping every type the user did
/// not touch. New keys are only accepted for dynamic objects / associative arrays.
pub fn apply(orig: &AVal, edit: &J) -> R<AVal> {
    Ok(match (orig, edit) {
        (AVal::Null, J::Null) => AVal::Null,
        (AVal::Bool(_), J::B(b)) => AVal::Bool(*b),
        (AVal::Int(_), J::N(n)) if n.fract() == 0.0 && n.abs() < 2e9 => AVal::Int(*n as i32),
        (AVal::Double(_), J::N(n)) => AVal::Double(*n),
        (AVal::Str(_), J::S(s)) => AVal::Str(s.clone()),
        (AVal::Date(_), J::Obj(o)) if o.len() == 1 && o[0].0 == "$date" => match o[0].1 {
            J::N(n) => AVal::Date(n),
            _ => return Err("$date must be a number".into()),
        },
        (AVal::Bytes(_), J::Obj(o)) if o.len() == 1 && o[0].0 == "$bytes" => match &o[0].1 {
            J::S(h) => AVal::Bytes(parse_hex(h)?),
            _ => return Err("$bytes must be a hex string".into()),
        },
        (AVal::Array { assoc, dense }, J::Obj(o)) => {
            let mut new_dense: Option<Vec<AVal>> = None;
            let mut new_assoc = Vec::new();
            for (k, v) in o {
                if k == "$dense" {
                    let items = match v {
                        J::Arr(a) => a,
                        _ => return Err("$dense must be an array".into()),
                    };
                    let mut out = Vec::with_capacity(items.len());
                    for (i, it) in items.iter().enumerate() {
                        out.push(match dense.get(i) {
                            Some(o) => apply(o, it)?,
                            None => fresh(it)?,
                        });
                    }
                    new_dense = Some(out);
                } else {
                    let o0 = assoc.iter().find(|(a, _)| a == k).map(|(_, v)| v);
                    new_assoc.push((k.clone(), match o0 {
                        Some(o) => apply(o, v)?,
                        None => fresh(v)?,
                    }));
                }
            }
            AVal::Array { assoc: new_assoc, dense: new_dense.unwrap_or_else(|| dense.clone()) }
        }
        (AVal::Obj { class, sealed, dynamic, is_dynamic }, J::Obj(o)) => {
            let mut new_sealed = Vec::new();
            for (k, v) in sealed {
                let e = o.iter().find(|(a, _)| a == k).map(|(_, v)| v).ok_or(format!("sealed member {k:?} missing"))?;
                new_sealed.push((k.clone(), apply(v, e)?));
            }
            let mut new_dyn = Vec::new();
            for (k, v) in o {
                if sealed.iter().any(|(a, _)| a == k) {
                    continue;
                }
                if let Some((_, o0)) = dynamic.iter().find(|(a, _)| a == k) {
                    new_dyn.push((k.clone(), apply(o0, v)?));
                } else if *is_dynamic {
                    new_dyn.push((k.clone(), fresh(v)?));
                } else {
                    return Err(format!("object is sealed, cannot add {k:?}"));
                }
            }
            AVal::Obj { class: class.clone(), sealed: new_sealed, dynamic: new_dyn, is_dynamic: *is_dynamic }
        }
        _ => return Err("type mismatch between original and edited value".into()),
    })
}

/// A value with no original counterpart: inferred from JSON (plain dynamic object, class "").
fn fresh(j: &J) -> R<AVal> {
    Ok(match j {
        J::Null => AVal::Null,
        J::B(b) => AVal::Bool(*b),
        J::N(n) if n.fract() == 0.0 && n.abs() < 2e9 => AVal::Int(*n as i32),
        J::N(n) => AVal::Double(*n),
        J::S(s) => AVal::Str(s.clone()),
        J::Arr(items) => AVal::Array { assoc: Vec::new(), dense: items.iter().map(fresh).collect::<R<_>>()? },
        J::Obj(o) => {
            if o.len() == 1 && o[0].0 == "$date" {
                return match o[0].1 {
                    J::N(n) => Ok(AVal::Date(n)),
                    _ => Err("$date must be a number".into()),
                };
            }
            if o.len() == 1 && o[0].0 == "$bytes" {
                return match &o[0].1 {
                    J::S(h) => Ok(AVal::Bytes(parse_hex(h)?)),
                    _ => Err("$bytes must be a hex string".into()),
                };
            }
            AVal::Obj {
                class: String::new(),
                sealed: Vec::new(),
                dynamic: o.iter().map(|(k, v)| fresh(v).map(|x| (k.clone(), x))).collect::<R<_>>()?,
                is_dynamic: true,
            }
        }
    })
}

fn parse_hex(h: &str) -> R<Vec<u8>> {
    let h: String = h.chars().filter(|c| !c.is_whitespace()).collect();
    if h.len() % 2 != 0 {
        return Err("hex length must be even".into());
    }
    (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).map_err(|_| "bad hex".into()))
        .collect()
}

// ---------------------------------------------------------------------------------------------
// Encoder
// ---------------------------------------------------------------------------------------------

fn w_u29(out: &mut Vec<u8>, v: u32) {
    if v < 0x80 {
        out.push(v as u8);
    } else if v < 0x4000 {
        out.push(((v >> 7) & 0x7F) as u8 | 0x80);
        out.push((v & 0x7F) as u8);
    } else if v < 0x200000 {
        out.push(((v >> 14) & 0x7F) as u8 | 0x80);
        out.push(((v >> 7) & 0x7F) as u8 | 0x80);
        out.push((v & 0x7F) as u8);
    } else {
        out.push(((v >> 22) & 0x7F) as u8 | 0x80);
        out.push(((v >> 15) & 0x7F) as u8 | 0x80);
        out.push(((v >> 8) & 0x7F) as u8 | 0x80);
        out.push((v & 0xFF) as u8);
    }
}

fn w_str(out: &mut Vec<u8>, s: &str) {
    w_u29(out, ((s.len() as u32) << 1) | 1);
    out.extend_from_slice(s.as_bytes());
}

pub fn encode(out: &mut Vec<u8>, v: &AVal) {
    match v {
        AVal::Null => out.push(0x01),
        AVal::Bool(b) => out.push(if *b { 0x03 } else { 0x02 }),
        AVal::Int(i) => {
            out.push(0x04);
            w_u29(out, ((*i as u32) << 3) & 0x1FFF_FFF8);
        }
        AVal::Double(d) => {
            out.push(0x05);
            out.extend_from_slice(&d.to_be_bytes());
        }
        AVal::Str(s) => {
            out.push(0x06);
            w_str(out, s);
        }
        AVal::Date(d) => {
            out.push(0x08);
            w_u29(out, 1);
            out.extend_from_slice(&d.to_be_bytes());
        }
        AVal::Bytes(b) => {
            out.push(0x0C);
            w_u29(out, ((b.len() as u32) << 1) | 1);
            out.extend_from_slice(b);
        }
        AVal::Array { assoc, dense } => {
            out.push(0x09);
            w_u29(out, ((dense.len() as u32) << 1) | 1);
            for (k, v) in assoc {
                w_str(out, k);
                encode(out, v);
            }
            w_str(out, "");
            for v in dense {
                encode(out, v);
            }
        }
        AVal::Obj { class, sealed, dynamic, is_dynamic } => {
            out.push(0x0A);
            // same layout the client's writer uses (see amf3.rs): bit1 = inline traits, bit2 = externalizable,
            // bit3 = dynamic, bits 4+ = sealed member count
            let h: u32 = 0b11 | if *is_dynamic { 0b1000 } else { 0 } | ((sealed.len() as u32) << 4);
            w_u29(out, h);
            w_str(out, class);
            for (k, _) in sealed {
                w_str(out, k);
            }
            for (_, v) in sealed {
                encode(out, v);
            }
            if *is_dynamic {
                for (k, v) in dynamic {
                    w_str(out, k);
                    encode(out, v);
                }
                w_str(out, "");
            }
        }
    }
}

/// Re-encode `body` (one AMF3 value, followed by optional opaque trailing bytes) with the
/// JSON edit applied. Returns the new bytes.
pub fn reencode(body: &[u8], edit_json: &str) -> R<Vec<u8>> {
    let (orig, used) = decode(body)?;
    let edit = parse_json(edit_json)?;
    let new = apply(&orig, &edit)?;
    let mut out = Vec::with_capacity(body.len() + 64);
    encode(&mut out, &new);
    out.extend_from_slice(&body[used..]);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(v: &AVal) {
        let j = to_json(v);
        let e = parse_json(&j).unwrap();
        let n = apply(v, &e).unwrap();
        let mut out = Vec::new();
        encode(&mut out, &n);
        let (v2, used) = decode(&out).unwrap();
        assert_eq!(used, out.len());
        assert_eq!(to_json(&v2), j);
    }

    #[test]
    fn roundtrip_values() {
        roundtrip(&AVal::Obj {
            class: String::new(),
            sealed: vec![],
            dynamic: vec![
                ("data".into(), AVal::Bytes(vec![0, 1, 2])),
                (":ext_seq;".into(), AVal::Int(7)),
                ("neg".into(), AVal::Int(-5)),
                ("d".into(), AVal::Double(1.5)),
                ("b".into(), AVal::Bool(true)),
                ("n".into(), AVal::Null),
                ("arr".into(), AVal::Array { assoc: vec![("k".into(), AVal::Str("v".into()))], dense: vec![AVal::Int(1), AVal::Str("x".into())] }),
            ],
            is_dynamic: true,
        });
        roundtrip(&AVal::Obj {
            class: "mmo.Test".into(),
            sealed: vec![("a".into(), AVal::Int(300)), ("b".into(), AVal::Str("long string that is long".into()))],
            dynamic: vec![],
            is_dynamic: false,
        });
    }

    #[test]
    fn edit_changes_value() {
        let v = AVal::Obj {
            class: String::new(),
            sealed: vec![],
            dynamic: vec![("count".into(), AVal::Int(1)), ("name".into(), AVal::Str("ab".into()))],
            is_dynamic: true,
        };
        let j = to_json(&v);
        let e = parse_json(&j.replace("\"count\":1", "\"count\":5").replace("\"ab\"", "\"abcd\"")).unwrap();
        let n = apply(&v, &e).unwrap();
        let mut out = Vec::new();
        encode(&mut out, &n);
        let (v2, _) = decode(&out).unwrap();
        let j2 = to_json(&v2);
        assert!(j2.contains("\"count\":5") && j2.contains("\"abcd\""), "{j2}");
        // adding a key to a sealed object is rejected
        let sealed = AVal::Obj { class: "x".into(), sealed: vec![("a".into(), AVal::Int(1))], dynamic: vec![], is_dynamic: false };
        assert!(apply(&sealed, &parse_json("{\"a\":1,\"b\":2}").unwrap()).is_err());
    }

    /// Real downlink frames captured by the logger (%TEMP%\air-hook\*\s*-rx.bin): every cmd 1
    /// payload must survive decode -> identity edit -> encode -> decode with the same JSON.
    #[test]
    fn real_downlink_roundtrip() {
        let mut n = 0;
        let mut checked = 0;
        if let Ok(dir) = std::fs::read_dir(std::env::temp_dir().join("air-hook")) {
            for d in dir.flatten() {
                let Ok(rd) = std::fs::read_dir(d.path()) else { continue };
                for f in rd.flatten() {
                    let name = f.file_name().to_string_lossy().into_owned();
                    if !name.ends_with("-rx.bin") {
                        continue;
                    }
                    let Ok(b) = std::fs::read(f.path()) else { continue };
                    let mut o = 0;
                    while b.len() - o >= 4 {
                        let len = u32::from_be_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]) as usize;
                        if len == 0 || b.len() - o < 4 + len {
                            break;
                        }
                        let body = &b[o + 4..o + 4 + len];
                        o += 4 + len;
                        if body.first() != Some(&1) || body.len() < 2 {
                            continue;
                        }
                        let (v, used) = match decode(&body[1..]) {
                            Ok(x) => x,
                            Err(e) => panic!("decode {} failed: {e}", name),
                        };
                        assert!(used <= body.len() - 1);
                        let j = to_json(&v);
                        let e = parse_json(&j).unwrap();
                        let nv = apply(&v, &e).unwrap();
                        let mut out = Vec::new();
                        encode(&mut out, &nv);
                        let (v2, used2) = decode(&out).unwrap();
                        assert_eq!(used2, out.len());
                        assert_eq!(to_json(&v2), j, "roundtrip mismatch in {name}");
                        n += 1;
                    }
                    checked += 1;
                    if checked >= 3 {
                        break;
                    }
                }
            }
        }
        eprintln!("real downlink objects roundtripped: {n}");
    }
}
