//! Minimal AMF3 decoder (the subset ByteArray.readObject() produces for this game).
//! Values are rendered as JSON text directly; ByteArrays additionally keep their raw bytes
//! so callers can post-process them (the game wraps encrypted payloads in a ByteArray).

pub struct Amf3<'a> {
    b: &'a [u8],
    pub pos: usize,
    strings: Vec<String>,
    objects: Vec<String>, // JSON of complex values, for reference table
    traits: Vec<(Vec<String>, bool)>, // sealed names, dynamic
}

#[derive(Debug)]
pub enum Err_ {
    Eof,
    Bad(&'static str),
}

/// A decoded value: its JSON text, plus the raw bytes of the first ByteArray found inside it.
#[derive(Debug, Clone)]
pub struct Val {
    pub json: String,
    pub bytes: Option<Vec<u8>>,
}

impl Val {
    fn json(j: impl Into<String>) -> Val {
        Val { json: j.into(), bytes: None }
    }
}

type R<T> = Result<T, Err_>;

impl<'a> Amf3<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        Amf3 { b, pos: 0, strings: Vec::new(), objects: Vec::new(), traits: Vec::new() }
    }

    fn u8(&mut self) -> R<u8> {
        let v = *self.b.get(self.pos).ok_or(Err_::Eof)?;
        self.pos += 1;
        Ok(v)
    }

    /// AMF3 variable-length unsigned integer (U29).
    fn u29(&mut self) -> R<u32> {
        let mut v: u32 = 0;
        for i in 0..3 {
            let c = self.u8()?;
            v = (v << 7) | (c & 0x7F) as u32;
            if c & 0x80 == 0 {
                return Ok(v);
            }
            let _ = i;
        }
        let c = self.u8()?;
        Ok((v << 8) | c as u32)
    }

    fn double(&mut self) -> R<f64> {
        if self.pos + 8 > self.b.len() {
            return Err(Err_::Eof);
        }
        let mut a = [0u8; 8];
        a.copy_from_slice(&self.b[self.pos..self.pos + 8]);
        self.pos += 8;
        Ok(f64::from_be_bytes(a))
    }

    fn string(&mut self) -> R<String> {
        let h = self.u29()?;
        if h & 1 == 0 {
            return self.strings.get((h >> 1) as usize).cloned().ok_or(Err_::Bad("str-ref"));
        }
        let n = (h >> 1) as usize;
        if self.pos + n > self.b.len() {
            return Err(Err_::Eof);
        }
        let s = String::from_utf8_lossy(&self.b[self.pos..self.pos + n]).into_owned();
        self.pos += n;
        if n > 0 {
            self.strings.push(s.clone());
        }
        Ok(s)
    }

    /// Decode one value, returning its JSON text.
    pub fn value(&mut self) -> R<Val> {
        let m = self.u8()?;
        Ok(match m {
            0x00 => Val::json("null"),
            0x01 => Val::json("null"),
            0x02 => Val::json("false"),
            0x03 => Val::json("true"),
            0x04 => {
                let v = self.u29()?;
                // AS3 writeObject() of an int; some values observed from the game carry junk in
                // the low 3 bits, so do not reject them (the game's own reader ignores them too).
                let x = v >> 3;
                let x = if x & 0x0200_0000 != 0 { (x | 0xFC00_0000u32) as i32 } else { x as i32 };
                Val::json(format!("{x}"))
            }
            0x05 => Val::json(fmt_f64(self.double()?)),
            0x06 => Val::json(json_str(&self.string()?)),
            0x08 => {
                let h = self.u29()?;
                if h & 1 == 0 {
                    Val::json(self.objects.get((h >> 1) as usize).cloned().ok_or(Err_::Bad("date-ref"))?)
                } else {
                    let d = self.double()?;
                    let s = format!("{{\"$date\":{}}}", d);
                    self.objects.push(s.clone());
                    Val::json(s)
                }
            }
            0x09 => {
                let h = self.u29()?;
                if h & 1 == 0 {
                    Val::json(self.objects.get((h >> 1) as usize).cloned().ok_or(Err_::Bad("arr-ref"))?)
                } else {
                    let dense = (h >> 1) as usize;
                    let idx = self.objects.len();
                    self.objects.push("[]".into());
                    let mut assoc: Vec<(String, Val)> = Vec::new();
                    loop {
                        let k = self.string()?;
                        if k.is_empty() {
                            break;
                        }
                        let v = self.value()?;
                        assoc.push((k, v));
                    }
                    let mut items = Vec::with_capacity(dense);
                    for _ in 0..dense {
                        items.push(self.value()?);
                    }
                    let mut s = String::from("{");
                    for (i, (k, v)) in assoc.iter().enumerate() {
                        if i > 0 {
                            s.push(',');
                        }
                        s.push_str(&format!("{}:{}", json_str(k), v.json));
                    }
                    if !assoc.is_empty() && dense > 0 {
                        s.push(',');
                    }
                    if dense > 0 {
                        s.push_str(&format!("\"$dense\":[{}]", items.iter().map(|v| v.json.as_str()).collect::<Vec<_>>().join(",")));
                    }
                    s.push('}');
                    self.objects[idx] = s.clone();
                    Val::json(s)
                }
            }
            0x0A => self.object()?,
            0x0C => {
                let h = self.u29()?;
                if h & 1 == 0 {
                    Val::json(self.objects.get((h >> 1) as usize).cloned().ok_or(Err_::Bad("ba-ref"))?)
                } else {
                    let n = (h >> 1) as usize;
                    if self.pos + n > self.b.len() {
                        return Err(Err_::Eof);
                    }
                    let bytes = self.b[self.pos..self.pos + n].to_vec();
                    self.pos += n;
                    let hex: String = bytes.iter().map(|x| format!("{x:02x}")).collect();
                    let s = format!("{{\"$bytes\":\"{hex}\"}}");
                    self.objects.push(s.clone());
                    Val { json: s, bytes: Some(bytes) }
                }
            }
            0x07 | 0x0B | 0x0D..=0x10 => return Err(Err_::Bad("xml/vector")),
            _ => return Err(Err_::Bad("marker")),
        })
    }

    fn object(&mut self) -> R<Val> {
        let h = self.u29()?;
        if h & 1 == 0 {
            return Ok(Val::json(self.objects.get((h >> 1) as usize).cloned().ok_or(Err_::Bad("obj-ref"))?));
        }
        if h & 2 == 0 {
            // bit1 clear -> reference to previously declared traits
            let t = (h >> 2) as usize;
            let (names, dynamic) = self.traits.get(t).cloned().ok_or(Err_::Bad("traits-ref"))?;
            return self.object_body(names, dynamic);
        }
        let externalizable = h & 4 != 0;
        let dynamic = h & 8 != 0;
        let sealed = (h >> 4) as usize;
        let _class = self.string()?; // class name ("" for plain Object)
        let mut names = Vec::with_capacity(sealed);
        for _ in 0..sealed {
            names.push(self.string()?);
        }
        if !externalizable {
            self.traits.push((names.clone(), dynamic));
        }
        if externalizable {
            // Not produced by plain AS3 Objects; stop here rather than mis-parse.
            return Err(Err_::Bad("externalizable"));
        }
        self.object_body(names, dynamic)
    }

    fn object_body(&mut self, names: Vec<String>, dynamic: bool) -> R<Val> {
        let idx = self.objects.len();
        self.objects.push("{}".into());
        let mut parts: Vec<(String, Val)> = Vec::new();
        for n in names {
            let v = self.value()?;
            parts.push((n, v));
        }
        if dynamic {
            loop {
                let k = self.string()?;
                if k.is_empty() {
                    break;
                }
                let v = self.value()?;
                parts.push((k, v));
            }
        }
        let mut s = String::from("{");
        for (i, (k, v)) in parts.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            s.push_str(&format!("{}:{}", json_str(k), v.json));
        }
        s.push('}');
        self.objects[idx] = s.clone();
        // propagate the first ByteArray (e.g. {"data": ByteArray}) to the caller
        let bytes = parts.iter().find_map(|(_, v)| v.bytes.clone());
        Ok(Val { json: s, bytes })
    }
}

fn fmt_f64(d: f64) -> String {
    if d.fract() == 0.0 && d.abs() < 1e15 {
        format!("{}", d as i64)
    } else {
        format!("{d}")
    }
}

pub fn json_str(s: &str) -> String {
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

/// Decode a single AMF3 value from the front of `b`. Returns (json, bytes consumed).
pub fn decode_one(b: &[u8]) -> Result<(Val, usize), Err_> {
    let mut a = Amf3::new(b);
    let v = a.value()?;
    Ok((v, a.pos))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Encode helper for tests: U29, string, object {a:1, b:"x"}
    fn u29(v: u32) -> Vec<u8> {
        if v < 0x80 {
            vec![v as u8]
        } else if v < 0x4000 {
            vec![(v >> 7) as u8 | 0x80, (v & 0x7F) as u8]
        } else {
            vec![(v >> 14) as u8 | 0x80, (v >> 7) as u8 | 0x80, (v & 0x7F) as u8]
        }
    }
    fn s(t: &str) -> Vec<u8> {
        let mut v = u29((t.len() as u32) << 1 | 1);
        v.extend_from_slice(t.as_bytes());
        v
    }

    #[test]
    fn object_with_int_string_bool() {
        let mut b = vec![0x0A];
        b.extend(u29((2 << 4) | 3)); // inline, traits inline, sealed=2, not dynamic, no class
        b.extend(s("")); // class name ""
        b.extend(s("a"));
        b.extend(s("b"));
        b.push(0x04);
        b.extend(u29(5 << 3));
        b.push(0x06);
        b.extend(s("x"));
        let (v, _) = decode_one(&b).unwrap();
        assert_eq!(v.json, r#"{"a":5,"b":"x"}"#);
    }

    #[test]
    fn real_downlink_object() {
        // cmd 1 + {"lastLoginTime":<double>,"_cmd":"logOK","id":12594655,"n":"131431897"}
        let b: Vec<u8> = [
            [0x01u8, 0x0a, 0x43, 0x01, 0x1b].as_slice(),
            b"lastLoginTime".as_slice(),
            [0x09].as_slice(),
            b"_cmd".as_slice(),
            [0x05].as_slice(),
            b"id".as_slice(),
            [0x03].as_slice(),
            b"n".as_slice(),
            [0x05, 0x42, 0x7a, 0x2b, 0xd2, 0x31, 0xa2, 0x00, 0x00, 0x06, 0x0b].as_slice(),
            b"logOK".as_slice(),
            [0x04, 0x98, 0x82, 0xf6, 0xfa, 0x06, 0x13].as_slice(),
            b"131431897".as_slice(),
        ]
        .concat();
        let (v, used) = decode_one(&b[1..]).unwrap();
        assert_eq!(used, b.len() - 1);
        assert_eq!(
            v.json,
            r#"{"lastLoginTime":1798469524000,"_cmd":"logOK","id":12594911,"n":"131431897"}"#
        );
    }

    #[test]
    fn undecodable_control_frame_is_reported() {
        // real downlink body from launcher log: cmd 0 + "N1" + zeros + len-prefixed "forcelogin"
        let body = [0x00u8, 0x4e, 0x31, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x0a]
            .iter()
            .chain(b"forcelogin".iter())
            .copied()
            .collect::<Vec<u8>>();
        assert!(decode_one(&body[1..]).is_err());
    }
}