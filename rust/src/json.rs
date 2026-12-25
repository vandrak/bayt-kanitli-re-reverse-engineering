use std::collections::BTreeMap;
use std::fmt;

#[derive(Clone, Debug, PartialEq)]
pub enum Val {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Val>),
    Obj(BTreeMap<String, Val>),
}

impl Val {
    pub fn as_obj(&self) -> Result<&BTreeMap<String, Val>, String> {
        match self { Val::Obj(m) => Ok(m), _ => Err("expected object".into()) }
    }
    pub fn as_arr(&self) -> Result<&Vec<Val>, String> {
        match self { Val::Arr(a) => Ok(a), _ => Err("expected array".into()) }
    }
    pub fn as_str(&self) -> Result<&str, String> {
        match self { Val::Str(s) => Ok(s), _ => Err("expected string".into()) }
    }
    pub fn get(&self, k: &str) -> Option<&Val> {
        match self { Val::Obj(m) => m.get(k), _ => None }
    }
}

pub fn parse(input: &str) -> Result<Val, String> {
    let s = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut p = Parser { b: s.as_bytes(), i: 0 };
    let v = p.value()?;
    p.ws();
    if p.i != p.b.len() { return Err(format!("trailing data at {}", p.i)); }
    Ok(v)
}

struct Parser<'a> { b: &'a [u8], i: usize }
impl<'a> Parser<'a> {
    fn ws(&mut self) { while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\n' | b'\r' | b'\t') { self.i += 1; } }
    fn peek(&self) -> Option<u8> { self.b.get(self.i).copied() }
    fn bump(&mut self) -> Option<u8> { let c = self.peek()?; self.i += 1; Some(c) }
    fn value(&mut self) -> Result<Val, String> {
        self.ws();
        match self.peek().ok_or("unexpected end")? {
            b'{' => self.obj(),
            b'[' => self.arr(),
            b'"' => Ok(Val::Str(self.str()?)),
            b't' => { self.lit(b"true")?; Ok(Val::Bool(true)) }
            b'f' => { self.lit(b"false")?; Ok(Val::Bool(false)) }
            b'n' => { self.lit(b"null")?; Ok(Val::Null) }
            b'-' | b'0'..=b'9' => self.num(),
            c => Err(format!("unexpected char '{}'", c as char)),
        }
    }
    fn lit(&mut self, s: &[u8]) -> Result<(), String> {
        if self.b.get(self.i..self.i+s.len()) == Some(s) { self.i += s.len(); Ok(()) }
        else { Err(format!("expected {}", String::from_utf8_lossy(s))) }
    }
    fn str(&mut self) -> Result<String, String> {
        if self.bump() != Some(b'"') { return Err("expected string".into()); }
        let mut out = String::new();
        while let Some(c) = self.bump() {
            match c {
                b'"' => return Ok(out),
                b'\\' => {
                    let e = self.bump().ok_or("bad escape")?;
                    match e {
                        b'"' => out.push('"'), b'\\' => out.push('\\'), b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'), b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'), b'r' => out.push('\r'), b't' => out.push('\t'),
                        b'u' => {
                            let mut code = self.hex4()? as u32;
                            if (0xD800..=0xDBFF).contains(&code) {
                                // surrogate pair
                                if self.bump() != Some(b'\\') || self.bump() != Some(b'u') { return Err("bad surrogate".into()); }
                                let low = self.hex4()? as u32;
                                if !(0xDC00..=0xDFFF).contains(&low) { return Err("bad surrogate".into()); }
                                code = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00);
                            }
                            out.push(char::from_u32(code).ok_or("bad unicode")?);
                        }
                        _ => return Err("bad escape".into()),
                    }
                }
                c if c < 0x20 => return Err("control char in string".into()),
                c => {
                    // utf-8 passthrough
                    if c < 0x80 { out.push(c as char); }
                    else {
                        let width = if c & 0xE0 == 0xC0 { 2 } else if c & 0xF0 == 0xE0 { 3 } else { 4 };
                        let mut buf = vec![c];
                        for _ in 1..width { buf.push(self.bump().ok_or("bad utf8")?); }
                        let ch = std::str::from_utf8(&buf).map_err(|_| "bad utf8")?;
                        out.push_str(ch);
                    }
                }
            }
        }
        Err("unterminated string".into())
    }
    fn hex4(&mut self) -> Result<u16, String> {
        let mut n: u16 = 0;
        for _ in 0..4 {
            let c = self.bump().ok_or("bad \\u")?;
            let d = match c { b'0'..=b'9' => c - b'0', b'a'..=b'f' => c - b'a' + 10, b'A'..=b'F' => c - b'A' + 10, _ => return Err("bad \\u".into()) };
            n = n * 16 + d as u16;
        }
        Ok(n)
    }
    fn num(&mut self) -> Result<Val, String> {
        let start = self.i;
        if self.peek() == Some(b'-') { self.i += 1; }
        if self.peek() == Some(b'0') { self.i += 1; }
        else { while matches!(self.peek(), Some(b'0'..=b'9')) { self.i += 1; } }
        if self.peek() == Some(b'.') { self.i += 1; while matches!(self.peek(), Some(b'0'..=b'9')) { self.i += 1; } }
        if matches!(self.peek(), Some(b'e')|Some(b'E')) { self.i += 1; if matches!(self.peek(), Some(b'+')|Some(b'-')) { self.i+=1; } while matches!(self.peek(), Some(b'0'..=b'9')) { self.i+=1; } }
        let s = std::str::from_utf8(&self.b[start..self.i]).map_err(|_| "bad number")?;
        let n: f64 = s.parse().map_err(|_| format!("bad number {s}"))?;
        Ok(Val::Num(n))
    }
    fn arr(&mut self) -> Result<Val, String> {
        self.bump(); self.ws();
        let mut v = Vec::new();
        if self.peek() == Some(b']') { self.i += 1; return Ok(Val::Arr(v)); }
        loop {
            v.push(self.value()?); self.ws();
            match self.bump() { Some(b',') => { self.ws(); continue; }, Some(b']') => break, _ => return Err("expected , or ]".into()) }
        }
        Ok(Val::Arr(v))
    }
    fn obj(&mut self) -> Result<Val, String> {
        self.bump(); self.ws();
        let mut m = BTreeMap::new();
        if self.peek() == Some(b'}') { self.i += 1; return Ok(Val::Obj(m)); }
        loop {
            self.ws();
            let k = self.str()?; self.ws();
            if self.bump() != Some(b':') { return Err("expected :".into()); }
            let v = self.value()?; m.insert(k, v); self.ws();
            match self.bump() { Some(b',') => continue, Some(b'}') => break, _ => return Err("expected , or }".into()) }
        }
        Ok(Val::Obj(m))
    }
}

// --- serializer ---
pub fn dump(v: &Val) -> String { let mut s = String::new(); write_val(v, &mut s, 0); s }
pub fn dump_pretty(v: &Val) -> String { let mut s = String::new(); write_pretty(v, &mut s, 0); s }

fn write_val(v: &Val, out: &mut String, _ind: usize) {
    match v {
        Val::Null => out.push_str("null"),
        Val::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Val::Num(n) => {
            if n.is_finite() && (*n).fract() == 0.0 && *n >= (i64::MIN as f64) && *n <= (i64::MAX as f64) {
                out.push_str(&format!("{}", *n as i64));
            } else { out.push_str(&format!("{n}")); }
        }
        Val::Str(s) => { out.push('"'); esc(s, out); out.push('"'); }
        Val::Arr(a) => {
            out.push('[');
            for (i,x) in a.iter().enumerate() { if i>0 { out.push_str(", "); } write_val(x,out,0); }
            out.push(']');
        }
        Val::Obj(m) => {
            out.push('{');
            for (i,(k,x)) in m.iter().enumerate() { if i>0 { out.push_str(", "); } out.push('"'); esc(k,out); out.push_str("\": "); write_val(x,out,0); }
            out.push('}');
        }
    }
}

fn pad(out: &mut String, n: usize) { for _ in 0..n { out.push_str("  "); } }
fn write_pretty(v: &Val, out: &mut String, ind: usize) {
    match v {
        Val::Arr(a) if !a.is_empty() => {
            out.push_str("[\n");
            for (i,x) in a.iter().enumerate() {
                pad(out, ind+1); write_pretty(x,out,ind+1); if i+1<a.len() { out.push(','); } out.push('\n');
            }
            pad(out, ind); out.push(']');
        }
        Val::Obj(m) if !m.is_empty() => {
            out.push_str("{\n");
            let len = m.len();
            for (i,(k,x)) in m.iter().enumerate() {
                pad(out, ind+1); out.push('"'); esc(k,out); out.push_str("\": "); write_pretty(x,out,ind+1);
                if i+1<len { out.push(','); } out.push('\n');
            }
            pad(out, ind); out.push('}');
        }
        _ => write_val(v,out,ind),
    }
}

fn esc(s: &str, out: &mut String) {
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""), '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"), '\r' => out.push_str("\\r"), '\t' => out.push_str("\\t"),
            c if c < '\u{20}' => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
}

pub fn to_i64(v: &Val) -> Option<i64> {
    match v {
        Val::Num(n) if n.is_finite() && n.fract() == 0.0 && *n >= (i64::MIN as f64) && *n <= (i64::MAX as f64) => Some(*n as i64),
        _ => None,
    }
}
