pub mod json;
pub mod hash;

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

pub const VERSION: &str = "1.0.0";
pub const CHUNK: usize = 1 << 20;

#[derive(Debug)]
pub struct Refused(pub String);
impl std::fmt::Display for Refused { fn fmt(&self, f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{ write!(f,"{}",self.0) } }
impl std::error::Error for Refused {}

#[derive(Debug)]
pub struct Bad(pub String);
impl std::fmt::Display for Bad { fn fmt(&self, f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{ write!(f,"{}",self.0) } }
impl std::error::Error for Bad {}

pub type R<T> = Result<T, Box<dyn std::error::Error>>;

fn bad<T>(msg: impl Into<String>) -> R<T> { Err(Box::new(Bad(msg.into()))) }
fn refused<T>(msg: impl Into<String>) -> R<T> { Err(Box::new(Refused(msg.into()))) }

pub fn is_refused(e: &Box<dyn std::error::Error>) -> bool { e.is::<Refused>() }

pub fn parse_pattern(text: &str) -> R<Vec<Option<u8>>> {
    let mut cleaned = String::with_capacity(text.len());
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '0' && i + 1 < chars.len() && (chars[i+1] == 'x' || chars[i+1] == 'X') { cleaned.push(' '); i += 2; continue; }
        if c == '\\' && i + 1 < chars.len() && (chars[i+1] == 'x' || chars[i+1] == 'X') { cleaned.push(' '); i += 2; continue; }
        if c == ',' || c == ';' { cleaned.push(' '); i += 1; continue; }
        cleaned.push(c); i += 1;
    }
    let mut pattern: Vec<Option<u8>> = Vec::new();
    for token in cleaned.split_whitespace() {
        if token.is_empty() { continue; }
        if !is_valid_token(token) { return bad(format!("bad byte pattern: {:?}", text)); }
        let bs: Vec<char> = token.chars().collect();
        let mut j = 0;
        while j < bs.len() {
            if bs[j] == '?' {
                if j + 1 < bs.len() && bs[j+1] == '?' { pattern.push(None); j += 2; } else { pattern.push(None); j += 1; }
            } else {
                let hi = bs[j].to_digit(16).unwrap() as u8;
                let lo = bs[j+1].to_digit(16).unwrap() as u8;
                pattern.push(Some((hi<<4)|lo));
                j += 2;
            }
        }
    }
    if pattern.is_empty() { return bad(format!("bad byte pattern: {:?}", text)); }
    Ok(pattern)
}
fn is_valid_token(tok: &str) -> bool {
    let bs: Vec<char> = tok.chars().collect();
    let mut i = 0; let mut ok = false;
    while i < bs.len() {
        ok = true;
        if bs[i] == '?' { i += 1; if i < bs.len() && bs[i] == '?' { i += 1; } }
        else if bs[i].is_ascii_hexdigit() { if i + 1 >= bs.len() || !bs[i+1].is_ascii_hexdigit() { return false; } i += 2; }
        else { return false; }
    }
    ok
}

pub fn parse_int_any(v: &json::Val) -> R<i64> {
    match v {
        json::Val::Bool(_) | json::Val::Null | json::Val::Arr(_) | json::Val::Obj(_) => bad(format!("bad number: {:?}", v)),
        json::Val::Str(s) => parse_int_str(s),
        json::Val::Num(_) => {
            if let Some(n) = json::to_i64(v) { Ok(n) }
            else if let json::Val::Num(f) = v { if f.is_finite() && f.fract()==0.0 { Ok(*f as i64) } else { bad(format!("bad number: {:?}", v)) } }
            else { bad(format!("bad number: {:?}", v)) }
        }
    }
}
pub fn parse_int_str(text: &str) -> R<i64> {
    let t = text.trim().replace('_', "");
    if t.is_empty() { return bad(format!("bad number: {:?}", text)); }
    let bytes = t.as_bytes();
    let mut k = 0; if k < bytes.len() && (bytes[k]==b'+'||bytes[k]==b'-') { k+=1; }
    let start=k; while k < bytes.len() && bytes[k].is_ascii_digit() { k+=1; }
    if k>start && k==bytes.len() { return t.parse::<i64>().map_err(|_| Box::new(Bad(format!("bad number: {:?}", text))) as Box<dyn std::error::Error>); }
    let (sign, body) = if let Some(r)=t.strip_prefix('-') { (-1i64,r) } else if let Some(r)=t.strip_prefix('+') { (1i64,r) } else { (1i64,t.as_str()) };
    let (radix, digits) = if body.starts_with("0x")||body.starts_with("0X") { (16,&body[2..]) }
        else if body.starts_with("0b")||body.starts_with("0B") { (2,&body[2..]) }
        else if body.starts_with("0o")||body.starts_with("0O") { (8,&body[2..]) }
        else { return bad(format!("bad number: {:?}", text)); };
    if digits.is_empty() { return bad(format!("bad number: {:?}", text)); }
    let mut n: i64 = 0;
    for c in digits.chars() {
        let d = c.to_digit(radix).ok_or_else(|| Box::new(Bad(format!("bad number: {:?}", text))) as Box<dyn std::error::Error>)? as i64;
        n = n.checked_mul(radix as i64).and_then(|x| x.checked_add(d)).ok_or_else(|| Box::new(Bad(format!("bad number: {:?}", text))) as Box<dyn std::error::Error>)?;
    }
    Ok(sign*n)
}

pub fn find_in_bytes(data: &[u8], pattern: &[Option<u8>], limit: Option<usize>) -> Vec<usize> {
    let mut out = Vec::new();
    if pattern.is_empty() { return out; }
    let has_wild = pattern.iter().any(|b| b.is_none());
    if !has_wild {
        let needle: Vec<u8> = pattern.iter().map(|b| b.unwrap()).collect();
        let mut start = 0usize;
        while limit.map_or(true, |l| out.len() < l) {
            if start + needle.len() > data.len() { break; }
            if let Some(pos) = data[start..].windows(needle.len()).position(|w| w == needle.as_slice()) {
                let found = start + pos; out.push(found); start = found + 1;
            } else { break; }
        }
        return out;
    }
    if data.len() < pattern.len() { return out; }
    'outer: for i in 0..=(data.len() - pattern.len()) {
        for (j,p) in pattern.iter().enumerate() { if let Some(b)=p { if data[i+j] != *b { continue 'outer; } } }
        out.push(i); if let Some(l)=limit { if out.len()>=l { break; } }
    }
    out
}
pub fn find_in_file(path: &str, pattern: &[Option<u8>], limit: Option<usize>) -> R<Vec<usize>> {
    let mut f = File::open(path).map_err(|e| Box::new(Bad(e.to_string())) as Box<dyn std::error::Error>)?;
    let mut buf = Vec::new(); f.read_to_end(&mut buf).map_err(|e| Box::new(Bad(e.to_string())) as Box<dyn std::error::Error>)?;
    Ok(find_in_bytes(&buf, pattern, limit))
}

// streaming sha256
pub struct Sha256Stream { h:[u32;8], len:u64, buf:Vec<u8> }
impl Sha256Stream {
    pub fn new() -> Self { Self{ h:[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19], len:0, buf:Vec::new() } }
    pub fn update(&mut self, data:&[u8]) {
        self.len += data.len() as u64;
        self.buf.extend_from_slice(data);
        let mut off = 0;
        while self.buf.len() - off >= 64 { let chunk: [u8;64] = self.buf[off..off+64].try_into().unwrap(); self.block(&chunk); off+=64; }
        if off>0 { self.buf.drain(0..off); }
    }
    fn block(&mut self, chunk:&[u8;64]) {
        let k:[u32;64]=[0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
        let mut w=[0u32;64];
        for i in 0..16 { w[i]=u32::from_be_bytes(chunk[i*4..i*4+4].try_into().unwrap()); }
        for i in 16..64 { let s0=w[i-15].rotate_right(7)^w[i-15].rotate_right(18)^(w[i-15]>>3); let s1=w[i-2].rotate_right(17)^w[i-2].rotate_right(19)^(w[i-2]>>10); w[i]=w[i-16].wrapping_add(s0).wrapping_add(w[i-7]).wrapping_add(s1); }
        let (mut a,mut b,mut c,mut d,mut e,mut f,mut g,mut hh)=(self.h[0],self.h[1],self.h[2],self.h[3],self.h[4],self.h[5],self.h[6],self.h[7]);
        for i in 0..64 { let s1=e.rotate_right(6)^e.rotate_right(11)^e.rotate_right(25); let ch=(e&f)^((!e)&g); let t1=hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(k[i]).wrapping_add(w[i]); let s0=a.rotate_right(2)^a.rotate_right(13)^a.rotate_right(22); let maj=(a&b)^(a&c)^(b&c); let t2=s0.wrapping_add(maj); hh=g; g=f; f=e; e=d.wrapping_add(t1); d=c; c=b; b=a; a=t1.wrapping_add(t2); }
        self.h[0]=self.h[0].wrapping_add(a); self.h[1]=self.h[1].wrapping_add(b); self.h[2]=self.h[2].wrapping_add(c); self.h[3]=self.h[3].wrapping_add(d);
        self.h[4]=self.h[4].wrapping_add(e); self.h[5]=self.h[5].wrapping_add(f); self.h[6]=self.h[6].wrapping_add(g); self.h[7]=self.h[7].wrapping_add(hh);
    }
    pub fn finish(mut self) -> [u8;32] {
        let bit_len = self.len * 8;
        let mut pad = vec![0x80u8];
        while ((self.len + pad.len() as u64) % 64) != 56 { pad.push(0); }
        pad.extend_from_slice(&bit_len.to_be_bytes());
        self.update(&pad);
        let mut out=[0u8;32]; for (i,v) in self.h.iter().enumerate(){ out[i*4..i*4+4].copy_from_slice(&v.to_be_bytes()); } out
    }
}

pub fn file_sha256_hex(path: &str) -> R<String> {
    let mut f = File::open(path).map_err(|e| Box::new(Bad(e.to_string())) as Box<dyn std::error::Error>)?;
    let mut ctx = Sha256Stream::new();
    let mut buf = [0u8; 65536];
    loop { let n = f.read(&mut buf).map_err(|e| Box::new(Bad(e.to_string())) as Box<dyn std::error::Error>)?; if n==0 { break; } ctx.update(&buf[..n]); }
    Ok(hash::to_hex(&ctx.finish()))
}

// ---- int types ----
fn parse_int_type(kind: &str) -> R<(bool,u8,usize,bool)> { // (signed,bits,size,is_be)
    let k = kind.to_lowercase();
    let bytes = k.as_bytes();
    if bytes.len() < 2 { return bad(format!("bad int type: {:?} (use u8/i8/u16le/u32be/i64le ...)", kind)); }
    let sign = match bytes[0] { b'u' => false, b'i' => true, _ => return bad(format!("bad int type: {:?} (use u8/i8/u16le/u32be/i64le ...)", kind)) };
    let rest = &k[1..];
    let (bits_s, endian_s) = if rest.ends_with("le") { (&rest[..rest.len()-2], "le") }
        else if rest.ends_with("be") { (&rest[..rest.len()-2], "be") }
        else { (rest, "") };
    let bits: usize = bits_s.parse().map_err(|_| Box::new(Bad(format!("bad int type: {:?} (use u8/i8/u16le/u32be/i64le ...)", kind))) as Box<dyn std::error::Error>)?;
    if ![8,16,32,64].contains(&bits) { return bad(format!("bad int type: {:?} (use u8/i8/u16le/u32be/i64le ...)", kind)); }
    let is_be = endian_s == "be"; // default little
    if bits == 8 && !endian_s.is_empty() { /* allow u8le? Python regex allows le/be on 8 too */ }
    Ok((sign, bits as u8, bits/8, is_be))
}

pub fn int_bytes(kind: &str, value: &json::Val) -> R<Vec<u8>> {
    let (signed, bits, size, is_be) = parse_int_type(kind)?;
    let v = parse_int_any(value)?;
    // range check
    let ok = if signed {
        let min = -(1i128 << (bits as u32 - 1));
        let max = (1i128 << (bits as u32 - 1)) - 1;
        (v as i128) >= min && (v as i128) <= max
    } else {
        if v < 0 { false } else { let max = if bits==64 { u64::MAX as u128 } else { ((1u128 << bits as u32) - 1) }; (v as u128) <= max }
    };
    if !ok { return bad(format!("value {:?} does not fit {}", value, kind)); }
    let mut buf = vec![0u8; size];
    if signed {
        let iv = v as i64;
        let bytes = iv.to_le_bytes();
        if is_be { // big endian
            let be = iv.to_be_bytes();
            buf.copy_from_slice(&be[8-size..8]);
        } else {
            buf.copy_from_slice(&bytes[0..size]);
        }
    } else {
        let uv = v as u64;
        if is_be { let be = uv.to_be_bytes(); buf.copy_from_slice(&be[8-size..8]); }
        else { let le = uv.to_le_bytes(); buf.copy_from_slice(&le[0..size]); }
    }
    Ok(buf)
}

pub fn int_size(kind: &str) -> R<usize> { let (_,_,size,_) = parse_int_type(kind)?; Ok(size) }

// ---- expected pattern ----
pub fn expected_pattern(claim: &BTreeMap<String, json::Val>) -> R<Vec<Option<u8>>> {
    let kinds: Vec<&str> = ["bytes","ascii","utf16le","int"].into_iter().filter(|k| claim.contains_key(*k)).collect();
    if kinds.len() != 1 { return bad(format!("claim {:?} needs exactly one of bytes, ascii, utf16le, int", claim_name(claim))); }
    let kind = kinds[0];
    match kind {
        "bytes" => {
            let v = claim.get("bytes").unwrap();
            let s = match v { json::Val::Str(s)=>s.clone(), _=>format!("{}", json::dump(v)).trim_matches('"').to_string() };
            // Python uses str(claim[kind]) for non-str? but in JSON it's a string; handle both
            let text = match v { json::Val::Str(s)=>s.as_str(), _=> return bad(format!("bad byte pattern: {:?}", v)) };
            parse_pattern(text)
        }
        "int" => {
            if !claim.contains_key("value") { return bad(format!("claim {:?} with int needs value", claim_name(claim))); }
            let kindv = claim.get("int").unwrap();
            let kind_s = kindv.as_str().map_err(|_| Box::new(Bad("bad int type".into())) as Box<dyn std::error::Error>)?;
            let b = int_bytes(kind_s, claim.get("value").unwrap())?;
            Ok(b.into_iter().map(Some).collect())
        }
        "ascii" => {
            let v = claim.get("ascii").unwrap();
            let s = match v { json::Val::Str(s)=>s.clone(), json::Val::Num(_)=>json::dump(v), json::Val::Bool(b)=>b.to_string(), _=>json::dump(v) };
            let bytes = s.as_bytes().to_vec(); // ascii encode - Python uses .encode("ascii"); non-ascii would error
            if !s.is_ascii() { return bad(format!("claim {:?} ascii not ascii", claim_name(claim))); }
            if bytes.is_empty() { return bad(format!("claim {:?} is empty", claim_name(claim))); }
            Ok(bytes.into_iter().map(Some).collect())
        }
        "utf16le" => {
            let v = claim.get("utf16le").unwrap();
            let s = match v { json::Val::Str(s)=>s.clone(), _=>json::dump(v) };
            let mut bytes: Vec<u8> = Vec::new();
            for u in s.encode_utf16() { bytes.extend_from_slice(&u.to_le_bytes()); }
            if bytes.is_empty() { return bad(format!("claim {:?} is empty", claim_name(claim))); }
            Ok(bytes.into_iter().map(Some).collect())
        }
        _ => unreachable!()
    }
}

fn claim_name(claim: &BTreeMap<String, json::Val>) -> String {
    match claim.get("name") { Some(json::Val::Str(s)) => s.clone(), Some(v)=>json::dump(v), None=>"".into() }
}

// ---- file map (ELF/PE/Mach-O) ----
#[derive(Clone, Debug)]
pub struct MapEntry { pub name:String, pub va:u64, pub off:u64, pub size:u64 }

fn read_at(path: &str, offset:u64, count:usize) -> R<Vec<u8>> {
    let mut f = File::open(path).map_err(|e| Box::new(Bad(e.to_string())) as Box<dyn std::error::Error>)?;
    f.seek(SeekFrom::Start(offset)).map_err(|e| Box::new(Bad(e.to_string())) as Box<dyn std::error::Error>)?;
    let mut buf = vec![0u8; count];
    f.read_exact(&mut buf).map_err(|_| Box::new(Bad("truncated or inconsistent header".into())) as Box<dyn std::error::Error>)?;
    Ok(buf)
}
fn u16le(b:&[u8],o:usize)->u16{ u16::from_le_bytes(b[o..o+2].try_into().unwrap()) }
fn u32le(b:&[u8],o:usize)->u32{ u32::from_le_bytes(b[o..o+4].try_into().unwrap()) }
fn u64le(b:&[u8],o:usize)->u64{ u64::from_le_bytes(b[o..o+8].try_into().unwrap()) }
fn i32le(b:&[u8],o:usize)->i32{ i32::from_le_bytes(b[o..o+4].try_into().unwrap()) }

fn cstr(blob:&[u8], start:usize) -> String {
    let end = blob[start..].iter().position(|&b| b==0).map(|p| start+p).unwrap_or(blob.len());
    blob[start..end].iter().map(|&b| b as char).collect()
}

pub fn read_map(path: &str) -> R<(String, Vec<MapEntry>)> {
    let meta = fs::metadata(path).map_err(|e| Box::new(Bad(e.to_string())) as Box<dyn std::error::Error>)?;
    let fsize = meta.len();
    let head = if fsize >= 4 { read_at(path,0,4)? } else { vec![] };
    if head.len()==4 && head[0]==0x7f && head[1]==b'E' && head[2]==b'L' && head[3]==b'F' {
        return Ok(("ELF".into(), elf_map(path)?));
    }
    if head.len()>=2 && head[0]==b'M' && head[1]==b'Z' {
        return Ok(("PE".into(), pe_map(path)?));
    }
    if head.len()==4 && ((head[0]==0xcf && head[1]==0xfa && head[2]==0xed && head[3]==0xfe) || (head[0]==0xce && head[1]==0xfa && head[2]==0xed && head[3]==0xfe)) {
        let is64 = head[0]==0xCF;
        return Ok(("Mach-O".into(), macho_map(path,is64)?));
    }
    bad("not an ELF, PE or little-endian Mach-O file (fat and big-endian files are not supported)")
}

fn elf_map(path:&str) -> R<Vec<MapEntry>> {
    let ident = read_at(path,0,16)?;
    if ident[5] != 1 { return bad("big-endian ELF is not supported"); }
    let is64 = ident[4] == 2;
    let (phoff, shoff, phentsize, phnum, shentsize, shnum, shstrndx) = if is64 {
        let b = read_at(path, 0x20, 16)?; let phoff=u64le(&b,0); let shoff=u64le(&b,8);
        let h = read_at(path, 0x36, 10)?; let phentsize=u16le(&h,0) as u64; let phnum=u16le(&h,2) as u64; let shentsize=u16le(&h,4) as u64; let shnum=u16le(&h,6) as u64; let shstrndx=u16le(&h,8) as usize;
        (phoff,shoff,phentsize,phnum,shentsize,shnum,shstrndx)
    } else {
        let b = read_at(path, 0x1C, 8)?; let phoff=u32le(&b,0) as u64; let shoff=u32le(&b,4) as u64;
        let h = read_at(path, 0x2A, 10)?; let phentsize=u16le(&h,0) as u64; let phnum=u16le(&h,2) as u64; let shentsize=u16le(&h,4) as u64; let shnum=u16le(&h,6) as u64; let shstrndx=u16le(&h,8) as usize;
        (phoff,shoff,phentsize,phnum,shentsize,shnum,shstrndx)
    };
    let mut raw: Vec<(u32,u32,u64,u64,u64)> = Vec::new(); // name,kind,addr,off,size
    if shoff != 0 {
        for index in 0..shnum {
            let base = shoff + index*shentsize;
            if is64 {
                let b = read_at(path, base, 24)?; // name,kind,flags,addr,off,size
                let name=u32le(&b,0); let kind=u32le(&b,4); let addr=u64le(&b,16); // flags at 8
                let b2 = read_at(path, base+24, 24)?; let off=u64le(&b2,0); let size=u64le(&b2,8);
                raw.push((name,kind,addr,off,size));
            } else {
                let b = read_at(path, base, 24)?; let name=u32le(&b,0); let kind=u32le(&b,4); let _flags=u32le(&b,8); let addr=u32le(&b,12) as u64; let off=u32le(&b,16) as u64; let size=u32le(&b,20) as u64;
                raw.push((name,kind,addr,off,size));
            }
        }
    }
    let mut names_blob: Vec<u8> = Vec::new();
    if shstrndx < raw.len() {
        let (_n,_k,_a,off,size) = raw[shstrndx];
        let read_len = std::cmp::min(size, 1<<20) as usize;
        names_blob = read_at(path, off, read_len)?;
    }
    let mut entries: Vec<MapEntry> = Vec::new();
    for (name,kind,addr,off,size) in &raw {
        if *addr != 0 && *size != 0 && *kind != 0 && *kind != 8 {
            entries.push(MapEntry{ name: cstr(&names_blob, *name as usize), va:*addr, off:*off, size:*size });
        }
    }
    if !entries.is_empty() { return Ok(entries); }
    if phoff != 0 {
        for index in 0..phnum {
            let base = phoff + index*phentsize;
            if is64 {
                let b = read_at(path, base, 56)?; let kind=u32le(&b,0); let off=u64le(&b,8); let vaddr=u64le(&b,16); let filesz=u64le(&b,32);
                if kind==1 && filesz!=0 { entries.push(MapEntry{ name: format!("LOAD#{}", index), va:vaddr, off, size:filesz }); }
            } else {
                let b = read_at(path, base, 32)?; let kind=u32le(&b,0); let off=u32le(&b,4) as u64; let vaddr=u32le(&b,8) as u64; let filesz=u32le(&b,16) as u64;
                if kind==1 && filesz!=0 { entries.push(MapEntry{ name: format!("LOAD#{}", index), va:vaddr, off, size:filesz }); }
            }
        }
    }
    Ok(entries)
}

fn pe_map(path:&str) -> R<Vec<MapEntry>> {
    let pe = u32le(&read_at(path, 0x3C, 4)?, 0) as u64;
    let sig = read_at(path, pe, 4)?;
    if sig != b"PE\0\0" { return bad("MZ file without a PE header"); }
    let coff = read_at(path, pe+4, 20)?;
    let count = u16le(&coff,2) as u64;
    let optsize = u16le(&coff,16) as u64;
    let opt = pe + 24;
    let magic = u16le(&read_at(path,opt,2)?,0);
    let base: u64 = if magic == 0x20B { u64le(&read_at(path,opt+24,8)?,0) }
        else if magic == 0x10B { u32le(&read_at(path,opt+28,4)?,0) as u64 }
        else { return bad("unknown PE optional header"); };
    let mut entries = Vec::new();
    for index in 0..count {
        let raw = read_at(path, opt + optsize + index*40, 40)?;
        let vsize = u32le(&raw,8) as u64; let rva = u32le(&raw,12) as u64; let rawsize = u32le(&raw,16) as u64; let rawptr = u32le(&raw,20) as u64;
        let size = if vsize!=0 { std::cmp::min(vsize, rawsize) } else { rawsize };
        if rawptr!=0 && size!=0 {
            let name: String = raw[0..8].iter().take_while(|&&b| b!=0).map(|&b| b as char).collect();
            entries.push(MapEntry{ name, va: base + rva, off: rawptr, size });
        }
    }
    Ok(entries)
}

fn macho_map(path:&str, is64:bool) -> R<Vec<MapEntry>> {
    let hdr = read_at(path, 16, 8)?; let ncmds = u32le(&hdr,0) as usize; let _sizeofcmds = u32le(&hdr,4);
    let mut position: u64 = if is64 { 32 } else { 28 };
    let mut entries = Vec::new();
    for _ in 0..ncmds {
        let ch = read_at(path, position, 8)?; let cmd = u32le(&ch,0); let cmdsize = u32le(&ch,4) as u64;
        if cmd == 0x1 || cmd == 0x19 {
            let seg64 = cmd == 0x19;
            let body = read_at(path, position+8, if seg64 { 64 } else { 48 })?;
            let nsects = u32le(&body, if seg64 { 56 } else { 40 }) as usize;
            let first = position + if seg64 { 72 } else { 56 };
            for index in 0..nsects {
                if seg64 {
                    let raw = read_at(path, first + (index as u64)*80, 80)?;
                    let addr = u64le(&raw,32); let size = u64le(&raw,40); let off = u32le(&raw,48) as u64;
                    if off!=0 && size!=0 { entries.push(MapEntry{ name: format!("{},{}", cstr(&raw[16..32],0), cstr(&raw[0..16],0)), va:addr, off, size }); }
                } else {
                    let raw = read_at(path, first + (index as u64)*68, 68)?;
                    let addr = u32le(&raw,32) as u64; let size = u32le(&raw,36) as u64; let off = u32le(&raw,40) as u64;
                    if off!=0 && size!=0 { entries.push(MapEntry{ name: format!("{},{}", cstr(&raw[16..32],0), cstr(&raw[0..16],0)), va:addr, off, size }); }
                }
            }
        }
        if cmdsize < 8 { return bad("bad Mach-O load command"); }
        position += cmdsize;
    }
    Ok(entries)
}

pub fn va_to_offset(entries:&[MapEntry], address:u64) -> R<(u64,String)> {
    for e in entries { if e.va <= address && address < e.va + e.size { return Ok((e.off + (address - e.va), e.name.clone())); } }
    bad(format!("address {:#x} is not backed by file bytes in any section", address))
}
pub fn offset_to_va(entries:&[MapEntry], offset:u64) -> Vec<(u64,String)> {
    let mut out = Vec::new();
    for e in entries { if e.off <= offset && offset < e.off + e.size { out.push((e.va + (offset - e.off), e.name.clone())); } }
    out
}

// ---- range digest ----
pub fn range_digest(path:&str, offset:u64, length:u64, algo:&str) -> R<json::Val> {
    let mut f = File::open(path).map_err(|e| Box::new(Bad(e.to_string())) as Box<dyn std::error::Error>)?;
    f.seek(SeekFrom::Start(offset)).map_err(|e| Box::new(Bad(e.to_string())) as Box<dyn std::error::Error>)?;
    let mut left = length;
    let mut crc: u32 = 0;
    let mut adler: u32 = 1;
    let mut sum: u8 = 0;
    let mut xor: u8 = 0;
    let mut md5_ctx = Md5Stream::new();
    let mut sha1_ctx = Sha1Stream::new();
    let mut sha256_ctx = Sha256Stream::new();
    let mut buf = [0u8; 65536];
    while left > 0 {
        let want = std::cmp::min(CHUNK as u64, left) as usize;
        let maxn = std::cmp::min(want, buf.len());
        let n = f.read(&mut buf[..maxn]).map_err(|e| Box::new(Bad(e.to_string())) as Box<dyn std::error::Error>)?;
        if n == 0 { return bad("range is outside the file"); }
        let block = &buf[..n];
        left -= n as u64;
        match algo {
            "crc32" => { crc = hash::crc32(block, crc); }
            "adler32" => { adler = hash::adler32(block, adler); }
            "sum8" => { sum = sum.wrapping_add(hash::sum8(block)); }
            "xor8" => { xor ^= hash::xor8(block); }
            "md5" => md5_ctx.update(block),
            "sha1" => sha1_ctx.update(block),
            "sha256" => sha256_ctx.update(block),
            _ => return bad(format!("bad hash algo {}", algo)),
        }
    }
    Ok(match algo {
        "crc32" => json::Val::Num(crc as f64),
        "adler32" => json::Val::Num(adler as f64),
        "sum8" => json::Val::Num(sum as f64),
        "xor8" => json::Val::Num(xor as f64),
        "md5" => json::Val::Str(hash::to_hex(&md5_ctx.finish())),
        "sha1" => json::Val::Str(hash::to_hex(&sha1_ctx.finish())),
        "sha256" => json::Val::Str(hash::to_hex(&sha256_ctx.finish())),
        _ => json::Val::Null,
    })
}

// streaming md5/sha1 (reuse block logic by accumulating; simple)
pub struct Md5Stream { buf:Vec<u8>, len:u64 }
impl Md5Stream { pub fn new()->Self{Self{buf:Vec::new(),len:0}} pub fn update(&mut self,d:&[u8]){ self.len+=d.len() as u64; self.buf.extend_from_slice(d);} pub fn finish(self)->[u8;16]{ hash::md5(&self.buf) } }
pub struct Sha1Stream { buf:Vec<u8>, len:u64 }
impl Sha1Stream { pub fn new()->Self{Self{buf:Vec::new(),len:0}} pub fn update(&mut self,d:&[u8]){ self.len+=d.len() as u64; self.buf.extend_from_slice(d);} pub fn finish(self)->[u8;20]{ hash::sha1(&self.buf) } }

// ---- verify ----
#[derive(Clone, Debug)]
pub struct Item {
    pub label:String,
    pub offset:i64,
    pub length:i64,
    pub pattern: Option<Vec<Option<u8>>>,
    pub hash: Option<(String, json::Val)>,
    pub problem: Option<String>,
}

pub struct VerifyResult { pub ok:bool, pub label:String, pub detail:String, pub offset:Option<i64>, pub length:Option<i64> }

const HASH_KINDS: &[&str] = &["crc32","adler32","md5","sha1","sha256","sum8","xor8"];
fn short_sum_bits(algo:&str) -> Option<u32> { match algo { "crc32"=>Some(32),"adler32"=>Some(32),"sum8"=>Some(8),"xor8"=>Some(8), _=>None } }

pub fn build_items(spec: &BTreeMap<String, json::Val>, path:&str) -> R<Vec<Item>> {
    let claims_v = spec.get("claims").ok_or_else(|| Box::new(Bad("no claims".into())) as Box<dyn std::error::Error>)?;
    let claims = claims_v.as_arr().map_err(|_| Box::new(Bad("claims must be a list".into())) as Box<dyn std::error::Error>)?;
    let mut items = Vec::new();
    let mut map_cache: Option<Vec<MapEntry>> = None;
    for (idx, cv) in claims.iter().enumerate() {
        let number = idx+1;
        let claim = cv.as_obj().map_err(|_| Box::new(Bad(format!("claim #{} must be an object", number))) as Box<dyn std::error::Error>)?;
        let label = match claim.get("name") { Some(json::Val::Str(s))=>s.clone(), Some(v)=>json::dump(v), None=>format!("claim #{}", number) };
        let base: i64 = if claim.contains_key("va") {
            let va = parse_int_any(claim.get("va").unwrap())?;
            if map_cache.is_none() { map_cache = Some(read_map(path)?.1); }
            let (off,_name) = va_to_offset(map_cache.as_ref().unwrap(), va as u64)?;
            off as i64
        } else if claim.contains_key("offset") {
            parse_int_any(claim.get("offset").unwrap())?
        } else {
            return bad(format!("claim #{} needs an offset or a va", number));
        };
        let hashes: Vec<String> = HASH_KINDS.iter().filter(|k| claim.contains_key(**k)).map(|s| s.to_string()).collect();
        if claim.contains_key("struct") {
            items.extend(struct_items(claim, &label, base)?);
        } else if !hashes.is_empty() {
            if hashes.len() != 1 || !claim.contains_key("length") { return bad(format!("claim {:?} needs exactly one of {} plus length", label, HASH_KINDS.join(", "))); }
            let algo = hashes[0].clone();
            let length = parse_int_any(claim.get("length").unwrap())?;
            items.push(Item{ label: label.clone(), offset: base, length, pattern: None, hash: Some((algo.clone(), claim.get(&algo).unwrap().clone())), problem: None });
        } else {
            let pat = expected_pattern(claim)?;
            let len = pat.len() as i64;
            items.push(Item{ label, offset: base, length: len, pattern: Some(pat), hash: None, problem: None });
        }
    }
    Ok(items)
}

fn struct_items(claim:&BTreeMap<String,json::Val>, label:&str, base:i64) -> R<Vec<Item>> {
    let fields_v = claim.get("struct").unwrap();
    let fields = fields_v.as_arr().map_err(|_| Box::new(Bad(format!("claim {:?}: struct needs a list of fields", label))) as Box<dyn std::error::Error>)?;
    if fields.is_empty() { return bad(format!("claim {:?}: struct needs a list of fields", label)); }
    let endian = match claim.get("endian") { Some(json::Val::Str(s))=>s.to_lowercase(), None=>"le".into(), _=>return bad(format!("claim {:?}: endian must be le or be", label)) };
    if endian!="le" && endian!="be" { return bad(format!("claim {:?}: endian must be le or be", label)); }
    let aligned = match claim.get("align") { Some(json::Val::Bool(b))=>*b, Some(json::Val::Null)|None=>false, Some(json::Val::Num(n))=>*n!=0.0, Some(json::Val::Str(s))=>!s.is_empty(), _=>true };
    let mut position = base;
    let mut items: Vec<Item> = Vec::new();
    for (n, fv) in fields.iter().enumerate() {
        let number = n+1;
        let field = fv.as_obj().map_err(|_| Box::new(Bad(format!("claim {:?}: field must be object", label))) as Box<dyn std::error::Error>)?;
        let name = format!("{}.{}", label, match field.get("name") { Some(json::Val::Str(s))=>s.clone(), Some(v)=>json::dump(v), None=>format!("field #{}", number) });
        let mut problem: Option<String> = None;
        let (size, pattern): (i64, Option<Vec<Option<u8>>>) = if field.contains_key("skip") {
            (parse_int_any(field.get("skip").unwrap())?, None)
        } else if field.contains_key("int") {
            let mut kind = field.get("int").unwrap().as_str().map_err(|_| Box::new(Bad("bad int type".into())) as Box<dyn std::error::Error>)?.to_lowercase();
            if kind!="u8" && kind!="i8" && !kind.ends_with("le") && !kind.ends_with("be") { kind = format!("{}{}", kind, endian); }
            let size = int_size(&kind)? as i64;
            if aligned {
                let rel = position - base;
                let rem = ((rel % size) + size) % size;
                if rem != 0 { position += size - rem; }
            }
            let pat = if field.contains_key("value") { Some(int_bytes(&kind, field.get("value").unwrap())?.into_iter().map(Some).collect()) } else { Some(vec![None; size as usize]) };
            (size, pat)
        } else {
            let pat = expected_pattern(field)?;
            (pat.len() as i64, Some(pat))
        };
        if field.contains_key("at") {
            let at = parse_int_any(field.get("at").unwrap())?;
            let rel = position - base;
            if at != rel { problem = Some(format!("layout: field sits at +{:#x}, claim says +{:#x}", rel as u64, at as u64)); }
        }
        items.push(Item{ label: name, offset: position, length: size, pattern, hash: None, problem });
        position += size;
    }
    if claim.contains_key("size") {
        let want = parse_int_any(claim.get("size").unwrap())?;
        let got = position - base;
        if want != got {
            items.push(Item{ label: format!("{} (total size)", label), offset: base, length: got, pattern: None, hash: None, problem: Some(format!("layout: fields add up to {:#x} bytes, claim says {:#x}", got as u64, want as u64)) });
        }
    }
    Ok(items)
}


pub fn verify_path(path:&str, spec:&BTreeMap<String,json::Val>) -> R<Vec<VerifyResult>> {
    let mut results: Vec<VerifyResult> = Vec::new();
    let fsize = fs::metadata(path).map_err(|e| Box::new(Bad(e.to_string())) as Box<dyn std::error::Error>)?.len() as i64;

    if let Some(sha) = spec.get("sha256") {
        let wanted = sha.as_str().map_err(|_| Box::new(Bad("sha256 must be 64 hex characters".into())) as Box<dyn std::error::Error>)?.trim().to_lowercase();
        if wanted.len()!=64 || !wanted.chars().all(|c| c.is_ascii_hexdigit()) { return bad("sha256 must be 64 hex characters"); }
        let actual = file_sha256_hex(path)?;
        results.push(VerifyResult{ ok: actual==wanted, label:"sha256".into(), detail: actual, offset:None, length:None });
    }

    let items = build_items(spec, path)?;
    let mut f = File::open(path).map_err(|e| Box::new(Bad(e.to_string())) as Box<dyn std::error::Error>)?;
    for item in items {
        if let Some(prob) = item.problem {
            results.push(VerifyResult{ ok:false, label:item.label, detail:prob, offset:Some(item.offset), length:Some(item.length) });
            continue;
        }
        let offset=item.offset; let length=item.length;
        if let Some((algo, wanted_v)) = item.hash {
            if length<=0 || offset<0 || offset + length > fsize {
                results.push(VerifyResult{ ok:false, label:item.label, detail: format!("range {:#x}+{} is outside the file ({} bytes)", offset as u64, length, fsize), offset:Some(offset), length:Some(length) });
                continue;
            }
            let actual = range_digest(path, offset as u64, length as u64, &algo)?;
            if let Some(bits) = short_sum_bits(&algo) {
                let wanted_num: u64 = match &wanted_v {
                    json::Val::Num(_) => { let n = parse_int_any(&wanted_v)?; if n < 0 { return bad(format!("bad number: {:?}", wanted_v)); } n as u64 },
                    json::Val::Str(s) => {
                        let t = s.trim().to_lowercase();
                        let t2 = t.strip_prefix("0x").unwrap_or(&t);
                        u64::from_str_radix(t2,16).map_err(|_| Box::new(Bad(format!("bad number: {:?}", s))) as Box<dyn std::error::Error>)?
                    }
                    _ => return bad("bad number"),
                };
                let actual_num = match &actual { json::Val::Num(n)=>*n as u64, _=>0 };
                let width = (bits/4 + 2) as usize;
                let shown = format!("{:#0width$x}", actual_num, width=width);
                let ok = actual_num == wanted_num;
                results.push(VerifyResult{ ok, label:item.label, detail: format!("{} of {} bytes at {:#x} is {}", algo, length, offset as u64, shown), offset:Some(offset), length:Some(length) });
            } else {
                let wanted = match &wanted_v { json::Val::Str(s)=>s.trim().to_lowercase(), _=>json::dump(&wanted_v).trim_matches('"').to_lowercase() };
                let shown = match &actual { json::Val::Str(s)=>s.clone(), _=>json::dump(&actual) };
                let ok = shown == wanted;
                results.push(VerifyResult{ ok, label:item.label, detail: format!("{} of {} bytes at {:#x} is {}", algo, length, offset as u64, shown), offset:Some(offset), length:Some(length) });
            }
            continue;
        }
        // pattern case (or None = not checked / skip)
        let pattern_opt = item.pattern.clone();
        if pattern_opt.is_none() {
            let ok = offset >= 0 && offset + length <= fsize;
            results.push(VerifyResult{ ok, label:item.label, detail: format!("{} bytes at {:#x} (not checked)", length, offset as u64), offset:Some(offset), length:Some(length) });
            continue;
        }
        let pattern = pattern_opt.unwrap();
        let mut chunk: Vec<u8> = Vec::new();
        if offset >= 0 && offset < fsize {
            f.seek(SeekFrom::Start(offset as u64)).map_err(|e| Box::new(Bad(e.to_string())) as Box<dyn std::error::Error>)?;
            let mut buf = vec![0u8; pattern.len()];
            let n = f.read(&mut buf).map_err(|e| Box::new(Bad(e.to_string())) as Box<dyn std::error::Error>)?;
            buf.truncate(n);
            chunk = buf;
        }
        let ok = chunk.len() == pattern.len() && pattern.iter().zip(chunk.iter()).all(|(w,g)| match w { None=>true, Some(b)=>b==g });
        let mut detail = format!("offset {:#x} has {}", offset as u64, hex_upper(&chunk));
        if !ok && offset >= fsize {
            detail.push_str(&format!(" (file is {} bytes)", fsize));
        }
        results.push(VerifyResult{ ok, label:item.label, detail, offset:Some(offset), length:Some(length) });
    }
    Ok(results)
}

fn hex_upper(bytes:&[u8]) -> String {
    if bytes.is_empty() { return "nothing".into(); }
    let mut s = String::new();
    for (i,b) in bytes.iter().enumerate() { if i>0 { s.push(' '); } s.push_str(&format!("{:02X}", b)); }
    s
}

// ---- JSON/SARIF output ----
pub fn to_json_report(target:&str, results:&[VerifyResult]) -> json::Val {
    let name = Path::new(target).file_name().and_then(|s| s.to_str()).unwrap_or(target);
    let mut root = BTreeMap::new();
    root.insert("tool".into(), json::Val::Str("verify_claims".into()));
    root.insert("version".into(), json::Val::Str(VERSION.into()));
    root.insert("target".into(), json::Val::Str(name.into()));
    root.insert("ok".into(), json::Val::Bool(results.iter().all(|r| r.ok)));
    let arr: Vec<json::Val> = results.iter().map(|r| {
        let mut m = BTreeMap::new();
        m.insert("name".into(), json::Val::Str(r.label.clone()));
        m.insert("status".into(), json::Val::Str(if r.ok {"verified".into()} else {"failed".into()}));
        m.insert("detail".into(), json::Val::Str(r.detail.clone()));
        m.insert("offset".into(), match r.offset { Some(v)=>json::Val::Num(v as f64), None=>json::Val::Null });
        m.insert("length".into(), match r.length { Some(v)=>json::Val::Num(v as f64), None=>json::Val::Null });
        json::Val::Obj(m)
    }).collect();
    root.insert("results".into(), json::Val::Arr(arr));
    json::Val::Obj(root)
}

pub fn to_sarif_report(target:&str, results:&[VerifyResult]) -> json::Val {
    let name = Path::new(target).file_name().and_then(|s| s.to_str()).unwrap_or(target);
    let mut findings: Vec<json::Val> = Vec::new();
    for r in results {
        if r.ok { continue; }
        let mut physical = BTreeMap::new();
        let mut art = BTreeMap::new(); art.insert("uri".into(), json::Val::Str(name.into()));
        physical.insert("artifactLocation".into(), json::Val::Obj(art));
        if let Some(off) = r.offset {
            if off >= 0 {
                let mut region = BTreeMap::new();
                region.insert("byteOffset".into(), json::Val::Num(off as f64));
                let len = r.length.unwrap_or(1); let len = if len<=0 {1} else {len};
                region.insert("byteLength".into(), json::Val::Num(len as f64));
                physical.insert("region".into(), json::Val::Obj(region));
            }
        }
        let mut msg = BTreeMap::new(); msg.insert("text".into(), json::Val::Str(format!("{}: {}", r.label, r.detail)));
        let mut loc = BTreeMap::new(); loc.insert("physicalLocation".into(), json::Val::Obj(physical));
        let mut finding = BTreeMap::new();
        finding.insert("ruleId".into(), json::Val::Str("claim-mismatch".into()));
        finding.insert("level".into(), json::Val::Str("error".into()));
        finding.insert("message".into(), json::Val::Obj(msg));
        finding.insert("locations".into(), json::Val::Arr(vec![json::Val::Obj(loc)]));
        findings.push(json::Val::Obj(finding));
    }
    let mut rule = BTreeMap::new();
    rule.insert("id".into(), json::Val::Str("claim-mismatch".into()));
    let mut sd = BTreeMap::new(); sd.insert("text".into(), json::Val::Str("A claim does not match the file bytes".into()));
    rule.insert("shortDescription".into(), json::Val::Obj(sd));
    let mut driver = BTreeMap::new();
    driver.insert("name".into(), json::Val::Str("verify_claims".into()));
    driver.insert("version".into(), json::Val::Str(VERSION.into()));
    driver.insert("rules".into(), json::Val::Arr(vec![json::Val::Obj(rule)]));
    let mut tool = BTreeMap::new(); tool.insert("driver".into(), json::Val::Obj(driver));
    let mut run = BTreeMap::new(); run.insert("tool".into(), json::Val::Obj(tool)); run.insert("results".into(), json::Val::Arr(findings));
    let mut root = BTreeMap::new();
    root.insert("$schema".into(), json::Val::Str("https://json.schemastore.org/sarif-2.1.0.json".into()));
    root.insert("version".into(), json::Val::Str("2.1.0".into()));
    root.insert("runs".into(), json::Val::Arr(vec![json::Val::Obj(run)]));
    json::Val::Obj(root)
}

// ---- patch ----
pub struct PatchPlan { pub offset:u64, pub old:Vec<u8>, pub new:Vec<u8>, pub name:String }

pub fn plan_patches(path:&str, spec:&BTreeMap<String,json::Val>) -> R<Vec<PatchPlan>> {
    let fsize = fs::metadata(path).map_err(|e| Box::new(Bad(e.to_string())) as Box<dyn std::error::Error>)?.len() as i64;
    let entries_v = spec.get("patches").ok_or_else(|| Box::new(Bad("no patches".into())) as Box<dyn std::error::Error>)?;
    let entries = entries_v.as_arr().map_err(|_| Box::new(Bad("no patches".into())) as Box<dyn std::error::Error>)?;
    if entries.is_empty() { return bad("no patches"); }
    let mut plan: Vec<PatchPlan> = Vec::new();
    let mut f = File::open(path).map_err(|e| Box::new(Bad(e.to_string())) as Box<dyn std::error::Error>)?;
    for (i, ev) in entries.iter().enumerate() {
        let number = i+1;
        let e = ev.as_obj().map_err(|_| Box::new(Bad(format!("patch #{} must be an object", number))) as Box<dyn std::error::Error>)?;
        let name = match e.get("name") { Some(json::Val::Str(s))=>s.clone(), Some(v)=>json::dump(v), None=>format!("patch #{}", number) };
        if !e.contains_key("expect") || !e.contains_key("write") || !e.contains_key("offset") { return bad(format!("{}: needs offset, expect and write", name)); }
        let write_pat = parse_pattern(e.get("write").unwrap().as_str().map_err(|_| Box::new(Bad(format!("{}: bad write", name))) as Box<dyn std::error::Error>)?)?;
        if write_pat.iter().any(|b| b.is_none()) { return bad(format!("{}: write cannot contain wildcards", name)); }
        let new_bytes: Vec<u8> = write_pat.into_iter().map(|b| b.unwrap()).collect();
        let expect_pat = parse_pattern(e.get("expect").unwrap().as_str().map_err(|_| Box::new(Bad(format!("{}: bad expect", name))) as Box<dyn std::error::Error>)?)?;
        let offset = parse_int_any(e.get("offset").unwrap())?;
        if expect_pat.len() != new_bytes.len() { return bad(format!("{}: expect and write must have the same length", name)); }
        if offset < 0 || offset + (new_bytes.len() as i64) > fsize { return bad(format!("{}: range {:#x}+{} is outside the file ({} bytes)", name, offset as u64, new_bytes.len(), fsize)); }
        f.seek(SeekFrom::Start(offset as u64)).map_err(|e2| Box::new(Bad(e2.to_string())) as Box<dyn std::error::Error>)?;
        let mut current = vec![0u8; new_bytes.len()];
        f.read_exact(&mut current).map_err(|e2| Box::new(Bad(e2.to_string())) as Box<dyn std::error::Error>)?;
        let ok = expect_pat.iter().zip(current.iter()).all(|(w,g)| match w { None=>true, Some(b)=>b==g });
        if !ok {
            let expect_text = e.get("expect").unwrap().as_str().unwrap_or("");
            return refused(format!("{}: bytes at {:#x} are {}, not the expected {}", name, offset as u64, hex_upper(&current), expect_text));
        }
        plan.push(PatchPlan{ offset: offset as u64, old: current, new: new_bytes, name });
    }
    plan.sort_by_key(|p| p.offset);
    for w in plan.windows(2) {
        let a=&w[0]; let b=&w[1];
        if a.offset + (a.new.len() as u64) > b.offset { return bad(format!("patches overlap: {} and {}", a.name, b.name)); }
    }
    Ok(plan)
}

pub fn sha256_with_patches(path:&str, patches:&[(u64, Vec<u8>)]) -> R<String> {
    let mut f = File::open(path).map_err(|e| Box::new(Bad(e.to_string())) as Box<dyn std::error::Error>)?;
    let mut ctx = Sha256Stream::new();
    let mut position: u64 = 0;
    let mut buf = vec![0u8; CHUNK];
    loop {
        let n = f.read(&mut buf).map_err(|e| Box::new(Bad(e.to_string())) as Box<dyn std::error::Error>)?;
        if n==0 { break; }
        let mut block = buf[..n].to_vec();
        for (offset,new) in patches {
            let low = std::cmp::max(*offset, position);
            let high = std::cmp::min(*offset + (new.len() as u64), position + (block.len() as u64));
            if low < high {
                let bs = (low - position) as usize;
                let be = (high - position) as usize;
                let ns = (low - *offset) as usize;
                block[bs..be].copy_from_slice(&new[ns..ns+(be-bs)]);
            }
        }
        ctx.update(&block);
        position += n as u64;
    }
    Ok(hash::to_hex(&ctx.finish()))
}

pub fn apply_patches(target:&str, spec:&BTreeMap<String,json::Val>, out:&str, overwrite:bool) -> R<(String,String,Vec<PatchPlan>)> {
    let target_p = Path::new(target);
    let out_p = Path::new(out);
    if out_p.exists() {
        let same = fs::canonicalize(out_p).ok() == fs::canonicalize(target_p).ok();
        if same { return bad(format!("refusing to write {}: it is the target", out)); }
        if !overwrite { return bad(format!("refusing to write {}: exists, pass --overwrite", out)); }
    }
    let before = file_sha256_hex(target)?;
    if let Some(pinned) = spec.get("sha256_before") {
        let pinned_s = pinned.as_str().unwrap_or("").trim().to_lowercase();
        if pinned_s != before { return refused(format!("target sha256 is {}, not the pinned {}", before, pinned_s)); }
    }
    let plan = plan_patches(target, spec)?;
    let expected = sha256_with_patches(target, &plan.iter().map(|p| (p.offset, p.new.clone())).collect::<Vec<_>>())?;
    if let Some(parent) = out_p.parent() { fs::create_dir_all(parent).map_err(|e| Box::new(Bad(e.to_string())) as Box<dyn std::error::Error>)?; }
    // write temp copy
    let tmp_name = out_p.with_extension("tmp");
    // copy
    {
        let mut src = File::open(target_p).map_err(|e| Box::new(Bad(e.to_string())) as Box<dyn std::error::Error>)?;
        let mut dst = File::create(&tmp_name).map_err(|e| Box::new(Bad(e.to_string())) as Box<dyn std::error::Error>)?;
        let mut buf = vec![0u8; CHUNK];
        loop { let n = src.read(&mut buf).map_err(|e| Box::new(Bad(e.to_string())) as Box<dyn std::error::Error>)?; if n==0 { break; } dst.write_all(&buf[..n]).map_err(|e| Box::new(Bad(e.to_string())) as Box<dyn std::error::Error>)?; }
        dst.flush().ok();
    }
    // apply
    {
        let mut f = fs::OpenOptions::new().read(true).write(true).open(&tmp_name).map_err(|e| Box::new(Bad(e.to_string())) as Box<dyn std::error::Error>)?;
        for p in &plan {
            f.seek(SeekFrom::Start(p.offset)).map_err(|e| Box::new(Bad(e.to_string())) as Box<dyn std::error::Error>)?;
            f.write_all(&p.new).map_err(|e| Box::new(Bad(e.to_string())) as Box<dyn std::error::Error>)?;
        }
        f.flush().map_err(|e| Box::new(Bad(e.to_string())) as Box<dyn std::error::Error>)?;
        f.sync_all().ok();
    }
    // read-back
    {
        let mut f = File::open(&tmp_name).map_err(|e| Box::new(Bad(e.to_string())) as Box<dyn std::error::Error>)?;
        for p in &plan {
            f.seek(SeekFrom::Start(p.offset)).map_err(|e| Box::new(Bad(e.to_string())) as Box<dyn std::error::Error>)?;
            let mut got = vec![0u8; p.new.len()];
            f.read_exact(&mut got).map_err(|e| Box::new(Bad(e.to_string())) as Box<dyn std::error::Error>)?;
            if got != p.new { let _ = fs::remove_file(&tmp_name); return refused(format!("read-back differs at {:#x} ({})", p.offset, p.name)); }
        }
    }
    let after = file_sha256_hex(tmp_name.to_str().unwrap_or(out))?;
    if after != expected { let _ = fs::remove_file(&tmp_name); return refused(format!("read-back sha256 {} differs from the expected {}", after, expected)); }
    fs::rename(&tmp_name, out_p).or_else(|_| { // windows rename across? try copy+remove
        fs::copy(&tmp_name, out_p).and_then(|_| fs::remove_file(&tmp_name))
    }).map_err(|e| Box::new(Bad(e.to_string())) as Box<dyn std::error::Error>)?;
    Ok((before, after, plan))
}
