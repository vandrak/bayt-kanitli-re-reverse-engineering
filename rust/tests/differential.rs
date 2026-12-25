use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn tmp(name:&str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!("vc_rs_{}_{}", std::process::id(), name));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}
fn py_script() -> PathBuf {
    let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.pop(); // rust/
    p.push("skills/bayt-kanitli-re/scripts/verify_claims.py");
    p
}
fn rs() -> String { env!("CARGO_BIN_EXE_verify-claims-rs").to_string() }
fn run(cmd:&str, args:&[String], cwd:Option<&Path>) -> (i32,String,String) {
    let mut c = Command::new(cmd);
    c.args(args);
    if let Some(d)=cwd { c.current_dir(d); }
    let out = c.output().unwrap_or_else(|e| panic!("run failed {} {:?}: {}", cmd, args, e));
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stdout).to_string(), String::from_utf8_lossy(&out.stderr).to_string())
}
fn s(v:&str)->String{v.to_string()}
fn norm(x:&str)->String{ x.replace("\r\n","\n").trim().to_string() }

fn py_run(args:&[String]) -> (i32,String,String) {
    let mut all = vec![s("-X"), s("utf8"), py_script().to_string_lossy().to_string()];
    all.extend(args.iter().cloned());
    run("python", &all, None)
}
fn rs_run(args:&[String]) -> (i32,String,String) { run(&rs(), args, None) }

fn write_bytes(p:&Path, b:&[u8]) { fs::write(p,b).unwrap(); }
fn write_json(p:&Path, v:&str) { fs::write(p,v).unwrap(); }

fn assert_same(label:&str, args:&[String]) {
    let (pc,po,pe) = py_run(args);
    let (rc,ro,re) = rs_run(args);
    assert_eq!(pc, rc, "{label} exit mismatch\nargs={args:?}\npy_out={po}\npy_err={pe}\nrs_out={ro}\nrs_err={re}");
    // normalize outputs for comparison (line endings)
    let po_n = norm(&po); let ro_n = norm(&ro);
    assert_eq!(po_n, ro_n, "{label} stdout mismatch\nargs={args:?}\npy_err={pe}\nrs_err={re}");
}

#[test]
fn diff_find_and_verify_basic() {
    let dir = tmp("basic");
    let target = dir.join("sample.bin");
    let mut data = b"MZ\x90\x00hello\x00MZ\x91\x00".to_vec();
    // "ok" as utf16le
    for u in "ok".encode_utf16() { data.extend_from_slice(&u.to_le_bytes()); }
    write_bytes(&target, &data);

    // find
    assert_same("find", &vec![s("find"), target.to_string_lossy().to_string(), s("4D 5A ??")]);

    // verify true
    let claims = dir.join("claims.json");
    write_json(&claims, r#"{"claims":[{"name":"magic","offset":"0x0","bytes":"4D 5A ?? 00"},{"name":"text","offset":4,"ascii":"hello"},{"name":"wide","offset":14,"utf16le":"ok"}]}"#);
    assert_same("verify_true", &vec![s("verify"), target.to_string_lossy().to_string(), claims.to_string_lossy().to_string()]);

    // verify false
    let bad = dir.join("bad.json");
    write_json(&bad, r#"{"claims":[{"name":"x","offset":1,"bytes":"4D 5A"}]}"#);
    assert_same("verify_false", &vec![s("verify"), target.to_string_lossy().to_string(), bad.to_string_lossy().to_string()]);

    // bad input (no claims)
    let empty = dir.join("empty.json");
    write_json(&empty, r#"{"claims":[]}"#);
    assert_same("bad_empty", &vec![s("verify"), target.to_string_lossy().to_string(), empty.to_string_lossy().to_string()]);

    // bad pattern
    let badp = dir.join("badp.json");
    write_json(&badp, r#"{"claims":[{"name":"x","offset":0,"bytes":"ZZ"}]}"#);
    assert_same("bad_pattern", &vec![s("verify"), target.to_string_lossy().to_string(), badp.to_string_lossy().to_string()]);
}

#[test]
fn diff_int_and_formats_and_sha_pin() {
    let dir = tmp("int");
    let target = dir.join("nums.bin");
    write_bytes(&target, &vec![0x34,0x12,0x12,0x34,0xFF,0xFF,0xFF,0xFE,0x00,0x00]);
    let claims = dir.join("c.json");
    write_json(&claims, r#"{"claims":[{"name":"le","offset":0,"int":"u16le","value":"0x1234"},{"name":"be","offset":2,"int":"u16be","value":4660},{"name":"neg","offset":4,"int":"i32be","value":-2},{"name":"unsigned","offset":4,"int":"u32be","value":4294967294}]}"#);
    assert_same("int_ok", &vec![s("verify"), target.to_string_lossy().to_string(), claims.to_string_lossy().to_string()]);

    let swap = dir.join("swap.json");
    write_json(&swap, r#"{"claims":[{"name":"swap","offset":0,"int":"u16be","value":4660}]}"#);
    assert_same("int_swap_fail", &vec![s("verify"), target.to_string_lossy().to_string(), swap.to_string_lossy().to_string()]);

    // pattern formats
    let target2 = dir.join("s.bin");
    let mut data = b"MZ\x90\x00hello\x00MZ\x91\x00".to_vec();
    for u in "ok".encode_utf16() { data.extend_from_slice(&u.to_le_bytes()); }
    write_bytes(&target2, &data);
    let fmt = dir.join("fmt.json");
    write_json(&fmt, r#"{"claims":[{"name":"b","offset":"0","bytes":"4d5a??00"},{"name":"c","offset":0,"bytes":"0x4D 0x5A"},{"name":"d","offset":0,"bytes":"4D,5A"},{"name":"e","offset":"0004","ascii":"hello"},{"name":"f","offset":"0014","bytes":"0x6F"}]}"#);
    assert_same("pattern_formats", &vec![s("verify"), target2.to_string_lossy().to_string(), fmt.to_string_lossy().to_string()]);

    // sha256 pin
    let good = {
        // compute sha256 of target2 via python? easier: use python output to get hash by running a tiny helper
        let out = Command::new("python").args(["-c", &format!("import hashlib;print(hashlib.sha256(open(r'{}','rb').read()).hexdigest())", target2.to_string_lossy())]).output().unwrap();
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    let pin = dir.join("pin.json");
    write_json(&pin, &format!(r#"{{"sha256":"{}","claims":[{{"name":"m","offset":0,"bytes":"4D 5A"}}]}}"#, good.to_uppercase()));
    assert_same("sha_pin_ok", &vec![s("verify"), target2.to_string_lossy().to_string(), pin.to_string_lossy().to_string()]);
    let pinbad = dir.join("pinbad.json");
    write_json(&pinbad, r#"{"sha256":"0000000000000000000000000000000000000000000000000000000000000000","claims":[{"name":"m","offset":0,"bytes":"4D 5A"}]}"#);
    assert_same("sha_pin_bad", &vec![s("verify"), target2.to_string_lossy().to_string(), pinbad.to_string_lossy().to_string()]);
}

#[test]
fn diff_patch_and_sections_and_reports() {
    let dir = tmp("patch");
    let target = dir.join("sample.bin");
    let mut data = b"MZ\x90\x00hello\x00MZ\x91\x00".to_vec();
    for u in "ok".encode_utf16() { data.extend_from_slice(&u.to_le_bytes()); }
    write_bytes(&target, &data);
    let outp = dir.join("patched.bin");
    let spec = dir.join("p.json");
    write_json(&spec, r#"{"patches":[{"name":"flip","offset":2,"expect":"90 00","write":"EB FE"}]}"#);

    // patch ok (compare python then rust on fresh copies)
    let (pc,po,_pe) = py_run(&vec![s("patch"), target.to_string_lossy().to_string(), spec.to_string_lossy().to_string(), s("--out"), outp.to_string_lossy().to_string()]);
    assert_eq!(pc, 0, "py patch failed: {po}");
    let py_bytes = fs::read(&outp).unwrap();
    fs::remove_file(&outp).unwrap();
    let (rc,ro,re) = rs_run(&vec![s("patch"), target.to_string_lossy().to_string(), spec.to_string_lossy().to_string(), s("--out"), outp.to_string_lossy().to_string()]);
    assert_eq!(rc, 0, "rs patch failed: {ro} {re}");
    let rs_bytes = fs::read(&outp).unwrap();
    assert_eq!(py_bytes, rs_bytes, "patched bytes differ");
    // stdout should be same
    assert_eq!(norm(&po), norm(&ro), "patch stdout differ");

    // patch refuses overwrite without flag
    let (pc2,_,_) = py_run(&vec![s("patch"), target.to_string_lossy().to_string(), spec.to_string_lossy().to_string(), s("--out"), outp.to_string_lossy().to_string()]);
    let (rc2,_,_) = rs_run(&vec![s("patch"), target.to_string_lossy().to_string(), spec.to_string_lossy().to_string(), s("--out"), outp.to_string_lossy().to_string()]);
    assert_eq!(pc2, rc2, "overwrite refusal exit mismatch");
    assert_eq!(pc2, 2);

    // wrong expect
    let out2 = dir.join("patched2.bin");
    let spec2 = dir.join("p2.json");
    write_json(&spec2, r#"{"patches":[{"offset":2,"expect":"AA BB","write":"EB FE"}]}"#);
    let (pc3,_,_) = py_run(&vec![s("patch"), target.to_string_lossy().to_string(), spec2.to_string_lossy().to_string(), s("--out"), out2.to_string_lossy().to_string()]);
    let (rc3,_,_) = rs_run(&vec![s("patch"), target.to_string_lossy().to_string(), spec2.to_string_lossy().to_string(), s("--out"), out2.to_string_lossy().to_string()]);
    assert_eq!(pc3, rc3);
    assert_eq!(pc3, 1);
    assert!(!out2.exists());

    // sections/addr on PE fixture
    let pe = make_pe();
    let pe_path = dir.join("a.exe");
    write_bytes(&pe_path, &pe);
    assert_same("sections_pe", &vec![s("sections"), pe_path.to_string_lossy().to_string()]);
    assert_same("addr_pe_va", &vec![s("addr"), pe_path.to_string_lossy().to_string(), s("0x140001000")]);
    assert_same("addr_pe_off", &vec![s("addr"), pe_path.to_string_lossy().to_string(), s("0x200"), s("--offset")]);

    // json report
    let rpt_target = dir.join("r.bin");
    write_bytes(&rpt_target, b"MZ\x90\x00");
    let rpt_claims = dir.join("rclaims.json");
    write_json(&rpt_claims, r#"{"claims":[{"name":"ok","offset":0,"bytes":"4D 5A"},{"name":"wrong","offset":2,"bytes":"FF FF"}]}"#);
    let (pcj, poj, _) = py_run(&vec![s("verify"), rpt_target.to_string_lossy().to_string(), rpt_claims.to_string_lossy().to_string(), s("--format"), s("json")]);
    let (rcj, roj, rej) = rs_run(&vec![s("verify"), rpt_target.to_string_lossy().to_string(), rpt_claims.to_string_lossy().to_string(), s("--format"), s("json")]);
    assert_eq!(pcj, rcj, "json exit mismatch rs_err={rej}");
    // compare JSON semantically (parse both)
    let pv: serde_less = serde_less_parse(&poj);
    let rv: serde_less = serde_less_parse(&roj);
    assert_eq!(pv, rv, "json report mismatch\npy={poj}\nrs={roj}");

    // sarif
    let (pcs, pos, _) = py_run(&vec![s("verify"), rpt_target.to_string_lossy().to_string(), rpt_claims.to_string_lossy().to_string(), s("--format"), s("sarif")]);
    let (rcs, ros, res) = rs_run(&vec![s("verify"), rpt_target.to_string_lossy().to_string(), rpt_claims.to_string_lossy().to_string(), s("--format"), s("sarif")]);
    assert_eq!(pcs, rcs, "sarif exit mismatch rs_err={res}");
    let pv2 = serde_less_parse(&pos);
    let rv2 = serde_less_parse(&ros);
    assert_eq!(pv2, rv2, "sarif mismatch\npy={pos}\nrs={ros}");
}

// tiny JSON semantic compare without serde: parse with python json to canonical? no python already used.
// Instead just compare key fields by string contains / parse via our own json.
#[derive(Debug, PartialEq)]
struct serde_less(String);
fn serde_less_parse(s:&str) -> serde_less {
    // normalize by parsing and re-dumping via python for stability
    // but we can just use our own json parser from the lib
    // Easier: canonicalize whitespace-insensitively by removing spaces around punctuation via simple normalization.
    // For robustness use python to canonicalize.
    let out = Command::new("python").args(["-c","import json,sys; print(json.dumps(json.loads(sys.stdin.read()), sort_keys=True))"]).stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).spawn();
    if let Ok(mut child) = out {
        use std::io::Write;
        if let Some(mut sin)=child.stdin.take(){ let _=sin.write_all(s.as_bytes()); }
        let o = child.wait_with_output().unwrap();
        return serde_less(String::from_utf8_lossy(&o.stdout).trim().to_string());
    }
    serde_less(norm(s))
}

fn make_pe() -> Vec<u8> {
    let mut blob = vec![0u8; 0x400];
    blob[0]=b'M'; blob[1]=b'Z';
    blob[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    blob[0x40..0x44].copy_from_slice(b"PE\0\0");
    // coff: machine, sections, ts, symptr, nsyms, optsize, chars
    blob[0x44..0x46].copy_from_slice(&0x8664u16.to_le_bytes());
    blob[0x46..0x48].copy_from_slice(&1u16.to_le_bytes());
    blob[0x54..0x56].copy_from_slice(&0xF0u16.to_le_bytes());
    blob[0x56..0x58].copy_from_slice(&0x22u16.to_le_bytes());
    // optional header magic
    blob[0x58..0x5A].copy_from_slice(&0x20Bu16.to_le_bytes());
    // image base at opt+24 = 0x58+24 = 0x70
    blob[0x70..0x78].copy_from_slice(&0x140000000u64.to_le_bytes());
    // section at opt+optsize = 0x58 + 0xF0 = 0x148
    let sec = 0x148;
    blob[sec..sec+8].copy_from_slice(b".text\0\0\0");
    blob[sec+8..sec+12].copy_from_slice(&0x10u32.to_le_bytes()); // vsize
    blob[sec+12..sec+16].copy_from_slice(&0x1000u32.to_le_bytes()); // rva
    blob[sec+16..sec+20].copy_from_slice(&0x200u32.to_le_bytes()); // rawsize
    blob[sec+20..sec+24].copy_from_slice(&0x200u32.to_le_bytes()); // rawptr
    blob[sec+36..sec+40].copy_from_slice(&0x60000020u32.to_le_bytes()); // chars
    for i in 0..0x10u8 { blob[0x200 + i as usize] = 0x10 + i; }
    blob
}
