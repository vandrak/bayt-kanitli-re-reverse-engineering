use std::env;
use std::fs;
use std::process::ExitCode;
use verify_claims_rs::{json, parse_pattern, find_in_file, verify_path, to_json_report, to_sarif_report, read_map, va_to_offset, offset_to_va, parse_int_str, apply_patches, is_refused, VERSION};

fn eprint(msg:&str) { eprintln!("{}", msg); }
fn print_out(msg:&str) { println!("{}", msg); }

fn usage() -> String {
    "usage: verify-claims-rs <verify|find|patch|sections|addr> ...".into()
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() <= 1 {
        eprint("error: missing command");
        return ExitCode::from(2);
    }
    // top-level --version
    if args.len() == 2 && (args[1] == "--version" || args[1] == "-V") {
        println!("verify_claims {}", VERSION);
        return ExitCode::from(0);
    }
    let cmd = args[1].as_str();
    let rest = &args[2..];
    match cmd {
        "find" => cmd_find(rest),
        "verify" => cmd_verify(rest),
        "patch" => cmd_patch(rest),
        "sections" => cmd_sections(rest),
        "addr" => cmd_addr(rest),
        "--help" | "-h" => { println!("{}", usage()); ExitCode::from(0) }
        _ => { eprint(&format!("error: unknown command: {}", cmd)); ExitCode::from(2) }
    }
}

fn cmd_find(args:&[String]) -> ExitCode {
    // find <target> <pattern> [--limit N]
    if args.len() < 2 { eprint("error: find needs target and pattern"); return ExitCode::from(2); }
    let target = &args[0];
    let pattern_s = &args[1];
    let mut limit: Option<usize> = Some(1000);
    let mut i = 2;
    while i < args.len() {
        if args[i] == "--limit" {
            if i+1 >= args.len() { eprint("error: --limit needs value"); return ExitCode::from(2); }
            let v: i64 = args[i+1].parse().unwrap_or(-1);
            if v < 0 { eprint("error: bad limit"); return ExitCode::from(2); }
            limit = if v == 0 { None } else { Some(v as usize) };
            i += 2;
        } else { eprint(&format!("error: unknown arg {}", args[i])); return ExitCode::from(2); }
    }
    let pattern = match parse_pattern(pattern_s) { Ok(p)=>p, Err(e)=>{ eprint(&format!("error: {}", e)); return ExitCode::from(2);} };
    let offsets = match find_in_file(target, &pattern, limit) { Ok(v)=>v, Err(e)=>{ eprint(&format!("error: {}", e)); return ExitCode::from(2);} };
    if offsets.is_empty() {
        println!("no match");
        return ExitCode::from(1);
    }
    let mut out = String::new();
    for (idx,off) in offsets.iter().enumerate() { if idx>0 { out.push('\n'); } out.push_str(&format!("{:#x}", off)); }
    println!("{}", out);
    if let Some(lim) = limit { if offsets.len() >= lim { eprintln!("(stopped at --limit {})", lim); } }
    ExitCode::from(0)
}

fn load_spec(path:&str) -> Result<std::collections::BTreeMap<String, json::Val>, Box<dyn std::error::Error>> {
    let text = fs::read_to_string(path).map_err(|e| Box::new(verify_claims_rs::Bad(e.to_string())) as Box<dyn std::error::Error>)?;
    let v = json::parse(&text).map_err(|e| Box::new(verify_claims_rs::Bad(e)) as Box<dyn std::error::Error>)?;
    let obj = v.as_obj().map_err(|_| Box::new(verify_claims_rs::Bad("JSON root must be an object".into())) as Box<dyn std::error::Error>)?;
    Ok(obj.clone())
}

fn cmd_verify(args:&[String]) -> ExitCode {
    // verify <target> <claims> [--format text|json|sarif]
    if args.len() < 2 { eprint("error: verify needs target and claims"); return ExitCode::from(2); }
    let target = &args[0];
    let claims_path = &args[1];
    let mut format = "text".to_string();
    let mut i=2;
    while i < args.len() {
        if args[i] == "--format" {
            if i+1 >= args.len() { eprint("error: --format needs value"); return ExitCode::from(2); }
            format = args[i+1].clone(); i+=2;
        } else { eprint(&format!("error: unknown arg {}", args[i])); return ExitCode::from(2); }
    }
    if format!="text" && format!="json" && format!="sarif" { eprint("error: bad format"); return ExitCode::from(2); }
    let spec = match load_spec(claims_path) { Ok(s)=>s, Err(e)=>{ eprint(&format!("error: {}", e)); return ExitCode::from(2);} };
    if !spec.get("claims").map(|v| match v { json::Val::Arr(a)=>!a.is_empty(), _=>true }).unwrap_or(false) {
        eprint("error: no claims"); return ExitCode::from(2);
    }
    let results = match verify_path(target, &spec) { Ok(r)=>r, Err(e)=>{ if is_refused(&e) { eprint(&format!("REFUSED: {}", e)); return ExitCode::from(1);} eprint(&format!("error: {}", e)); return ExitCode::from(2);} };
    let all_ok = results.iter().all(|r| r.ok);
    if format == "text" {
        for r in &results {
            let mark = if r.ok { "OK  " } else { "FAIL" };
            println!("{} {}: {}", mark, r.label, r.detail);
        }
    } else if format == "json" {
        let v = to_json_report(target, &results);
        println!("{}", json::dump_pretty(&v));
    } else {
        let v = to_sarif_report(target, &results);
        println!("{}", json::dump_pretty(&v));
    }
    if all_ok { ExitCode::from(0) } else { ExitCode::from(1) }
}

fn cmd_patch(args:&[String]) -> ExitCode {
    // patch <target> <patches> --out <out> [--overwrite]
    if args.len() < 2 { eprint("error: patch needs target and patches"); return ExitCode::from(2); }
    let target = &args[0];
    let patches_path = &args[1];
    let mut out: Option<String> = None;
    let mut overwrite = false;
    let mut i=2;
    while i < args.len() {
        if args[i] == "--out" { if i+1>=args.len() { eprint("error: --out needs value"); return ExitCode::from(2);} out=Some(args[i+1].clone()); i+=2; }
        else if args[i] == "--overwrite" { overwrite=true; i+=1; }
        else { eprint(&format!("error: unknown arg {}", args[i])); return ExitCode::from(2); }
    }
    let out = match out { Some(o)=>o, None=>{ eprint("error: --out is required"); return ExitCode::from(2);} };
    let spec = match load_spec(patches_path) { Ok(s)=>s, Err(e)=>{ eprint(&format!("error: {}", e)); return ExitCode::from(2);} };
    match apply_patches(target, &spec, &out, overwrite) {
        Ok((before, after, plan)) => {
            for p in &plan {
                println!("OK   {}: offset {:#x} {} -> {}", p.name, p.offset, hex_upper(&p.old), hex_upper(&p.new));
            }
            println!("sha256 before {}\nsha256 after  {}\nwrote {}", before, after, out);
            ExitCode::from(0)
        }
        Err(e) => {
            if is_refused(&e) { eprint(&format!("REFUSED: {}", e)); return ExitCode::from(1); }
            eprint(&format!("error: {}", e)); ExitCode::from(2)
        }
    }
}

fn cmd_sections(args:&[String]) -> ExitCode {
    if args.is_empty() { eprint("error: sections needs target"); return ExitCode::from(2); }
    let target = &args[0];
    match read_map(target) {
        Ok((kind, entries)) => {
            println!("{}: {} sections with file bytes", kind, entries.len());
            for e in &entries {
                println!("{:<24} offset {:#010x}  size {:#08x}  va {:#x}", e.name, e.off, e.size, e.va);
            }
            ExitCode::from(0)
        }
        Err(e) => { eprint(&format!("error: {}", e)); ExitCode::from(2) }
    }
}

fn cmd_addr(args:&[String]) -> ExitCode {
    // addr <target> <number> [--offset]
    if args.len() < 2 { eprint("error: addr needs target and number"); return ExitCode::from(2); }
    let target=&args[0]; let number_s=&args[1];
    let mut by_offset=false;
    let mut i=2; while i<args.len(){ if args[i]=="--offset" { by_offset=true; i+=1; } else { eprint(&format!("error: unknown arg {}", args[i])); return ExitCode::from(2);} }
    let number = match parse_int_str(number_s) { Ok(n)=>n, Err(e)=>{ eprint(&format!("error: {}", e)); return ExitCode::from(2);} };
    let map = match read_map(target) { Ok((_,e))=>e, Err(e)=>{ eprint(&format!("error: {}", e)); return ExitCode::from(2);} };
    if by_offset {
        let found = offset_to_va(&map, number as u64);
        if found.is_empty() { println!("no section covers this offset"); return ExitCode::from(1); }
        for (va,name) in found { println!("offset {:#x} -> va {:#x} ({})", number as u64, va, name); }
        return ExitCode::from(0);
    }
    match va_to_offset(&map, number as u64) {
        Ok((off,name)) => { println!("va {:#x} -> offset {:#x} ({})", number as u64, off, name); ExitCode::from(0) }
        Err(e) => { eprint(&format!("error: {}", e)); ExitCode::from(1) }
    }
}

fn hex_upper(bytes:&[u8]) -> String {
    if bytes.is_empty() { return "nothing".into(); }
    let mut s = String::new();
    for (i,b) in bytes.iter().enumerate() { if i>0 { s.push(' '); } s.push_str(&format!("{:02X}", b)); }
    s
}
