//! uatools — las partes CPU-bound del archivo, en Rust.
//!
//! Subcomandos:
//!   verify  <archive_dir>            recalcula sha256 de cada blob, en paralelo
//!   extract <archive_dir> <out.txt>  saca todas las URLs uanl.mx de los cuerpos
//!   stats   <archive_dir>            reparto por host y por mime
//!
//! El cuello de botella de la captura es la red y Chromium, no el lenguaje.
//! Donde Rust gana de verdad es aqui: hashear GB y pasar regex sobre miles de
//! documentos. Mismo resultado, una fraccion del tiempo.

mod near;
mod scan;

use rayon::prelude::*;
use regex::Regex;
use rusqlite::Connection;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

fn sha256_file(p: &Path) -> std::io::Result<String> {
    let mut f = fs::File::open(p)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(format!("{:x}", h.finalize()))
}

fn blobs_on_disk(root: &Path) -> Vec<PathBuf> {
    WalkDir::new(root)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
        .map(|e| e.into_path())
        .collect()
}

fn cmd_verify(archive: &Path, quick: usize) {
    let blobs = archive.join("blobs");
    let db = archive.join("uanl.db");
    let conn = Connection::open(&db).expect("abrir db");

    let mut referenced: BTreeSet<String> = BTreeSet::new();
    for sql in [
        "SELECT DISTINCT sha256 FROM captures WHERE sha256 IS NOT NULL",
        "SELECT DISTINCT sha256 FROM page_resources WHERE sha256 IS NOT NULL",
        "SELECT DISTINCT sha256 FROM artifacts WHERE sha256 IS NOT NULL",
    ] {
        let mut st = conn.prepare(sql).unwrap();
        let it = st.query_map([], |r| r.get::<_, String>(0)).unwrap();
        for s in it.flatten() {
            referenced.insert(s);
        }
    }

    let mut files = blobs_on_disk(&blobs);
    if quick > 0 && quick < files.len() {
        files.truncate(quick);
    }

    let t0 = std::time::Instant::now();
    let results: Vec<(PathBuf, Option<String>, u64)> = files
        .par_iter()
        .map(|p| {
            let sz = fs::metadata(p).map(|m| m.len()).unwrap_or(0);
            (p.clone(), sha256_file(p).ok(), sz)
        })
        .collect();

    let mut total: u64 = 0;
    let mut corrupt = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for (p, h, sz) in &results {
        total += sz;
        if let Some(hex) = h {
            seen.insert(hex.clone());
            let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if name != hex.as_str() {
                corrupt.push((p.display().to_string(), name.to_string(), hex.clone()));
            }
        }
    }
    let orphan: Vec<&String> = seen.difference(&referenced).collect();
    let missing: Vec<&String> = referenced.difference(&seen).collect();

    println!("blobs comprobados : {}", results.len());
    println!("bytes verificados : {}", total);
    println!("corruptos         : {}", corrupt.len());
    println!("perdidos          : {}", missing.len());
    println!("huerfanos         : {}", orphan.len());
    println!("tiempo            : {:?}", t0.elapsed());
    for (p, want, got) in corrupt.iter().take(5) {
        println!("  CORRUPTO {p}\n    nombre {want}\n    real   {got}");
    }
    for m in missing.iter().take(5) {
        println!("  PERDIDO {m}");
    }
}

fn cmd_extract(archive: &Path, out: &Path) {
    let db = archive.join("uanl.db");
    let conn = Connection::open(&db).expect("abrir db");

    // un cuerpo por sha256, con una base canonica que no sea el catch-all de dgb
    let mut st = conn
        .prepare(
            "SELECT c.blob, MIN(CASE WHEN c.final_url NOT LIKE '%/mod/img/%' THEN c.final_url END)
             FROM captures c
             WHERE c.blob IS NOT NULL AND c.mime IS NOT NULL
               AND (c.mime LIKE 'text/%' OR c.mime LIKE 'application/javascript%'
                    OR c.mime LIKE 'application/json%' OR c.mime LIKE 'application/xml%'
                    OR c.mime LIKE 'image/svg%')
             GROUP BY c.sha256",
        )
        .unwrap();
    let rows: Vec<(String, Option<String>)> = st
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?)))
        .unwrap()
        .flatten()
        .collect();

    let re_abs = Regex::new(r#"https?://[^\s"'<>\\`(){}\[\],;]+"#).unwrap();
    let re_attr = Regex::new(
        r#"(?i)(?:href|src|action|data-url|data-href|poster)\s*=\s*["']([^"']+)["']"#,
    )
    .unwrap();

    let t0 = std::time::Instant::now();
    let found: BTreeSet<String> = rows
        .par_iter()
        .flat_map(|(blob, base)| {
            let mut local: Vec<String> = Vec::new();
            let p = archive.join(blob);
            let Ok(bytes) = fs::read(&p) else { return local };
            let Ok(text) = String::from_utf8(bytes) else { return local };
            for m in re_abs.find_iter(&text) {
                if let Some(u) = clean(m.as_str(), None) {
                    local.push(u);
                }
            }
            if let Some(b) = base {
                for cap in re_attr.captures_iter(&text) {
                    if let Some(u) = clean(&cap[1], Some(b)) {
                        local.push(u);
                    }
                }
            }
            local
        })
        .collect();

    let joined = collapse(&found, 40).join("\n");
    fs::write(out, format!("{joined}\n")).expect("escribir salida");
    println!("cuerpos   : {}", rows.len());
    println!("urls      : {}", found.len());
    println!("tiempo    : {:?}", t0.elapsed());
    println!("escrito   : {}", out.display());
}

/// Filtra y normaliza. Solo hosts uanl.mx, sin basura de plantillas ni rutas
/// que salen de concatenar un base ya corrupto contra si mismo.
fn clean(raw: &str, base: Option<&str>) -> Option<String> {
    let mut s = raw.trim().trim_matches(|c| c == '\\' || c == '"' || c == '\'');
    // entidades HTML que se cuelan al cortar el regex
    for tail in ["&gt", "&lt", "&amp", "&quot", "&#39", "&nbsp"] {
        if let Some(i) = s.find(tail) {
            s = &s[..i];
        }
    }
    let s = s.trim_end_matches('&');
    if s.is_empty() {
        return None;
    }
    let joined = match base {
        Some(b) => urljoin(b, s)?,
        None => s.to_string(),
    };
    let lower = joined.to_ascii_lowercase();
    if !(lower.starts_with("http://") || lower.starts_with("https://")) {
        return None;
    }
    let rest = &joined[joined.find("://")? + 3..];
    let (host, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let host = host.split('@').next_back().unwrap_or(host);
    let host = host.split(':').next().unwrap_or(host).to_ascii_lowercase();
    if !(host == "uanl.mx" || host.ends_with(".uanl.mx")) {
        return None;
    }
    if path.len() > 400 || path.matches("/mod/img/").count() > 1 {
        return None;
    }
    let query = path.find('?').unwrap_or(path.len());
    let (p, q) = path.split_at(query);
    let segs: Vec<&str> = p.split('/').filter(|s| !s.is_empty()).collect();
    if segs.len() > 24 {
        return None;
    }
    if segs.len() > 6 && segs.len() != segs.iter().collect::<BTreeSet<_>>().len() {
        return None;
    }
    if segs.windows(2).any(|w| w[0] == w[1]) {
        return None;
    }
    let mut out = format!("{}://{}{}", &joined[..joined.find("://")?], host, p);
    if !q.is_empty() {
        out.push_str(q);
    }
    Some(out)
}

/// Colapsa la explosion de variantes de query: misma ruta, como mucho `cap`
/// URLs, y de cada grupo se quedan las mas cortas. Sin esto un buscador Omeka
/// con `advanced[0][element_id]=...` mete 28 000 entradas de una sola pagina.
fn collapse(urls: &BTreeSet<String>, cap: usize) -> Vec<String> {
    let mut groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for u in urls {
        let key = match u.find('?') {
            Some(i) => u[..i].to_string(),
            None => u.clone(),
        };
        groups.entry(key).or_default().push(u.clone());
    }
    let mut out: Vec<String> = Vec::new();
    for (_, mut v) in groups {
        v.sort_by_key(|x| x.len());
        v.truncate(cap);
        out.extend(v);
    }
    out.sort();
    out.dedup();
    out
}

/// Resolucion relativa minima: suficiente para href/src y rutas absolutas.
fn urljoin(base: &str, rel: &str) -> Option<String> {
    let rel = rel.trim();
    if rel.is_empty() || rel.starts_with('#') {
        return None;
    }
    let low = rel.to_ascii_lowercase();
    if low.starts_with("http://") || low.starts_with("https://") {
        return Some(rel.to_string());
    }
    if low.starts_with("mailto:")
        || low.starts_with("javascript:")
        || low.starts_with("tel:")
        || low.starts_with("data:")
    {
        return None;
    }
    let scheme_end = base.find("://")?;
    let scheme = &base[..scheme_end];
    let rest = &base[scheme_end + 3..];
    let host_end = rest.find('/').unwrap_or(rest.len());
    let host = &rest[..host_end];
    if rel.starts_with("//") {
        return Some(format!("{scheme}:{rel}"));
    }
    if rel.starts_with('/') {
        return Some(format!("{scheme}://{host}{rel}"));
    }
    let base_path = if host_end < rest.len() {
        let bp = &rest[host_end..];
        match bp.rfind('/') {
            Some(i) => &bp[..=i],
            None => "/",
        }
    } else {
        "/"
    };
    let mut out = format!("{scheme}://{host}{base_path}{rel}");
    // normaliza ../ y ./
    while let Some(i) = out.find("/../") {
        let head = &out[..i];
        let cut = head.rfind('/').unwrap_or(head.len());
        out = format!("{}{}", &out[..cut], &out[i + 3..]);
    }
    out = out.replace("/./", "/");
    Some(out)
}

fn cmd_stats(archive: &Path) {
    let conn = Connection::open(archive.join("uanl.db")).expect("abrir db");
    let mut st = conn
        .prepare("SELECT u.host, COUNT(*), SUM(COALESCE(c.size,0)) FROM captures c JOIN urls u ON u.id=c.url_id GROUP BY u.host ORDER BY 3 DESC")
        .unwrap();
    let rows = st
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })
        .unwrap();
    let mut map: BTreeMap<String, (i64, i64)> = BTreeMap::new();
    for r in rows.flatten() {
        map.insert(r.0, (r.1, r.2));
    }
    let mut v: Vec<_> = map.into_iter().collect();
    v.sort_by(|a, b| b.1 .1.cmp(&a.1 .1));
    for (h, (n, b)) in v.iter().take(20) {
        println!("{:45} {:7} {:8.2} MB", h, n, *b as f64 / 1e6);
    }
    println!("hosts: {}", v.len());
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 {
        eprintln!("uso: uatools <verify|extract|stats|scan> <archive_dir|slug> [extra]");
        std::process::exit(2);
    }
    // uatools scan [slug] [pack.bin] [facts_dir] [base] [rules]
    if args[1] == "scan" {
        let slug = args[2].clone();
        let pack = args.get(3).cloned().unwrap_or_default();
        let facts = PathBuf::from(
            args.get(4)
                .cloned()
                .unwrap_or_else(|| "scanner/facts".to_string()),
        );
        let base = PathBuf::from(args.get(5).cloned().unwrap_or_else(|| ".".to_string()));
        let rules = PathBuf::from(
            args.get(6)
                .cloned()
                .unwrap_or_else(|| "rules/packs".to_string()),
        );
        let jobs = std::env::var("UA_JOBS").ok().and_then(|v| v.parse().ok()).unwrap_or(1usize);
        let dry = args.iter().any(|a| a == "--dry");
        scan::scan_pack(&slug, Path::new(&pack), &facts, &base, &rules, jobs, dry);
        return;
    }
    // uatools live <slug> [facts_dir] [base] [rules] [--follow] [--dry]
    // Escanea directo desde projects/<slug>/data/twin.db sin empaquetar.
    // Con --follow se queda esperando blobs nuevos: es el modo que se lanza
    // junto al fetch para que el escaneo se solape con la espera de red.
    if args[1] == "live" {
        let slug = args[2].clone();
        let facts = PathBuf::from(
            args.get(3)
                .cloned()
                .unwrap_or_else(|| "scanner/facts".to_string()),
        );
        let base = PathBuf::from(args.get(4).cloned().unwrap_or_else(|| ".".to_string()));
        let rules = PathBuf::from(
            args.get(5)
                .cloned()
                .unwrap_or_else(|| "rules/packs".to_string()),
        );
        let max_blobs: usize = std::env::var("UA_LIVE_BLOBS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(256);
        let max_bytes: usize = std::env::var("UA_LIVE_BYTES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(64 << 20);
        let idle: usize = std::env::var("UA_LIVE_IDLE")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(12); // 12 vueltas x 5 s = 1 min sin blobs nuevos -> salir
        let follow = args.iter().any(|a| a == "--follow");
        let dry = args.iter().any(|a| a == "--dry");
        match scan::scan_live(&slug, &facts, &base, &rules, max_blobs, max_bytes, dry, follow, idle) {
            Ok(()) => {}
            Err(e) => {
                eprintln!("live: {e}");
                std::process::exit(1);
            }
        }
        return;
    }
    // uatools scanall [slug|ALL] [facts_dir] [base] [rules] [--redo]
    if args[1] == "scanall" {
        let only = args.get(2).map(|s| s.as_str()).filter(|s| *s != "ALL");
        let facts = PathBuf::from(
            args.get(3)
                .cloned()
                .unwrap_or_else(|| "scanner/facts".to_string()),
        );
        let base = PathBuf::from(args.get(4).cloned().unwrap_or_else(|| ".".to_string()));
        let rules = PathBuf::from(
            args.get(5)
                .cloned()
                .unwrap_or_else(|| "rules/packs".to_string()),
        );
        let redo = args.iter().any(|a| a == "--redo");
        let jobs = std::env::var("UA_JOBS").ok().and_then(|v| v.parse().ok()).unwrap_or(4usize);
        scan::scan_all(&facts, &base, &rules, only, redo, jobs);
        return;
    }
    // uatools near <data_dir> [--write] [--lo N] [--hi N] [--b N] [--r N] [--cos F]
    if args[1] == "near" {
        let data = PathBuf::from(&args[2]);
        let num = |flag: &str, def: f64| -> f64 {
            args.iter()
                .position(|a| a == flag)
                .and_then(|i| args.get(i + 1))
                .and_then(|v| v.parse().ok())
                .unwrap_or(def)
        };
        near::run(
            &data,
            num("--lo", 2048.0) as i64,
            num("--hi", 400000.0) as i64,
            num("--b", 16.0) as usize,
            num("--r", 8.0) as usize,
            num("--cos", 0.8),
            args.iter().any(|a| a == "--write"),
        );
        return;
    }
    let archive = PathBuf::from(&args[2]);
    match args[1].as_str() {
        "verify" => {
            let quick = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(0);
            cmd_verify(&archive, quick)
        }
        "extract" => {
            let out = args
                .get(3)
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("URLS_UANL_ALL.txt"));
            cmd_extract(&archive, &out)
        }
        "stats" => cmd_stats(&archive),
        other => {
            eprintln!("subcomando desconocido: {other}");
            std::process::exit(2);
        }
    }
}
