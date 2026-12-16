//! Motor E2: escaneo de packs de blobs contra las 678 reglas, en Rust.
//!
//! Por quÃ©: medido en el pack fiscalianl (402 blobs, 6 MB) el pipeline Python
//! tardaba 45.79 s, y el desglose mostrÃ³ que el gate de keywords por regla
//! cuesta 7.5 s mientras el `finditer` de las 678 reglas cuesta 741 s
//! (ratio 0.01). El cuello son las regex, no las keywords.
//!
//! AquÃ­ se hace lo mismo con las estructuras que corresponden:
//!   * una sola pasada Aho-Corasick (overlapping, para no perder ocurrencias)
//!     que dice quÃ© keywords aparecen en el blob,
//!   * `regex::bytes` (DFA perezoso + prefiltro literal SIMD) para las reglas
//!     candidatas, con `fancy-regex` solo para las 13 que usan lookaround.
//!
//! La semÃ¡ntica es idÃ©ntica: mismas reglas, mismo `finditer`, mismo `lastindex`
//! (Ãºltimo grupo que participÃ³) y mismo recorte de contexto.

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use rayon::prelude::*;
use regex::bytes::{Regex, RegexBuilder, RegexSet, RegexSetBuilder};
use rusqlite::{params, Connection, OpenFlags};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

const HEAD: &[u8] = b"\n<<<SHA:";
const TAIL: &[u8] = b"\n<<<END>>>\n";
const MAX_VAL: usize = 240;
const CTX_BEFORE: usize = 90;
const CTX_AFTER: usize = 30;
const BATCH: usize = 8000;

#[derive(Deserialize, Clone)]
struct RawRule {
    id: String,
    #[serde(default)]
    sev: String,
    #[serde(default)]
    kind: String,
    #[serde(default)]
    desc: String,
    #[serde(default)]
    kw: Vec<Option<String>>,
    rx: String,
    /// CondiciÃ³n de descarte: si casa dentro de la ventana del match, el
    /// hallazgo no vale. Sustituye a los lookaround negativos, que el DFA no
    /// soporta y que en `fancy-regex` provocaban backtracking catastrÃ³fico
    /// sobre cuerpos HTML enteros.
    #[serde(default)]
    unless: Option<String>,
    /// Bytes desde el inicio del match que se examinan con `unless`.
    /// 0 = todo el blob (reglas del tipo "esta respuesta no trae la cabecera").
    #[serde(default)]
    unless_win: Option<usize>,
    /// true = la keyword NO esta dentro del match (cabeceras que senalan un
    /// body, extensiones de ruta, etc.). Estas reglas escapan de la ventana de
    /// contexto y se ejecutan siempre sobre el blob completo.
    #[serde(default)]
    nowin: bool,
    /// Fichero del que salio la regla. Lo rellena `load_raw`, no el YAML.
    #[serde(default)]
    source: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum PackFile {
    List(Vec<RawRule>),
    Wrapped { rules: Vec<RawRule> },
}

/// Una regla compilada. Solo `regex` (DFA + prefiltro SIMD): las condiciones
/// de ausencia se expresan con el campo `unless`, no con lookaround.
enum Matcher {
    Fast(Regex),
}

struct Rule {
    id: String,
    kind: String,
    /// true = la regex venia con prefijo (?i); se compilo sin el y se ejecuta
    /// sobre la copia en minusculas del blob, que preserva los offsets.
    ci: bool,
    rx: Matcher,
    /// Ã­ndices de patrones Aho-Corasick; vacÃ­o = regla sin keywords (siempre corre)
    pats: Vec<usize>,
    unless: Option<Regex>,
    unless_win: usize,
    /// grupos en orden de cierre inverso (lastindex fiel a Python)
    gi_order: Vec<u32>,
    nowin: bool,
}

/// Fusiona las posiciones de acierto de las keywords de una regla en intervalos
/// [lo,hi) con margen. Devuelve los bytes cubiertos: si cubren casi todo el
/// blob la ventana no aporta y el llamante escanea el cuerpo entero.
/// Contadores del lazo caliente: cuantas regex se lanzan, sobre cuantos bytes y
/// cuantas pasan por el camino lento de capturas. Solo sirven con `UA_WDIAG=1`.
static N_RX: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static N_RXB: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static N_CAPS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static N_FIND: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// Bytes escaneados por regla: dice que reglas son las que cuestan los 4 GB.
static RBYTES: std::sync::LazyLock<std::sync::Mutex<std::collections::HashMap<String, u64>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

static DIAG: std::sync::LazyLock<std::sync::Mutex<std::collections::HashMap<String, (u64, u64)>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

fn build_wins(
    pats: &[usize],
    hit_pos: &[Vec<u32>],
    len: usize,
    before: usize,
    after: usize,
    out: &mut Vec<(u32, u32)>,
) -> usize {
    out.clear();
    for &p in pats {
        for &pos in &hit_pos[p] {
            let a = (pos as usize).saturating_sub(before) as u32;
            let b = (pos as usize + after).min(len) as u32;
            out.push((a, b));
        }
    }
    if out.is_empty() {
        return 0;
    }
    out.sort_unstable();
    let mut w = 0usize;
    for i in 1..out.len() {
        if out[i].0 <= out[w].1 {
            if out[i].1 > out[w].1 {
                out[w].1 = out[i].1;
            }
        } else {
            w += 1;
            out[w] = out[i];
        }
    }
    out.truncate(w + 1);
    out.iter().map(|&(a, b)| (b - a) as usize).sum()
}

/// Orden de cierre de los grupos de captura, del ultimo que cierra al primero.
///
/// Python define `m.lastindex` como el indice del grupo que cerro **mas tarde
/// durante el emparejamiento**, no el de indice mas alto. En un patron plano
/// ambas cosas coinciden; en uno anidado no:
///
/// ```text
/// ((a)|(b))   ->   grupos 1, 2, 3   cierran en orden 2, 3, 1
/// ```
///
/// Si casa la rama `b`, Python devuelve el grupo **1** (el externo cerro
/// despues) y la emulacion por indice maximo devolvia el **3**. Eso cambiaba el
/// valor del hecho, que es la clave con la que se deduplican los facts.
///
/// El `regex` de Rust no expone el orden de cierre, asi que se deduce del
/// propio patron: se recorre anotando que parentesis abre cada grupo y se
/// apunta el indice al ver su `)`. Lo unico que hay que respetar es que dentro
/// de una clase `[...]` los parentesis son literales y que `\(` esta escapado.
fn orden_cierre(rx: &str) -> Vec<u32> {
    let b = rx.as_bytes();
    let mut cierre: Vec<u32> = Vec::new();
    let mut pila: Vec<u32> = Vec::new();
    let mut n: u32 = 0;
    let mut i = 0usize;
    while i < b.len() {
        match b[i] {
            b'\\' => {
                i += 2;
                continue;
            }
            b'[' => {
                // clase de caracteres: `]` como primer miembro no la cierra
                i += 1;
                if i < b.len() && b[i] == b'^' {
                    i += 1;
                }
                if i < b.len() && b[i] == b']' {
                    i += 1;
                }
                while i < b.len() && b[i] != b']' {
                    if b[i] == b'\\' {
                        i += 1;
                    }
                    i += 1;
                }
            }
            b'(' => {
                let mut captura = true;
                if i + 1 < b.len() && b[i + 1] == b'?' {
                    // `(?:`, `(?i:`, `(?i)` no capturan; `(?P<n>` y `(?<n>` si
                    captura = i + 2 < b.len()
                        && (b[i + 2] == b'<' || (b[i + 2] == b'P' && i + 3 < b.len() && b[i + 3] == b'<'));
                }
                if captura {
                    n += 1;
                    pila.push(n);
                } else {
                    pila.push(0);
                }
            }
            b')' => {
                if let Some(g) = pila.pop() {
                    if g != 0 {
                        cierre.push(g);
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    cierre.reverse();
    cierre
}

impl Rule {
    /// Empuja (valor, offset) por cada match dentro de [lo,hi), replicando
    /// `m.group(m.lastindex or 0)` de Python, y aplicando el descarte `unless`.
    /// Los offsets que devuelve son SIEMPRE absolutos respecto de `body`.
    fn hits_range(
        &self,
        body: &[u8],
        lc: &[u8],
        lo: usize,
        hi: usize,
        out: &mut Vec<(String, usize)>,
    ) {
        if lo >= hi {
            return;
        }
        // Contadores de diagnostico (UA_WDIAG=1 los imprime). Con esto se ve si
        // el coste es "muchas reglas sobre ventanas pequenas" o "pocas reglas
        // sobre el cuerpo entero", que son problemas distintos.
        N_RX.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        N_RXB.fetch_add((hi - lo) as u64, std::sync::atomic::Ordering::Relaxed);
        if std::env::var("UA_WDIAG").map(|v| v != "0").unwrap_or(false) {
            if let Ok(mut g) = RBYTES.lock() {
                *g.entry(self.id.clone()).or_insert(0) += (hi - lo) as u64;
            }
        }
        let hay: &[u8] = if self.ci && lc.len() == body.len() { lc } else { body };
        let seg = &hay[lo..hi];
        let base = lo;
        let mut push = |val: String, off: usize, end: usize| {
            if val.is_empty() || val.len() > MAX_VAL {
                return;
            }
            if let Some(u) = &self.unless {
                let hi = if self.unless_win == 0 {
                    body.len()
                } else {
                    (off + self.unless_win).min(body.len())
                };
                let lo = if self.unless_win == 0 { 0 } else { off };
                if u.is_match(&body[lo..hi.max(lo)]) {
                    return;
                }
            }
            let _ = end;
            out.push((val, off));
        };
        match &self.rx {
            Matcher::Fast(rx) => {
                if rx.captures_len() <= 1 {
                    N_FIND.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    for m in rx.find_iter(seg) {
                        let v = String::from_utf8_lossy(&body[base + m.start()..base + m.end()])
                            .trim()
                            .to_string();
                        push(v, base + m.start(), base + m.end());
                    }
                } else {
                    N_CAPS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    for caps in rx.captures_iter(seg) {
                        // `m.lastindex`: el ultimo grupo que cerro, no el de
                        // indice mas alto. En patrones planos da lo mismo; en
                        // anidados como ((a)|(b)) el 1 cierra despues del 3.
                        let mut gi = 0usize;
                        for &g in &self.gi_order {
                            let g = g as usize;
                            if g < caps.len() && caps.get(g).is_some() {
                                gi = g;
                                break;
                            }
                        }
                        if gi == 0 {
                            // ninguno cerro (patron sin grupos utiles): el
                            // ultimo que caso, como hacia antes
                            for g in 1..caps.len() {
                                if caps.get(g).is_some() {
                                    gi = g;
                                }
                            }
                        }
                        if let Some(m) = caps.get(gi) {
                            let v = String::from_utf8_lossy(&body[base + m.start()..base + m.end()])
                                .trim()
                                .to_string();
                            push(v, base + m.start(), base + m.end());
                        }
                    }
                }
            }
        }
    }

    /// Escanea el blob entero o solo las ventanas alrededor de las keywords.
    fn hits(
        &self,
        body: &[u8],
        lc: &[u8],
        wins: Option<&[(u32, u32)]>,
        out: &mut Vec<(String, usize)>,
    ) {
        match wins {
            None => self.hits_range(body, lc, 0, body.len(), out),
            Some(w) => {
                for &(a, b) in w {
                    self.hits_range(body, lc, a as usize, b as usize, out);
                }
            }
        }
    }
}

struct Engine {
    /// true si alguna regla usa el camino case-insensitive
    any_ci: bool,
    ac: AhoCorasick,
    pat_rules: Vec<Vec<usize>>,
    rules: Vec<Rule>,
    always: Vec<usize>,
    /// Alternativa al gate por keyword: un unico DFA multi-patron que escanea
    /// el blob una vez y dice que reglas podrian casar. Se activa con UA_SET=1.
    set: Option<RegexSet>,
    ver: String,
}

fn rule_paths(rules_dir: &Path) -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = fs::read_dir(rules_dir)
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .map(|e| e.path())
                .filter(|p| p.extension().map(|x| x == "yaml").unwrap_or(false))
                .collect()
        })
        .unwrap_or_default();
    paths.sort();
    let alt = rules_dir
        .parent()
        .map(|p| p.join("rules"))
        .unwrap_or_default();
    if alt.is_dir() {
        if let Ok(rd) = fs::read_dir(&alt) {
            let mut extra: Vec<PathBuf> = rd
                .filter_map(|e| e.ok())
                .map(|e| e.path())
                .filter(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .map(|n| n.starts_with("personalized_") && n.ends_with(".yaml"))
                        .unwrap_or(false)
                })
                .collect();
            extra.sort();
            paths.extend(extra);
        }
    }
    paths
}

fn load_raw(rules_dir: &Path) -> Vec<RawRule> {
    let mut out = Vec::new();
    for p in rule_paths(rules_dir) {
        let txt = match fs::read_to_string(&p) {
            Ok(t) => t,
            Err(_) => continue,
        };
        let stem = p
            .file_stem()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_default();
        let mut v = match serde_yaml::from_str::<PackFile>(&txt) {
            Ok(PackFile::List(v)) => v,
            Ok(PackFile::Wrapped { rules }) => rules,
            Err(e) => {
                eprintln!("  yaml invalido {}: {e}", p.display());
                continue;
            }
        };
        for r in v.iter_mut() {
            r.source = stem.clone();
        }
        out.extend(v);
    }
    out
}

/// Reglas que no pueden disparar con estos packs y por tanto no merece la pena
/// compilar.
///
/// El motor solo evalua una regla si alguna de sus keywords aparece en el blob
/// (`cand` sale de `pat_rules` del Aho-Corasick) o si la regla no tiene keywords
/// (`eng.always`). Luego si una keyword no aparece en NINGUN byte de los packs,
/// esa regla no puede producir un hecho: compilarla es tiempo tirado. Medido en
/// tvc-mx: 16,8 s de CPU de compilacion para 1 340 reglas, dominados por
/// `gl-pypi-upload-token` (1 331 ms) y compania, que no disparan nunca.
///
/// La normalizacion de keywords tiene que ser IDENTICA a la de `build_engine`
/// (minusculas, len >= 2, sin repetidos) o el conjunto de patrones diverge y el
/// Aho-Corasick deja de corresponderse con el del motor.
/// Normaliza las keywords de cada regla y las mapea al indice global de patrones.
///
/// **UNICA fuente de verdad**: la usan `build_engine` (el motor real) y
/// `reglas_imposibles` (la preseleccion). Divergir aqui no da error: la
/// preseleccion descartaria reglas que el motor si habria evaluado y la perdida
/// seria silenciosa (menos facts, ningun aviso). Por eso vive en un solo sitio.
///
/// Criterio: `trim`, minusculas (el Aho-Corasick del motor va con
/// `ascii_case_insensitive`) y descarte de lo que mida menos de 2 bytes (una
/// sola letra haria candidata a media base). Salida por regla ordenada y sin
/// repetidos, porque se consume como mascara de bits.
fn indice_keywords(raw: &[RawRule]) -> (Vec<String>, HashMap<String, Vec<usize>>) {
    let mut pat_index: HashMap<String, usize> = HashMap::new();
    let mut patterns: Vec<String> = Vec::new();
    let mut por_regla: HashMap<String, Vec<usize>> = HashMap::with_capacity(raw.len());
    for r in raw {
        let mut pats: Vec<usize> = Vec::new();
        for k in r.kw.iter().flatten() {
            let k = k.trim().to_lowercase();
            if k.len() < 2 {
                continue;
            }
            let idx = *pat_index.entry(k.clone()).or_insert_with(|| {
                patterns.push(k);
                patterns.len() - 1
            });
            pats.push(idx);
        }
        pats.sort_unstable();
        pats.dedup();
        por_regla.insert(r.id.clone(), pats);
    }
    (patterns, por_regla)
}

fn reglas_imposibles(raw: &[RawRule], packs: &[PathBuf]) -> HashSet<String> {
    let (patterns, por_regla) = indice_keywords(raw);
    if patterns.is_empty() {
        return HashSet::new();
    }
    let ac = match AhoCorasickBuilder::new()
        .ascii_case_insensitive(true)
        .match_kind(MatchKind::Standard)
        .build(&patterns)
    {
        Ok(a) => a,
        Err(_) => return HashSet::new(),
    };
    let mut visto = vec![false; patterns.len()];
    for p in packs {
        if let Ok(data) = std::fs::read(p) {
            for m in ac.find_overlapping_iter(&data) {
                visto[m.pattern().as_usize()] = true;
            }
        }
    }
    por_regla
        .into_iter()
        .filter(|(_, pats)| !pats.is_empty() && !pats.iter().any(|&p| visto[p]))
        .map(|(id, _)| id)
        .collect()
}

fn build_engine(rules_dir: &Path, gate_pre: Option<&[PathBuf]>) -> Result<Engine, String> {
    let t_build = Instant::now();
    let raw = load_raw(rules_dir);
    if raw.is_empty() {
        return Err(format!("sin reglas en {}", rules_dir.display()));
    }

    // dedupe por id, primer fichero gana (mismo criterio que dsc.load_rules)
    let mut seen: HashSet<String> = HashSet::new();
    let mut raw: Vec<RawRule> = raw.into_iter().filter(|r| seen.insert(r.id.clone())).collect();
    if let Some(packs) = gate_pre {
        let antes = raw.len();
        let imposibles = reglas_imposibles(&raw, packs);
        raw.retain(|r| !imposibles.contains(&r.id));
        eprintln!(
            "  gate: {antes} reglas -> {} ({} sin keyword en los packs)",
            raw.len(),
            antes - raw.len()
        );
    }

    // el indice de keywords se calcula UNA vez con la misma funcion que usa la
    // preseleccion: si divergieran, el motor evaluaria reglas que el gate dio
    // por imposibles (o al reves) y la perdida no avisaria
    let (patterns, kw_por_id) = indice_keywords(&raw);

    // compilaciÃ³n en paralelo: alguna de gitleaks tarda segundos por el `.*`
    let compiled: Vec<Option<(RawRule, Matcher, bool, f64)>> = raw
        .into_par_iter()
        .map(|r| {
            // `(?i)` por regla desactiva el prefiltro literal del motor y
            // cuesta 3-35x. Se quita del prefijo y la regla se ejecuta sobre
            // la copia en minusculas del blob (misma longitud => mismos offsets).
            // El truco de bajar el blob a minusculas SOLO vale si el patron no
            // lleva clases en mayuscula ([A-Z], \S, \W...): con ellas el patron
            // deja de casar sobre el texto en minusculas y se PIERDEN hallazgos.
            // Medido: 130 088 -> 128 513 con 95 reglas mas. Descartado por defecto.
            let want_ci = std::env::var("UA_CIOPT").map(|v| v == "1").unwrap_or(false);
            let (src, ci) = if want_ci {
                match r.rx.strip_prefix("(?i)") {
                    Some(rest) => (rest.to_string(), true),
                    None => (r.rx.clone(), false),
                }
            } else {
                (r.rx.clone(), false)
            };
            let t_rx = Instant::now();
            let built = RegexBuilder::new(&src)
                .size_limit(256 << 20)
                .dfa_size_limit(256 << 20)
                .build();
            let ms = t_rx.elapsed().as_secs_f64() * 1000.0;
            match built {
                Ok(rx) => Some((r, Matcher::Fast(rx), ci, ms)),
                Err(e) => {
                    eprintln!("  REGLA-INCOMPATIBLE {}: {e}", r.id);
                    None
                }
            }
        })
        .collect();

    let mut rules: Vec<Rule> = Vec::with_capacity(compiled.len());
    let mut always: Vec<usize> = Vec::new();

    let mut rx_src: Vec<String> = Vec::with_capacity(compiled.len());
    let mut costos: Vec<(f64, String)> = Vec::new();
    for item in compiled.into_iter().flatten() {
        let (raw, rx, ci, ms) = item;
        costos.push((ms, raw.id.clone()));
        rx_src.push(raw.rx.clone());
        let rx_src_ref = raw.rx.clone();
        let pats = kw_por_id.get(&raw.id).cloned().unwrap_or_default();
        let ri = rules.len();
        if pats.is_empty() {
            always.push(ri);
        }
        rules.push(Rule {
            id: raw.id,
            ci,
            kind: if raw.kind.is_empty() {
                "other".into()
            } else {
                raw.kind
            },
            rx,
            pats,
            gi_order: orden_cierre(&rx_src_ref),
            unless: raw
                .unless
                .as_deref()
                .and_then(|u| {
                    RegexBuilder::new(u)
                        .size_limit(64 << 20)
                        .dfa_size_limit(64 << 20)
                        .build()
                        .ok()
                }),
            unless_win: raw.unless_win.unwrap_or(240),
            nowin: raw.nowin,
        });
    }

    if std::env::var("UA_BUILDPROF").map(|v| v == "1").unwrap_or(false) {
        costos.sort_by(|x, y| y.0.partial_cmp(&x.0).unwrap_or(std::cmp::Ordering::Equal));
        let total: f64 = costos.iter().map(|c| c.0).sum();
        eprintln!("  BUILD total {:.0} ms en {} reglas", total, costos.len());
        for (ms, id) in costos.iter().take(12) {
            eprintln!("    {ms:8.1} ms  {id}");
        }
    }

    let mut pat_rules: Vec<Vec<usize>> = vec![Vec::new(); patterns.len()];
    for (ri, rule) in rules.iter().enumerate() {
        for &p in &rule.pats {
            pat_rules[p].push(ri);
        }
    }

    let ac = AhoCorasickBuilder::new()
        .ascii_case_insensitive(true)
        .match_kind(MatchKind::Standard)
        .build(&patterns)
        .map_err(|e| format!("aho-corasick: {e}"))?;

    let use_set = std::env::var("UA_SET").map(|v| v != "0").unwrap_or(false);
    let set = if use_set {
        match RegexSetBuilder::new(&rx_src)
            .size_limit(1 << 30)
            .dfa_size_limit(1 << 30)
            .build()
        {
            Ok(s) => {
                eprintln!("  gate: RegexSet con {} patrones", rx_src.len());
                Some(s)
            }
            Err(e) => {
                eprintln!("  gate: RegexSet no compila ({e}); se usa Aho-Corasick");
                None
            }
        }
    } else {
        None
    };

    eprintln!(
        "  motor: {} reglas, {} patrones, construido en {:.2}s",
        rules.len(),
        ac.patterns_len(),
        t_build.elapsed().as_secs_f64()
    );

    let any_ci = rules.iter().any(|r| r.ci);
    Ok(Engine {
        any_ci,
        ac,
        pat_rules,
        rules,
        always,
        set,
        ver: String::from("rust-e2"),
    })
}

type FactRow = (
    String,
    i64,
    String,
    String,
    Option<i64>,
    i64,
    i64,
    f64,
    String,
    String,
    String,
);

struct Sink {
    c: Connection,
    batch: Vec<FactRow>,
    done: Vec<(String, i64)>,
    matches: u64,
}

impl Sink {
    fn flush(&mut self) -> rusqlite::Result<()> {
        if !self.batch.is_empty() {
            let tx = self.c.transaction()?;
            {
                let mut st = tx.prepare_cached(
                    "INSERT OR IGNORE INTO facts(blob_hash,url_id,kind,value,fn_id,line,col,\
                     confidence,ctx,rule_id,rules_ver) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                )?;
                for f in &self.batch {
                    st.execute(params![
                        f.0, f.1, f.2, f.3, f.4, f.5, f.6, f.7, f.8, f.9, f.10
                    ])?;
                }
            }
            tx.commit()?;
            self.batch.clear();
        }
        if !self.done.is_empty() {
            let tx = self.c.transaction()?;
            {
                let mut st =
                    tx.prepare_cached("INSERT OR REPLACE INTO e2_done(blob_hash,ts) VALUES(?,?)")?;
                for d in &self.done {
                    st.execute(params![d.0, d.1])?;
                }
            }
            tx.commit()?;
            self.done.clear();
        }
        Ok(())
    }
}

fn url_map(slug: &str, base: &Path) -> HashMap<String, i64> {
    let tb = base.join("projects").join(slug).join("data").join("twin.db");
    let mut m = HashMap::new();
    if !tb.exists() {
        return m;
    }
    let c = match Connection::open_with_flags(&tb, OpenFlags::SQLITE_OPEN_READ_ONLY) {
        Ok(c) => c,
        Err(_) => return m,
    };
    if let Ok(mut st) = c.prepare(
        "SELECT sha256, MIN(url_id) FROM captures WHERE sha256 IS NOT NULL GROUP BY sha256",
    ) {
        if let Ok(rows) = st.query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
        }) {
            for row in rows.flatten() {
                m.insert(row.0, row.1);
            }
        }
    }
    m
}

/// Recorta respetando lÃ­mites UTF-8 para no partir un carÃ¡cter.
fn safe_slice(b: &[u8], from: usize, to: usize) -> String {
    let to = to.min(b.len());
    let from = from.min(to);
    let mut s = from;
    while s < to && (b[s] & 0xC0) == 0x80 {
        s += 1;
    }
    let mut e = to;
    while e > s && e < b.len() && (b[e] & 0xC0) == 0x80 {
        e -= 1;
    }
    String::from_utf8_lossy(&b[s..e]).to_string()
}

fn now_ts() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}


/// Deduplica (valor, offset) conservando la primera aparición.
///
/// Sin esto, `p2-mx-phone` emitió 42 675 facts con solo 356 valores distintos
/// en un proyecto: el mismo teléfono repetido en el mismo blob se insertaba
/// una vez por aparición y el índice único lo descartaba después, así que se
/// pagaba la construcción y el I/O sin ganar un solo hallazgo nuevo.
fn dedupe_hits(v: &mut Vec<(String, usize)>) {
    if v.len() < 2 {
        return;
    }
    let mut seen: HashSet<String> = HashSet::with_capacity(v.len().min(8192));
    let mut w = 0usize;
    for r in 0..v.len() {
        if seen.insert(v[r].0.clone()) {
            if w != r {
                v.swap(w, r);
            }
            w += 1;
        }
    }
    v.truncate(w);
}

fn find(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if from >= hay.len() {
        return None;
    }
    memchr::memmem::find(&hay[from..], needle).map(|p| p + from)
}

fn open_facts(facts_dir: &Path, slug: &str) -> Option<Connection> {
    let fb = facts_dir.join(format!("{slug}.db"));
    let c = Connection::open(&fb).ok()?;
    let _ = c.pragma_update(None, "journal_mode", "WAL");
    let _ = c.pragma_update(None, "synchronous", "NORMAL");
    let _ = c.pragma_update(None, "temp_store", "MEMORY");
    let _ = c.pragma_update(None, "cache_size", "-131072");
    let _ = c.execute(
        "CREATE TABLE IF NOT EXISTS e2_done(blob_hash TEXT PRIMARY KEY, ts INTEGER)",
        [],
    );
    // Sin esto, cada re-escaneo duplica filas: `INSERT OR IGNORE` solo ignora
    // cuando existe un indice unico que colisione. Medido: 9.5 M filas para
    // 1.65 M valores distintos en lamosa-com tras tres pasadas.
    let _ = c.execute(
        "CREATE TABLE IF NOT EXISTS facts(
            id INTEGER PRIMARY KEY,
            blob_hash TEXT NOT NULL,
            url_id INTEGER,
            kind TEXT,
            value TEXT NOT NULL,
            fn_id INTEGER,
            line INTEGER,
            col INTEGER,
            confidence TEXT,
            ctx TEXT,
            rule_id TEXT NOT NULL,
            rules_ver TEXT)",
        [],
    );
    let _ = c.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS f_uniq ON facts(blob_hash, rule_id, value)",
        [],
    );
    let _ = c.execute("CREATE INDEX IF NOT EXISTS f_value ON facts(value)", []);
    let _ = c.execute("CREATE INDEX IF NOT EXISTS f_hash ON facts(blob_hash)", []);
    Some(c)
}

/// Escanea un tramo de un pack: desde el primer blob que empiece en `from`
/// hasta el primer blob que empiece en `to` o despues.
///
/// Existe para que el paralelismo sea **dentro** del pack y no solo entre
/// packs. La version anterior hacia `packs.par_iter()`: con un pack suelto
/// (874 blobs, 189 MB) el escalado medido era 1.19x con 4 hilos y 0.97x con 8,
/// porque solo habia un hilo trabajando. Partiendo el fichero por bytes y
/// alineando los cortes a un marcador HEAD, cada hilo procesa blobs completos
/// y el reparto es real.
#[allow(clippy::too_many_arguments)]
fn scan_segment(
    eng: &Engine,
    data: &[u8],
    from: usize,
    to: usize,
    slug: &str,
    facts_dir: &Path,
    dry: bool,
    done: &HashSet<String>,
    umap: &HashMap<String, i64>,
    ver: &str,
    win_on: bool,
    win_before: usize,
    win_after: usize,
) -> (usize, usize, u64, f64) {
    let t0 = Instant::now();
    let mut c = if dry {
        None
    } else {
        open_facts(facts_dir, slug)
    };
    if let Some(cc) = &c {
        let _ = cc.busy_timeout(std::time::Duration::from_secs(600));
    }
    let mut sink = c.take().map(|c| Sink {
        c,
        batch: Vec::with_capacity(BATCH),
        done: Vec::new(),
        matches: 0,
    });

    let n_pat = eng.ac.patterns_len();
    let mut seen = vec![false; n_pat];
    let mut touched: Vec<usize> = Vec::with_capacity(64);
    let mut cand: Vec<usize> = Vec::with_capacity(128);
    let mut hits: Vec<(String, usize)> = Vec::with_capacity(8);
    let mut lc: Vec<u8> = Vec::new();
    let mut hit_pos: Vec<Vec<u32>> = (0..n_pat).map(|_| Vec::new()).collect();
    let mut wins_buf: Vec<(u32, u32)> = Vec::with_capacity(64);
    let wdiag = std::env::var("UA_WDIAG").map(|v| v != "0").unwrap_or(false);
    let mut blobs = 0usize;
    let mut skipped = 0usize;
    let mut total = 0u64;
    let mut pos = from;
    let mut local: Vec<FactRow> = Vec::with_capacity(BATCH);
    let mut done_local: Vec<(String, i64)> = Vec::with_capacity(1024);

    while let Some(i) = find(data, HEAD, pos) {
        if i >= to && to < data.len() {
            break;
        }
        let j = match find(data, b">>>\n", i) {
            Some(j) => j,
            None => break,
        };
        let k = match find(data, TAIL, j) {
            Some(k) => k,
            None => break,
        };
        let sha = String::from_utf8_lossy(&data[i + HEAD.len()..j]).to_string();
        let body = &data[j + 4..k];
        pos = k + TAIL.len();
        blobs += 1;
        if !dry && done.contains(&sha) {
            skipped += 1;
            continue;
        }

        cand.clear();
        if let Some(set) = &eng.set {
            for ri in set.matches(body).iter() {
                cand.push(ri);
            }
        } else {
            touched.clear();
            if win_on {
                for v in hit_pos.iter_mut() {
                    v.clear();
                }
            }
            for m in eng.ac.find_overlapping_iter(body) {
                let p = m.pattern().as_usize();
                if !seen[p] {
                    seen[p] = true;
                    touched.push(p);
                }
                if win_on {
                    hit_pos[p].push(m.start() as u32);
                }
            }
            cand.extend_from_slice(&eng.always);
            for &pid in &touched {
                cand.extend_from_slice(&eng.pat_rules[pid]);
                seen[pid] = false;
            }
            cand.sort_unstable();
            cand.dedup();
        }

        let uid = umap.get(&sha).copied().unwrap_or(0);
        lc.clear();
        if eng.any_ci {
            lc.extend(body.iter().map(|b| b.to_ascii_lowercase()));
        }
        for &ri in &cand {
            let rule = &eng.rules[ri];
            hits.clear();
            let wins: Option<&[(u32, u32)]> =
                if win_on && !rule.nowin && body.len() > 8192 && !rule.pats.is_empty() {
                    let cov = build_wins(
                        &rule.pats,
                        &hit_pos,
                        body.len(),
                        win_before,
                        win_after,
                        &mut wins_buf,
                    );
                    if cov > 0 && cov * 4 < body.len() * 3 {
                        Some(&wins_buf)
                    } else {
                        None
                    }
                } else {
                    None
                };
            rule.hits(body, &lc, wins, &mut hits);
            if wdiag && wins.is_some() {
                let mut full: Vec<(String, usize)> = Vec::new();
                rule.hits(body, &lc, None, &mut full);
                if full.len() > hits.len() {
                    if let Ok(mut g) = DIAG.lock() {
                        let e = g.entry(rule.id.clone()).or_insert((0u64, 0u64));
                        e.0 += hits.len() as u64;
                        e.1 += full.len() as u64;
                    }
                }
            }
            dedupe_hits(&mut hits);
            for (val, off) in hits.drain(..) {
                total += 1;
                if dry {
                    continue;
                }
                let s0 = off.saturating_sub(CTX_BEFORE);
                let s1 = (off + val.len() + CTX_AFTER).min(body.len());
                local.push((
                    sha.clone(),
                    uid,
                    rule.kind.clone(),
                    val,
                    None,
                    0,
                    off as i64,
                    1.0,
                    safe_slice(body, s0, s1),
                    rule.id.clone(),
                    ver.to_string(),
                ));
            }
        }
        done_local.push((sha, now_ts()));

        if local.len() >= BATCH {
            if let Some(sk) = sink.as_mut() {
                sk.batch.append(&mut local);
                sk.done.append(&mut done_local);
                if sk.flush().is_err() {
                    break;
                }
            } else {
                local.clear();
                done_local.clear();
            }
        }
    }
    if let Some(mut sk) = sink.take() {
        sk.batch.append(&mut local);
        sk.done.append(&mut done_local);
        let _ = sk.flush();
        let _ = sk.c.execute("PRAGMA wal_checkpoint(PASSIVE)", []);
    }
    (blobs, skipped, total, t0.elapsed().as_secs_f64())
}

fn scan_project(eng: &Engine, slug: &str, packs: &[PathBuf], facts_dir: &Path, base: &Path, jobs: usize, dry: bool) {
    // Comprobación de la base y lectura de la versión de reglas con la que ya
    // se sellaron los facts, para no mezclar versiones en la misma tabla.
    let mut ver = eng.ver.clone();
    match open_facts(facts_dir, slug) {
        Some(c) => {
            if let Ok(v) = c.query_row("SELECT rules_ver FROM facts LIMIT 1", [], |r| {
                r.get::<_, String>(0)
            }) {
                ver = v;
            }
        }
        None => {
            eprintln!("  {slug}: sin base de hechos");
            return;
        }
    }
    let umap = url_map(slug, base);

    // Un pack por hilo, cada uno con su conexión y su propio pool de buffers.
    // SQLite serializa las escrituras igual, pero el trabajo de regex -- que
    // es el 99 % del tiempo -- sí escala con los núcleos.
    // Ventana de contexto alrededor de cada acierto de keyword: en vez de correr
    // la regex de la regla sobre el cuerpo entero (40 KB de media), se corre solo
    // sobre los tramos donde su prefiltro dijo que podía casar. ACTIVADA por
    // defecto desde la ronda 8: paridad exacta medida sobre dos corpus (244 MB
    // denso y 26 MB tipico) tras marcar `nowin` en las 12 reglas que perdian
    // matches por necesitar contexto fuera del trozo. Ver informe/opt/ROUND8.md.
    let win_on = std::env::var("UA_WIN").map(|v| v != "0").unwrap_or(true);
    let win_before: usize = std::env::var("UA_WB")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(384);
    let win_after: usize = std::env::var("UA_WA")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1024);
    // Blobs ya escaneados, compartidos por todos los segmentos. Se leen una
    // vez en el hilo principal: si cada segmento hiciera su propio SELECT,
    // con 165k filas serian 165k lecturas por pack.
    let done_set: HashSet<String> = {
        let mut d = HashSet::new();
        if !dry {
            if let Some(c) = open_facts(facts_dir, slug) {
                if let Ok(mut st) = c.prepare("SELECT blob_hash FROM e2_done") {
                    if let Ok(it) = st.query_map([], |r| r.get::<_, String>(0)) {
                        d.extend(it.flatten());
                    }
                }
            }
        }
        d
    };
    let done_ref = &done_set;
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(jobs.max(1))
        .build()
        .unwrap();
    // Reparto intra-pack: cada pack se parte en `jobs` segmentos alineados a
    // un marcador HEAD y todos se procesan en el pool. Antes el paralelismo era
    // packs.par_iter(), o sea entre packs: con un pack suelto el escalado
    // medido era 1.19x con 4 hilos y 0.97x con 8.
    let mut resultados: Vec<(String, usize, usize, u64, f64, f64)> = Vec::new();
    for pack in packs {
        let data = match fs::read(pack) {
            Ok(d) => d,
            Err(_) => continue,
        };
        let name = pack
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("?")
            .to_string();
        let len = data.len();
        if len == 0 {
            continue;
        }
        let nseg = jobs.max(1);
        let mut cuts = vec![0usize];
        for s in 1..nseg {
            let target = len * s / nseg;
            let c = match find(&data, HEAD, target) {
                Some(p) => p,
                None => len,
            };
            if c > *cuts.last().unwrap() && c < len {
                cuts.push(c);
            }
        }
        cuts.push(len);
        let segs: Vec<(usize, usize)> = cuts.windows(2).map(|w| (w[0], w[1])).collect();
        let data_ref = &data;
        let res: Vec<(usize, usize, u64, f64)> = pool.install(|| {
            segs.par_iter()
                .map(|&(a, b)| {
                    scan_segment(
                        eng,
                        data_ref,
                        a,
                        b,
                        slug,
                        facts_dir,
                        dry,
                        done_ref,
                        &umap,
                        &ver,
                        win_on,
                        win_before,
                        win_after,
                    )
                })
                .collect()
        });
        let mut blobs = 0usize;
        let mut skipped = 0usize;
        let mut matches = 0u64;
        let mut dt = 0.0f64;
        for (b, sk, m, d) in res {
            blobs += b;
            skipped += sk;
            matches += m;
            dt = dt.max(d);
        }
        resultados.push((
            name,
            blobs,
            skipped,
            matches,
            dt,
            (len as f64 / 1e6) / dt.max(0.001),
        ));
    }
    let mut tb = 0usize;
    let mut tm = 0u64;
    let mut tbytes = 0.0;
    for (name, blobs, skipped, m, dt, mbs) in resultados {
        tb += blobs;
        tm += m;
        tbytes += mbs * dt;
        println!("  {slug}/{name}: {blobs} blobs ({skipped} ya hechos), {m} matches, {dt:.1}s ({mbs:.1} MB/s)");
    }
    let wall = 0.0f64;
    let _ = wall;
    println!(
        "  {slug}: {tb} blobs, {tm} matches, {:.0} MB totales",
        tbytes
    );
    if let Some(c) = open_facts(facts_dir, slug) {
        let _ = c.execute("PRAGMA wal_checkpoint(TRUNCATE)", []);
    }
    if std::env::var("UA_WDIAG").map(|v| v != "0").unwrap_or(false) {
        use std::sync::atomic::Ordering::Relaxed;
        let nrx = N_RX.load(Relaxed);
        let nrb = N_RXB.load(Relaxed);
        println!(
            "  RXDIAG: {nrx} regex, {} MB escaneados ({:.0} B por regex), capturas {} / find {}",
            nrb / 1_000_000,
            if nrx > 0 { nrb as f64 / nrx as f64 } else { 0.0 },
            N_CAPS.load(Relaxed),
            N_FIND.load(Relaxed)
        );
        if let Ok(rb) = RBYTES.lock() {
            let mut v: Vec<_> = rb.iter().collect();
            v.sort_by_key(|(_, b)| std::cmp::Reverse(**b));
            let tot: u64 = v.iter().map(|(_, b)| **b).sum();
            println!("  RBYTES: {:.0} MB en {} reglas; top:", tot as f64 / 1e6, v.len());
            for (id, b) in v.iter().take(15) {
                println!("    {id}: {:.1} MB", **b as f64 / 1e6);
            }
        }
        if let Ok(g) = DIAG.lock() {
            let mut v: Vec<_> = g.iter().collect();
            v.sort_by_key(|(_, (a, b))| b.saturating_sub(*a));
            v.reverse();
            let mut lost = 0u64;
            for (id, (a, b)) in &v {
                lost += b.saturating_sub(*a);
            }
            println!("  DIAG: {} reglas pierden {} matches con ventana", v.len(), lost);
            for (id, (a, b)) in v.iter().take(25) {
                println!("    {id}: ventana {a} / completo {b}");
            }
        }
    }
}

/// Escribe `rule_log` desde Rust.
///
/// El motor escribe los hechos pero no `rule_log`, y la severidad vive ahi: sin
/// ella el reporte da cero criticas. El modulo 7 la sellaba desde Python y
/// costaba 0,75-0,91 s (el 16 % del modulo): `import dsc` + parseo YAML de los
/// 15 ficheros + 1 340 exec individuales. Aqui son ~5 ms y el YAML ya se leyo.
fn sellar_rule_log(c: &Connection, rules_dir: &Path) -> usize {
    let mut seen: HashSet<String> = HashSet::new();
    let raw: Vec<RawRule> = load_raw(rules_dir)
        .into_iter()
        .filter(|r| seen.insert(r.id.clone()))
        .collect();
    let _ = c.execute(
        "CREATE TABLE IF NOT EXISTS rule_log(rule_id TEXT, source TEXT, sev TEXT, descr TEXT)",
        [],
    );
    let _ = c.execute("DELETE FROM rule_log", []);
    if let Ok(mut st) =
        c.prepare("INSERT INTO rule_log(rule_id,source,sev,descr) VALUES(?1,?2,?3,?4)")
    {
        for r in &raw {
            let _ = st.execute(params![r.id, r.source, r.sev, r.desc]);
        }
    }
    raw.len()
}

/// `uatools scan <slug> <pack.bin|dir> [facts_dir] [base] [rules]`
pub fn scan_pack(slug: &str, pack: &Path, facts_dir: &Path, base: &Path, rules_dir: &Path, jobs: usize, dry: bool) {
    let packs = if pack.is_dir() {
        let mut v: Vec<PathBuf> = fs::read_dir(pack)
            .map(|rd| {
                rd.filter_map(|e| e.ok())
                    .map(|e| e.path())
                    .filter(|p| p.extension().map(|x| x == "bin").unwrap_or(false))
                    .collect()
            })
            .unwrap_or_default();
        v.sort();
        v
    } else {
        vec![pack.to_path_buf()]
    };
    // La preseleccion por keyword necesita leer los packs, asi que va despues de
    // resolver la lista. `UA_PRE=0` la apaga: es el brazo de control del banco.
    let pre = if std::env::var("UA_PRE").map(|v| v != "0").unwrap_or(true) {
        Some(packs.as_slice())
    } else {
        None
    };
    let eng = match build_engine(rules_dir, pre) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("motor: {e}");
            return;
        }
    };
    if !dry {
        if let Some(c) = open_facts(facts_dir, slug) {
            let n = sellar_rule_log(&c, rules_dir);
            let _ = c.execute("PRAGMA wal_checkpoint(TRUNCATE)", []);
            eprintln!("  rule_log: {n} reglas");
        }
    }
    scan_project(&eng, slug, &packs, facts_dir, base, jobs, dry);
}

/// Lee como mucho `cap` bytes. El pipeline clasico (`pack_scan.prepare`) hace
/// `bf.read(512*1024)` por la misma razon: en delicias 22 blobs superaban los
/// 512 KB y sumaban 68 de los 77 MB, con lo que el pack media 20 MB. Sin este
/// tope el `live` lee 4x mas y los numeros no son comparables.
fn read_capped(p: &Path, cap: usize) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let mut f = fs::File::open(p)?;
    let mut buf = Vec::with_capacity(cap.min(1 << 20));
    f.by_ref().take(cap as u64).read_to_end(&mut buf)?;
    Ok(buf)
}

/// Mismo criterio que `TEXTLIKE` en `pack_scan.py`: solo los tipos donde el
/// motor puede encontrar algo. Medido sobre 13 452 blobs reales, PDF, imagen,
/// fuente y binario produjeron **0** hallazgos de alta precision.
fn is_text_mime(mime: &str) -> bool {
    let m = mime.to_ascii_lowercase();
    if m.is_empty() {
        return false;
    }
    m.starts_with("text/")
        || m.contains("javascript")
        || m.contains("ecmascript")
        || m.contains("json")
        || m.contains("xml")
        || m.contains("x-www-form-urlencoded")
}

/// Escaneo directo desde `twin.db`, sin empaquetar.
///
/// El pipeline clasico es `fetch` -> `pack_scan --prepare` (escribe packs en
/// disco) -> `uatools scan` (los relee). Eso impone una barrera: el escaneo no
/// puede empezar hasta que el fetch termino, y el trabajo de regex se SUMA al
/// del fetch en vez de solaparse con la espera de red, que es ~90 % del tiempo
/// de una peticion.
///
/// Aqui se arma en memoria el mismo formato que consume `scan_segment` a
/// partir de los ficheros de `blobs/`, se procesa y se tira. No hay pack
/// intermedio, no hay relectura. Con `follow` se queda mirando `twin.db` y
/// escanea lo que vaya apareciendo: el motor corre pegado al fetch y la fase
/// de escaneo desaparece del camino critico.
pub fn scan_live(
    slug: &str,
    facts_dir: &Path,
    base: &Path,
    rules_dir: &Path,
    max_blobs: usize,
    max_bytes: usize,
    dry: bool,
    follow: bool,
    idle_rounds: usize,
) -> Result<(), String> {
    const TEXTLIKE: &str = "('html','json','xml','js','css','other')";
    let eng = build_engine(rules_dir, None)?;
    let data_dir = base.join("projects").join(slug).join("data");
    let twin = data_dir.join("twin.db");
    if !twin.exists() {
        return Err(format!("sin twin: {}", twin.display()));
    }
    let win_on = std::env::var("UA_WIN").map(|v| v != "0").unwrap_or(true);
    let win_before: usize = std::env::var("UA_WB")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(384);
    let win_after: usize = std::env::var("UA_WA")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1024);
    // Mismo defecto que `pack_scan.prepare` para que las cifras sean
    // comparables: se leen 512 KB de cada blob, no el fichero entero.
    let cap: usize = std::env::var("UA_LIVE_CAP")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(512 * 1024);
    let umap = url_map(slug, base);

    // Blobs ya escaneados. En `follow` esta lista es la memoria del bucle:
    // sin ella se reescanearia el mismo lote en cada vuelta.
    let mut done: HashSet<String> = HashSet::new();
    if let Some(c) = open_facts(facts_dir, slug) {
        if let Ok(mut st) = c.prepare("SELECT blob_hash FROM e2_done") {
            if let Ok(it) = st.query_map([], |r| r.get::<_, String>(0)) {
                done.extend(it.flatten());
            }
        }
    }

    let mut idle = 0usize;
    let mut total_blobs = 0usize;
    let mut total_bytes = 0usize;
    let mut total_facts = 0u64;
    let t_start = Instant::now();

    loop {
        // Se reabre el twin en cada vuelta: en `follow` el fetch esta
        // escribiendo sobre la misma base y una conexion cacheada se quedaria
        // con la foto de hace un minuto.
        let pend: Vec<(String, String, i64)> = {
            let inv = match Connection::open_with_flags(&twin, OpenFlags::SQLITE_OPEN_READ_ONLY) {
                Ok(c) => c,
                Err(e) => return Err(format!("twin: {e}")),
            };
            let mut v = Vec::new();
            if let Ok(mut st) = inv.prepare(
                "SELECT b.sha256, b.rel, COALESCE(b.size,0), \
                 COALESCE((SELECT c.mime FROM captures c WHERE c.sha256=b.sha256 LIMIT 1),'') \
                 FROM blobs b WHERE COALESCE(b.missing,0)=0",
            ) {
                if let Ok(it) = st.query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, String>(3)?,
                    ))
                }) {
                    for row in it.flatten() {
                        if done.contains(&row.0) {
                            continue;
                        }
                        if !is_text_mime(&row.3) {
                            // Mismo criterio que TEXTLIKE del pipeline clasico:
                            // PDF, imagen, fuente y binario no entran al motor.
                            done.insert(row.0.clone());
                            continue;
                        }
                        v.push((row.0, row.1, row.2));
                    }
                }
            }
            v
        };

        if pend.is_empty() {
            if !follow {
                break;
            }
            idle += 1;
            if idle_rounds > 0 && idle >= idle_rounds {
                break;
            }
            std::thread::sleep(std::time::Duration::from_secs(5));
            continue;
        }
        idle = 0;

        let mut buf: Vec<u8> = Vec::with_capacity(32 << 20);
        let mut batch: Vec<String> = Vec::new();
        let mut nbytes = 0usize;
        for (sha, rel, size) in &pend {
            if batch.len() >= max_blobs || (nbytes > 0 && nbytes + (*size as usize) > max_bytes) {
                break;
            }
            let body = match read_capped(&data_dir.join(rel), cap) {
                Ok(b) => b,
                // Blob liberado o ilegible: se marca como visto para no
                // reintentarlo en cada vuelta de `follow`.
                Err(_) => {
                    done.insert(sha.clone());
                    continue;
                }
            };
            buf.extend_from_slice(HEAD);
            buf.extend_from_slice(sha.as_bytes());
            buf.extend_from_slice(b">>>\n");
            buf.extend_from_slice(&body);
            buf.extend_from_slice(TAIL);
            nbytes += body.len();
            batch.push(sha.clone());
        }
        if batch.is_empty() {
            if !follow {
                break;
            }
            std::thread::sleep(std::time::Duration::from_secs(5));
            continue;
        }

        let (b, sk, f, dt) = scan_segment(
            &eng,
            &buf,
            0,
            buf.len(),
            slug,
            facts_dir,
            dry,
            &done,
            &umap,
            &eng.ver,
            win_on,
            win_before,
            win_after,
        );
        // Despues del escaneo, no antes: `scan_segment` usa `done` para
        // decidir que salta, y si metieramos el lote aqui se lo saltaria.
        for s in batch {
            done.insert(s);
        }
        total_blobs += b;
        total_bytes += nbytes;
        total_facts += f;
        println!(
            "live: {b} blobs ({:.1} MB) {f} facts {dt:.1}s | acumulado {total_blobs} blobs / \
             {:.0} MB / {total_facts} facts en {:.0}s (saltados {sk})",
            nbytes as f64 / 1e6,
            total_bytes as f64 / 1e6,
            t_start.elapsed().as_secs_f64()
        );
        if !follow && total_blobs >= max_blobs {
            break;
        }
    }
    println!(
        "live: fin {total_blobs} blobs {:.0} MB {total_facts} facts en {:.1}s",
        total_bytes as f64 / 1e6,
        t_start.elapsed().as_secs_f64()
    );
    Ok(())
}

fn packs_of(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = fs::read_dir(dir)
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .map(|e| e.path())
                .filter(|p| p.extension().map(|x| x == "bin").unwrap_or(false))
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

/// Escanea todos los proyectos del catÃ¡logo con **un solo** motor.
pub fn scan_all(facts_dir: &Path, base: &Path, rules_dir: &Path, only: Option<&str>, redo: bool, jobs: usize) {
    let t = Instant::now();
    let eng = match build_engine(rules_dir, None) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("motor: {e}");
            return;
        }
    };
    let cat = base.join("twinctl").join("catalog.db");
    let mut slugs: Vec<String> = Vec::new();
    if let Ok(c) = Connection::open_with_flags(&cat, OpenFlags::SQLITE_OPEN_READ_ONLY) {
        if let Ok(mut st) = c.prepare("SELECT slug FROM projects WHERE enabled=1 ORDER BY slug") {
            if let Ok(it) = st.query_map([], |r| Ok(r.get::<_, String>(0)?)) {
                slugs.extend(it.flatten());
            }
        }
    }

    for slug in slugs {
        if let Some(o) = only {
            if slug != o {
                continue;
            }
        }
        let pdir = base.join("scanner").join("packs").join(&slug);
        if !pdir.is_dir() {
            continue;
        }
        // El criterio .done-por-pack mentía: apodaca tenía 2/2 packs marcados
        // como hechos con solo 4 960 de 25 760 blobs escaneados. Se decide por
        // el recuento real de e2_done contra e1_blobs.
        let (mut tot_b, mut tot_d) = (0i64, 0i64);
        if let Some(cc) = open_facts(facts_dir, &slug) {
            tot_b = cc
                .query_row("SELECT count(*) FROM e1_blobs", [], |r| r.get(0))
                .unwrap_or(0);
            tot_d = cc
                .query_row("SELECT count(*) FROM e2_done", [], |r| r.get(0))
                .unwrap_or(0);
        }
        // No se salta el proyecto entero: e1_blobs cuenta tambien imagenes y
        // binarios que nunca entran al pack, asi que la unica fuente fiable de
        // "ya hecho" es el propio pack contra e2_done (filtro por blob).
        let _ = tot_d;
        let pend: Vec<PathBuf> = packs_of(&pdir);
        if pend.is_empty() {
            println!("{slug:22} sin packs");
            continue;
        }
        println!("{slug:22} {} packs, {tot_d}/{tot_b} blobs hechos", pend.len());
        scan_project(&eng, &slug, &pend, facts_dir, base, jobs, false);
        // Marca informativa; la reanudación real la decide e2_done.
        let done_dir = pdir.join(".done");
        let _ = fs::create_dir_all(&done_dir);
        for p in &pend {
            if let Some(n) = p.file_name() {
                let _ = fs::File::create(done_dir.join(n));
            }
        }
    }
    println!("total: {:.0}s", t.elapsed().as_secs_f64());
}
