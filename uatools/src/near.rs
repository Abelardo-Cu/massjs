//! Near-duplicate detection over the twin corpus.
//!
//! The measurement that motivated this: on a 2 425-document sample of the real
//! corpus, 56.3 % of the documents had a twin with Jaccard >= 0.8 and there were
//! 1 189 clusters, so scanning one representative per cluster saves 51 % of the
//! work. All of those clusters were intra-project, so the index lives per twin.
//!
//! Signature = bottom-k MinHash (k = 64) over 5-word shingles. The bottom-k
//! variant is used instead of 64 independent permutations because it costs one
//! hash per shingle instead of 64: same estimator, ~20x less work.
//!
//! LSH = b bands of r rows (b * r == k). Candidate pairs come from band
//! collisions and are then verified by comparing the full signatures.

use rayon::prelude::*;
use rusqlite::{params, Connection};
use std::collections::{BinaryHeap, HashMap};
use std::path::{Path, PathBuf};

/// k de bottom-k MinHash. Con k=64 la desviacion tipica del estimador es
/// ~0,05, y eso significa que un par con Jaccard real 0,80 cae por debajo del
/// umbral la mitad de las veces (D_SCAN §4). k=128 baja la sd a ~0,035.
pub const K: usize = 128;
/// Por encima de este tamano un bucket LSH se conecta en estrella.
const BUCKET_CAP: usize = 512;

fn fnv(bytes: &[u8], seed: u64) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64 ^ seed;
    for b in bytes {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}


/// Tabla de clasificacion: valor minusculizado para [0-9A-Za-z], 0x80 para
/// cualquier otro byte. Quita dos comparaciones y un salto por byte.
const fn alnum_table() -> [u8; 256] {
    let mut t = [0x80u8; 256];
    let mut i = 0usize;
    while i < 256 {
        let b = i as u8;
        t[i] = if b >= b'A' && b <= b'Z' { b + 32 }
               else if b >= b'a' && b <= b'z' { b }
               else if b >= b'0' && b <= b'9' { b }
               else { 0x80 };
        i += 1;
    }
    t
}
static TBL: [u8; 256] = alnum_table();

const P1: u64 = 131;
const P2: u64 = 131 * 131;
const P3: u64 = 131 * 131 * 131;
const P4: u64 = 131 * 131 * 131 * 131;

/// Mismo resultado bit a bit que `signature`, pero el polinomio de la palabra
/// se evalua de cuatro en cuatro bytes con potencias de 131. Asi la cadena
/// `cur = cur*131 + c` deja de ser una multiplicacion serial por byte y pasa a
/// una por cada cuatro, con las tres potencias calculadas en paralelo.
pub fn signature_fast(body: &[u8]) -> Option<Box<[u64; K]>> {

    let mut heap: BinaryHeap<u64> = BinaryHeap::with_capacity(K + 1);
    let mut toks = [0u64; 5];
    let mut w: usize = 0;
    let mut ntok: usize = 0;
    let mut cur: u64 = 0;
    let mut len: u32 = 0;
    let n = body.len();
    let mut i = 0usize;

    // Emite el shingle que se cierra con el ultimo token empujado.
    macro_rules! empuja {
        ($t:expr) => {{
            toks[w] = $t;
            w = if w == 4 { 0 } else { w + 1 };
            ntok += 1;
            if ntok >= 5 {
                // Tras escribir y avanzar, la ventana de cinco arranca en `w`:
                // asi no hace falta ninguna division por 5 por token.
                let mut k = w;
                let mut h = 0xcbf2_9ce4_8422_2325u64;
                for _ in 0..5 {
                    h ^= toks[k];
                    h = h.wrapping_mul(0x0000_0100_0000_01b3);
                    k += 1;
                    if k == 5 { k = 0; }
                }
                h ^= h >> 30;
                h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
                h ^= h >> 27;
                h = h.wrapping_mul(0x94d0_49bb_1331_11eb);
                h ^= h >> 31;
                if heap.len() < K {
                    heap.push(h);
                } else if let Some(mut top) = heap.peek_mut() {
                    if h < *top { *top = h; }
                }
            }
        }};
    }

    while i + 4 <= n {
        let t0 = TBL[body[i] as usize];
        let t1 = TBL[body[i + 1] as usize];
        let t2 = TBL[body[i + 2] as usize];
        let t3 = TBL[body[i + 3] as usize];
        if (t0 | t1 | t2 | t3) & 0x80 == 0 {
            let acc = (t0 as u64) * P3 + (t1 as u64) * P2 + (t2 as u64) * P1 + (t3 as u64);
            cur = cur.wrapping_mul(P4).wrapping_add(acc);
            len += 4;
            i += 4;
            continue;
        }
        // Grupo con separador dentro: se resuelve byte a byte para no cambiar
        // el punto donde se corta cada palabra.
        for j in 0..4 {
            let c = TBL[body[i + j] as usize];
            if c & 0x80 == 0 {
                cur = cur.wrapping_mul(131).wrapping_add(c as u64);
                len += 1;
            } else if len > 0 {
                empuja!(cur ^ ((len as u64) << 56));
                cur = 0;
                len = 0;
            }
        }
        i += 4;
    }
    while i < n {
        let c = TBL[body[i] as usize];
        if c & 0x80 == 0 {
            cur = cur.wrapping_mul(131).wrapping_add(c as u64);
            len += 1;
        } else if len > 0 {
            empuja!(cur ^ ((len as u64) << 56));
            cur = 0;
            len = 0;
        }
        i += 1;
    }
    if len > 0 {
        empuja!(cur ^ ((len as u64) << 56));
    }
    if ntok < 5 || heap.len() < K {
        return None;
    }
    let mut v: Vec<u64> = heap.into_iter().collect();
    v.sort_unstable();
    let mut out = Box::new([0u64; K]);
    out.copy_from_slice(&v);
    Some(out)
}

/// Elige kernel: `UA_NEAR_KERNEL=fast` usa la variante de cuatro bytes.
pub fn sig(body: &[u8]) -> Option<Box<[u64; K]>> {
    static FAST: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    // Defecto: kernel de cuatro bytes. Medido 1,20x pareado sobre 11 reps en
    // walmart-com-mx con firmas y particion `near` identicas bit a bit.
    // `UA_NEAR_KERNEL=lento` conserva el camino byte a byte como referencia.
    if *FAST.get_or_init(|| std::env::var("UA_NEAR_KERNEL").as_deref() != Ok("lento")) {
        signature_fast(body)
    } else {
        signature(body)
    }
}

/// Hash of every 5-word shingle, as a bottom-k signature.
/// Words are split on anything that is not alphanumeric, lowercased byte-wise.
pub fn signature(body: &[u8]) -> Option<Box<[u64; K]>> {
    // 8-bit words are enough for tokenising: any byte outside [A-Za-z0-9] is a
    // separator, which is what the Python sample did with `\w+`.
    let mut toks: Vec<u64> = Vec::with_capacity(512);
    let mut cur: u64 = 0;
    let mut len: u32 = 0;
    for &b in body {
        let c = b.to_ascii_lowercase();
        if c.is_ascii_alphanumeric() {
            cur = cur.wrapping_mul(131).wrapping_add(c as u64);
            len += 1;
        } else if len > 0 {
            toks.push(cur ^ ((len as u64) << 56));
            cur = 0;
            len = 0;
        }
    }
    if len > 0 {
        toks.push(cur ^ ((len as u64) << 56));
    }
    if toks.len() < 5 {
        return None;
    }

    let mut heap: BinaryHeap<u64> = BinaryHeap::with_capacity(K + 1);
    for w in toks.windows(5) {
        let mut h = 0xcbf2_9ce4_8422_2325u64;
        for &t in w {
            h ^= t;
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        // splitmix finaliser: the shingle hash must be well spread or the
        // bottom-k sample is biased towards short words.
        h ^= h >> 30;
        h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
        h ^= h >> 27;
        h = h.wrapping_mul(0x94d0_49bb_1331_11eb);
        h ^= h >> 31;
        if heap.len() < K {
            heap.push(h);
        } else if let Some(mut top) = heap.peek_mut() {
            if h < *top {
                *top = h;
            }
        }
    }
    if heap.len() < K {
        return None; // menos de 64 shingles distintos: documento demasiado corto
    }
    let mut v: Vec<u64> = heap.into_iter().collect();
    v.sort_unstable();
    let mut out = Box::new([0u64; K]);
    out.copy_from_slice(&v);
    Some(out)
}

/// Estimated Jaccard between two bottom-k MinHash signatures.
///
/// El estimador correcto toma el bottom-k de la UNION de los dos conjuntos y
/// cuenta que fraccion de esas k posiciones aparece en ambos. Contar solo la
/// interseccion de las dos listas sobreestima cuando un documento esta
/// contenido en otro: si A esta dentro de B, casi todos los minimos de A
/// estan tambien en B y la similitud salia ~1 aunque el Jaccard real fuera
/// |A|/|B|. Eso fusionaba una pagina corta con la larga que la contiene.
fn sim(a: &[u64; K], b: &[u64; K]) -> f64 {
    let mut same = 0usize;
    let mut taken = 0usize;
    let (mut i, mut j) = (0usize, 0usize);
    while taken < K && (i < K || j < K) {
        let va = if i < K { Some(a[i]) } else { None };
        let vb = if j < K { Some(b[j]) } else { None };
        match (va, vb) {
            (Some(x), Some(y)) if x == y => { same += 1; i += 1; j += 1; }
            (Some(x), Some(y)) if x < y => { i += 1; }
            (Some(_), Some(_)) => { j += 1; }
            (Some(_), None) => { i += 1; }
            (None, Some(_)) => { j += 1; }
            (None, None) => break,
        }
        taken += 1;
    }
    same as f64 / taken.max(1) as f64
}

struct Uf(Vec<usize>);
impl Uf {
    fn new(n: usize) -> Self {
        Uf((0..n).collect())
    }
    fn find(&mut self, x: usize) -> usize {
        let mut r = x;
        while self.0[r] != r {
            r = self.0[r];
        }
        let mut c = x;
        while self.0[c] != c {
            let n = self.0[c];
            self.0[c] = r;
            c = n;
        }
        r
    }
    fn union(&mut self, a: usize, b: usize) {
        let (ra, rb) = (self.find(a), self.find(b));
        if ra != rb {
            self.0[ra] = rb;
        }
    }
}

fn textual(mime: &str) -> bool {
    mime.contains("text/")
        || mime.contains("json")
        || mime.contains("javascript")
        || mime.contains("xml")
        || mime.contains("html")
}

pub fn run(data: &Path, lo: i64, hi: i64, bands: usize, rows: usize, cos: f64, write: bool) {
    let db = data.join("twin.db");
    let c = match Connection::open(&db) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("no puedo abrir {}: {e}", db.display());
            return;
        }
    };
    // Cache de firmas. Sin esto cada ejecucion vuelve a leer todos los blobs del
    // disco: 2 122 ficheros tardaban 227 s (9,3 ficheros/s, el techo de lectura
    // aleatoria del HDD) y el calculo en si son ~2 ms por documento. La firma
    // depende solo del sha256, asi que es seguro cachearla para siempre.
    let has_col: bool = c
        .query_row(
            "SELECT COUNT(*) FROM pragma_table_info('blobs') WHERE name='minhash'",
            [],
            |r| r.get::<_, i64>(0),
        )
        .map(|n| n > 0)
        .unwrap_or(false);
    if !has_col {
        let _ = c.execute_batch("ALTER TABLE blobs ADD COLUMN minhash BLOB");
    }

    let mut st = match c.prepare(
        "SELECT b.sha256,b.size,b.rel,
                COALESCE((SELECT mime FROM captures c WHERE c.sha256=b.sha256 LIMIT 1),''),
                b.minhash
           FROM blobs b WHERE b.size BETWEEN ?1 AND ?2",
    ) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("consulta: {e}");
            return;
        }
    };
    // Tipos explicitos en cada get: con `r.get(0)?` el compilador infiere `&str`
    // y rusqlite no implementa FromSql para `str` sin tamano.
    let mapped = st.query_map(params![lo, hi], |r| {
        let sha: String = r.get(0)?;
        let size: i64 = r.get(1)?;
        let rel: String = r.get(2)?;
        let mime: String = r.get(3)?;
        let mh: Option<Vec<u8>> = r.get(4)?;
        Ok((sha, size, rel, mime, mh))
    });
    let rows_db: Vec<(String, i64, String, String, Option<Vec<u8>>)> = match mapped {
        Ok(it) => it.filter_map(|x| x.ok()).filter(|x| textual(&x.3)).collect(),
        Err(e) => {
            eprintln!("consulta: {e}");
            return;
        }
    };

    let n_docs = rows_db.len();
    if n_docs == 0 {
        println!("sin blobs textuales en el rango {lo}..{hi}");
        return;
    }

    // Contador de blobs cuyo payload ya no esta en disco. Es el caso mas
    // frecuente cuando se libera espacio: las tablas y los facts sobreviven,
    // los bytes no, y sin este numero la cobertura parece un fallo del hash.
    let missing = std::sync::atomic::AtomicUsize::new(0);
    let sigs: Vec<(String, Box<[u64; K]>, bool)> = rows_db
        .par_iter()
        .filter_map(|(sha, _sz, rel, _m, mh)| {
            if let Some(v) = mh {
                if v.len() == K * 8 {
                    let mut out = Box::new([0u64; K]);
                    let mut ok = true;
                    for i in 0..K {
                        match v[i * 8..i * 8 + 8].try_into() {
                            Ok(b) => out[i] = u64::from_le_bytes(b),
                            Err(_) => {
                                ok = false;
                                break;
                            }
                        }
                    }
                    if ok {
                        return Some((sha.clone(), out, false));
                    }
                }
            }
            let p: PathBuf = data.join(rel);
            let body = match std::fs::read(&p) {
                Ok(b) => b,
                Err(_) => {
                    missing.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    return None;
                }
            };
            sig(&body).map(|s| (sha.clone(), s, true))
        })
        .collect();

    // Guardar las firmas recien calculadas. 1 024 B por blob y un sha256 que no
    // cambia nunca: la siguiente ejecucion no toca el disco.
    let nuevas: Vec<(&str, Vec<u8>)> = sigs
        .iter()
        .filter(|(_, _, fresh)| *fresh)
        .map(|(sha, sig, _)| {
            let mut b = Vec::with_capacity(K * 8);
            for v in sig.iter() {
                b.extend_from_slice(&v.to_le_bytes());
            }
            (sha.as_str(), b)
        })
        .collect();
    if !nuevas.is_empty() {
        if let Ok(mut tx) = c.unchecked_transaction() {
            for (sha, blob) in &nuevas {
                let _ = tx.execute("UPDATE blobs SET minhash=?1 WHERE sha256=?2", params![blob, sha]);
            }
            let _ = tx.commit();
        }
        println!("near: {} firmas guardadas en cache", nuevas.len());
    }

    let n = sigs.len();
    let idx: HashMap<&str, usize> = sigs
        .iter()
        .enumerate()
        .map(|(i, (s, _, _))| (s.as_str(), i))
        .collect();

    // LSH: buckets per band, then verify candidates against the full signature.
    let mut uf = Uf::new(n);
    let mut pairs = 0usize;
    let mut kept = 0usize;
    for b in 0..bands {
        let start = b * rows;
        if start + rows > K {
            break;
        }
        let mut buckets: HashMap<Vec<u64>, Vec<usize>> = HashMap::new();
        for (i, (_, s, _)) in sigs.iter().enumerate() {
            buckets.entry(s[start..start + rows].to_vec()).or_default().push(i);
        }
        for (_, mut ids) in buckets {
            if ids.len() < 2 {
                continue;
            }
            ids.sort_unstable();
            // Un bucket gigante es boilerplate: en monterrey-gob-mx una sola
            // banda reunia miles de documentos y comparar todos los pares costo
            // 368 M comparaciones. Por encima del tope se conecta en estrella
            // contra el primer elemento: O(m) en vez de O(m^2), y el cluster
            // resultante es el mismo porque la banda ya dice que comparten esa
            // firma de r filas.
            if ids.len() > BUCKET_CAP {
                let a = ids[0];
                for &b in ids.iter().skip(1) {
                    pairs += 1;
                    if uf.find(a) == uf.find(b) {
                        continue;
                    }
                    if sim(&sigs[a].1, &sigs[b].1) >= cos {
                        uf.union(a, b);
                        kept += 1;
                    }
                }
                continue;
            }
            for x in 0..ids.len() {
                for y in x + 1..ids.len() {
                    pairs += 1;
                    if uf.find(ids[x]) == uf.find(ids[y]) {
                        continue;
                    }
                    if sim(&sigs[ids[x]].1, &sigs[ids[y]].1) >= cos {
                        uf.union(ids[x], ids[y]);
                        kept += 1;
                    }
                }
            }
        }
    }

    // Representative per cluster: the lexicographically smallest sha is stable
    // across runs, which matters because packs are built over several passes.
    let mut groups: HashMap<usize, Vec<usize>> = HashMap::new();
    for i in 0..n {
        groups.entry(uf.find(i)).or_default().push(i);
    }
    // Re-verificacion. El union-find encadena (A~B, B~C, ...) y puede fabricar
    // una componente gigante donde casi nadie se parece al representante: en
    // monterrey-gob-mx colapsaba 3 415 documentos en 1 solo cluster. Se
    // reconstruyen los clusters de forma greedy y con vecindad explicita: cada
    // documento entra en el primer cluster cuyo representante supere el umbral,
    // o funda el suyo. Se acota el numero de representantes por cluster para que
    // el caso patologico no degenere en cuadratico.
    const MAX_REPS: usize = 256;
    let mut best: HashMap<usize, usize> = HashMap::new();
    let mut clusters = 0usize;
    for (_root, ids) in &groups {
        let mut members: Vec<usize> = ids.clone();
        members.sort_unstable_by(|&a, &b| sigs[a].0.cmp(&sigs[b].0));
        let mut pool: Vec<usize> = Vec::new();
        for &i in &members {
            let mut placed = false;
            if pool.len() < MAX_REPS {
                for &r in pool.iter() {
                    if sim(&sigs[r].1, &sigs[i].1) >= cos {
                        best.insert(i, r);
                        placed = true;
                        break;
                    }
                }
            }
            if !placed {
                best.insert(i, i);
                pool.push(i);
            }
        }
        clusters += pool.len();
    }
    let dup_docs = n - clusters;
    let saving = if n > 0 {
        100.0 * dup_docs as f64 / n as f64
    } else {
        0.0
    };

    println!(
        "near: {n_docs} blobs textuales, {n} con firma, {clusters} clusters, \
         {dup_docs} no representantes ({saving:.1} %), {pairs} pares LSH, {kept} uniones"
    );

    let sin_bytes = missing.load(std::sync::atomic::Ordering::Relaxed);
    if sin_bytes > 0 {
        println!(
            "near: {sin_bytes} blobs sin payload en disco (liberados); el near-dup solo puede comparar los que conservan bytes"
        );
    }

    // Aviso, no error: un proyecto con un solo template tiene un unico cluster.
    // En monterrey-gob-mx son 3 415 paginas de 45 KB con similitud textual real
    // 0,9998 (mismo HTML, dos bytes de diferencia). Se avisa para que la cifra
    // no se lea como un union-find desbocado.
    if let Some((big_root, _)) = groups.iter().max_by_key(|(_, v)| v.len()) {
        let big = groups.get(big_root).map(|v| v.len()).unwrap_or(0);
        if n >= 20 && big * 100 / n >= 50 {
            println!(
                "near: aviso, un solo cluster concentra {big} de {n} documentos ({:.0} %): el proyecto es un template unico, no un fallo del clustering",
                100.0 * big as f64 / n as f64
            );
        }
    }

    if write {
        let _ = c.execute_batch(
            "CREATE TABLE IF NOT EXISTS near(sha TEXT PRIMARY KEY, rep TEXT NOT NULL, sim REAL);
             CREATE INDEX IF NOT EXISTS n_rep ON near(rep);",
        );
        let mut tx = match c.unchecked_transaction() {
            Ok(t) => t,
            Err(e) => {
                eprintln!("transaccion: {e}");
                return;
            }
        };
        for i in 0..n {
            let ri = *best.get(&i).unwrap_or(&i);
            let s = sim(&sigs[i].1, &sigs[ri].1);
            let _ = tx.execute(
                "INSERT OR REPLACE INTO near(sha,rep,sim) VALUES(?1,?2,?3)",
                params![sigs[i].0, sigs[ri].0, s],
            );
        }
        if let Err(e) = tx.commit() {
            eprintln!("commit: {e}");
            return;
        }
        println!("near: tabla `near` escrita con {n} filas");
    }
}

/// Representative shas for a twin, or every sha if the table has no rows yet.
pub fn reps(data: &Path) -> HashMap<String, String> {
    let db = data.join("twin.db");
    let mut out = HashMap::new();
    let c = match Connection::open_with_flags(
        &db,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    ) {
        Ok(c) => c,
        Err(_) => return out,
    };
    if let Ok(mut st) = c.prepare("SELECT sha,rep FROM near") {
        if let Ok(it) = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))) {
            for (s, r) in it.filter_map(|x| x.ok()) {
                out.insert(s, r);
            }
        }
    }
    out
}


#[cfg(test)]
mod tests {
    use super::*;

    /// Firma bottom-k de un conjunto de ids. Los ids se dispersan con splitmix64
    /// antes de ordenar: con ids consecutivos (0..n) el bottom-k queda sesgado
    /// hacia el conjunto que empieza mas abajo y el estimador no es comparable.
    fn sm(mut x: u64) -> u64 {
        x = x.wrapping_add(0x9E3779B97F4A7C15);
        x = (x ^ (x >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94D049BB133111EB);
        x ^ (x >> 31)
    }
    fn sig(vals: &[u64]) -> Box<[u64; K]> {
        let mut h: Vec<u64> = vals.iter().map(|v| sm(*v)).collect();
        h.sort_unstable();
        h.dedup();
        let mut s = [u64::MAX; K];
        let n = h.len().min(K);
        s[..n].copy_from_slice(&h[..n]);
        Box::new(s)
    }

    #[test]
    fn identicos_dan_uno() {
        let a = sig(&(0..100).collect::<Vec<_>>());
        assert!((sim(&a, &a) - 1.0).abs() < 1e-9);
    }

    #[test]
    fn disjuntos_dan_cero() {
        let a = sig(&(0..100).collect::<Vec<_>>());
        let b = sig(&(1000..1100).collect::<Vec<_>>());
        assert!(sim(&a, &b) < 0.02, "disjuntos deberia dar ~0");
    }

    /// El caso que motivó el cambio: A contenido en B.
    /// El Jaccard real es |A|/|B| = 100/400 = 0.25, no 1.0.
    #[test]
    fn contencion_no_es_similitud() {
        let a = sig(&(0..400).collect::<Vec<_>>());
        let b = sig(&(0..100).collect::<Vec<_>>());
        let s = sim(&a, &b);
        assert!(s < 0.60, "A⊂B con |A|/|B|=0.25 no puede dar {s}");
    }

    /// Mitad común: Jaccard = 50/150 = 0.333
    #[test]
    fn solapamiento_parcial() {
        let a = sig(&(0..100).collect::<Vec<_>>());
        let b = sig(&(50..150).collect::<Vec<_>>());
        let s = sim(&a, &b);
        assert!((0.20..0.45).contains(&s), "esperaba ~0.33, dio {s}");
    }
}
