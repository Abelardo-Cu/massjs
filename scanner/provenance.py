#!/usr/bin/env python3
"""M17 · Procedencia global, comunidades y supresión de FP por proveniencia.

Brief v5 §8.2:
  df_sha(sha) = COUNT(DISTINCT dominio)  (entre todas las bases del corpus)
  app_id(domain) = hash(sorted(first-party shas))
  Supresión: si un fact viene de un blob con df_sha >= 25 y el blob NO es
  first-party (host(url) no es el dominio) ⇒ provenance=shared_library,
  excluido del ranking de críticos (se conserva para consultas).
  Comunidades: componentes conexas con Jaccard >= 0,6 sobre los conjuntos de
  sha first-party; community_member(community_id, domain, jaccard) y
  domains_per_app (white-label: mismo app en N dominios).

Uso:
  python -m scanner.provenance --facts ../uanl-recon/massjs/_facts_bb18* \
      --out _val/index.db --json _val/prov.json
"""
from __future__ import annotations

import argparse
import glob
import hashlib
import json
import sqlite3
import sys
import time
from collections import defaultdict
from pathlib import Path
from urllib.parse import urlparse

DF_UMBRAL = 25
JACCARD = 0.6
POST_MAX = 400  # posting lists mayores se ignoran para candidatos (shas de vendor)


def host_de(url: str) -> str:
    try:
        h = (urlparse(url).hostname or "").strip(".").lower()
    except Exception:
        return ""
    return h


def es_first_party(dominio: str, url: str) -> bool:
    """host(url) == dominio o subdominio en cualquier dirección (www. incluido)."""
    h = host_de(url)
    d = (dominio or "").strip(".").lower()
    if not h or not d:
        return False
    return h == d or h.endswith("." + d) or d.endswith("." + h)


def _rutas(fuentes):
    out = []
    for f in fuentes:
        p = Path(f)
        if p.is_dir():
            out.extend(sorted(str(x) for x in p.glob("*.db")))
        elif p.is_file():
            out.append(str(p))
        else:
            # patrón con comodines que la shell no expandió
            for m in sorted(glob.glob(str(f))):
                mp = Path(m)
                if mp.is_dir():
                    out.extend(sorted(str(x) for x in mp.glob("*.db")))
                elif mp.is_file():
                    out.append(str(mp))
    return out


def _ro(ruta):
    """Conexión de sólo lectura compatible con rutas con espacios (URI)."""
    return sqlite3.connect(Path(ruta).resolve().as_uri() + "?mode=ro", uri=True)


def carga(dbs):
    """Lee blobs de cada base: (sha → {dominios:set}, por-db → {sha: {dominio: fp}})."""
    sha_doms = defaultdict(set)
    por_db = {}
    for ruta in dbs:
        c = _ro(ruta)
        try:
            filas = c.execute("SELECT sha, dominio, url FROM blobs").fetchall()
        except sqlite3.Error:
            filas = []
        finally:
            c.close()
        m = defaultdict(dict)
        for sha, dom, url in filas:
            fp = es_first_party(dom, url)
            m[sha][dom] = fp
            sha_doms[sha].add(dom)
        por_db[ruta] = m
    return sha_doms, por_db


def comunidades(dom_shas, jacc=JACCARD):
    """Union-find sobre Jaccard >= jacc de conjuntos first-party de sha."""
    inv = defaultdict(list)
    for d, ss in dom_shas.items():
        for s in ss:
            if len(ss) >= 1:
                inv[s].append(d)
    intersecciones = defaultdict(int)
    for s, ds in inv.items():
        if len(ds) > POST_MAX or len(ds) < 2:
            continue
        ds = sorted(set(ds))
        for i in range(len(ds)):
            a = ds[i]
            for j in range(i + 1, len(ds)):
                intersecciones[(a, ds[j])] += 1

    parent = {}

    def find(x):
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a, b):
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[ra] = rb

    pares_ok = 0
    for (a, b), inter in intersecciones.items():
        sa, sb = len(dom_shas[a]), len(dom_shas[b])
        j = inter / (sa + sb - inter) if (sa + sb - inter) else 0.0
        if j >= jacc:
            union(a, b)
            pares_ok += 1

    clusters = defaultdict(list)
    for d in list(parent):
        clusters[find(d)].append(d)
    resultado = {}
    for miembros in clusters.values():
        if len(miembros) < 2:
            continue
        # representante: el miembro con mayor Jaccard medio a los demás
        mejor, mejor_j = miembros[0], -1.0
        for a in miembros:
            sa = dom_shas[a]
            s = 0.0
            for b in miembros:
                if a == b:
                    continue
                sb = dom_shas[b]
                s += len(sa & sb) / len(sa | sb) if (sa | sb) else 0.0
            if s > mejor_j:
                mejor, mejor_j = a, s
        cid = "c" + hashlib.sha1(",".join(sorted(miembros)).encode()).hexdigest()[:12]
        rep = dom_shas[mejor]
        jac = {}
        for d in miembros:
            sd = dom_shas[d]
            jac[d] = len(sd & rep) / len(sd | rep) if (sd | rep) else 0.0
        resultado[cid] = {"miembros": sorted(miembros), "jaccard": jac, "rep": mejor}
    return resultado, pares_ok


def agrega(dbs, df_umbral=DF_UMBRAL, jacc=JACCARD, verbose=False):
    """Calcula df_sha, app_id, comunidades y estadísticas de supresión."""
    t0 = time.time()
    sha_doms, por_db = carga(dbs)
    if verbose:
        print(f"# blobs: {len(dbs)} bases, {len(sha_doms)} sha, {time.time() - t0:.1f}s",
              file=sys.stderr)
    df = {sha: len(doms) for sha, doms in sha_doms.items()}
    shared = {sha for sha, n in df.items() if n >= df_umbral}

    # app_id: shas first-party por dominio
    dom_shas = defaultdict(set)
    for ruta, m in por_db.items():
        for sha, origenes in m.items():
            for dom, fp in origenes.items():
                if fp:
                    dom_shas[dom].add(sha)

    app_id = {}
    for dom, ss in dom_shas.items():
        app_id[dom] = hashlib.sha1("\n".join(sorted(ss)).encode()).hexdigest()[:16]
    doms_por_app = defaultdict(int)
    for dom, a in app_id.items():
        doms_por_app[a] += 1

    comunes = defaultdict(int)
    for dom, ss in dom_shas.items():
        comunes[app_id[dom]] += 1
    # white-label: mismo app (mismo conjunto exacto de sha) en >1 dominio
    white_label = {a: n for a, n in comunes.items() if n >= 2}

    t1 = time.time()
    coms, pares = comunidades(dom_shas, jacc)
    if verbose:
        print(f"# comunidades: {len(coms)} en {time.time() - t1:.1f}s", file=sys.stderr)

    # ---- supresión de facts por proveniencia ----
    tot = 0
    sl_tot = 0
    fp_tot = 0
    tp_tot = 0
    crit_tot = 0
    crit_sl = 0
    crit_fp = 0
    doms_en_com = sum(len(c["miembros"]) for c in coms.values())
    for ruta in dbs:
        m = por_db.get(ruta) or {}
        c = _ro(ruta)
        try:
            try:
                q = ("SELECT f.blob_hash, COALESCE(r.sev,''), COUNT(*) FROM facts f "
                     "LEFT JOIN rule_log r ON r.rule_id=f.rule_id GROUP BY 1,2")
                filas = c.execute(q).fetchall()
            except sqlite3.Error:
                filas = [(b, "", n) for b, n in c.execute(
                    "SELECT blob_hash, COUNT(*) FROM facts GROUP BY blob_hash")]
        finally:
            c.close()
        for sha, sev, n in filas:
            tot += n
            origenes = m.get(sha) or {}
            fp = any(origenes.values())
            es_sl = (sha in shared) and not fp
            if fp:
                fp_tot += n
            else:
                tp_tot += n
            if es_sl:
                sl_tot += n
            if sev == "critical":
                crit_tot += n
                if es_sl:
                    crit_sl += n
                elif fp:
                    crit_fp += n

    metricas = {
        "dbs": len(dbs),
        "sha": len(sha_doms),
        "dominios": len(dom_shas),
        "df_umbral": df_umbral,
        "shas_compartidos": len(shared),
        "jaccard": jacc,
        "comunidades": len(coms),
        "dominios_en_comunidad_ge2": doms_en_com,
        "frac_dominios_en_comunidad": round(doms_en_com / len(dom_shas), 4) if dom_shas else 0.0,
        "pares_unidos": pares,
        "apps_white_label": len(white_label),
        "dominios_white_label": sum(white_label.values()) if white_label else 0,
        "facts_total": tot,
        "facts_first_party": fp_tot,
        "facts_third_party": tp_tot,
        "facts_shared_library": sl_tot,
        "frac_facts_suprimidos": round(sl_tot / tot, 4) if tot else 0.0,
        "frac_suprimidos_de_third_party": round(sl_tot / tp_tot, 4) if tp_tot else 0.0,
        "critical_total": crit_tot,
        "critical_shared_library": crit_sl,
        "critical_first_party": crit_fp,
        "frac_critical_first_party": round(crit_fp / crit_tot, 4) if crit_tot else 0.0,
        "seg": round(time.time() - t0, 2),
    }
    return {
        "metricas": metricas,
        "df": df,
        "shared": shared,
        "por_db": por_db,
        "dom_shas": dom_shas,
        "app_id": app_id,
        "dom_por_app": doms_por_app,
        "comunidades": coms,
        "white_label": white_label,
    }


def escribe(out, R):
    c = sqlite3.connect(out)
    c.executescript("""
    CREATE TABLE IF NOT EXISTS sha_df(sha TEXT PRIMARY KEY, df INTEGER, shared INTEGER);
    CREATE TABLE IF NOT EXISTS blob_origin(sha TEXT, dominio TEXT, first_party INTEGER,
        provenance TEXT, PRIMARY KEY(sha, dominio));
    CREATE TABLE IF NOT EXISTS app(domain TEXT PRIMARY KEY, app_id TEXT, n_shas INTEGER,
        domains_per_app INTEGER);
    CREATE TABLE IF NOT EXISTS community(community_id TEXT PRIMARY KEY, n_domains INTEGER);
    CREATE TABLE IF NOT EXISTS community_member(community_id TEXT, domain TEXT,
        jaccard REAL, PRIMARY KEY(community_id, domain));
    """)
    c.execute("DELETE FROM sha_df")
    c.execute("DELETE FROM blob_origin")
    c.execute("DELETE FROM app")
    c.execute("DELETE FROM community")
    c.execute("DELETE FROM community_member")
    for sha, n in R["df"].items():
        c.execute("INSERT OR REPLACE INTO sha_df VALUES (?,?,?)",
                  (sha, n, 1 if sha in R["shared"] else 0))
    for ruta, m in R["por_db"].items():
        for sha, orig in m.items():
            for dom, fp in orig.items():
                prov = "shared_library" if (sha in R["shared"] and not fp) else (
                    "first_party" if fp else "third_party")
                c.execute("INSERT OR REPLACE INTO blob_origin VALUES (?,?,?,?)",
                          (sha, dom, 1 if fp else 0, prov))
    for dom, a in R["app_id"].items():
        c.execute("INSERT OR REPLACE INTO app VALUES (?,?,?,?)",
                  (dom, a, len(R["dom_shas"][dom]), R["dom_por_app"].get(a, 1)))
    for cid, c_ in R["comunidades"].items():
        c.execute("INSERT OR REPLACE INTO community VALUES (?,?)", (cid, len(c_["miembros"])))
        for dom, j in c_["jaccard"].items():
            c.execute("INSERT OR REPLACE INTO community_member VALUES (?,?,?)", (cid, dom, round(j, 4)))
    c.commit()
    c.close()


def main() -> int:
    ap = argparse.ArgumentParser(description="M17 procedencia, comunidades, supresión")
    ap.add_argument("--facts", nargs="+", required=True, help="bases o dirs o patrones")
    ap.add_argument("--out", help="sqlite de salida (index)")
    ap.add_argument("--json", help="métricas json")
    ap.add_argument("--df", type=int, default=DF_UMBRAL)
    ap.add_argument("--jaccard", type=float, default=JACCARD)
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args()
    dbs = _rutas(a.facts)
    if not dbs:
        print("sin bases", file=sys.stderr)
        return 1
    R = agrega(dbs, a.df, a.jaccard, a.verbose)
    if a.out:
        escribe(a.out, R)
    print(json.dumps(R["metricas"], ensure_ascii=False))
    if a.json:
        json.dump(R["metricas"], open(a.json, "w", encoding="utf-8"), indent=1,
                  ensure_ascii=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
