#!/usr/bin/env python3
"""M21 postura: vectores de cabecera, outliers vs comunidad y cues de facts."""
import sqlite3
import sys
import tempfile
from email.message import Message
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scanner import postura as P  # noqa: E402

K = 0


def ok(cond, msg):
    global K
    if not cond:
        raise SystemExit("FALLO " + msg)
    K += 1


def cab(**hs):
    m = Message()
    for k, v in hs.items():
        nam = k.replace("_", "-")
        if isinstance(v, list):
            for x in v:
                m[k] = x  # noqa: usa el nombre directo si es header-valido
        else:
            m[k] = v
    return m


def hdr(items):
    """items: lista de (nombre, valor), admite repetidos o lista de valores."""
    m = Message()
    for k, v in items:
        if isinstance(v, list):
            for x in v:
                m[k] = x
        else:
            m[k] = v
    return m


def main():
    # 1) cabeceras completas: h_csp/h_hsts/h_xfo... y sin malos
    f = P.feats_cab(hdr([
        ("Content-Security-Policy", "default-src 'self'"),
        ("Strict-Transport-Security", "max-age=31536000"),
        ("X-Frame-Options", "DENY"), ("X-Content-Type-Options", "nosniff"),
        ("Referrer-Policy", "same-origin"), ("Permissions-Policy", "geolocation=()"),
        ("Cross-Origin-Opener-Policy", "same-origin"), ("Cross-Origin-Embedder-Policy", "require-corp"),
        ("Cross-Origin-Resource-Policy", "same-origin"),
        ("Set-Cookie", "sid=1; Secure; HttpOnly; SameSite=Lax"),
    ]))
    ok(f >= {"h_csp", "h_hsts", "h_xfo", "h_xcto", "h_referrer_policy",
             "h_permissions_policy", "h_coop", "h_coep", "h_corp"}, f"buenas {f}")
    ok("h_csp_unsafe" not in f and "h_hsts_short" not in f and
       "h_cookie_no_secure" not in f and "h_cookie_no_httponly" not in f, f"malos no esperados {f}")

    # 2) sin CSP, hsts corto, unsafe-inline, cookies malas
    f = P.feats_cab(hdr([
        ("Strict-Transport-Security", "max-age=3600"),
        ("Content-Security-Policy", "script-src 'self' 'unsafe-inline'"),
        ("Server", "nginx/1.18.0"), ("X-Powered-By", "PHP/8.2"),
        ("Set-Cookie", ["a=1", "b=2; Secure; HttpOnly"]),
        ("Set-Cookie", "c=3; HttpOnly"),
    ]))
    for x in ("h_csp", "h_csp_unsafe", "h_hsts", "h_hsts_short", "h_server_banner",
              "h_x_powered_by", "h_cookie_no_secure", "h_cookie_no_httponly",
              "h_cookie_no_samesite"):
        ok(x in f, f"esperaba {x} en {f}")
    ok("h_csp_missing" not in f, "con csp presente no debe marcar missing")

    # 3) sin csp -> h_csp_missing; report-only
    f = P.feats_cab(hdr([("Content-Security-Policy-Report-Only", "default-src 'self'")]))
    ok("h_csp_missing" in f and "h_csp_report_only" in f and "h_csp" not in f, f"report-only {f}")

    # 4) SameSite=None y misma cookie con SameSite=None
    f = P.feats_cab(hdr([("Set-Cookie", "x=1; Secure; HttpOnly; SameSite=None")]))
    ok("h_cookie_samesite_none" in f, f"ssnone {f}")
    f = P.feats_cab(hdr([("Set-Cookie", "x=1; Secure; HttpOnly; SameSite=Lax")]))
    ok("h_cookie_samesite_none" not in f and "h_cookie_no_samesite" not in f, f"ssnone negativo {f}")

    # 5) outliers: comunidad de 3 donde 2 tienen hsts y 1 no -> outlier del tercero
    vec = {
        "a.com": {"h_hsts", "h_xfo"},
        "b.com": {"h_hsts", "h_xfo"},
        "c.com": {"h_xfo"},
        "d.com": {"h_hsts", "h_xfo", "h_x_powered_by"},  # extra malo
    }
    com = {"k1": ["a.com", "b.com", "c.com"], "k2": ["d.com", "e.com", "f.com"]}
    vec["e.com"] = {"h_hsts", "h_xfo"}
    vec["f.com"] = {"h_hsts", "h_xfo"}
    out = P.outliers(vec, com)
    doms = {r["domain"]: r for r in out}
    ok("c.com" in doms and doms["c.com"]["score"] >= 0.99, f"c.com outlier {doms.get('c.com')}")
    ok("a.com" not in doms and "b.com" not in doms, "a/b no son outliers")
    ok("d.com" in doms and any(x["feature"] == "h_x_powered_by" for x in doms["d.com"]["detalle"]),
       f"d.com extra malo {doms.get('d.com')}")
    ok("e.com" not in doms and "f.com" not in doms, "e/f no outliers")

    # 6) tener más controles que la comunidad NO es outlier (h_csp extra)
    vec2 = {"a.com": {"h_hsts"}, "b.com": {"h_hsts"}, "c.com": {"h_hsts", "h_csp"}}
    out2 = P.outliers(vec2, {"k": ["a.com", "b.com", "c.com"]})
    ok(not any(r["domain"] == "c.com" for r in out2), f"c.com mejor no es outlier {out2}")

    # 7) comunidad con un solo dominio con datos: no hay comparación
    out3 = P.outliers({"a.com": {"h_hsts"}}, {"k": ["a.com", "b.com"]})
    ok(out3 == [], f"sin datos suficientes {out3}")

    # 8) pesos: 4 de 5 peers -> peer_rate 0.75, peso 0.75 (no supera el piso 0.9 -> revisar)
    vec4 = {f"d{i}": {"h_hsts"} for i in range(5)}
    vec4["d0"] = set()
    out4 = P.outliers(vec4, {"k": list(vec4)})
    ok(len(out4) == 1 and out4[0]["domain"] == "d0" and abs(out4[0]["score"] - 1.0) < 1e-9,
       f"peso 1.0 con 4/4 {out4}")

    # 9) cues_de_facts: sqlite minimo con blobs y facts
    with tempfile.TemporaryDirectory() as td:
        dbp = Path(td) / "x.db"
        c = sqlite3.connect(dbp)
        c.executescript("""
        create table blobs(sha text, dominio text, url text);
        create table facts(blob_hash text, rule_id text, value text);
        insert into blobs values ('aa','x.com','https://x.com/');
        insert into blobs values ('bb','x.com','https://x.com/js');
        insert into blobs values ('cc','y.com','https://y.com/');
        insert into facts values ('aa','p2-csp-missing','1');
        insert into facts values ('bb','path-debug-console','/debug');
        insert into facts values ('cc','sri-missing','1');
        insert into facts values ('cc','tabnabbing-target-blank','1');
        """)
        c.commit()
        c.close()
        v = P.cues_de_facts([Path(td)], {"x.com", "y.com", "z.com"})
        ok(v["x.com"] == {"f_csp_missing", "f_debug_console"}, f"x.com cues {v['x.com']}")
        ok(v["y.com"] == {"f_sri_missing", "f_tabnabbing"}, f"y.com cues {v['y.com']}")
        ok(v["z.com"] == set(), "z.com sin cues")
        # sqlite de una corrida vieja sin tabla blobs no rompe
        db2 = Path(td) / "sinblobs.db"
        c = sqlite3.connect(db2)
        c.execute("create table facts(blob_hash text, rule_id text)")
        c.commit()
        c.close()
        v2 = P.cues_de_facts([Path(td)], {"x.com"})
        ok(v2["x.com"] == {"f_csp_missing", "f_debug_console"}, "db sin blobs se ignora")

    print(f"OK {K} checks")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
