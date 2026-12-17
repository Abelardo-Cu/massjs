#!/usr/bin/env python3
"""M14 · Despachador de validación de secretos (Ola 1, sólo lectura, con caché).

Entrada: lista de candidatos `{valor, regla, extra}` (o un JSON tipo
`capacidades.json` con `valor`/`regla`). Salida por valor:

    state ∈ valid | denied | closed | dead | public_by_design | pending

  valid            el proveedor acepta el secreto (200 esperado y cuerpo coherente)
  denied           401/403: el proveedor no lo reconoce o venció
  closed           la clave existe pero el servicio está apagado para esa cuenta
                   (API not activated / billing / restricción de referer)
  dead             artefacto de código o placeholder, no es credencial
  public_by_design nivel public/none de M3; no se gasta petición
  pending          sin oráculo, timeout, red caída o respuesta inesperada

Caché: SQLite `validations(value_hash TEXT PRIMARY KEY, provider TEXT,
result TEXT, detail TEXT, checked_at INTEGER)`. TTL: valid 1 día · denied/
closed/dead 7 días · pending 1 hora · public_by_design 30 días.

Convenciones: 1 petición GET por valor (Google hace 1 llamada geocode),
concurrencia ≤ 8, timeout 8 s, sin reintentos. No escribe, no postea cuerpos
salvo el POST de lectura de Slack (`auth.test` acepta GET).

Uso:
  python -m scanner.verify_dispatch --capacidades ../uanl-recon/_exp/capacidades.json \
      --db validations.db --hilos 8 [--limite N] [--solo github,stripe] [--json out.json]
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sqlite3
import ssl
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scanner import capability as C  # noqa: E402

CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "Chrome/122 Safari/537.36")
TIMEOUT = 8.0

TTL = {"valid": 86400, "denied": 604800, "closed": 604800, "dead": 604800,
       "pending": 3600, "public_by_design": 2592000}

# Bases por proveedor (las pruebas las redirigen a un servidor local).
B = {
    "github": "https://api.github.com",
    "gitlab": "https://gitlab.com",
    "slack": "https://slack.com",
    "stripe": "https://api.stripe.com",
    "sendgrid": "https://api.sendgrid.com",
    "openai": "https://api.openai.com",
    "anthropic": "https://api.anthropic.com",
    "huggingface": "https://huggingface.co",
    "npm": "https://registry.npmjs.org",
    "digitalocean": "https://api.digitalocean.com",
    "cloudflare": "https://api.cloudflare.com",
    "twilio": "https://api.twilio.com",
    "postman": "https://api.getpostman.com",
    "notion": "https://api.notion.com",
    "figma": "https://api.figma.com",
    "airtable": "https://api.airtable.com",
    "telegram": "https://api.telegram.org",
    "supabase": "https://{ref}.supabase.co",
    "conekta": "https://api.conekta.io",
    "vercel": "https://api.vercel.com",
    "netlify": "https://api.netlify.com",
    "mercadopago": "https://api.mercadopago.com",
    "mailgun": "https://api.mailgun.net",
    "brevo": "https://api.brevo.com",
    "replicate": "https://api.replicate.com",
    "groq": "https://api.groq.com",
    "xai": "https://api.x.ai",
    "mapbox": "https://api.mapbox.com",
    "google_api": "https://maps.googleapis.com",
    "aws": "https://sts.amazonaws.com",
    "paypal": "https://api-m.paypal.com",
    "woocommerce": "https://{base}",
    "shopify": "https://{base}",
}


def _req(url, headers=None, to=TIMEOUT):
    h = {"User-Agent": UA, "Accept": "application/json"}
    h.update(headers or {})
    req = urllib.request.Request(url, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=to, context=CTX) as r:
            return r.status, r.read(4000).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        try:
            return e.code, e.read(800).decode("utf-8", "replace")
        except Exception:
            return e.code, ""
    except Exception as e:  # red caída, timeout, TLS
        return 0, type(e).__name__


def _j(b):
    try:
        return json.loads(b)
    except Exception:
        return {}


def _doscientos(b, campo=None):
    j = _j(b)
    if campo is not None:
        return j.get(campo) if isinstance(j, dict) else None
    return j if isinstance(j, dict) else None


def _simple(s, b, ok_detail):
    """Traduce un 200/401/403 de proveedor estándar."""
    if s == 200:
        return "valid", ok_detail
    if s in (401, 403):
        return "denied", f"{s} {b[:80]}"
    if s == 0:
        return "pending", f"red: {b}"
    return "pending", f"{s} {b[:80]}"


# ---------- oráculos (1 petición de lectura) ----------
def o_github(v, x=None):
    s, b = _req(B["github"] + "/user",
                {"Authorization": f"token {v}", "Accept": "application/vnd.github+json"})
    if s == 200:
        return "valid", f"github login {(x and x.get('login')) or _j(b).get('login')}"
    return _simple(s, b, "")


def o_gitlab(v, x=None):
    s, b = _req(B["gitlab"] + "/api/v4/user", {"PRIVATE-TOKEN": v})
    if s == 200:
        return "valid", f"gitlab user {_j(b).get('username')}"
    return _simple(s, b, "")


def o_slack(v, x=None):
    s, b = _req(B["slack"] + "/api/auth.test", {"Authorization": f"Bearer {v}"})
    j = _j(b) or {}
    if j.get("ok"):
        return "valid", f"slack {j.get('team')}@{j.get('url')}"
    if s == 0:
        return "pending", f"red: {b}"
    return "denied", f"slack {j.get('error') or s}"


def o_stripe(v, x=None):
    s, b = _req(B["stripe"] + "/v1/balance", {"Authorization": f"Bearer {v}"})
    if s == 200:
        return "valid", "stripe balance legible"
    if s in (401, 403):
        return "denied", ("expirada" if "Expired" in b else "inválida") + f" ({s})"
    return _simple(s, b, "")


def o_sendgrid(v, x=None):
    s, b = _req(B["sendgrid"] + "/v3/scopes", {"Authorization": f"Bearer {v}"})
    if s == 200:
        return "valid", "sendgrid scopes legibles"
    return _simple(s, b, "")


def o_openai(v, x=None):
    s, b = _req(B["openai"] + "/v1/models", {"Authorization": f"Bearer {v}"})
    if s == 200:
        return "valid", "openai /v1/models responde"
    return _simple(s, b, "")


def o_anthropic(v, x=None):
    s, b = _req(B["anthropic"] + "/v1/models",
                {"x-api-key": v, "anthropic-version": "2023-06-01"})
    if s == 200:
        return "valid", "anthropic /v1/models responde"
    return _simple(s, b, "")


def o_huggingface(v, x=None):
    s, b = _req(B["huggingface"] + "/api/whoami-v2", {"Authorization": f"Bearer {v}"})
    if s == 200:
        return "valid", f"huggingface {_j(b).get('name') or 'cuenta legible'}"
    return _simple(s, b, "")


def o_npm(v, x=None):
    s, b = _req(B["npm"] + "/-/whoami", {"Authorization": f"Bearer {v}"})
    if s == 200:
        return "valid", f"npm {_j(b).get('username') or 'usuario legible'}"
    return _simple(s, b, "")


def o_digitalocean(v, x=None):
    s, b = _req(B["digitalocean"] + "/v2/account",
                {"Authorization": f"Bearer {v}"})
    if s == 200:
        return "valid", f"digitalocean {(_j(b).get('account') or {}).get('email') or 'cuenta legible'}"
    return _simple(s, b, "")


def o_cloudflare(v, x=None):
    s, b = _req(B["cloudflare"] + "/client/v4/user/tokens/verify",
                {"Authorization": f"Bearer {v}"})
    j = _j(b) or {}
    if s == 200 and j.get("success"):
        return "valid", f"cloudflare token verify {j.get('result', {}).get('status')}"
    if s in (401, 403):
        return "denied", f"{s} {b[:80]}"
    return _simple(s, b, "")


def o_twilio(v, x=None):
    sid, tok = (x or {}).get("sid"), (x or {}).get("token")
    if not (sid and tok):
        return "pending", "Twilio exige AccountSID+AuthToken, solo llegó uno"
    h = {"Authorization": "Basic " + base64.b64encode(f"{sid}:{tok}".encode()).decode()}
    s, b = _req(B["twilio"] + f"/2010-04-01/Accounts/{sid}.json", h)
    if s == 200:
        return "valid", f"twilio cuenta {_j(b).get('friendly_name')}"
    return _simple(s, b, "")


def o_postman(v, x=None):
    s, b = _req(B["postman"] + "/me", {"X-Api-Key": v})
    if s == 200:
        return "valid", f"postman {(_j(b).get('user') or {}).get('username') or 'cuenta legible'}"
    return _simple(s, b, "")


def o_notion(v, x=None):
    s, b = _req(B["notion"] + "/v1/users/me",
                {"Authorization": f"Bearer {v}", "Notion-Version": "2022-06-28"})
    if s == 200:
        return "valid", f"notion {_j(b).get('name') or 'integración viva'}"
    return _simple(s, b, "")


def o_figma(v, x=None):
    s, b = _req(B["figma"] + "/v1/me", {"X-Figma-Token": v})
    if s == 200:
        return "valid", f"figma {_j(b).get('email') or 'usuario legible'}"
    return _simple(s, b, "")


def o_airtable(v, x=None):
    s, b = _req(B["airtable"] + "/v0/meta/bases",
                {"Authorization": f"Bearer {v}"})
    if s == 200:
        return "valid", f"airtable {len((_j(b).get('bases') or []))} bases"
    return _simple(s, b, "")


def o_telegram(v, x=None):
    s, b = _req(B["telegram"] + f"/bot{v}/getMe")
    j = _j(b) or {}
    if j.get("ok"):
        u = j.get("result") or {}
        return "valid", f"telegram @{u.get('username')} id={u.get('id')}"
    if s == 401:
        return "denied", "401 Unauthorized"
    return _simple(s, b, "")


def o_supabase(v, x=None):
    try:
        p = v.split(".")[1]
        p += "=" * (-len(p) % 4)
        d = json.loads(base64.urlsafe_b64decode(p))
    except Exception:
        return "denied", "JWT no decodifica"
    ref = d.get("ref") or (d.get("iss") or "").split("//")[-1].split(".")[0]
    if not ref:
        return "pending", "JWT sin ref"
    base = B["supabase"].format(ref=ref)
    s, b = _req(base + "/rest/v1/", {"apikey": v, "Authorization": f"Bearer {v}"})
    if s in (200, 204):
        return "valid", f"supabase {ref} role={d.get('role')} responde {s}"
    if s in (401, 403):
        if d.get("role") in ("anon", "authenticated"):
            return "closed", f"{ref} role={d.get('role')} RLS/sin acceso {s}"
        return "denied", f"{ref} {s}"
    return _simple(s, b, "")


def o_conekta(v, x=None):
    tok = base64.b64encode((v + ":").encode()).decode()
    s, b = _req(B["conekta"] + "/customers?limit=1", {"Authorization": f"Basic {tok}"})
    if s == 200:
        return "valid", "conekta customers responde 200"
    return _simple(s, b, "")


def o_vercel(v, x=None):
    s, b = _req(B["vercel"] + "/v2/user", {"Authorization": f"Bearer {v}"})
    if s == 200:
        return "valid", f"vercel {(_j(b).get('user') or {}).get('username')}"
    return _simple(s, b, "")


def o_netlify(v, x=None):
    s, b = _req(B["netlify"] + "/api/v1/user", {"Authorization": f"Bearer {v}"})
    if s == 200:
        j = _j(b) or {}
        return "valid", f"netlify {j.get('name') or j.get('email')}"
    return _simple(s, b, "")


def o_mercadopago(v, x=None):
    s, b = _req(B["mercadopago"] + "/users/me", {"Authorization": f"Bearer {v}"})
    if s == 200:
        j = _j(b) or {}
        return "valid", f"mercadopago {j.get('nickname')} site={j.get('site_id')}"
    return _simple(s, b, "")


def o_mailgun(v, x=None):
    h = {"Authorization": "Basic " + base64.b64encode(f"api:{v}".encode()).decode()}
    s, b = _req(B["mailgun"] + "/v3/domains", h)
    if s == 200:
        return "valid", "mailgun dominios legibles"
    return _simple(s, b, "")


def o_brevo(v, x=None):
    s, b = _req(B["brevo"] + "/v3/account", {"api-key": v})
    if s == 200:
        return "valid", f"brevo {(_j(b).get('email')) or 'cuenta legible'}"
    return _simple(s, b, "")


def o_replicate(v, x=None):
    s, b = _req(B["replicate"] + "/v1/account", {"Authorization": f"Bearer {v}"})
    if s == 200:
        return "valid", f"replicate {_j(b).get('username')}"
    return _simple(s, b, "")


def o_groq(v, x=None):
    s, b = _req(B["groq"] + "/openai/v1/models", {"Authorization": f"Bearer {v}"})
    if s == 200:
        return "valid", "groq modelos legibles"
    return _simple(s, b, "")


def o_xai(v, x=None):
    s, b = _req(B["xai"] + "/v1/models", {"Authorization": f"Bearer {v}"})
    if s == 200:
        return "valid", "xai modelos legibles"
    return _simple(s, b, "")


def o_mapbox(v, x=None):
    s, b = _req(B["mapbox"] + f"/tokens/v2?access_token={v}")
    if s == 200:
        return "valid", "mapbox tokens legibles"
    return _simple(s, b, "")


def o_google_api(v, x=None):
    """Geocoding: 1 petición. Clasifica el campo status (vive al final del JSON)."""
    s, b = _req(B["google_api"] + f"/maps/api/geocode/json?key={v}&address=Test")
    j = _j(b) or {}
    st = j.get("status", "")
    msg = str(j.get("error_message", ""))
    if st in ("OK", "ZERO_RESULTS"):
        return "valid", f"geocode {st}"
    low = msg.lower()
    if "not activated" in low or "must enable billing" in low or "not authorized" in low:
        return "closed", msg[:120]
    if "referer" in low or "invalid" in low or st == "REQUEST_DENIED":
        return "denied", (msg or st)[:120]
    if s == 0:
        return "pending", f"red: {b}"
    return "pending", f"{s} {st} {msg[:80]}"


def o_aws(v, x=None):
    """Oráculo de existencia: firma falsa; SignatureDoesNotMatch = existe."""
    import hmac
    from datetime import datetime, timezone
    now = datetime.now(timezone.utc)
    amo, dia = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
    q = "Action=GetCallerIdentity&Version=2011-06-15"
    cre = f"{dia}/us-east-1/sts/aws4_request"
    canon = "\n".join(["AWS4-HMAC-SHA256", amo, cre, hashlib.sha256(q.encode()).hexdigest()])
    key = b"AWS4falso"
    for p in (dia, "us-east-1", "sts", "aws4_request"):
        key = hmac.new(key, p.encode(), hashlib.sha256).digest()
    sig = hmac.new(key, canon.encode(), hashlib.sha256).hexdigest()
    auth = (f"AWS4-HMAC-SHA256 Credential={v}/{cre}, SignedHeaders=host;x-amz-date, "
            f"Signature={sig}")
    s, b = _req(B["aws"] + f"/?{q}", {"x-amz-date": amo, "Authorization": auth})
    if "SignatureDoesNotMatch" in b:
        return "pending", "la clave existe; falta el secret"
    if "InvalidClientTokenId" in b:
        return "denied", "AWS no reconoce el key id"
    return "pending", f"{s} {b[:80]}"


def o_pem(v, x=None):
    return "pending", "clave privada PEM: no hay oráculo genérico (depende del servicio)"


def o_desconocido(v, x=None):
    return "pending", "familia sin oráculo"


ORACULOS = {
    "github": o_github, "gitlab": o_gitlab, "slack": o_slack, "stripe": o_stripe,
    "sendgrid": o_sendgrid, "openai": o_openai, "anthropic": o_anthropic,
    "huggingface": o_huggingface, "npm": o_npm, "digitalocean": o_digitalocean,
    "cloudflare": o_cloudflare, "twilio": o_twilio, "postman": o_postman,
    "notion": o_notion, "figma": o_figma, "airtable": o_airtable,
    "telegram": o_telegram, "supabase": o_supabase, "conekta": o_conekta,
    "vercel": o_vercel, "netlify": o_netlify, "mercadopago": o_mercadopago,
    "mailgun": o_mailgun, "brevo": o_brevo, "replicate": o_replicate,
    "groq": o_groq, "xai": o_xai, "mapbox": o_mapbox, "google_api": o_google_api,
    "aws": o_aws, "pem": o_pem, "pem_rsa": o_pem, "openssh": o_pem,
}


# ---------- caché ----------
def _con(db):
    c = sqlite3.connect(db, timeout=30)
    c.execute("""CREATE TABLE IF NOT EXISTS validations(
        value_hash TEXT PRIMARY KEY, provider TEXT, result TEXT, detail TEXT,
        checked_at INTEGER)""")
    return c


def clave(valor):
    return hashlib.sha256(valor.encode("utf-8", "replace")).hexdigest()[:32]


def lee(c, vh, ahora=None):
    ahora = ahora or int(time.time())
    r = c.execute("SELECT provider, result, detail, checked_at FROM validations "
                  "WHERE value_hash=?", (vh,)).fetchone()
    if not r:
        return None
    prov, res, det, ts = r
    if ahora - int(ts or 0) > TTL.get(res, 3600):
        return None
    return {"provider": prov, "state": res, "detail": det, "checked_at": ts, "cache": True}


def guarda(c, vh, prov, res, det, ahora=None):
    ahora = ahora or int(time.time())
    c.execute("INSERT OR REPLACE INTO validations(value_hash, provider, result, detail, checked_at) "
              "VALUES(?,?,?,?,?)", (vh, prov, res, det[:300], ahora))


# ---------- despacho ----------
def procesa(items, db=None, hilos=8, to=None, verbose=False):
    """items: [{valor, regla, extra}]. Devuelve lista con state/provider/detail/cache."""
    if to is not None:
        global TIMEOUT
        TIMEOUT = float(to)
    con = _con(db) if db else None
    salida = []
    pendientes = []
    for it in items:
        v = (it.get("valor") or "").strip()
        regla = it.get("regla") or ""
        if not v:
            continue
        cl = C.clasifica(v, regla)
        prov = it.get("provider") or cl["proveedor"]
        vh = clave(v)
        if cl["nivel"] in ("public", "none"):
            # público por diseño o no-secreto: no se gasta petición (ni se arrastra caché)
            res, det = "public_by_design", f"nivel {cl['nivel']} ({cl['tipo']})"
            if con:
                guarda(con, vh, prov, res, det)
            salida.append({"valor": v[:120], "value_hash": vh, "regla": regla,
                           "provider": prov, "state": res, "detail": det, "cache": False})
            continue
        if con:
            hit = lee(con, vh)
            if hit:
                salida.append({"valor": v[:120], "value_hash": vh, "regla": regla,
                               "provider": hit["provider"], "state": hit["state"],
                               "detail": hit["detail"], "cache": True})
                continue
        if prov not in ORACULOS:
            res, det = "pending", "familia sin oráculo"
        else:
            pendientes.append((it, v, regla, cl, prov, vh))
            continue
        if con:
            guarda(con, vh, prov, res, det)
        salida.append({"valor": v[:120], "value_hash": vh, "regla": regla,
                       "provider": prov, "state": res, "detail": det, "cache": False})

    if pendientes:
        with ThreadPoolExecutor(max_workers=max(1, min(int(hilos or 8), 8))) as ex:
            fut = {}
            for it, v, regla, cl, prov, vh in pendientes:
                extra = it.get("extra") or {}
                fut[ex.submit(ORACULOS[prov], v, extra)] = (it, v, regla, cl, prov, vh)
            for f in as_completed(fut):
                it, v, regla, cl, prov, vh = fut[f]
                try:
                    res, det = f.result()
                except Exception as e:  # noqa: BLE001
                    res, det = "pending", f"error: {type(e).__name__}"
                if con:
                    guarda(con, vh, prov, res, det)
                salida.append({"valor": v[:120], "value_hash": vh, "regla": regla,
                               "provider": prov, "state": res, "detail": det, "cache": False})
    if con:
        con.commit()
        con.close()
    if verbose:
        import collections
        print(dict(collections.Counter(s["state"] for s in salida)), file=sys.stderr)
    return salida


def items_de_facts(dbs, dominios=None, sevs=("critical",)):
    """Candidatos únicos (regla, valor) desde bases de facts de massjs.

    Cada item es ``{valor, regla, extra: {dominio, url}}``.  Se cruzan
    ``facts.rule_id`` con ``rule_log.sev`` y (si existe) ``blobs`` para
    atribuir dominio/url.  El mismo (regla, valor) en varios dominios se
    verifica una sola vez; se conserva el primer dominio visto.
    """
    domset = {d.lower() for d in dominios} if dominios else None
    vistos = {}
    for db in dbs:
        p = Path(db)
        if not p.exists():
            continue
        try:
            c = sqlite3.connect(f"file:{p}?mode=ro", uri=True)
        except sqlite3.Error:
            continue
        try:
            tabs = {r[0] for r in c.execute(
                "select name from sqlite_master where type='table'")}
            if "facts" not in tabs or "rule_log" not in tabs:
                continue
            con_blobs = "blobs" in tabs
            q = ("select f.rule_id, f.value"
                 + (", b.dominio, b.url" if con_blobs else ", '', ''")
                 + " from facts f join rule_log r on r.rule_id = f.rule_id"
                 + (" left join blobs b on b.sha = f.blob_hash" if con_blobs else "")
                 + " where lower(r.sev) in (%s)" % ",".join("?" * len(sevs)))
            for rid, val, dom, url in c.execute(q, [s.lower() for s in sevs]):
                valor = (val or "").strip()
                if not valor:
                    continue
                dom = (dom or "").strip().lower()
                if domset is not None and dom and dom not in domset:
                    continue
                k = (rid, valor)
                if k in vistos:
                    continue
                vistos[k] = {"valor": valor, "regla": rid,
                             "extra": {"dominio": dom, "url": url or ""}}
        except sqlite3.Error:
            continue
        finally:
            c.close()
    return list(vistos.values())


def main() -> int:
    ap = argparse.ArgumentParser(description="M14 · despachador de validación")
    ap.add_argument("--capacidades", help="JSON con lista [{valor, regla}]")
    ap.add_argument("--db", default="validations.db")
    ap.add_argument("--hilos", type=int, default=8)
    ap.add_argument("--to", type=float, default=TIMEOUT)
    ap.add_argument("--limite", type=int, default=0)
    ap.add_argument("--solo", default="", help="proveedores separados por coma")
    ap.add_argument("--json", help="salida JSON")
    a = ap.parse_args()
    items = json.load(open(a.capacidades, encoding="utf-8"))
    if a.solo:
        sel = {s.strip() for s in a.solo.split(",") if s.strip()}
        items = [i for i in items if C.clasifica(i.get("valor", ""), i.get("regla", ""))["proveedor"] in sel]
    if a.limite:
        items = items[:a.limite]
    res = procesa(items, db=a.db, hilos=a.hilos, to=a.to, verbose=True)
    if a.json:
        json.dump(res, open(a.json, "w", encoding="utf-8"), indent=1)
    import collections
    print(json.dumps({"n": len(res),
                      "estados": dict(collections.Counter(r["state"] for r in res)),
                      "cache": sum(1 for r in res if r.get("cache"))}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
