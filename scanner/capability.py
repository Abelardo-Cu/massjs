#!/usr/bin/env python3
"""M3 · clasificador de capacidad (Ola 1, offline, sin red).

Asigna a cada valor de un fact: proveedor, tipo y **nivel de capacidad** con un
peso 0..1 para el score de M18. La señal es el TIPO del secreto (formato +
regla), no su rareza (C1 del brief): una clave de Stripe live es `billing`
aunque aparezca en 10 000 sitios, y un hex de 32 es `none` aunque aparezca una
sola vez.

Niveles: none < public < quota < read < write < billing < admin < signing

Ajuste por contexto (etiqueta M1 y trozo de `ctx`):
  comment / test_mock            -> none
  config / env / window.__ENV__  -> +1 nivel
  Authorization / fetch headers / axios.create -> +1 nivel

Uso:
  python -m scanner.capability <fichero.json>   # mide sobre capacidades.json
"""
from __future__ import annotations

import json
import re
import sys

NIVELES = ("none", "public", "quota", "read", "write", "billing", "admin", "signing")
PESO = {n: round(i / (len(NIVELES) - 1), 4) for i, n in enumerate(NIVELES)}
ALTO = ("write", "billing", "admin", "signing")

# (patron, proveedor, tipo, nivel) — portado de uanl-recon/scanner/capacidades.py
REGLAS = [
    (r"^AIza[0-9A-Za-z_\-]{35}$", "google_api", "API key de Google", "quota"),
    (r"^-----BEGIN [A-Z ]*PRIVATE KEY-----$", "pem", "clave privada PEM", "signing"),
    (r"^-----BEGIN OPENSSH PRIVATE KEY-----$", "openssh", "clave privada", "signing"),
    (r"^-----BEGIN RSA PRIVATE KEY-----$", "pem_rsa", "clave privada RSA", "signing"),
    (r"^ghp_[A-Za-z0-9]{36}$", "github", "personal access token", "write"),
    (r"^github_pat_", "github", "fine-grained PAT", "write"),
    (r"^glpat-[A-Za-z0-9_\-]{20}$", "gitlab", "personal access token", "write"),
    (r"^AKIA[A-Z0-9]{16}$", "aws", "access key id", "read"),
    (r"^ASIA[A-Z0-9]{16}$", "aws", "credencial temporal STS", "none"),
    (r"^sk_live_[A-Za-z0-9]{20,}$", "stripe", "secret key", "billing"),
    (r"^sk_test_[A-Za-z0-9]{20,}$", "stripe", "secret key de prueba", "public"),
    (r"^rk_live_", "stripe", "restricted key", "billing"),
    (r"^whsec_", "stripe", "webhook signing secret", "signing"),
    (r"^sk-proj-[A-Za-z0-9_\-]{40,}$", "openai", "API key de proyecto", "billing"),
    (r"^sk-[A-Za-z0-9]{32,}$", "openai", "API key legacy", "billing"),
    (r"^hf_[A-Za-z0-9]{30,}$", "huggingface", "access token", "write"),
    (r"^xai-[A-Za-z0-9]{20,}$", "xai", "API key", "billing"),
    (r"^gsk_[A-Za-z0-9]{40,}$", "groq", "API key", "billing"),
    (r"^r8_[A-Za-z0-9]{30,}$", "replicate", "API token", "billing"),
    (r"^pplx-", "perplexity", "API key", "billing"),
    (r"^pcsk_", "pinecone", "API key", "billing"),
    (r"^xkeysib-", "brevo", "API key", "write"),
    (r"^SG\.[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,}$", "sendgrid", "API key", "write"),
    (r"^key-[0-9a-f]{32}$", "mailgun", "API key", "write"),
    (r"^npm_[A-Za-z0-9]{36}$", "npm", "granular access token", "write"),
    (r"^dop_v1_[a-f0-9]{64}$", "digitalocean", "personal access token", "write"),
    (r"^doo_v1_[a-f0-9]{64}$", "digitalocean", "OAuth token", "write"),
    (r"^[0-9a-f]{37}$", "cloudflare", "global API key", "admin"),
    (r"^SK[0-9a-f]{32}$", "twilio", "API key SID", "public"),
    (r"^AC[0-9a-f]{32}$", "twilio", "account SID", "public"),
    (r"^figd_[A-Za-z0-9_\-]{40,}$", "figma", "personal access token", "write"),
    (r"^PMAK-[A-Za-z0-9]{24}-[A-Za-z0-9]{24}$", "postman", "API key", "write"),
    (r"^pat[A-Za-z0-9]{14}\.[A-Za-z0-9]{64}$", "airtable", "personal access token", "write"),
    (r"^sk-ant-[A-Za-z0-9_\-]{20,}$", "anthropic", "API key", "billing"),
    (r"^xox[bpas]-", "slack", "token", "admin"),
    (r"^https://hooks\.slack\.com/services/", "slack", "webhook entrante", "write"),
    (r"^https://discord(app)?\.com/api/webhooks/", "discord", "webhook", "write"),
    (r"^\d{8,12}:[A-Za-z0-9_\-]{30,45}$", "telegram", "bot token", "admin"),
    (r"^sq0atp-", "square", "access token", "billing"),
    (r"^sq0idp-", "square", "application id", "public"),
    (r"^sq0csp-", "square", "secret", "billing"),
    (r"^rzp_live_[A-Za-z0-9]{14}$", "razorpay", "key id", "public"),
    (r"^rzp_live_[A-Za-z0-9]{24}$", "razorpay", "key secret", "billing"),
    (r"^APP_USR-", "mercadopago", "access token o public key", "billing"),
    (r"^TEST-", "mercadopago", "credencial de prueba", "public"),
    (r"^ck_[0-9a-f]{40}$", "woocommerce", "consumer key", "read"),
    (r"^cs_[0-9a-f]{40}$", "woocommerce", "consumer secret", "billing"),
    (r"^shpat_[0-9a-f]{32}$", "shopify", "admin API token", "write"),
    (r"^shpss_", "shopify", "shared secret", "signing"),
    (r"^(ntn|secret)_[A-Za-z0-9]{40,}$", "notion", "integration token", "write"),
    (r"^ya29\.", "google_oauth", "access token", "read"),
    (r"^1//[0-9A-Za-z_\-]{40,}$", "google_oauth", "refresh token", "admin"),
    (r"^GOCSPX-", "google_oauth", "client secret", "signing"),
    (r"^amzn1\.oa2-cs\.", "amazon_lwa", "client secret", "signing"),
    (r"^amzn1\.application-oa2-client\.", "amazon_lwa", "client id", "public"),
    (r"^ey[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.", "jwt", "token JWT", "read"),
    (r"^[A-Za-z0-9_\-]{20,}\.ey[A-Za-z0-9_\-]{20,}\.", "supabase", "JWT anon/service", "admin"),
    (r"^sb_publishable_", "supabase", "clave publicable", "public"),
    (r"^sb_secret_", "supabase", "secret key", "admin"),
    (r"^pk\.[A-Za-z0-9]{20,}$", "mapbox", "public token", "public"),
    (r"^sk\.[A-Za-z0-9_\-\.]{30,}$", "mapbox", "secret token", "billing"),
    (r"^DefaultEndpointsProtocol=", "azure_storage", "connection string", "admin"),
    (r"^AccountKey=", "azure_cosmos", "clave maestra", "admin"),
    (r"^Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4", "azure_emulador", "clave Azurite", "public"),
    (r"^[A-Za-z0-9+/=]{43}[A-Za-z0-9+/=]?$", "generica", "posible clave 32 B base64", "unknown"),
    (r"^[0-9a-f]{32}$", "generica", "hex de 32", "none"),
    (r"^[0-9a-f]{40}$", "generica", "hex de 40", "none"),
    (r"^https?://[^/\s:@]{2,60}:[^/\s@]{3,60}@", "generica", "credenciales en URL", "write"),
    (r"^(amqps?|redis|mongodb(\+srv)?|postgres(ql)?|mysql|mssql)://[^/\s:@]+:[^/\s@]+@",
     "database", "URI con credenciales", "admin"),
    (r"^\$2[aby]\$", "generica", "hash bcrypt", "none"),
    (r"^[0-9a-f]{64}$", "generica", "hex de 64", "none"),
]

# Cuando el formato no reconoce el valor, la regla que lo cazó suele nombrarlo.
POR_REGLA = [
    ("gcp", "google_api", "API key de Google", "quota"),
    ("google", "google_api", "API key de Google", "quota"),
    ("aws", "aws", "access key id", "read"),
    ("github", "github", "token", "write"),
    ("gitlab", "gitlab", "token", "write"),
    ("stripe", "stripe", "secret key", "billing"),
    ("openai", "openai", "API key", "billing"),
    ("anthropic", "anthropic", "API key", "billing"),
    ("sendgrid", "sendgrid", "API key", "write"),
    ("slack", "slack", "token", "admin"),
    ("telegram", "telegram", "bot token", "admin"),
    ("supabase", "supabase", "token", "admin"),
    ("firebase", "firebase", "config", "quota"),
    ("mercadopago", "mercadopago", "token", "billing"),
    ("conekta", "conekta", "key", "billing"),
    ("paypal", "paypal", "client secret", "billing"),
    ("netlify", "netlify", "token", "write"),
    ("vercel", "vercel", "token", "read"),
    ("digitalocean", "digitalocean", "token", "write"),
    ("cloudflare", "cloudflare", "token", "admin"),
    ("twilio", "twilio", "token", "write"),
    ("figma", "figma", "token", "write"),
    ("postman", "postman", "token", "write"),
    ("airtable", "airtable", "token", "write"),
    ("notion", "notion", "token", "write"),
    ("pem", "pem", "clave privada PEM", "signing"),
    ("pkcs12", "pkcs12", "bundle", "signing"),
    ("basic-auth", "generica", "basic auth", "write"),
    ("bearer", "generica", "bearer literal", "read"),
    ("jwt", "jwt", "token JWT", "read"),
    ("curp", "pii", "CURP", "none"),
    ("tarjeta", "pii", "PAN", "none"),
    ("phone", "generica", "telefono", "none"),
]

RE_ENV = re.compile(r"__NEXT_DATA__|__NUXT__|__ENV__|import\.meta\.env|process\.env|window\.config", re.I)
RE_AUTH = re.compile(r"Authorization|Bearer|axios\.create|\{headers|fetch\([^)]*headers", re.I)


def _desde_regla(regla: str):
    r = (regla or "").lower()
    for clave, prov, tipo, nivel in POR_REGLA:
        if clave in r:
            return prov, tipo, nivel, True
    return "desconocido", "sin clasificar", "unknown", False


def clasifica(valor: str, regla: str = "") -> dict:
    """(proveedor, tipo, nivel, origen) por formato; si no, por la regla."""
    v = valor or ""
    for pat, prov, tipo, nivel in REGLAS:
        if re.match(pat, v):
            return {"proveedor": prov, "tipo": tipo, "nivel": nivel,
                    "peso": PESO.get(nivel, 0.3), "origen": "formato"}
    prov, tipo, nivel, ok = _desde_regla(regla)
    return {"proveedor": prov, "tipo": tipo, "nivel": nivel,
            "peso": PESO.get(nivel, 0.3), "origen": "regla" if ok else "desconocido"}


def ajusta(clase: dict, etiqueta: str = "", ctx: str = "") -> dict:
    """Ajuste por contexto M1: comentario/test -> none; env/headers -> +1."""
    nivel = clase.get("nivel", "unknown")
    if etiqueta in ("comment", "test_mock"):
        nivel = "none"
        return {**clase, "nivel": nivel, "peso": PESO[nivel], "ajuste": etiqueta}
    if nivel not in NIVELES:
        return {**clase, "ajuste": "sin-nivel"}
    i = NIVELES.index(nivel)
    sub = None
    if etiqueta == "config" or RE_ENV.search(ctx or ""):
        i += 1
        sub = "config"
    if RE_AUTH.search(ctx or ""):
        i += 1
        sub = "headers"
    nivel = NIVELES[min(i, len(NIVELES) - 1)]
    return {**clase, "nivel": nivel, "peso": PESO[nivel], "ajuste": sub}


def main() -> int:
    import collections
    if len(sys.argv) < 2:
        print(__doc__)
        return 1
    datos = json.load(open(sys.argv[1], encoding="utf-8"))
    niveles = collections.Counter()
    origen = collections.Counter()
    altos = 0
    for d in datos:
        c = clasifica(d.get("valor", ""), d.get("regla", ""))
        niveles[c["nivel"]] += 1
        origen[c["origen"]] += 1
        if c["nivel"] in ALTO:
            altos += 1
    print(f"n={len(datos)} altos(>=write)={altos} origen={dict(origen)}")
    print("niveles:", dict(niveles))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
