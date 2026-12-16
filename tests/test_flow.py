#!/usr/bin/env python3
"""Pruebas minimas de scanner/flow.py (M8a). Uso: python tests/test_flow.py"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "scanner"))
import flow as F  # noqa: E402

REGLAS = F.carga_reglas_sink()

# (blob, conf esperada, source_kind esperado o None, nº de sinks esperados)
CASOS = [
    (b"el.innerHTML = '<b>hola</b>';", 0, "literal", 1),
    (b"var valor = 'hola'; el.innerHTML = valor;", 1, None, 1),
    (b"function f(){ el.innerHTML = location.hash; }", 2, "location.hash", 1),
    (b"function f(){ var fuente = location.search; el.innerHTML = fuente; }", 2, "location.search", 1),
    (b"var fuente = location.search; function f(){ el.innerHTML = fuente; }", 3, "location.search", 1),
    (b"function f(){ el.innerHTML = getParam('q'); }", 3, "helper", 1),
    (b"el.innerHTML = decodeURIComponent(location.hash);", 3, "location.hash", 1),
    (b"el.innerHTML = DOMPurify.sanitize(location.hash);", 1, "location.hash", 1),
    (b"window.addEventListener('message', e => { el.innerHTML = e.data; });", 2, "message", 1),
    (b"// el.innerHTML = location.hash;", 0, "comment", 1),
    (b'var texto = "el.innerHTML = location.hash";', 0, "string", 1),
    (b"window.addEventListener('message', function(e){ document.write(e.data); });", 2, "message", 1),
    (b"window.location.href = location.hash;", 2, "location.hash", 1),
    (b"if (window.location.href && window.location.href.indexOf('?') > -1) { x = 1; }",
     0, None, 0),
    (b"document.body.innerHTML = 'ok';", 0, "literal", 1),
    (b"<div v-html=\"user.name\"></div>", 0, None, 1),
    (b"el.outerHTML = '<b>' + location.search;", 2, "location.search", 1),
    (b"$.get(url, function(datos){ $('#x').html(datos); });", 0, None, 1),
    # `|| window.location.href` es el valor por defecto, no una fuente
    (b"window.location.href = $event.detail.redirectUrl || window.location.href;",
     0, None, 1),
    (b"window.location.href = url || window.location.href; var url = ok;",
     0, None, 1),
    # pero location.replace si sigue siendo flujo
    (b"window.location.replace(location.search);", 2, "location.search", 1),
    # una cadena con `url=` no es una asignacion a url
    (b"function f(url){ var loc = 'workspace.do?url=' + encodeURIComponent(url);"
     b" wsFrame.location.href = loc; }", 0, None, 1),
]

fallos = 0
# sanity de las reglas
if len([r for r in REGLAS if r["id"].startswith("sink-")]) != 11:
    fallos += 1
    print("FALLO: se esperaban 11 reglas sink-*; hay", len(REGLAS))

for blob, conf_esp, sk_esp, n_esp in CASOS:
    rows = F.analiza_blob(blob, "0" * 64, REGLAS)
    if len(rows) != n_esp:
        fallos += 1
        print(f"FALLO {blob!r}: sinks={len(rows)} esperado {n_esp}: {rows}")
        continue
    if not n_esp:
        continue
    r = rows[0]
    ok = r["flow_conf"] == conf_esp and (sk_esp is None or r["source_kind"] == sk_esp)
    if not ok:
        fallos += 1
        print(f"FALLO {blob!r}: conf={r['flow_conf']} sk={r['source_kind']} "
              f"esperado conf={conf_esp} sk={sk_esp} expr={r['sink_expr']!r}")

print(f"{len(CASOS) - fallos}/{len(CASOS)} casos OK")
sys.exit(1 if fallos else 0)
