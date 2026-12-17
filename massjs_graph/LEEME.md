# MassJS · escaneo de una tanda de dominios (MagataGraph)

Mapa semántico instrumentado de una corrida real de MassJS: lote → DNS → TCP →
portada → extracción de scripts → bundles → pack → motor `uatools` → atribución
de hechos. No es un análisis estático: cada electrón sale de la traza real.

## Ver el mapa

Abre `dist/index.html` en el navegador (HTML autocontenido, sin servidor).

## Reproducir

```powershell
python app.py
python magatagraph.py construir --entrada sistema.md --salida dist/index.html --demo grabaciones/demo.jsonl
```

`app.py` usa 4 dominios reales y deja el trabajo en `_run/` (`MASSJS_SOCKS` se
desactiva para ir directo). La traza queda en `grabaciones/demo.jsonl`.

## Editar el mapa

- `sistema.md`: 11 bloques y 10 flujos. Se omitieron las aristas `retorno`
  porque cierran ciclos con `lote.orquestar` y el layout colapsa todos los
  nodos en una sola capa; las llamadas y el bucle sí se muestran.
- `app.py`: decora cada etapa con `@rt.bloque("id.del.bloque")`.

## Última corrida

4 dominios · 26 piezas · 26 blobs únicos · pack 1,46 MB · 1 244 hechos ·
8 críticos · escaneo 1,58 s · 7,3 s en total.
