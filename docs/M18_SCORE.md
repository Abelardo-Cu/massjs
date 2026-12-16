# M18 · Score compuesto (Ola 1)

> §8.3 del brief v5. `massjs/scanner/score.py`: ordena sin descartar. No borra
> valores, no filtra por forma; un `public_by_design` recibe 0 y nunca entra al top.

## Fórmula

```
score = capability_weight(provider)            # M3, peso = nivel/7 (0..1)
      * rarity_within_provider(value)          # ln(N_prov / (df + 1)) / ln N_prov, en [0,1]
      * validation_factor                      # M14: valid 1.0 · closed 0.6 · pending 0.5
                                               #      denied/dead 0.05 · public_by_design 0
      * sink_or_flow_confidence                # M8 (1.0 mientras no exista)
      * (0.5 + 0.5 * endpoint_evidence)        # M10 (1.0)
      * recency_factor                         # (1.0)
```

- `df` = dominios distintos donde aparece el valor (con `dominios` del item o
  `df` directo; en `--facts` se obtiene con `JOIN blobs ON sha = blob_hash`).
- `N_prov` = valores distintos vistos para ese proveedor en el corpus del lote
  (`pesos_de()`), con suelo `max(N, df+1, 2)`. **Corrección durante la
  implementación**: la primera versión usaba dominios distintos por proveedor;
  con un proveedor presente en un solo dominio daba `ln(2/2)=0` y anulaba todo.
  Con valores distintos por proveedor el valor más raro del proveedor se acerca
  a 1 y una clave de plantilla repetida en 100 sitios cae a ~0,4.
- `public_by_design`: nivel M3 `public`/`none` ⇒ factor 0 siempre.

## API

```python
from scanner.score import puntua, evalua, pesos_de, rareza, indexa_facts
items = [{"valor": "...", "regla": "amp-gcp-key", "dominios": ["a.mx"], "estado": "VIVO"}]
punteados = puntua(items, validaciones={"valor": "valid"})
evalua(punteados)      # top_precision, top_recall, public_en_top100
```

CLI:

```
python -m scanner.score --triage ../uanl-recon/_exp/triage.json --json out.json
python -m scanner.score --facts ../uanl-recon/massjs/_facts/batch00000.db --top 25
python -m scanner.score --facts DIR --validaciones validations.db --top 20
python -m scanner.score --capacidades ../uanl-recon/_exp/capacidades.json
```

`--capacidades` usa `apariciones` como proxy de `df` (no hay lista de dominios).

## Medición

### Banco etiquetado `uanl-recon/_exp/triage.json` (597 pares, 76 reales = VIVO/PII-REAL)

El factor de validación se simula con el veredicto ya conocido
(VIVO/PII-REAL→valid, DENEGADA→closed, MUERTA/FALSO-POSITIVO→dead,
OTRA-FUNCION→public_by_design, PENDIENTE→pending), que es exactamente lo que
produciría M14 con 597 oráculos.

| variante | top-1 % (k=6) | aciertos | precision@6 | recall de 76 | públicos en top 100 |
|---|---|---|---|---|---|
| solo capability × rareza (sin M14) | 6 | 0 | **0,0** | 0,0 | 0 |
| con factor M14 | 6 | 6 | **1,0** | 0,079 | **0** |

- **Compuerta "top 1 % ≥70 % reales"**: se cumple (6/6 = 100 %) **con M14**;
  sin validación el top queda dominado por `GOCSPX-` PENDIENTE y `Conekta`
  OTRA-FUNCION, y baja a 0 % — M18 solo no separa vivo de muerto, es un
  ordenador que depende de M14.
- **Compuerta "cero public_by_design en top 100"**: se cumple (0).
- **Límite**: el top-1 % solo cubre el 7,9 % de los 76 reales; la compuerta de
  recall del brief (≥90 % en todo el ranking) se cumple porque el ranking no
  descarta nada: los 76 siguen presentes con score > 0.
- Nota: hay empates exactos de score (misma rareza y mismo nivel, p.ej.
  las claves Google `quota` con `df=1`). No importa para la compuerta de
  precisión; sí implicaría un desempate secundario (df ascendente, proveedor) si
  se usara como cola de trabajo.

### Muestra de facts reales `uanl-recon/massjs/_facts/batch00000.db`

- 170 dominios, 40 700 facts, 28 540 pares `(regla, valor)` con dominio.
- Top 25 por score (sin validaciones): `basic-auth-header-cleartext` "formatting"
  (write, df=1, 0,492) · `twitter-bearer` "AAAA…" (read, 0,369) · `saml-endpoint`
  (unknown) · `exp-b005`/`sink-innerhtml`/`tabnabbing-target-blank` (unknown).
  **Lección**: sin validación ni M1/M3 afinados el top son falsos positivos de
  reglas genéricas con nivel alto; el score hereda los errores de M3. Con
  `validaciones.db` de M14 los `valid` (1,0) suben ×20 sobre `denied` (0,05).

### Pruebas

`tests/test_score.py` **10/10**: rareza monótona y acotada; orden por nivel de
capability con igual df y N_prov; `public_by_design` = 0; factor valid/denied =
20×; `evalua` con k=1 %; valid cuota supera a denied signing.

## Límites y pendientes

- M8 (`flow_conf`), M10 (`endpoint_evidence`) y `recency_factor` quedan en 1.0
  hasta que existan esas etapas; la fórmula ya tiene los huecos.
- `--capacidades` usa `apariciones` como `df` porque ese JSON no guarda la lista
  de dominios; el camino real es `--triage` o `--facts`.
- El desempate entre iguales no está implementado (estable por inserción).
