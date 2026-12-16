# M11 · Chunk graph y sourceMappingURL

**Qué hace.** Dado el texto de un JS o HTML, extrae las URLs literales de
bundles/chunks a los que referencia (webpack `static/chunks`, Next.js
`_next/static/chunks` + `_next/data/<buildId>/…json`, Vite `import(...)` /
`__vitePreload`, Angular `loadChildren`, `<script src>`) y los `.map` que
declara `//# sourceMappingURL=`, sin ejecutar nada. Todo same-host (incluye
subdominios), deduplicado y con tope `--chunks` (8) por documento.

**Por qué.** Un bundle de Vite/Next sólo carga el chunk de la ruta pedida; el
HTML estático no ve los chunks dinámicos ni el buildId. Es la vía barata para
convertir un `.js` en 3–8 `.js` más y un `.map` en su fuente.

**API** (`scanner/chunks.py`)
- `detecta_bundler(texto) -> str` (`next|webpack|vite|nuxt|angular|desconocido`)
- `analiza(texto, url, max_chunks=8) -> {bundler, build_id, chunks[], sourcemaps[], data[]}`
- CLI: `python scanner/chunks.py --file bundle.js --url https://t.mx/app.js --json`

**Tests.** `tests/test_chunks.py` 19/19: Next + buildId, webpack estático,
Vite imports, `<script src>`, host ajeno excluido, map relativo, `data:` ignorado, tope.

**Límites.** Solo URLs literales (no resuelve plantillas concatenadas como
`"chunk-" + e + ".js"`, que el runtime genera). El sourcemap se devuelve como
URL candidata; quien decide si es público es `breadth.py` (`sourcemap_public`).
