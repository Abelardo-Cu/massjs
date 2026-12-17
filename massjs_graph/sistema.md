# MassJS · escaneo de una tanda de dominios
> Entra un lote de dominios: se resuelve, se baja portada y bundles, se empaqueta en un pack único, el motor Rust aplica las reglas y los hechos se atribuyen por dominio.

# Bloques

## lote.orquestar · Orquestar tanda
- rol: NÚCLEO
- explica: Dirige todo el recorrido de una tanda de dominios.
- hace: Carga el lote, filtra DNS y TCP, procesa cada dominio, empaqueta, escanea con uatools y atribuye los hechos.
- recibe: lista de dominios
- devuelve: resumen con dominios, piezas, hechos y críticos
- fuente: app.py
- demo: 4 dominios · 26 piezas · 1 244 hechos · 8 críticos · pack 1,46 MB · 7,3 s
- color: #1d4ed8

## lote.entrada · Cargar lote
- rol: ENTRADA
- explica: Lee la lista de dominios y quita repetidos.
- hace: Normaliza a minúsculas, elimina vacíos y devuelve la lista única.
- recibe: fichero de dominios
- devuelve: dominios únicos
- fuente: app.py
- color: #6d28d9

## dns.prevuelo · Resolver DNS
- rol: RED / EXTERNO
- explica: Comprueba en bloque qué dominios tienen DNS.
- hace: Resolución masiva con hilos y descarta los que no resuelven.
- recibe: dominios únicos
- devuelve: dominios con DNS
- fuente: massjs.py
- color: #b45309

## tcp.sonda · Sondear TCP
- rol: RED / EXTERNO
- explica: Descarta hosts que resuelven pero no aceptan conexión.
- hace: Prueba conexión TCP a 443/80 con timeout corto por dominio.
- recibe: dominios con DNS
- devuelve: dominios alcanzables
- fuente: massjs.py
- color: #b45309

## tanda.procesar · Procesar dominio
- rol: NÚCLEO
- explica: Obtiene el material de un dominio para el pack.
- hace: Baja la portada, extrae el ranking de scripts, descarga los mejores bundles y recolecta inline.
- recibe: un dominio alcanzable
- devuelve: piezas etiquetadas (html, bundles, inline)
- fuente: app.py
- color: #1d4ed8

## red.portada · Descargar portada
- rol: RED / EXTERNO
- explica: Pide la portada del sitio, primero por HTTPS y si no por HTTP.
- hace: GET con timeouts separados de conexión y lectura y tope de bytes.
- recibe: dominio
- devuelve: cuerpo HTML y cabeceras
- fuente: massjs.py
- color: #b45309

## html.extraer · Extraer scripts
- rol: ANÁLISIS
- explica: Encuentra qué JavaScript merece descargarse.
- hace: Parsea etiquetas script, resuelve URL relativa y puntúa los bundles; extrae inline.
- recibe: HTML y dominio
- devuelve: ranking de URLs JS e inline
- fuente: massjs.py
- color: #0369a1

## red.bundles · Descargar bundles
- rol: RED / EXTERNO
- explica: Baja los bundles elegidos del dominio.
- hace: GET por bundle, secuencial dentro de la tanda, con tope de bytes.
- recibe: URL del bundle
- devuelve: cuerpo JavaScript
- fuente: massjs.py
- color: #b45309

## pack.empaquetar · Empaquetar tanda
- rol: NÚCLEO
- explica: Junta todas las piezas en un solo pack por hash.
- hace: Deduplica por SHA-256, escribe cabeceras <<<SHA:…>>> y devuelve mapa sha→etiquetas.
- recibe: piezas de todos los dominios
- devuelve: pack en disco y mapa sha→dominio/URL
- fuente: massjs.py
- color: #1d4ed8

## motor.escanear · Escanear con uatools
- rol: NÚCLEO
- explica: Aplica las reglas de secretos y vulnerabilidades sobre el pack.
- hace: Lanza el motor Rust con 1 900+ reglas y escribe facts en SQLite.
- recibe: pack único
- devuelve: base de hechos
- fuente: massjs.py
- color: #1d4ed8

## facts.reportar · Atribuir hechos
- rol: SALIDA
- explica: Reparte los hallazgos por dominio y separa los críticos.
- hace: Inserta la tabla blobs de atribución, agrupa por severidad y sella tiempos.
- recibe: base de hechos y mapa sha→etiquetas
- devuelve: hechos por dominio y críticos
- fuente: massjs.py
- color: #15803d

# Flujos

## lote.orquestar -> lote.entrada · cargar lista
- tipo: llamada
- explica: El orquestador pide la lista normalizada de dominios.
- dato: dominios únicos
- ms: 380

## lote.orquestar -> dns.prevuelo · resolver en bloque
- tipo: llamada
- explica: Filtra los dominios por resolución DNS.
- dato: dominios únicos
- ms: 380

## lote.orquestar -> tcp.sonda · probar conexión
- tipo: llamada
- explica: Descarta hosts sin puerto abierto.
- dato: dominios con DNS
- ms: 380

## lote.orquestar -> tanda.procesar · siguiente dominio
- tipo: bucle
- explica: Repite el procesamiento de cada dominio alcanzable.
- dato: un dominio
- ms: 360

## tanda.procesar -> red.portada · GET /
- tipo: llamada
- explica: Pide la portada del dominio.
- dato: dominio
- ms: 360

## tanda.procesar -> html.extraer · HTML + host
- tipo: llamada
- explica: Extrae el ranking de scripts del HTML.
- dato: HTML
- ms: 360

## tanda.procesar -> red.bundles · bajar bundle
- tipo: bucle
- explica: Descarga cada uno de los bundles elegidos.
- dato: URL del bundle
- ms: 360

## lote.orquestar -> pack.empaquetar · piezas
- tipo: llamada
- explica: Empaqueta todas las piezas de la tanda.
- dato: piezas etiquetadas
- ms: 380

## lote.orquestar -> motor.escanear · pack único
- tipo: llamada
- explica: Aplica las reglas sobre el pack.
- dato: pack en disco
- ms: 380

## lote.orquestar -> facts.reportar · hechos + etiquetas
- tipo: llamada
- explica: Atribuye los hechos a cada dominio.
- dato: base de hechos y sha_de
- ms: 380
