(() => {
  "use strict";

  const SVG = "http://www.w3.org/2000/svg";
  const $ = (id) => document.getElementById(id);
  const DATOS = JSON.parse($("datos").textContent);
  const ANCHO = DATOS.dimensiones.ancho;
  const ALTO = DATOS.dimensiones.alto;
  const BLOQUES = DATOS.bloques || [];
  const FLUJOS = DATOS.flujos || [];
  const POR_ID = new Map(BLOQUES.map((b) => [b.id, b]));
  const CLAVE = (desde, hasta) => desde + "\u0001" + hasta;
  const limitar = (n, min, max) => Math.max(min, Math.min(max, n));
  const VELOCIDAD_MIN = 0.1;
  const VELOCIDAD_MAX = 20;
  const RADIO_ELECTRON = 9.4;

  /*
   * Catálogo de siluetas. El índice de cada electrón elige una forma distinta:
   * primero polígonos y estrellas, después variantes de la misma familia para
   * que un flujo en vivo largo nunca tenga dos electrones idénticos.
   */
  const FORMAS_ELECTRON = [
    { nombre: "Círculo", tipo: "circulo" },
    { nombre: "Cuadrado redondeado", lados: 4, giro: 45, esquina: 1.75 },
    { nombre: "Hexágono redondeado", lados: 6, giro: 0, esquina: 1.55 },
    { nombre: "Estrella de cinco puntas", lados: 5, estrella: 0.46, giro: 0, esquina: 1.05 },
    { nombre: "Rombo redondeado", lados: 4, giro: 0, esquina: 1.8 },
    { nombre: "Triángulo redondeado", lados: 3, giro: 0, esquina: 1.75 },
    { nombre: "Pentágono redondeado", lados: 5, giro: 0, esquina: 1.65 },
    { nombre: "Heptágono redondeado", lados: 7, giro: 0, esquina: 1.55 },
    { nombre: "Octágono redondeado", lados: 8, giro: 22.5, esquina: 1.5 },
    { nombre: "Estrella de cuatro puntas", lados: 4, estrella: 0.34, giro: 0, esquina: 0.95 },
    { nombre: "Estrella de seis puntas", lados: 6, estrella: 0.48, giro: 0, esquina: 0.95 },
    { nombre: "Estrella de siete puntas", lados: 7, estrella: 0.5, giro: 0, esquina: 0.9 },
    { nombre: "Estrella de ocho puntas", lados: 8, estrella: 0.46, giro: 0, esquina: 0.9 },
    { nombre: "Estrella ahuecada de cuatro puntas", lados: 4, estrella: 0.2, giro: 0, esquina: 0.78 },
    { nombre: "Estrella ahuecada de cinco puntas", lados: 5, estrella: 0.27, giro: 0, esquina: 0.82 },
    { nombre: "Estrella ahuecada de seis puntas", lados: 6, estrella: 0.32, giro: 0, esquina: 0.8 },
    { nombre: "Estrella ahuecada de ocho puntas", lados: 8, estrella: 0.34, giro: 0, esquina: 0.78 },
  ];

  function definicionFormaElectron(indice) {
    const base = FORMAS_ELECTRON[indice % FORMAS_ELECTRON.length];
    const vuelta = Math.floor(indice / FORMAS_ELECTRON.length);
    if (vuelta === 0) return { ...base };
    if (base.tipo === "circulo") {
      return { ...base, tipo: "ovalo", nombre: `Óvalo redondeado · variante ${vuelta}`, ratio: 0.76 - 0.05 * (vuelta % 4) };
    }
    return {
      ...base,
      nombre: `${base.nombre} · variante ${vuelta}`,
      giro: (base.giro || 0) + vuelta * 19,
      estrella: base.estrella ? limitar(base.estrella - vuelta * 0.025, 0.18, 0.55) : base.estrella,
      esquina: base.esquina * (vuelta % 2 ? 0.86 : 1),
    };
  }

  function rutaRedondeada(puntos, radioEsquina) {
    const n = puntos.length;
    const entradas = [];
    const salidas = [];
    const fijar = (v) => v.toFixed(2);
    for (let i = 0; i < n; i++) {
      const anterior = puntos[(i - 1 + n) % n];
      const actual = puntos[i];
      const siguiente = puntos[(i + 1) % n];
      const dxA = anterior[0] - actual[0];
      const dyA = anterior[1] - actual[1];
      const dxS = siguiente[0] - actual[0];
      const dyS = siguiente[1] - actual[1];
      const largoA = Math.hypot(dxA, dyA);
      const largoS = Math.hypot(dxS, dyS);
      const r = Math.min(radioEsquina, largoA * 0.42, largoS * 0.42);
      entradas.push([actual[0] + dxA * r / largoA, actual[1] + dyA * r / largoA]);
      salidas.push([actual[0] + dxS * r / largoS, actual[1] + dyS * r / largoS]);
    }
    let d = `M ${fijar(entradas[0][0])} ${fijar(entradas[0][1])}`;
    for (let i = 0; i < n; i++) {
      if (i > 0) d += ` L ${fijar(entradas[i][0])} ${fijar(entradas[i][1])}`;
      d += ` Q ${fijar(puntos[i][0])} ${fijar(puntos[i][1])} ${fijar(salidas[i][0])} ${fijar(salidas[i][1])}`;
    }
    return d + " Z";
  }

  function crearFormaElectron(indice, radio) {
    const forma = definicionFormaElectron(indice);
    let nodo;
    if (forma.tipo === "circulo") {
      nodo = crearSvg("circle", { r: radio.toFixed(2) });
    } else if (forma.tipo === "ovalo") {
      nodo = crearSvg("ellipse", { rx: radio.toFixed(2), ry: (radio * forma.ratio).toFixed(2) });
    } else {
      const lados = forma.estrella ? forma.lados * 2 : forma.lados;
      const inicio = (forma.giro || 0) * Math.PI / 180 - Math.PI / 2;
      const puntos = [];
      for (let i = 0; i < lados; i++) {
        const r = forma.estrella && i % 2 ? radio * forma.estrella : radio;
        const angulo = inicio + i * Math.PI * 2 / lados;
        puntos.push([Math.cos(angulo) * r, Math.sin(angulo) * r]);
      }
      nodo = crearSvg("path", { d: rutaRedondeada(puntos, forma.esquina) });
    }
    nodo.setAttribute("class", "forma-electron");
    return { forma, nodo };
  }

  const crearSvg = (tag, atributos = {}, texto = null) => {
    const nodo = document.createElementNS(SVG, tag);
    for (const [k, v] of Object.entries(atributos)) nodo.setAttribute(k, v);
    if (texto !== null) nodo.textContent = texto;
    return nodo;
  };
  const crearHtml = (tag, clase = "", texto = null) => {
    const nodo = document.createElement(tag);
    if (clase) nodo.className = clase;
    if (texto !== null) nodo.textContent = texto;
    return nodo;
  };
  const formatoMs = (valor) => {
    if (valor === null || valor === undefined || !isFinite(valor)) return "—";
    if (valor >= 1000) return (valor / 1000).toFixed(2) + " s";
    return Math.round(valor) + " ms";
  };

  const estado = {
    modo: "demo",
    seleccionado: BLOQUES.length ? BLOQUES[0].id : null,
    reproduciendo: true,
    elapsed: 0,
    dur: 0,
    t0: 0,
    velocidad: 1,
    ultimoCuadro: 0,
    ultimoPanel: 0,
    ultimaFirmaRegistro: "",
    vista: { x: 0, y: 0, w: ANCHO, h: ALTO },
    nodos: new Map(),
    aristas: new Map(),
    aristasPorPar: new Map(),
    fichas: new Map(),
    botonesBloque: new Map(),
    spans: [],
    spansPorId: new Map(),
    intervalosActivos: new Map(),
    vuelos: [],
    actual: null,
    panel: null,
    inspectorTipo: "bloque",
    electrones: [],
    electronesPorId: new Map(),
    electronSeleccionado: null,
    panelElectron: null,
    chipsElectron: new Map(),
    vivo: { activos: new Map(), catalogo: new Map(), terminados: [], tokens: new Map(), recientes: new Map() },
  };

  let svg = null;
  let capaFlujos = null;
  let capaEtiquetas = null;
  let capaTokens = null;
  let capaFichas = null;

  /* ───────────── Datos y rail ───────────── */

  const TIPOS_ARISTA = {
    flujo: { simbolo: "→", nombre: "Flujo" }, llamada: { simbolo: "→", nombre: "Llamada" },
    rama: { simbolo: "⑂", nombre: "Rama" }, bucle: { simbolo: "↻", nombre: "Bucle" },
    recursion: { simbolo: "↻", nombre: "Recursión" }, retorno: { simbolo: "↩", nombre: "Retorno" },
    error: { simbolo: "✕", nombre: "Error" }, paralelo: { simbolo: "⇉", nombre: "Paralelo" },
  };
  const tipoDe = (flujo) => String((flujo && flujo.tipo) || "flujo").toLowerCase();

  // Una pareja puede tener varias aristas (llamada + retorno + error). El
  // tipo actúa como la pieza de Lego que decide cuál se enciende.
  function resolverFlujo(desde, hasta, tipo) {
    const refs = estado.aristasPorPar.get(CLAVE(desde, hasta)) || [];
    if (tipo === "retorno" || tipo === "error") {
      return refs.find((r) => tipoDe(r.flujo) === tipo) || null;
    }
    return refs.find((r) => tipoDe(r.flujo) === tipo)
      || refs.find((r) => tipoDe(r.flujo) === "llamada" || tipoDe(r.flujo) === "flujo")
      || refs.find((r) => !["retorno", "error"].includes(tipoDe(r.flujo)))
      || null;
  }

  function inferirTipoLlamada(padre, hijo, tipoPorDefecto = "llamada") {
    let tipo = hijo.bloque === padre.bloque ? "recursion" : tipoPorDefecto;
    if (hijo.bloque !== padre.bloque) {
      if (resolverFlujo(padre.bloque, hijo.bloque, tipo)) return tipo;
      if (tipo !== "bucle" && resolverFlujo(padre.bloque, hijo.bloque, "bucle")) return "bucle";
    }
    return tipo;
  }

  function prepararDatos() {
    estado.spans = (DATOS.demo || [])
      .filter((s) => POR_ID.has(s.bloque) && typeof s.inicio === "number" && typeof s.fin === "number")
      .slice()
      .sort((a, b) => a.inicio - b.inicio);
    estado.spansPorId = new Map(estado.spans.map((s) => [s.id, s]));
    if (estado.spans.length) {
      estado.t0 = Math.min(...estado.spans.map((s) => s.inicio));
    }
    /*
     * Un span padre envuelve a sus hijos, pero mientras espera a un hijo su
     * código está suspendido. La escena muestra solo el trabajo propio de
     * cada bloque como estado activo. El token viaja durante ese trabajo,
     * desde que el padre empieza hasta que el hijo es invocado, y el hijo
     * se enciende justo al llegar. Así la activación coincide con la
     * llamada real y nunca ocurre antes de que el token termine su ruta.
     */
    estado.intervalosActivos = new Map();
    estado.vuelos = [];
    const hijosPorPadre = new Map();
    for (const s of estado.spans) {
      if (!s.padre || !estado.spansPorId.has(s.padre)) continue;
      const lista = hijosPorPadre.get(s.padre) || [];
      lista.push(s);
      hijosPorPadre.set(s.padre, lista);
    }
    let finLineaTiempo = Math.max(0, ...estado.spans.map((s) => s.fin));
    for (const s of estado.spans) {
      const hijos = (hijosPorPadre.get(s.id) || []).slice().sort((a, b) => a.inicio - b.inicio);
      const propios = [];
      let cursor = s.inicio;
      for (const h of hijos) {
        const desde = limitar(h.inicio, s.inicio, s.fin);
        const hasta = limitar(h.fin, s.inicio, s.fin);
        if (desde > cursor) propios.push([cursor, desde]);
        if (hasta > cursor) cursor = hasta;
      }
      if (cursor < s.fin) propios.push([cursor, s.fin]);
      estado.intervalosActivos.set(s.id, propios);
      let ultimoRegreso = -Infinity;
      for (const h of hijos) {
        let tipo = h.bloque === s.bloque ? "recursion" : "llamada";
        if (h.bloque !== s.bloque) {
          const anterior = hijos.some((o) => o !== h && o.bloque === h.bloque && o.fin <= h.inicio);
          const simultaneo = hijos.some((o) => o !== h && o.bloque !== h.bloque && o.inicio < h.inicio && o.fin > h.inicio);
          if (anterior) tipo = "bucle";
          else if (simultaneo && resolverFlujo(s.bloque, h.bloque, "paralelo")) tipo = "paralelo";
        }
        const ref = resolverFlujo(s.bloque, h.bloque, tipo) || resolverFlujo(s.bloque, h.bloque, "llamada");
        if (!ref) continue;
        // El electrón recorre TODO el trabajo propio que antecede a la
        // llamada: sale al iniciar el padre (o al volver de su hijo anterior)
        // y aterriza justo cuando el hijo comienza. Así su ventana coincide
        // siempre con un tramo en que el padre está realmente activo.
        const hasta = h.inicio;
        const segmento = propios.find(([, fin]) => Math.abs(fin - h.inicio) < 0.01);
        const inicioSegmento = Math.max(s.inicio, segmento ? segmento[0] : s.inicio);
        // Si el hijo anterior ya dejó un vuelo de retorno/error, la siguiente
        // llamada espera a que ese electrón llegue al padre. En trazas muy
        // rápidas sin hueco suficiente se conserva la ventana visible.
        let desde = inicioSegmento;
        if (ultimoRegreso >= inicioSegmento && ultimoRegreso <= hasta && hasta - ultimoRegreso >= 40) {
          desde = ultimoRegreso;
        }
        estado.vuelos.push({
          desde,
          hasta,
          flujoId: ref.flujo.id,
          error: tipo === "error" || h.ok === false,
          spanId: h.id,
          vuelo: "llamada",
        });
        const tipoVuelta = h.ok === false ? "error" : "retorno";
        const vuelta = resolverFlujo(h.bloque, s.bloque, tipoVuelta);
        if (vuelta) {
          const inicioVuelta = Math.max(h.fin, s.inicio);
          const duracionVuelta = limitar(Number(vuelta.flujo.ms) || 180, 100, 420);
          const finVuelta = inicioVuelta + duracionVuelta;
          estado.vuelos.push({
            desde: inicioVuelta,
            hasta: finVuelta,
            flujoId: vuelta.flujo.id,
            error: tipoVuelta === "error",
            spanId: h.id,
            vuelo: tipoVuelta,
          });
          finLineaTiempo = Math.max(finLineaTiempo, finVuelta);
          ultimoRegreso = finVuelta;
        }
      }
    }
    if (estado.spans.length) {
      estado.t0 = Math.min(estado.t0, ...estado.vuelos.map((v) => v.desde));
      estado.dur = Math.max(500, finLineaTiempo - estado.t0 + 850);
    }
    estado.vuelos.sort((a, b) => a.desde - b.desde || a.hasta - b.hasta);
    $("version").textContent = "v" + (DATOS.version || "0.1");
    $("titulo").textContent = DATOS.titulo || "Sistema";
    $("resumen").textContent = DATOS.resumen || "";
    $("num-bloques").textContent = String(BLOQUES.length).padStart(2, "0");
    $("num-flujos").textContent = String(FLUJOS.length).padStart(2, "0");
    $("num-tramos").textContent = String(estado.spans.length).padStart(2, "0");
  }

  function construirListaBloques() {
    const cont = $("lista-bloques");
    cont.replaceChildren();
    for (const b of BLOQUES) {
      const boton = crearHtml("button", "block-item");
      boton.type = "button";
      boton.dataset.id = b.id;
      boton.style.setProperty("--acento", b.color);
      boton.title = b.explica || b.etiqueta;
      boton.append(crearHtml("span", "punto"));
      const texto = crearHtml("span", "bi-texto");
      texto.append(crearHtml("b", "", b.etiqueta), crearHtml("small", "", b.rol + " · " + b.id));
      boton.append(texto, crearHtml("span", "flecha", "→"));
      boton.addEventListener("click", () => seleccionar(b.id));
      cont.append(boton);
      estado.botonesBloque.set(b.id, boton);
    }
  }

  /* ───────────── Electrones: identidad y bandeja ───────────── */

  function registrarElectron({ desde, hasta, flujoId, spanId = "", error = false, vuelo = null, enVivo = false }) {
    const ref = estado.aristas.get(flujoId);
    if (!ref) return null;
    const indice = estado.electrones.length;
    const id = "E-" + String(indice + 1).padStart(3, "0");
    const electron = {
      id,
      indice,
      forma: definicionFormaElectron(indice),
      color: ref.hasta.color || "#f25c2a",
      origen: ref.desde.id,
      destino: ref.hasta.id,
      tipo: tipoDe(ref.flujo),
      flujoId,
      etiqueta: ref.flujo.etiqueta || "flujo",
      dato: ref.flujo.dato || "",
      ms: Number(ref.flujo.ms) || null,
      error: !!error,
      vivo: enVivo,
      desde,
      hasta,
      dur: Math.max(1, hasta - desde),
      spanId,
      vuelo,
    };
    estado.electrones.push(electron);
    estado.electronesPorId.set(id, electron);
    if (vuelo && typeof vuelo === "object") vuelo.electronId = id;
    return electron;
  }

  function registrarElectronesGrabados() {
    for (const v of estado.vuelos) {
      const electron = registrarElectron({ ...v, enVivo: false });
      if (electron) v.electronId = electron.id;
    }
  }

  function crearIconoElectron(electron, radio) {
    const borde = radio * 1.42;
    const icono = crearSvg("svg", {
      viewBox: `${-borde} ${-borde} ${borde * 2} ${borde * 2}`,
      "aria-hidden": "true",
      focusable: "false",
    });
    icono.append(crearFormaElectron(electron.indice, radio).nodo);
    return icono;
  }

  function agregarChipElectron(electron) {
    if (!electron || estado.chipsElectron.has(electron.id)) return;
    const origen = POR_ID.get(electron.origen);
    const destino = POR_ID.get(electron.destino);
    const chip = crearHtml("button", "electron-chip");
    chip.type = "button";
    chip.dataset.electron = electron.id;
    chip.style.setProperty("--electro", electron.color);
    chip.title = `${electron.id} · ${electron.forma.nombre} · ${origen ? origen.etiqueta : electron.origen} → ${destino ? destino.etiqueta : electron.destino}`;
    chip.setAttribute("aria-label", `Inspeccionar electrón ${electron.id}, ${electron.forma.nombre}, va hacia ${destino ? destino.etiqueta : electron.destino}`);
    chip.append(crearIconoElectron(electron, 5.75), crearHtml("span", "chip-id", electron.id));
    chip.addEventListener("click", () => seleccionarElectron(electron.id));
    $("lista-electrones").append(chip);
    estado.chipsElectron.set(electron.id, chip);
  }

  function construirBandejaElectrones() {
    $("lista-electrones").replaceChildren();
    estado.chipsElectron.clear();
    for (const electron of estado.electrones) agregarChipElectron(electron);
  }

  function tiempoElectron() {
    if (estado.modo === "demo") {
      if (estado.actual && estado.actual.modo === "demo") return estado.actual.t;
      return estado.t0 + estado.elapsed;
    }
    return performance.now();
  }

  function faseElectron(electron, t) {
    if (t < electron.desde) return "esperando";
    if (t < electron.hasta) return "en-vuelo";
    return "completado";
  }

  function actualizarBandeja(t) {
    let enVuelo = 0;
    for (const electron of estado.electrones) {
      const chip = estado.chipsElectron.get(electron.id);
      if (!chip) continue;
      const fase = faseElectron(electron, t);
      chip.classList.toggle("is-future", fase === "esperando");
      chip.classList.toggle("is-active", fase === "en-vuelo");
      chip.classList.toggle("is-complete", fase === "completado");
      chip.classList.toggle("seleccionado", estado.inspectorTipo === "electron" && estado.electronSeleccionado === electron.id);
      if (fase === "en-vuelo") enVuelo++;
    }
    const contador = $("electron-conteo");
    if (contador) contador.textContent = String(enVuelo).padStart(2, "0") + " EN VUELO";
  }

  /* ───────────── Geometría y mapa SVG ───────────── */

  function calcularCamino(a, b, flujo = null, indice = 0, total = 1) {
    const BW = 170;
    const BH = 96;
    const ax = a.x + BW / 2;
    const ay = a.y + BH / 2;
    const bx = b.x + BW / 2;
    const by = b.y + BH / 2;
    const dx = bx - ax;
    const dy = by - ay;
    const medio = (x0, y0, x1, y1, x2, y2, x3, y3) => ({
      mx: (x0 + 3 * x1 + 3 * x2 + x3) / 8,
      my: (y0 + 3 * y1 + 3 * y2 + y3) / 8,
    });
    const off = indice - (total - 1) / 2;
    // Autoenlace: una lazada exterior por cada tipo (recursión, retorno…).
    if (a.id === b.id) {
      const x0 = a.x + BW;
      const y0 = a.y + 34;
      const y3 = a.y + 64;
      const empuje = Math.abs(off) * 30 + (tipoDe(flujo) === "retorno" ? 14 : 0);
      const x1 = x0 + 76 + empuje;
      const y1 = a.y - 24 - off * 28;
      const x2 = x0 + 92 + empuje;
      const y2 = a.y + BH + 28 + off * 22;
      const m = medio(x0, y0, x1, y1, x2, y2, x0, y3);
      return { d: `M ${x0} ${y0} C ${x1} ${y1}, ${x2} ${y2}, ${x0} ${y3}`, mx: m.mx + 5, my: m.my };
    }
    if (Math.abs(dx) >= Math.abs(dy)) {
      const dir = dx >= 0 ? 1 : -1;
      const sx = dx >= 0 ? a.x + BW : a.x;
      const tx = dx >= 0 ? b.x : b.x + BW;
      const sy = ay;
      const ty = by;
      const k = Math.max(26, Math.min(Math.abs(tx - sx) * 0.46, 96));
      const delta = off * 22;
      const c1y = sy + delta * 2.35;
      const c2y = ty + delta * 2.35;
      const yInicio = sy + delta * 0.5;
      const yFin = ty + delta * 0.5;
      const m = medio(sx, yInicio, sx + dir * k, c1y, tx - dir * k, c2y, tx, yFin);
      return {
        d: `M ${sx} ${yInicio} C ${sx + dir * k} ${c1y}, ${tx - dir * k} ${c2y}, ${tx} ${yFin}`,
        mx: m.mx,
        my: m.my,
      };
    }
    const dir = dy >= 0 ? 1 : -1;
    const sx = ax;
    const sy = dy >= 0 ? a.y + BH : a.y;
    const tx = bx;
    const ty = dy >= 0 ? b.y : b.y + BH;
    const k = Math.max(24, Math.min(Math.abs(ty - sy) * 0.46, 88));
    const delta = off * 26;
    const c1x = sx + delta * 2.35;
    const c2x = tx + delta * 2.35;
    const xInicio = sx + delta * 0.5;
    const xFin = tx + delta * 0.5;
    const m = medio(xInicio, sy, c1x, sy + dir * k, c2x, ty - dir * k, xFin, ty);
    return {
      d: `M ${xInicio} ${sy} C ${c1x} ${sy + dir * k}, ${c2x} ${ty - dir * k}, ${xFin} ${ty}`,
      mx: m.mx,
      my: m.my,
    };
  }

  function construirMapa() {
    svg = $("mapa");
    svg.replaceChildren();
    for (const b of BLOQUES) estado.nodos.set(b.id, { ...b, x: Number(b.x) || 0, y: Number(b.y) || 0 });

    const defs = crearSvg("defs");
    const patron = crearSvg("pattern", { id: "puntos", width: 22, height: 22, patternUnits: "userSpaceOnUse" });
    patron.append(crearSvg("circle", { cx: 1.1, cy: 1.1, r: 0.95, fill: "#9ba194", opacity: 0.55 }));
    defs.append(patron);
    for (const [id, color] of [["flecha", "#8f9c93"], ["flecha-activa", "#f25c2a"]]) {
      const marcador = crearSvg("marker", {
        id, viewBox: "0 0 10 10", refX: 8.8, refY: 5, markerWidth: 8.5, markerHeight: 8.5,
        markerUnits: "userSpaceOnUse", orient: "auto",
      });
      marcador.append(crearSvg("path", {
        d: "M 1.4 1.4 L 8.4 5 L 1.4 8.6", fill: "none", stroke: color,
        "stroke-width": 1.45, "stroke-linecap": "round", "stroke-linejoin": "round",
      }));
      defs.append(marcador);
    }
    svg.append(defs);
    svg.append(crearSvg("rect", {
      id: "fondo", x: -6000, y: -6000, width: ANCHO + 12000, height: ALTO + 12000,
      fill: "url(#puntos)", "pointer-events": "none",
    }));

    capaFlujos = crearSvg("g", { id: "capa-flujos" });
    capaEtiquetas = crearSvg("g", { id: "capa-etiquetas" });
    capaTokens = crearSvg("g", { id: "capa-tokens" });
    capaFichas = crearSvg("g", { id: "capa-fichas" });
    svg.append(capaFlujos, capaEtiquetas, capaTokens, capaFichas);

    const gruposPar = new Map();
    for (const f of FLUJOS) {
      const claveGrupo = [f.desde, f.hasta].sort().join("\u0002");
      const lista = gruposPar.get(claveGrupo) || [];
      lista.push(f);
      gruposPar.set(claveGrupo, lista);
    }
    for (const f of FLUJOS) {
      const a = estado.nodos.get(f.desde);
      const b = estado.nodos.get(f.hasta);
      if (!a || !b) continue;
      const tipo = tipoDe(f);
      const infoTipo = TIPOS_ARISTA[tipo] || { simbolo: "◇", nombre: tipo };
      const grupoPar = gruposPar.get([f.desde, f.hasta].sort().join("\u0002")) || [f];
      const indice = grupoPar.indexOf(f);
      const ruta = calcularCamino(a, b, f, indice, grupoPar.length);

      const grupo = crearSvg("g", { class: "edge tipo-" + tipo, "data-desde": f.desde, "data-hasta": f.hasta, "data-tipo": tipo });
      grupo.style.setProperty("--acento", b.color || "#f25c2a");
      const halo = crearSvg("path", { class: "flujo-halo", d: ruta.d });
      const base = crearSvg("path", { class: "flujo-base", d: ruta.d, "marker-end": "url(#flecha)" });
      grupo.append(halo, base);
      capaFlujos.append(grupo);
      halo.addEventListener("click", () => seleccionar(f.hasta));
      const ref = { flujo: f, tipo, desde: a, hasta: b, grupo, base, ruta, largo: 1, indice, total: grupoPar.length };
      estado.aristas.set(f.id, ref);
      const llave = CLAVE(f.desde, f.hasta);
      const delPar = estado.aristasPorPar.get(llave) || [];
      delPar.push(ref);
      estado.aristasPorPar.set(llave, delPar);

      const texto = tipo === "flujo"
        ? (f.etiqueta || "flujo")
        : infoTipo.simbolo + " " + ((f.etiqueta && f.etiqueta !== "flujo") ? f.etiqueta : infoTipo.nombre);
      const anchoPildora = Math.max(38, texto.length * 5.3 + 17);
      const gEtiqueta = crearSvg("g", { class: "edge-label", "data-hasta": f.hasta });
      gEtiqueta.style.cursor = "pointer";
      gEtiqueta.append(
        crearSvg("rect", {
          class: "pill", x: ruta.mx - anchoPildora / 2, y: ruta.my - 9.5,
          width: anchoPildora, height: 19, rx: 9.5,
        }),
        crearSvg("text", { x: ruta.mx, y: ruta.my + 0.5, "text-anchor": "middle", "dominant-baseline": "central" }, texto)
      );
      gEtiqueta.addEventListener("click", () => seleccionar(f.hasta));
      capaEtiquetas.append(gEtiqueta);
      ref.etiqueta = gEtiqueta;
    }
    for (const [llave, ref] of estado.aristas) {
      try { ref.largo = Math.max(1, ref.base.getTotalLength()); } catch (_) { ref.largo = 1; }
    }

    for (const b of BLOQUES) {
      const n = estado.nodos.get(b.id);
      const g = crearSvg("g", { class: "ficha", "data-id": b.id, role: "button", tabindex: "0" });
      g.style.setProperty("--acento", b.color);
      g.setAttribute("aria-label", `${b.etiqueta}. ${b.rol}. ${b.explica || ""}`);
      g.append(
        crearSvg("rect", { class: "pulso", x: n.x - 3, y: n.y - 3, width: 176, height: 102, rx: 13 }),
        crearSvg("rect", { class: "sombra", x: n.x + 3, y: n.y + 4, width: 170, height: 96, rx: 10 }),
        crearSvg("rect", { class: "tarjeta", x: n.x, y: n.y, width: 170, height: 96, rx: 10 }),
        crearSvg("rect", { class: "tab", x: n.x, y: n.y + 13, width: 4, height: 70, rx: 2 }),
        crearSvg("text", { class: "rol", x: n.x + 16, y: n.y + 24 }, (b.rol || "bloque").toUpperCase()),
        crearSvg("text", { class: "nombre", x: n.x + 16, y: n.y + 52 }, b.etiqueta),
        crearSvg("text", { class: "id", x: n.x + 16, y: n.y + 78 }, b.id)
      );
      g.addEventListener("click", () => seleccionar(b.id));
      g.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") { e.preventDefault(); seleccionar(b.id); }
      });
      capaFichas.append(g);
      estado.fichas.set(b.id, g);
    }
    aplicarVista();
  }

  function aplicarVista() {
    const v = estado.vista;
    svg.setAttribute("viewBox", `${v.x} ${v.y} ${v.w} ${v.h}`);
    $("zoom-valor").textContent = Math.round((ANCHO / v.w) * 100) + "%";
  }

  function limitarVista() {
    const v = estado.vista;
    const minW = ANCHO / 2.6;
    const maxW = ANCHO * 1.35;
    const factor = limitar(v.w, minW, maxW) / v.w;
    v.w *= factor;
    v.h *= factor;
    const holgura = 80;
    v.x = limitar(v.x, Math.min(0, ANCHO - v.w) - holgura, Math.max(0, ANCHO - v.w) + holgura);
    v.y = limitar(v.y, Math.min(0, ALTO - v.h) - holgura, Math.max(0, ALTO - v.h) + holgura);
  }

  function acercarHacia(puntoX, puntoY, factor) {
    const v = estado.vista;
    const nuevoW = limitar(v.w * factor, ANCHO / 2.6, ANCHO * 1.35);
    const k = nuevoW / v.w;
    estado.vista = {
      x: puntoX - (puntoX - v.x) * k,
      y: puntoY - (puntoY - v.y) * k,
      w: nuevoW,
      h: v.h * k,
    };
    limitarVista();
    aplicarVista();
  }

  function puntoEnSvg(clientX, clientY) {
    const matriz = svg.getScreenCTM();
    if (!matriz) return { x: ANCHO / 2, y: ALTO / 2 };
    const p = svg.createSVGPoint();
    p.x = clientX;
    p.y = clientY;
    return p.matrixTransform(matriz.inverse());
  }

  function instalarCamara() {
    $("zoom-in").addEventListener("click", () => {
      const v = estado.vista;
      acercarHacia(v.x + v.w / 2, v.y + v.h / 2, 0.8);
    });
    $("zoom-out").addEventListener("click", () => {
      const v = estado.vista;
      acercarHacia(v.x + v.w / 2, v.y + v.h / 2, 1.25);
    });
    $("zoom-fit").addEventListener("click", () => {
      estado.vista = { x: 0, y: 0, w: ANCHO, h: ALTO };
      aplicarVista();
    });

    svg.addEventListener("wheel", (e) => {
      e.preventDefault();
      const p = puntoEnSvg(e.clientX, e.clientY);
      const factor = Math.exp(limitar(e.deltaY, -140, 140) * 0.0013);
      acercarHacia(p.x, p.y, factor);
    }, { passive: false });

    let arrastre = null;
    svg.addEventListener("pointerdown", (e) => {
      if (e.button !== 0) return;
      if (e.target.closest && e.target.closest(".ficha, .edge-label, .edge, .token")) return;
      const rect = svg.getBoundingClientRect();
      arrastre = {
        id: e.pointerId, x: e.clientX, y: e.clientY, vista: { ...estado.vista },
        factor: Math.max(estado.vista.w / Math.max(1, rect.width), estado.vista.h / Math.max(1, rect.height)),
      };
      try { svg.setPointerCapture(e.pointerId); } catch (_) { /* sin captura */ }
      svg.classList.add("arrastrando");
    });
    svg.addEventListener("pointermove", (e) => {
      if (!arrastre || e.pointerId !== arrastre.id) return;
      const v = estado.vista;
      v.x = arrastre.vista.x - (e.clientX - arrastre.x) * arrastre.factor;
      v.y = arrastre.vista.y - (e.clientY - arrastre.y) * arrastre.factor;
      limitarVista();
      aplicarVista();
    });
    const soltar = (e) => {
      if (!arrastre || e.pointerId !== arrastre.id) return;
      arrastre = null;
      svg.classList.remove("arrastrando");
    };
    svg.addEventListener("pointerup", soltar);
    svg.addEventListener("pointercancel", soltar);
  }

  /* ───────────── Inspector ───────────── */

  function seccion(titulo) {
    const sec = crearHtml("div", "insp-seccion");
    sec.append(crearHtml("h3", "", titulo));
    return sec;
  }

  function construirInspector() {
    const cont = $("inspector-contenido");
    const panel = $("inspector");
    cont.replaceChildren();
    estado.panel = null;
    estado.panelElectron = null;
    const b = POR_ID.get(estado.seleccionado);
    if (!b) {
      cont.append(crearHtml("p", "insp-explica", "Este mapa todavía no tiene bloques."));
      return;
    }
    panel.scrollTop = 0;

    const cabecera = crearHtml("div", "insp-head");
    cabecera.append(crearHtml("span", "insp-id", b.id));
    const rol = crearHtml("span", "insp-rol", (b.rol || "bloque").toUpperCase());
    rol.style.setProperty("--acento", b.color);
    cabecera.append(rol);
    cont.append(cabecera);
    cont.append(crearHtml("h2", "insp-nombre", b.etiqueta || b.id));
    cont.append(crearHtml("p", "insp-explica", b.explica || "Un bloque del sistema."));

    if (b.hace) {
      const sec = seccion("QUÉ HACE");
      sec.append(crearHtml("p", "", b.hace));
      cont.append(sec);
    }
    if (b.recibe || b.devuelve) {
      const contrato = crearHtml("div", "contrato");
      for (const [rotulo, valor] of [["RECIBE", b.recibe], ["DEVUELVE", b.devuelve]]) {
        if (!valor) continue;
        const celda = crearHtml("div");
        celda.append(crearHtml("span", "", rotulo), crearHtml("b", "", valor));
        contrato.append(celda);
      }
      cont.append(contrato);
    }
    if (b.fuente) {
      const sec = seccion("FUENTE");
      const fuente = crearHtml("div", "fuente");
      fuente.append(crearHtml("span", "flechita", "↳"), crearHtml("code", "", b.fuente));
      sec.append(fuente);
      cont.append(sec);
    }

    const secConex = seccion("CONEXIONES");
    const conexiones = crearHtml("div", "conexiones");
    const entradas = [];
    for (const f of FLUJOS) {
      if (f.desde === b.id) entradas.push({ f, sale: true });
      if (f.hasta === b.id) entradas.push({ f, sale: false });
    }
    if (!entradas.length) {
      conexiones.append(crearHtml("p", "insp-explica", "Sin flujos declarados todavía."));
    }
    for (const { f, sale } of entradas) {
      const otro = POR_ID.get(sale ? f.hasta : f.desde);
      if (!otro) continue;
      const boton = crearHtml("button", "conexion");
      boton.type = "button";
      boton.title = f.dato || f.explica || "";
      boton.style.setProperty("--conexo", otro.color);
      boton.append(crearHtml("span", "dir", sale ? "→" : "←"));
      const texto = crearHtml("span", "c-texto");
      const linea = crearHtml("b", "", (sale ? "Envía a " : "Recibe de ") + otro.etiqueta);
      const infoTipo = TIPOS_ARISTA[tipoDe(f)] || { nombre: tipoDe(f) };
      const pie = [infoTipo.nombre, f.etiqueta, f.ms ? f.ms + " ms" : "", f.dato].filter(Boolean).join(" · ");
      texto.append(linea, crearHtml("small", "", pie));
      boton.append(texto);
      boton.addEventListener("click", () => seleccionar(otro.id));
      conexiones.append(boton);
    }
    secConex.append(conexiones);
    cont.append(secConex);

    const extras = Object.entries(b.extra || {});
    if (extras.length) {
      const sec = seccion("NOTAS DEL MANIFIESTO");
      for (const [k, v] of extras) {
        const p = crearHtml("p");
        const strong = crearHtml("b", "", k + ": ");
        strong.style.color = "#f4c491";
        p.append(strong, document.createTextNode(String(v)));
        sec.append(p);
      }
      cont.append(sec);
    }

    const metricas = crearHtml("div", "metricas");
    const mk = (rotulo, clase) => {
      const c = crearHtml("div");
      const valor = crearHtml("b", "", "0");
      c.append(crearHtml("span", "", rotulo), valor);
      c.dataset.metrica = clase;
      metricas.append(c);
      return valor;
    };
    const refLlamadas = mk("LLAMADAS", "llamadas");
    const refPromedio = mk("PROMEDIO", "promedio");
    const refErrores = mk("ERRORES", "errores");
    cont.append(metricas);
    const ultima = crearHtml("p", "ultima", "Sin actividad todavía.");
    cont.append(ultima);

    const secReg = seccion("REGISTRO");
    const registro = crearHtml("div", "registro");
    registro.id = "registro";
    secReg.append(registro);
    cont.append(secReg);

    estado.panel = { bloque: b.id, llamadas: refLlamadas, promedio: refPromedio, errores: refErrores, ultima, registro };
    estado.ultimaFirmaRegistro = "";
    actualizarPanel();
  }

  function seleccionar(id) {
    if (!POR_ID.has(id)) return;
    estado.inspectorTipo = "bloque";
    estado.electronSeleccionado = null;
    estado.seleccionado = id;
    for (const [bid, boton] of estado.botonesBloque) {
      const activo = bid === id;
      boton.classList.toggle("seleccionado", activo);
      boton.setAttribute("aria-pressed", activo ? "true" : "false");
    }
    for (const [bid, ficha] of estado.fichas) ficha.classList.toggle("is-selected", bid === id);
    const boton = estado.botonesBloque.get(id);
    if (boton && boton.scrollIntoView) boton.scrollIntoView({ block: "nearest" });
    construirInspector();
    actualizarBandeja(tiempoElectron());
  }

  function seleccionarElectron(id) {
    const electron = estado.electronesPorId.get(id);
    if (!electron) return;
    estado.inspectorTipo = "electron";
    estado.electronSeleccionado = id;
    for (const boton of estado.botonesBloque.values()) {
      boton.classList.remove("seleccionado");
      boton.setAttribute("aria-pressed", "false");
    }
    for (const ficha of estado.fichas.values()) ficha.classList.remove("is-selected");
    construirInspectorElectron();
    actualizarBandeja(tiempoElectron());
  }

  function construirInspectorElectron() {
    const cont = $("inspector-contenido");
    const panel = $("inspector");
    cont.replaceChildren();
    estado.panel = null;
    estado.panelElectron = null;
    const electron = estado.electronesPorId.get(estado.electronSeleccionado);
    if (!electron) {
      estado.inspectorTipo = "bloque";
      seleccionar(estado.seleccionado);
      return;
    }
    panel.scrollTop = 0;
    const origen = POR_ID.get(electron.origen);
    const destino = POR_ID.get(electron.destino);
    const nombreOrigen = origen ? origen.etiqueta : electron.origen;
    const nombreDestino = destino ? destino.etiqueta : electron.destino;

    const hero = crearHtml("div", "electron-hero");
    hero.style.setProperty("--electro", electron.color);
    const emblema = crearHtml("span", "electron-emblema");
    emblema.append(crearIconoElectron(electron, 13));
    const titulo = crearHtml("div", "electron-titulo");
    titulo.append(crearHtml("span", "electron-kicker", "ELECTRÓN"), crearHtml("h2", "electron-id", electron.id));
    const badge = crearHtml("span", "electron-badge", "EN ESPERA");
    hero.append(emblema, titulo, badge);
    cont.append(hero);

    const rutaHoy = crearHtml("p", "electron-ruta-hoy");
    rutaHoy.style.setProperty("--electro", electron.color);
    rutaHoy.append(
      crearHtml("span", "electron-nombre-ruta", nombreOrigen),
      crearHtml("span", "electron-flecha-ruta", "→"),
      crearHtml("span", "electron-nombre-ruta destino", nombreDestino)
    );
    cont.append(rutaHoy);

    const secRecorrido = seccion("RECORRIDO");
    const progreso = crearHtml("div", "electron-progreso");
    progreso.style.setProperty("--electro", electron.color);
    const pista = crearHtml("div", "electron-pista");
    pista.setAttribute("role", "progressbar");
    pista.setAttribute("aria-label", "Avance del recorrido del electrón");
    pista.setAttribute("aria-valuemin", "0");
    pista.setAttribute("aria-valuemax", "100");
    pista.setAttribute("aria-valuenow", "0");
    const barra = crearHtml("i", "electron-barra");
    pista.append(barra);
    const resumen = crearHtml("p", "electron-resumen", "");
    progreso.append(pista, resumen);
    secRecorrido.append(progreso);
    cont.append(secRecorrido);

    const secIdentidad = seccion("IDENTIDAD VISUAL");
    const identidad = crearHtml("div", "electron-identidad");
    const filaForma = crearHtml("div", "electron-dato");
    filaForma.style.setProperty("--electro", electron.color);
    const iconoForma = crearHtml("span", "electron-dato-icono");
    iconoForma.append(crearIconoElectron(electron, 10.5));
    const textoForma = crearHtml("span", "electron-dato-texto");
    textoForma.append(crearHtml("small", "", "FORMA · IDENTIDAD ÚNICA"), crearHtml("b", "", electron.forma.nombre));
    filaForma.append(iconoForma, textoForma);
    const filaColor = crearHtml("div", "electron-dato");
    filaColor.style.setProperty("--electro", electron.color);
    const muestraColor = crearHtml("span", "electron-muestra");
    const textoColor = crearHtml("span", "electron-dato-texto");
    textoColor.append(crearHtml("small", "", "COLOR · NODO DESTINO"), crearHtml("b", "", nombreDestino));
    filaColor.append(muestraColor, textoColor);
    identidad.append(filaForma, filaColor);
    secIdentidad.append(identidad);
    cont.append(secIdentidad);

    const secTramo = seccion("TRAMO QUE RECORRE");
    const enlace = crearHtml("button", "conexion electron-conexion");
    enlace.type = "button";
    enlace.title = "Inspeccionar el bloque de destino";
    enlace.style.setProperty("--conexo", electron.color);
    enlace.style.setProperty("--electro", electron.color);
    enlace.append(crearHtml("span", "dir", "→"));
    const textoEnlace = crearHtml("span", "c-texto");
    const infoTipo = TIPOS_ARISTA[electron.tipo] || { nombre: electron.tipo };
    const pieTramo = [infoTipo.nombre, electron.etiqueta, electron.dato, electron.ms ? electron.ms + " ms esperados" : ""].filter(Boolean).join(" · ");
    textoEnlace.append(
      crearHtml("b", "", "Envía a " + nombreDestino),
      crearHtml("small", "", pieTramo || "Flujo declarado")
    );
    enlace.append(textoEnlace);
    enlace.addEventListener("click", () => seleccionar(electron.destino));
    secTramo.append(enlace);
    cont.append(secTramo);

    const metricas = crearHtml("div", "metricas electron-metricas");
    const mk = (rotulo, clave) => {
      const celda = crearHtml("div");
      const valor = crearHtml("b", "", "—");
      celda.append(crearHtml("span", "", rotulo), valor);
      celda.dataset.metrica = clave;
      metricas.append(celda);
      return valor;
    };
    const valorAvance = mk("AVANCE", "avance");
    const valorTranscurrido = mk("TRANSCURRIDO", "transcurrido");
    mk("DURACIÓN", "duracion").textContent = formatoMs(electron.dur);
    cont.append(metricas);

    if (electron.spanId) {
      const huella = crearHtml("p", "electron-huella");
      huella.append(crearHtml("span", "", "Ejecución asociada"), crearHtml("code", "", electron.spanId));
      huella.title = electron.spanId;
      cont.append(huella);
    }

    estado.panelElectron = {
      id: electron.id,
      badge,
      barra,
      pista,
      resumen,
      avance: valorAvance,
      transcurrido: valorTranscurrido,
    };
    actualizarInspectorElectron();
  }

  function actualizarInspectorElectron() {
    const ui = estado.panelElectron;
    if (!ui) return;
    const electron = estado.electronesPorId.get(ui.id);
    if (!electron) return;
    const t = tiempoElectron();
    const fase = faseElectron(electron, t);
    const bruto = fase === "esperando" ? 0 : limitar(t - electron.desde, 0, electron.dur);
    const avance = fase === "completado" ? 1 : bruto / electron.dur;
    const porcentaje = Math.round(avance * 100);
    const destino = POR_ID.get(electron.destino);
    const nombreDestino = destino ? destino.etiqueta : electron.destino;
    const fallo = electron.error && fase === "completado";
    ui.badge.className = "electron-badge fase-" + fase + (fallo ? " error" : "");
    ui.badge.textContent = fallo ? "ERROR" : fase === "en-vuelo" ? "EN VUELO" : fase === "completado" ? "COMPLETADO" : "EN ESPERA";
    ui.barra.style.width = (avance * 100).toFixed(1) + "%";
    ui.pista.setAttribute("aria-valuenow", String(porcentaje));
    ui.avance.textContent = porcentaje + "%";
    ui.transcurrido.textContent = formatoMs(bruto);
    if (fase === "esperando") {
      ui.resumen.textContent = estado.modo === "demo"
        ? "Aún no ha salido. Su recorrido empieza más adelante en la grabación."
        : "Aún no ha salido. Su recorrido está por comenzar.";
    } else if (fase === "en-vuelo") {
      ui.resumen.textContent = `Recorriendo el tramo · ${porcentaje}% del camino hacia ${nombreDestino}.`;
    } else if (electron.error) {
      ui.resumen.textContent = `Recorrido completo · llegó a ${nombreDestino}, pero la ejecución terminó con error.`;
    } else {
      ui.resumen.textContent = `Recorrido completo · llegó a ${nombreDestino}.`;
    }
  }

  function actualizarPanel() {
    const ui = estado.panel;
    if (!ui) return;
    const id = ui.bloque;
    const actual = estado.actual || { modo: estado.modo, t: 0 };
    let visibles;
    let terminados;
    let registros;
    if (estado.modo === "demo") {
      const t = actual.t ?? 0;
      visibles = estado.spans.filter((s) => s.bloque === id && s.inicio <= t);
      terminados = visibles.filter((s) => s.fin <= t);
      registros = estado.spans.filter((s) => s.fin <= t).sort((a, b) => a.fin - b.fin).slice(-12).reverse();
    } else {
      const vivo = estado.vivo;
      terminados = vivo.terminados.filter((s) => s.bloque === id);
      visibles = terminados.concat(Array.from(vivo.activos.values()).filter((s) => s.bloque === id));
      registros = vivo.terminados.slice(-12).reverse();
    }
    const llamadas = visibles.length;
    const errores = terminados.filter((s) => s.ok === false).length;
    let promedio = null;
    if (terminados.length) {
      const total = terminados.reduce((suma, s) => {
        const d = typeof s.duracion === "number" ? s.duracion : Math.max(0, (s.fin || 0) - (s.inicio || 0));
        return suma + d;
      }, 0);
      promedio = total / terminados.length;
    }
    ui.llamadas.textContent = String(llamadas);
    ui.promedio.textContent = formatoMs(promedio);
    ui.errores.textContent = String(errores);
    ui.errores.classList.toggle("error", errores > 0);

    ui.ultima.replaceChildren();
    const activo = visibles.find((s) => s.fin === null || s.fin === undefined || (estado.modo === "demo" && s.fin > (actual.t ?? 0)));
    if (activo) {
      const prefijo = crearHtml("span", "", "En curso · ");
      const fuerte = crearHtml("strong", "", activo.nombre || estado.seleccionado);
      ui.ultima.append(prefijo, fuerte);
    } else if (terminados.length) {
      const ult = terminados.reduce((a, b) => ((b.fin || 0) >= (a.fin || 0) ? b : a));
      const prefijo = crearHtml("span", "", "Última ejecución · ");
      const fuerte = crearHtml("strong", "", ult.nombre || estado.seleccionado);
      const duracion = typeof ult.duracion === "number" ? ult.duracion : Math.max(0, (ult.fin || 0) - (ult.inicio || 0));
      ui.ultima.append(prefijo, fuerte, document.createTextNode(" · " + formatoMs(duracion) + (ult.ok === false ? " · error" : "")));
    } else {
      ui.ultima.textContent = "Sin actividad todavía.";
    }

    const firma = estado.modo + "|" + registros.map((s) => s.id + ":" + (s.fin || "0")).join("|");
    if (firma === estado.ultimaFirmaRegistro) return;
    estado.ultimaFirmaRegistro = firma;
    ui.registro.replaceChildren();
    if (!registros.length) {
      ui.registro.append(crearHtml("div", "reg-vacio", "Aquí aparecerán las ejecuciones cuando el tiempo avance."));
      return;
    }
    for (const s of registros) {
      const info = POR_ID.get(s.bloque);
      const fila = crearHtml("div", "reg-item" + (s.ok === false ? " error" : ""));
      fila.title = s.nombre || s.bloque || "";
      const momento = estado.modo === "demo"
        ? "+" + Math.max(0, (s.fin - estado.t0) / 1000).toFixed(2) + "s"
        : new Date(s.fin || Date.now()).toLocaleTimeString("es-MX", { hour12: false });
      const duracion = typeof s.duracion === "number" ? s.duracion : Math.max(0, (s.fin || 0) - (s.inicio || 0));
      fila.append(crearHtml("span", "reg-punto"), crearHtml("span", "reg-nombre", info ? info.etiqueta : s.nombre || s.bloque), crearHtml("span", "reg-meta", momento + " · " + formatoMs(duracion)));
      ui.registro.append(fila);
    }
  }

  /* ───────────── Reproducción y estados visuales ───────────── */

  function aplicarEstados(activos, terminados, aristasActivas) {
    for (const [id, ficha] of estado.fichas) {
      ficha.classList.toggle("is-active", activos.has(id));
      ficha.classList.toggle("is-done", !activos.has(id) && terminados.has(id));
    }
    for (const [llave, ref] of estado.aristas) {
      const activa = aristasActivas.has(llave);
      ref.grupo.classList.toggle("is-active", activa);
      if (ref.etiqueta) ref.etiqueta.classList.toggle("is-active", activa);
    }
  }

  function pintarTokens(tokens) {
    const fragmento = document.createDocumentFragment();
    if (!tokens.length) {
      capaTokens.replaceChildren();
      return;
    }
    for (const t of tokens) {
      const ref = estado.aristas.get(t.flujoId);
      const electron = estado.electronesPorId.get(t.electronId);
      if (!ref || !electron) continue;
      const avance = limitar(t.progress, 0, 1);
      const p = ref.base.getPointAtLength(ref.largo * avance);
      const seleccionado = estado.inspectorTipo === "electron" && estado.electronSeleccionado === electron.id;
      const destino = POR_ID.get(electron.destino);
      const g = crearSvg("g", {
        class: "token" + (t.error ? " error" : "") + (seleccionado ? " is-selected" : ""),
        transform: `translate(${p.x.toFixed(2)} ${p.y.toFixed(2)})`,
        role: "button",
        tabindex: "0",
        "aria-label": `${electron.id}, ${electron.forma.nombre}, en vuelo hacia ${destino ? destino.etiqueta : electron.destino}, ${Math.round(avance * 100)} %`,
      });
      g.style.setProperty("--electro", electron.color);
      g.dataset.electron = electron.id;
      if (seleccionado) g.append(crearSvg("circle", { class: "anillo-electron", r: 20.5 }));
      if (t.error) g.append(crearSvg("circle", { class: "anillo-error", r: 19.5 }));
      g.append(
        crearSvg("circle", { class: "halo", r: 17.5 }),
        crearFormaElectron(electron.indice, RADIO_ELECTRON).nodo
      );
      g.addEventListener("click", (evento) => {
        evento.stopPropagation();
        seleccionarElectron(electron.id);
      });
      g.addEventListener("keydown", (evento) => {
        if (evento.key === "Enter" || evento.key === " ") {
          evento.preventDefault();
          seleccionarElectron(electron.id);
        }
      });
      fragmento.append(g);
    }
    capaTokens.replaceChildren(fragmento);
  }

  function renderDemo(t) {
    const activos = new Set();
    const terminados = new Set();
    const aristasActivas = new Set();
    const tokens = [];
    for (const s of estado.spans) {
      if (t >= s.fin) terminados.add(s.bloque);
      const propios = estado.intervalosActivos.get(s.id) || [];
      if (propios.some(([inicio, fin]) => t >= inicio && t < fin)) activos.add(s.bloque);
    }
    for (const v of estado.vuelos) {
      if (t >= v.desde && t < v.hasta) {
        aristasActivas.add(v.flujoId);
        tokens.push({
          flujoId: v.flujoId,
          electronId: v.electronId,
          progress: (t - v.desde) / Math.max(1, v.hasta - v.desde),
          error: v.error,
        });
      }
    }
    aplicarEstados(activos, terminados, aristasActivas);
    pintarTokens(tokens);
    estado.actual = { modo: "demo", activos, terminados, t };
    actualizarBandeja(t);
  }

  function renderVivo(ahora) {
    const vivo = estado.vivo;
    const activos = new Set();
    const terminados = new Set();
    const aristasActivas = new Set();
    const tokens = [];
    // Un hijo recibe el testigo cuando termina el viaje del token. Si su
    // ejecución real fue más corta que la animación, lo mantenemos encendido
    // un instante mínimo para que la llegada y la activación sean visibles.
    for (const ev of Array.from(vivo.activos.values())) {
      if (ev.cierreEn && ahora >= ev.cierreEn) cerrarRegistroVivo(ev, ahora);
    }
    for (const ev of vivo.activos.values()) {
      if (ahora >= ev.listoEn) activos.add(ev.bloque);
    }
    for (const [id, tk] of Array.from(vivo.tokens.entries())) {
      if (tk.activoId && !vivo.activos.has(tk.activoId)) {
        vivo.tokens.delete(id);
        continue;
      }
      const avance = (ahora - tk.nacido) / tk.dur;
      if (avance >= 1) {
        vivo.tokens.delete(id);
        continue;
      }
      if (!estado.aristas.has(tk.flujoId)) continue;
      aristasActivas.add(tk.flujoId);
      tokens.push({
        flujoId: tk.flujoId,
        electronId: tk.electronId,
        progress: Math.max(0, avance),
        error: !!(tk.error || (estado.electronesPorId.get(tk.electronId) || {}).error),
      });
    }
    for (const [bloque, expira] of vivo.recientes) {
      if (ahora < expira) terminados.add(bloque);
      else vivo.recientes.delete(bloque);
    }
    aplicarEstados(activos, terminados, aristasActivas);
    pintarTokens(tokens);
    estado.actual = { modo: "vivo", activos, terminados, t: Date.now() };
    actualizarBandeja(ahora);
  }

  function actualizarBotonPlay() {
    $("play-icon").setAttribute("d", estado.reproduciendo ? "M6 4h3v12H6zM11 4h3v12h-3z" : "M6.5 4l10 6-10 6z");
    $("play").setAttribute("aria-label", estado.reproduciendo ? "Pausar grabación" : "Reanudar grabación");
  }

  function actualizarDock() {
    if (estado.modo === "vivo") {
      $("clock").textContent = "EN VIVO";
      $("total").textContent = "—";
      $("timeline").value = 0;
      $("timeline").style.setProperty("--progreso", "100%");
      return;
    }
    if (!estado.dur) {
      $("clock").textContent = "0.00 s";
      $("total").textContent = "—";
      $("timeline").value = 0;
      $("timeline").style.setProperty("--progreso", "0%");
      return;
    }
    const porcentaje = limitar(estado.elapsed / estado.dur, 0, 1);
    $("timeline").value = Math.round(porcentaje * 1000);
    $("timeline").style.setProperty("--progreso", (porcentaje * 100).toFixed(1) + "%");
    $("clock").textContent = (estado.elapsed / 1000).toFixed(2) + " s";
    $("total").textContent = (estado.dur / 1000).toFixed(2) + " s";
  }

  function actualizarModoUI() {
    const vivo = estado.modo === "vivo";
    $("modo").classList.toggle("vivo", vivo);
    $("modo-texto").textContent = vivo ? "EN VIVO" : "GRABACIÓN";
    $("dock").classList.toggle("modo-vivo", vivo);
    const sinGrabacion = !estado.dur;
    $("timeline").disabled = vivo || sinGrabacion;
    $("play").disabled = vivo || sinGrabacion;
    $("reset").disabled = vivo || sinGrabacion;
    $("velocidad").disabled = vivo || sinGrabacion;
    for (const boton of document.querySelectorAll(".speeds button")) boton.disabled = vivo || sinGrabacion;
    $("dock-nota").textContent = vivo
      ? "Los eventos llegan por SSE · sin recargar"
      : sinGrabacion
        ? "Sin grabación: ejecuta tu app y vuelve a construir"
        : "Reproduciendo la última grabación";
    actualizarDock();
  }

  function sincronizarVelocidad() {
    for (const boton of document.querySelectorAll(".speeds button")) {
      boton.classList.toggle("activo", Number(boton.dataset.speed) === estado.velocidad);
    }
  }

  function fijarVelocidad(valor, mostrarEnEntrada = true) {
    estado.velocidad = limitar(valor, VELOCIDAD_MIN, VELOCIDAD_MAX);
    if (mostrarEnEntrada) $("velocidad").value = String(Number(estado.velocidad.toFixed(2)));
    sincronizarVelocidad();
  }

  function instalarControles() {
    $("play").addEventListener("click", () => {
      if (estado.modo !== "demo" || !estado.dur) return;
      estado.reproduciendo = !estado.reproduciendo;
      estado.ultimoCuadro = performance.now();
      actualizarBotonPlay();
    });
    $("reset").addEventListener("click", () => {
      if (estado.modo !== "demo" || !estado.dur) return;
      estado.elapsed = 0;
      estado.reproduciendo = true;
      estado.ultimoCuadro = performance.now();
      estado.ultimaFirmaRegistro = "";
      actualizarBotonPlay();
    });
    $("timeline").addEventListener("input", (e) => {
      if (estado.modo !== "demo" || !estado.dur) return;
      estado.elapsed = (Number(e.target.value) / 1000) * estado.dur;
      estado.reproduciendo = false;
      estado.ultimoCuadro = performance.now();
      estado.ultimaFirmaRegistro = "";
      actualizarBotonPlay();
    });
    for (const boton of document.querySelectorAll(".speeds button")) {
      boton.addEventListener("click", () => {
        fijarVelocidad(Number(boton.dataset.speed) || 1);
      });
    }
    const entradaVelocidad = $("velocidad");
    entradaVelocidad.addEventListener("input", () => {
      if (entradaVelocidad.value.trim() === "") return;
      const valor = Number(entradaVelocidad.value);
      if (!Number.isFinite(valor) || valor <= 0) return;
      estado.velocidad = limitar(valor, VELOCIDAD_MIN, VELOCIDAD_MAX);
      sincronizarVelocidad();
    });
    entradaVelocidad.addEventListener("change", () => {
      const valor = Number(entradaVelocidad.value);
      fijarVelocidad(Number.isFinite(valor) && valor > 0 ? valor : 1);
    });
    window.addEventListener("keydown", (e) => {
      if (e.code !== "Space" || estado.modo !== "demo" || !estado.dur) return;
      const tag = (e.target.tagName || "").toLowerCase();
      if (tag === "input" || tag === "button" || tag === "textarea" || tag === "select") return;
      e.preventDefault();
      $("play").click();
    });
    actualizarBotonPlay();
  }

  /* ───────────── En vivo: EventSource ───────────── */

  function cerrarRegistroVivo(registro, ahora) {
    const vivo = estado.vivo;
    if (!vivo.activos.has(registro.id)) return;
    vivo.activos.delete(registro.id);
    vivo.tokens.delete(registro.id);
    const fin = Number(registro.fin) || Date.now();
    const comienzo = Number(registro.inicio) || fin;
    const completo = {
      ...registro, fin, inicio: comienzo, ok: registro.ok !== false, error: registro.error || null,
      duracion: Math.max(0, fin - comienzo),
    };
    vivo.terminados.push(completo);
    if (vivo.terminados.length > 400) vivo.terminados.splice(0, vivo.terminados.length - 400);
    vivo.recientes.set(completo.bloque, ahora + 1000);
  }

  function procesarEvento(evento) {
    if (!evento || typeof evento !== "object" || !evento.id || !evento.tipo) return;
    if (evento.tipo !== "inicio" && evento.tipo !== "fin") return;
    const vivo = estado.vivo;
    if (estado.modo !== "vivo") {
      estado.modo = "vivo";
      estado.reproduciendo = false;
      estado.ultimaFirmaRegistro = "";
      // La primera señal real reemplaza la grabación: sus electrones y la
      // bandeja son historia de la demo, no actividad de esta sesión SSE.
      estado.electrones = [];
      estado.electronesPorId.clear();
      estado.electronSeleccionado = null;
      estado.panelElectron = null;
      estado.chipsElectron.clear();
      $("lista-electrones").replaceChildren();
      if (estado.inspectorTipo === "electron") {
        estado.inspectorTipo = "bloque";
        if (estado.seleccionado) seleccionar(estado.seleccionado);
      }
      actualizarModoUI();
    }
    const ahora = performance.now();
    if (evento.tipo === "inicio") {
      if (!POR_ID.has(evento.bloque)) return;
      const registro = {
        id: String(evento.id), nombre: evento.nombre || evento.bloque, bloque: evento.bloque,
        padre: evento.padre || null, inicio: Number(evento.inicio) || Date.now(), ok: true,
        listoEn: ahora, cierreEn: null, fin: null,
      };
      vivo.catalogo.set(registro.id, registro);
      vivo.activos.set(registro.id, registro);
      if (registro.padre) {
        const padre = vivo.catalogo.get(String(registro.padre));
        if (padre) {
          let tipo = registro.bloque === padre.bloque ? "recursion" : "llamada";
          if (tipo !== "recursion") {
            const hermanoActivo = Array.from(vivo.activos.values()).some((r) =>
              r.padre === padre.id && r.id !== registro.id && r.bloque !== registro.bloque);
            const repetido = Array.from(vivo.catalogo.values()).some((r) =>
              r.id !== registro.id && r.padre === padre.id && r.bloque === registro.bloque);
            if (hermanoActivo && resolverFlujo(padre.bloque, registro.bloque, "paralelo")) tipo = "paralelo";
            else if (repetido && resolverFlujo(padre.bloque, registro.bloque, "bucle")) tipo = "bucle";
          }
          const ref = resolverFlujo(padre.bloque, registro.bloque, tipo) || resolverFlujo(padre.bloque, registro.bloque, "llamada");
          if (ref) {
            const base = Number(ref.flujo.ms) || 600;
            const dur = limitar(base, 260, 1150);
            const electron = registrarElectron({
              desde: ahora,
              hasta: ahora + dur,
              flujoId: ref.flujo.id,
              spanId: registro.id,
              enVivo: true,
            });
            if (electron) {
              agregarChipElectron(electron);
              registro.electronId = electron.id;
              vivo.tokens.set(registro.id, {
                flujoId: ref.flujo.id,
                activoId: registro.id,
                nacido: ahora,
                dur,
                electronId: electron.id,
              });
              registro.listoEn = ahora + dur;
            }
          }
        }
      }
    } else {
      const id = String(evento.id);
      const inicio = vivo.activos.get(id);
      if (inicio) {
        const fin = Number(evento.fin) || Date.now();
        const comienzo = Number(inicio.inicio) || fin;
        inicio.fin = fin;
        inicio.ok = evento.ok !== false;
        inicio.error = evento.error || null;
        inicio.duracion = Math.max(0, fin - comienzo);
        if (inicio.electronId && inicio.ok === false) {
          const electron = estado.electronesPorId.get(inicio.electronId);
          if (electron) electron.error = true;
          const token = vivo.tokens.get(id);
          if (token) token.error = true;
        }
        // Retorno, error o devolución al padre: otra arista tipada distinta
        // de la llamada, con su propio electrón y su propio recorrido.
        const padre = inicio.padre ? vivo.catalogo.get(String(inicio.padre)) : null;
        if (padre) {
          const tipoVuelta = inicio.ok === false ? "error" : "retorno";
          const vuelta = resolverFlujo(inicio.bloque, padre.bloque, tipoVuelta);
          if (vuelta) {
            const dur = limitar(Number(vuelta.flujo.ms) || 330, 180, 720);
            const electron = registrarElectron({
              desde: ahora, hasta: ahora + dur, flujoId: vuelta.flujo.id,
              spanId: id, error: tipoVuelta === "error", enVivo: true,
            });
            if (electron) {
              agregarChipElectron(electron);
              vivo.tokens.set(`vuelta:${id}:${Math.round(ahora * 1000)}`, {
                flujoId: vuelta.flujo.id, nacido: ahora, dur, electronId: electron.id,
                error: tipoVuelta === "error",
              });
            }
          }
        }
        // El cierre visual espera a que el token haya llegado y a una
        // permanencia mínima encendida, aunque la función ya haya retornado.
        inicio.cierreEn = Math.max(ahora, (inicio.listoEn || ahora) + 320);
      }
      if (vivo.catalogo.size > 5000) {
        const activos = Array.from(vivo.activos.values());
        vivo.catalogo.clear();
        for (const a of activos) vivo.catalogo.set(a.id, a);
      }
    }
    estado.ultimaFirmaRegistro = "";
  }

  function conectarSSE() {
    if (!/^https?:$/.test(location.protocol) || typeof EventSource === "undefined") return;
    let fuente;
    try { fuente = new EventSource("/api/eventos"); } catch (_) { return; }
    fuente.onmessage = (mensaje) => {
      try { procesarEvento(JSON.parse(mensaje.data)); } catch (_) { /* evento incompleto */ }
    };
    fuente.onerror = () => { /* EventSource reintenta por su cuenta */ };
    window.addEventListener("beforeunload", () => { try { fuente.close(); } catch (_) { /* nada */ } });
  }

  /* ───────────── Bucle principal ───────────── */

  function bucle(ahora) {
    if (!estado.ultimoCuadro) estado.ultimoCuadro = ahora;
    const delta = Math.min(0.12, Math.max(0, (ahora - estado.ultimoCuadro) / 1000));
    estado.ultimoCuadro = ahora;
    if (estado.modo === "demo") {
      if (estado.reproduciendo && estado.dur > 0) {
        estado.elapsed += delta * 1000 * estado.velocidad;
        if (estado.elapsed >= estado.dur) {
          estado.elapsed = 0;
          estado.ultimaFirmaRegistro = "";
        }
      }
      renderDemo(estado.t0 + estado.elapsed);
      actualizarDock();
    } else {
      renderVivo(ahora);
      actualizarDock();
    }
    if (ahora - estado.ultimoPanel > 110) {
      estado.ultimoPanel = ahora;
      if (estado.inspectorTipo === "electron") actualizarInspectorElectron();
      else actualizarPanel();
    }
    requestAnimationFrame(bucle);
  }

  function iniciar() {
    construirListaBloques();
    construirMapa();
    // El replay necesita las aristas ya resueltas para elegir su tipo.
    prepararDatos();
    registrarElectronesGrabados();
    construirBandejaElectrones();
    instalarCamara();
    instalarControles();
    actualizarModoUI();
    seleccionar(estado.seleccionado);
    conectarSSE();
    estado.ultimoCuadro = performance.now();
    requestAnimationFrame(bucle);
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", iniciar);
  else iniciar();
})();
