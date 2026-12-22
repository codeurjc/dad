// Exporta a PDF las presentaciones renderizadas y comprueba que salen bien.
// Uso, desde la raíz:
//   node herramientas/exportar_pdf.mjs entrada.html salida.pdf [entrada.html salida.pdf ...]
// (normalmente a través de herramientas/exportar_pdf.sh). Node 22 o posterior,
// sin dependencias: maneja Chromium por el protocolo de DevTools (CDP).
// Viene del exportador de la asignatura DGP; aquí recibe además dónde dejar cada
// PDF y comprueba que el contenido encajado cabe en su página (véase más abajo).
//
// Abre cada HTML en modo ?print-pdf de reveal.js, espera a que reveal.js haya
// montado las páginas, a las fuentes, a las imágenes y a MathJax, y solo entonces
// imprime. No usa --virtual-time-budget: con el reloj virtual, MathJax (que se
// carga de una CDN) agota sus plazos antes de que lleguen sus ficheros y deja
// «Math Processing Error» en las fórmulas con delimitadores que se estiran.
//
// Antes de escribir el PDF comprueba, en el DOM de impresión:
//   - que no hay errores de MathJax ni imágenes sin cargar;
//   - que hay una página por transparencia y ninguna transparencia no cabe en la suya;
//   - que el título, el número de página y el logotipo no se solapan con el
//     contenido, y que nada se sale de la página;
//   - que el cuerpo que encoge el ajuste automático de la plantilla (.cuerpo-ajustado)
//     no acaba por debajo de la página. Si acaba, Chromium pasa a la página siguiente
//     del PDF la línea que cruza el borde, y allí queda oculta: una imagen así
//     desaparece entera del PDF aunque en el DOM parezca dentro.
// Y después, en el PDF: el número de páginas y que todas miden lo mismo y son 16:9.
// Si falla lo grave (MathJax, imágenes, páginas, tamaño) reintenta y, si sigue fallando,
// borra el PDF. Los solapes y lo que se sale de la página son avisos: el PDF se queda.
// En los dos casos lo dice y termina con error.
import { spawn, execFileSync } from "node:child_process";
import { writeFileSync, rmSync, mkdirSync } from "node:fs";
import { resolve } from "node:path";
import { homedir } from "node:os";

const args = process.argv.slice(2);
if (!args.length || args.length % 2) {
  console.error("Uso: node herramientas/exportar_pdf.mjs entrada.html salida.pdf [...]");
  process.exit(2);
}
const pares = [];
for (let i = 0; i < args.length; i += 2) pares.push([args[i], args[i + 1]]);
const CHROME = process.env.CHROME || "chromium";
const INTENTOS = 5;
// Chromium instalado como snap no puede escribir en /tmp ni en carpetas ocultas.
const perfil = `${homedir()}/snap/chromium/common/exportar-pdf-${process.pid}`;
mkdirSync(perfil, { recursive: true });

const chrome = spawn(CHROME, ["--headless=new", "--disable-gpu", "--remote-debugging-port=0",
  `--user-data-dir=${perfil}`, "--window-size=1600,1000", "about:blank"], { stdio: ["ignore", "ignore", "pipe"] });
const wsUrl = await new Promise((ok, mal) => {
  let buf = "";
  chrome.stderr.on("data", d => { buf += d; const m = buf.match(/ws:\/\/\S+/); if (m) ok(m[0]); });
  setTimeout(() => mal(new Error("Chromium no abre DevTools:\n" + buf)), 30000);
});
const ws = new WebSocket(wsUrl);
await new Promise(r => ws.addEventListener("open", r));
let ultimo = 0;
const pendientes = new Map();
ws.addEventListener("message", e => {
  const m = JSON.parse(e.data);
  if (!m.id || !pendientes.has(m.id)) return;
  const { ok, mal } = pendientes.get(m.id);
  pendientes.delete(m.id);
  m.error ? mal(new Error(m.error.message)) : ok(m.result);
});
const cdp = (method, params = {}, sessionId) => new Promise((ok, mal) => {
  const id = ++ultimo;
  pendientes.set(id, { ok, mal });
  ws.send(JSON.stringify({ id, method, params, sessionId }));
});
const plazo = (p, ms, que) => Promise.race([p, new Promise((_, mal) => setTimeout(() => mal(new Error(que)), ms))]);

// Se ejecuta en la página. Devuelve los problemas graves (se reintenta), los avisos de
// maquetación (no cambian al reintentar) y cuántas páginas y transparencias hay.
const REVISAR = String.raw`(async () => {
  const dormir = ms => new Promise(r => setTimeout(r, ms));
  for (let i = 0; i < 300 && !(window.Reveal && Reveal.isReady && Reveal.isReady()); i++) await dormir(100);
  for (let i = 0; i < 300 && !document.querySelector('.pdf-page'); i++) await dormir(100);
  await document.fonts.ready;
  if (window.MathJax && MathJax.Hub) await new Promise(r => MathJax.Hub.Queue(r));
  if (window.MathJax && MathJax.startup && MathJax.startup.promise) await MathJax.startup.promise;
  for (const img of document.images) if (!img.complete) await new Promise(r => { img.onload = img.onerror = r; });
  await dormir(500);

  const problemas = [], avisos = [];
  const paginas = [...document.querySelectorAll('.pdf-page')];
  const alto = Math.min(...paginas.map(p => p.getBoundingClientRect().height));
  const oculto = el => { for (let e = el; e && e !== document.body; e = e.parentElement) {
    const cs = getComputedStyle(e);
    if (cs.display === 'none' || cs.visibility === 'hidden' || +cs.opacity === 0) return true;
    if (e.matches('aside.notes, .MJX_Assistive_MathML')) return true; } return false; };
  paginas.forEach((pag, i) => {
    const n = i + 1, pr = pag.getBoundingClientRect();
    const sec = pag.querySelector('section');
    const titulo = sec && sec.querySelector(':scope > h1, :scope > h2');
    const nombre = (titulo ? titulo.textContent.trim() : '').slice(0, 50);
    const donde = 'pág. ' + n + (nombre ? ' («' + nombre + '»)' : '') + ': ';
    const mal = texto => problemas.push(donde + texto);
    const aviso = texto => avisos.push(donde + texto);
    const cuerpo = pag.querySelector('.cuerpo-ajustado');
    if (cuerpo) {
      const sobra = cuerpo.getBoundingClientRect().bottom - (pr.top + alto);
      if (sobra > 1) aviso('el contenido acaba ' + Math.ceil(sobra) + ' px por debajo de la página (lo que cruza el borde no sale en el PDF)');
    }
    if (pr.height > alto + 2) mal('no cabe en una página (' + (pr.height / alto).toFixed(1) + ' páginas)');
    if (pag.innerText.includes('Math Processing Error') || pag.querySelector('.MathJax_Error, mjx-merror')) mal('error de MathJax');
    for (const img of pag.querySelectorAll('img')) if (!oculto(img) && !img.naturalWidth) mal('imagen sin cargar ' + (img.getAttribute('src') || '').slice(0, 60));
    // Cajas de texto (una por línea) y de imagen, clasificadas.
    const tipo = el => el.closest('.slide-number, .slide-number-pdf') ? 'el número de página'
      : el.closest('.slide-logo') ? 'el logotipo' : el.closest('.enlace-repo') ? 'el enlace al repositorio'
      : titulo && titulo.contains(el) ? 'el título'
      : el.closest('.kicker') ? 'el rótulo' : 'contenido';
    const cajas = [];
    const tw = document.createTreeWalker(pag, NodeFilter.SHOW_TEXT);
    for (let t; (t = tw.nextNode());) {
      if (!t.textContent.trim() || oculto(t.parentElement)) continue;
      const rg = document.createRange(); rg.selectNodeContents(t);
      for (const r of rg.getClientRects()) if (r.width > 1 && r.height > 1)
        cajas.push({ el: t.parentElement, k: tipo(t.parentElement), r, txt: t.textContent.trim().slice(0, 30) });
    }
    for (const el of pag.querySelectorAll('img, svg, video, canvas, iframe')) {
      if (el.parentElement.closest('svg') || oculto(el)) continue;
      const r = el.getBoundingClientRect();
      if (r.width > 2 && r.height > 2) cajas.push({ el, k: tipo(el), r, txt: '<' + el.tagName.toLowerCase() + '>', img: true });
    }
    const vistos = new Set();
    for (const c of cajas) {
      const r = c.r;
      if ((r.right > pr.right + 1 || r.bottom > pr.top + alto + 1 || r.left < pr.left - 1 || r.top < pr.top - 1) && !vistos.has(c.txt)) {
        vistos.add(c.txt); aviso(c.k + ' se sale de la página: «' + c.txt + '»');
      }
    }
    // Solo se vigilan los elementos fijos de la maqueta frente al contenido: dentro
    // del contenido hay solapes buscados (fórmulas, diagramas, iconos sobre tarjetas).
    for (const a of cajas) if (a.k !== 'contenido') for (const b of cajas) {
      if (b.k !== 'contenido' || a.el.contains(b.el) || b.el.contains(a.el)) continue;
      const w = Math.min(a.r.right, b.r.right) - Math.max(a.r.left, b.r.left);
      const h = Math.min(a.r.bottom, b.r.bottom) - Math.max(a.r.top, b.r.top);
      if (w <= 1 || h <= 1 || w * h < 0.15 * Math.min(a.r.width * a.r.height, b.r.width * b.r.height)) continue;
      const clave = a.k + b.txt;
      if (!vistos.has(clave)) { vistos.add(clave); aviso(a.k + ' se solapa con «' + b.txt + '»'); }
    }
    for (const a of cajas) for (const b of cajas) {
      if (a.k !== 'el título' || b.k !== 'el rótulo') continue;
      const w = Math.min(a.r.right, b.r.right) - Math.max(a.r.left, b.r.left);
      const h = Math.min(a.r.bottom, b.r.bottom) - Math.max(a.r.top, b.r.top);
      if (w > 1 && h > 1 && !vistos.has('rótulo')) { vistos.add('rótulo'); aviso('el título se solapa con el rótulo'); }
    }
  });
  // La diapositiva de licencia que añade la plantilla va marcada como «uncounted»:
  // reveal.js no la cuenta en getTotalSlides(), pero sí la imprime.
  const sinContar = document.querySelectorAll('.reveal .slides section[data-visibility="uncounted"]:not(:has(section))').length;
  return { problemas, avisos, paginas: paginas.length, transparencias: Reveal.getTotalSlides() + sinContar };
})()`;

const tamanos = pdf => execFileSync("pdfinfo", ["-f", "1", "-l", "9999", pdf], { encoding: "utf8" })
  .split("\n").filter(l => /^Page\s+\d+ size:/.test(l)).map(l => l.match(/size:\s+([\d.]+) x ([\d.]+)/).slice(1).map(Number));

async function exportar(html, pdf) {
  const url = "file://" + encodeURI(resolve(html)).replace(/#/g, "%23") + "?print-pdf";
  let problemas = [];
  for (let intento = 1; intento <= INTENTOS; intento++) {
    const { targetId } = await cdp("Target.createTarget", { url: "about:blank" });
    const { sessionId } = await cdp("Target.attachToTarget", { targetId, flatten: true });
    try {
      // Se mide con el medio de impresión, que es con el que se imprime.
      await cdp("Emulation.setEmulatedMedia", { media: "print" }, sessionId);
      await cdp("Page.navigate", { url }, sessionId);
      for (let i = 0; i < 600; i++) {
        const e = await cdp("Runtime.evaluate", { expression: "location.protocol + document.readyState", returnByValue: true }, sessionId);
        if (e.result.value === "file:complete") break;
        await new Promise(r => setTimeout(r, 100));
      }
      const r = await plazo(cdp("Runtime.evaluate", { expression: REVISAR, awaitPromise: true, returnByValue: true }, sessionId), 120000, "la página no termina de cargar");
      if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || "error en la página");
      const v = r.result.value;
      problemas = [...v.problemas];
      if (v.paginas !== v.transparencias) problemas.push(`${v.paginas} páginas para ${v.transparencias} transparencias`);
      const { data } = await plazo(cdp("Page.printToPDF", { preferCSSPageSize: true, printBackground: true, transferMode: "ReturnAsBase64" }, sessionId), 120000, "Chromium no imprime");
      writeFileSync(pdf, Buffer.from(data, "base64"));
      const t = tamanos(pdf);
      if (t.length !== v.paginas) problemas.push(`el PDF tiene ${t.length} páginas y el DOM ${v.paginas}`);
      if (t.some(([w, h]) => w !== t[0][0] || h !== t[0][1])) problemas.push("no todas las páginas miden lo mismo");
      if (t.length && Math.abs(t[0][0] / t[0][1] - 16 / 9) > 0.01) problemas.push(`proporción ${t[0][0]}×${t[0][1]}, no 16:9`);
      if (!problemas.length) {
        console.log(`${t.length} págs  ${pdf}`);
        if (!v.avisos.length) return true;
        console.error(`AVISO  ${pdf}\n` + v.avisos.map(p => "         " + p).join("\n"));
        return false;
      }
    } catch (e) {
      problemas = [e.message];
    } finally {
      await cdp("Target.closeTarget", { targetId }).catch(() => {});
    }
  }
  rmSync(pdf, { force: true });
  console.error(`ERROR  ${pdf}\n` + problemas.map(p => "         " + p).join("\n"));
  return false;
}

let errores = 0;
for (const [h, pdf] of pares) if (!(await exportar(h, pdf))) errores++;
await plazo(cdp("Browser.close"), 5000, "").catch(() => {});
await new Promise(r => setTimeout(r, 1000));
rmSync(perfil, { recursive: true, force: true });
if (errores) console.error(`${errores} presentaciones con errores o avisos`);
process.exit(errores ? 1 : 0);
