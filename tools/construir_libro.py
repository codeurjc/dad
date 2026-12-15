"""Compone el libro de la asignatura concatenando PDF.

Sigue el formato de los libros de otras asignaturas en abierto: portada,
licencia, declaracion de uso de IA, diapositiva con el handle del deposito e
indice, seguidos de los PDF de cada apartado (con una diapositiva separadora
por apartado). Las diapositivas propias se escriben en libro/portada.qmd, que
este script genera y exporta con el mismo estilo que el resto de mazos.

Antes hay que ejecutar tools/exportar_pdf.py (un PDF por mazo en dist/pdf/).

    python tools/construir_libro.py [--guia GUIA.pdf] [--externos CARPETA]
                                    [--swhid SWH:1:...]

  --guia       PDF de la guia de estudio (si no se da, el libro no la incluye)
  --externos   carpeta con 'Prácticas' y 'Exámenes' (por ejemplo la de OneDrive);
               sus PDF se anaden tal cual al apartado de ejercicios, sin copiarlos
               al repositorio
  --swhid      identificador de Software Heritage del codigo fuente

El texto de la declaracion de uso de IA esta en libro/declaracion-ia.md.
"""
import argparse
import math
import pathlib
import re
import sys
import unicodedata

from pypdf import PdfReader, PdfWriter

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import exportar_pdf  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent
PDFS = ROOT / "dist" / "pdf"
BOOK = ROOT / "dist" / "Desarrollo_de_Aplicaciones_Distribuidas.pdf"
PORTADA_QMD = ROOT / "libro" / "portada.qmd"
PORTADA_PDF = ROOT / "dist" / "libro" / "portada.pdf"

HANDLE = "https://hdl.handle.net/10115/539417"
REPO = "https://github.com/codeurjc/dad"
AUTORES = ["Micael Gallego", "Francisco Gortázar", "Michel Maes", "Óscar Soto", "Iván Chicano"]
FECHA = "2026-12-01"
LINEAS_POR_INDICE = 11
MESES = {"mayo": 5, "junio": 6, "julio": 7}
# Enunciados de la practica obligatoria que se incluyen (se omite la variante
# `_MICHEL`, que repite la del curso 25-26).
ENUNCIADOS = ("Enunciado Práctica obligatoria-24-25 v2.pdf",
              "Enunciado Práctica obligatoria-25-26.pdf")
# Orden de explicacion dentro del tema 2.3
ORDEN_DECKS = {"rest": 0, "json": 1, "clientes-rest": 2}

SOLUCIONES = [
    ("1.1", "`fund-ejer1`"), ("1.3", "`ddd-ejer1`"), ("2.2", "`web_ejer1` a `web_ejer7`"),
    ("2.3", "`rest_ejer1`"), ("2.5", "`bd_ejer1`, `bd_ejer2`"), ("3.2", "`eventos-ejer1`"),
    ("4.2", "en las propias transparencias y `ejer4` a `ejer8`"), ("4.3", "`ejercicio-1`"),
    ("4.4", "`k8s-ejer1`"), ("5.5", "`balanceo-ejer1`"), ("5.8", "`obs-ejer1`"),
]
PROGRAMAS = [
    ("1.1", "Relojes lógicos, quórums y consenso Raft"), ("1.3", "Domain-Driven Design"),
    ("2.2", "Aplicaciones web con Spring MVC"), ("2.3", "APIs REST y sus clientes"),
    ("2.5", "Bases de datos SQL con Spring Data"), ("2.6", "Construcción y despliegue"),
    ("3.1", "Mensajes con RabbitMQ"), ("3.2", "Arquitecturas dirigidas por eventos"),
    ("4.2 y 4.3", "Imágenes Docker y Docker Compose"), ("4.4", "Kubernetes"),
    ("5.1 a 5.8", "Escalabilidad, balanceo, cachés, pruebas de carga y observabilidad"),
]


def normaliza(texto):
    return unicodedata.normalize("NFC", texto)


def titulo_mazo(deck, tema):
    for line in deck.read_text(encoding="utf-8").splitlines():
        if line.startswith("title:"):
            texto = line.split(":", 1)[1].strip().strip('"')
            return texto if texto.startswith("Tema ") else f"Tema {tema}: {texto}"
    return f"Tema {tema}: {deck.stem}"


def mazos():
    lista = []
    for deck in ROOT.glob("parte_*/*/slides/*.qmd"):
        tema = deck.parents[1].name.split("_")[1]
        pdf = PDFS / f"{tema}_{deck.stem}.pdf"
        if not pdf.exists():
            sys.exit(f"Falta {pdf.name}: ejecuta antes tools/exportar_pdf.py")
        clave = (tuple(int(n) for n in tema.split(".")), ORDEN_DECKS.get(deck.stem, 0))
        lista.append((clave, titulo_mazo(deck, tema), pdf))
    return [(t, p) for _, t, p in sorted(lista)]


def buscar(carpeta, nombre):
    """Busca un fichero sin depender de la normalizacion Unicode del nombre."""
    return next((f for f in carpeta.iterdir() if normaliza(f.name) == normaliza(nombre)), None)


def externos(origen):
    """Devuelve [(grupo, [(titulo, pdf)])] con practicas y examenes de `origen`."""
    origen = pathlib.Path(origen)
    carpetas = {normaliza(d.name): d for d in origen.iterdir() if d.is_dir()}
    practicas, examenes = carpetas.get("Prácticas"), carpetas.get("Exámenes")
    if not practicas or not examenes:
        sys.exit(f"{origen} debe contener las carpetas 'Prácticas' y 'Exámenes'")
    examenes = next((d for d in examenes.iterdir()
                     if d.is_dir() and normaliza(d.name) == "Cursos anteriores"), examenes)
    docs = []  # (grupo, orden, titulo, pdf)
    for f in practicas.glob("*.pdf"):
        m = re.match(r"Práctica (\d+) \((.*)\)\.pdf$", normaliza(f.name))
        if m:
            docs.append((0, int(m.group(1)), "Guiones de las prácticas semanales",
                         f"Práctica {m.group(1)}: {m.group(2)}", f))
    for orden, nombre in enumerate(ENUNCIADOS):
        f = buscar(practicas, nombre)
        if f:
            curso = re.search(r"(\d\d)-(\d\d)", nombre)
            docs.append((1, orden, "Enunciados de la práctica obligatoria",
                         f"Práctica obligatoria, curso 20{curso[1]}-20{curso[2]}", f))
    for f in examenes.glob("*.pdf"):
        n = normaliza(f.stem).lower()
        m = re.search(r"(mayo|junio|julio)[ -](\d{4})", n)
        if m:
            sol = "soluciones" in n
            docs.append((2, (int(m[2]), MESES[m[1]], sol), "Exámenes de cursos anteriores",
                         f"Examen de {m[1]} de {m[2]}" + (" (soluciones)" if sol else ""), f))
    docs.sort(key=lambda d: (d[0], d[1]))
    grupos = {}
    for _, _, grupo, titulo, f in docs:
        grupos.setdefault(grupo, []).append((titulo, f))
    return list(grupos.items())


def tabla(cabecera, filas):
    lineas = ["| " + " | ".join(cabecera) + " |", "|" + "---|" * len(cabecera)]
    lineas += ["| " + " | ".join(f) + " |" for f in filas]
    return "\n".join(lineas)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--guia", metavar="PDF")
    ap.add_argument("--externos", metavar="CARPETA")
    ap.add_argument("--swhid", metavar="SWHID")
    args = ap.parse_args()

    # ---- Apartados del libro: (titulo, [(nivel, titulo, pdf|None)], extras) ----
    # `extras` son las diapositivas propias que van tras el separador.
    secciones = []
    if args.guia:
        secciones.append(("Guía de estudio", [("Guía de estudio", pathlib.Path(args.guia))], []))
    else:
        print("AVISO: sin --guia, el libro no incluye la guia de estudio")
    secciones.append(("Presentaciones o transparencias", mazos(), []))
    if args.externos:
        grupos = externos(args.externos)
        secciones.append(("Ejercicios, problemas y pruebas de evaluación",
                          grupos, ["soluciones"]))
    else:
        print("AVISO: sin --externos, el libro no incluye ejercicios ni pruebas de evaluacion")
    secciones.append(("Programas de ordenador", [], ["programas"]))

    # ---- Numeracion de paginas e indice ----
    # Lineas del indice: (nivel, titulo, clave). Los PDF se cuentan por paginas.
    def paginas(pdf):
        return len(PdfReader(pdf).pages)

    lineas = []
    for titulo, contenido, _ in secciones:
        lineas.append((0, titulo, ("sec", titulo)))
        if titulo.startswith("Ejercicios"):
            lineas += [(1, g, ("grupo", g)) for g, _ in contenido]
        elif titulo.startswith("Presentaciones"):
            lineas += [(1, t, ("doc", str(p))) for t, p in contenido]
    n_indice = math.ceil(len(lineas) / LINEAS_POR_INDICE)
    ia_texto = (ROOT / "libro" / "declaracion-ia.md").read_text(encoding="utf-8").strip()
    if "PENDIENTE" in ia_texto:
        print("AVISO: libro/declaracion-ia.md aun no tiene la declaracion definitiva")

    # Paginas propias (portada.pdf): portada, licencia, IA, handle, indice, y luego
    # los separadores y extras en el orden de las secciones.
    propias_delante = 4 + n_indice
    inicio = {}
    pagina = propias_delante + 1
    for titulo, contenido, extras in secciones:
        inicio[("sec", titulo)] = pagina
        pagina += 1 + len(extras)
        if titulo.startswith("Ejercicios"):
            for grupo, docs in contenido:
                inicio[("grupo", grupo)] = pagina
                for _, pdf in docs:
                    pagina += paginas(pdf)
        elif contenido:
            for _, pdf in contenido:
                inicio[("doc", str(pdf))] = pagina
                pagina += paginas(pdf)
    total_propias = propias_delante + sum(1 + len(e) for _, _, e in secciones)

    # ---- Diapositivas propias ----
    md = ["---", 'title: "Desarrollo de Aplicaciones Distribuidas"',
          'subtitle: "Material docente en abierto"', "author:"]
    md += [f'  - "{a}"' for a in AUTORES]
    md += ["lang: es", f'date: "{FECHA}"', 'date-format: "MM-YYYY"',
           "# Las diapositivas de indice las escribe este script",
           "show-index: false", "---", ""]
    md += ["## Declaración sobre el uso de inteligencia artificial generativa", "", ia_texto, ""]
    md += ["## Acceso al material", "",
           "- El acceso a este material se encuentra en el siguiente enlace:", "",
           f"[Material Docente en Abierto]({HANDLE})", "", HANDLE, ""]
    for i in range(n_indice):
        parte = lineas[i * LINEAS_POR_INDICE:(i + 1) * LINEAS_POR_INDICE]
        filas = [(f"**{t}**" if n == 0 else t, str(inicio[k])) for n, t, k in parte]
        sufijo = f" ({i + 1}/{n_indice})" if n_indice > 1 else ""
        md += [f"## Índice de contenidos{sufijo}", "", tabla(["Contenido", "Página"], filas), ""]
    descripciones = {
        "Guía de estudio": "Guía de estudio de la asignatura.",
        "Presentaciones o transparencias":
            "Presentaciones de los temas 1 a 5, en el orden en que se imparten.",
        "Ejercicios, problemas y pruebas de evaluación":
            "Guiones de prácticas, enunciados de la práctica obligatoria y exámenes de "
            "cursos anteriores con sus soluciones.",
        "Programas de ordenador":
            f"El código fuente se deposita como fichero ZIP (`codigo-fuente.zip`) y está "
            f"disponible en el repositorio público {REPO}. Cada carpeta incluye un fichero "
            "README con sus instrucciones.",
    }
    for titulo, _, extras in secciones:
        md += [f"## {titulo}", "", descripciones[titulo], ""]
        if "soluciones" in extras:
            md += ["## Soluciones de los ejercicios de las transparencias", "",
                   "Los enunciados que aparecen en las transparencias tienen su solución en "
                   "el código fuente:", "",
                   tabla(["Tema", "Soluciones"], SOLUCIONES), ""]
        if "programas" in extras:
            md += ["## Programas de ordenador: contenido", "",
                   tabla(["Tema", "Contenido"], PROGRAMAS), ""]
            if args.swhid:
                md += [f"Archivo en Software Heritage: `{args.swhid}`", ""]
            else:
                print("AVISO: sin --swhid, no se indica el identificador de Software Heritage")
    PORTADA_QMD.write_text("\n".join(md), encoding="utf-8")

    fallos = exportar_pdf.exportar([(PORTADA_QMD, PORTADA_PDF, total_propias)])
    if fallos:
        sys.exit(f"ERROR al exportar la portada: {fallos}")
    propia = PdfReader(PORTADA_PDF)
    if len(propia.pages) != total_propias:
        sys.exit(f"portada.pdf tiene {len(propia.pages)} paginas y se esperaban {total_propias}: "
                 "alguna diapositiva ocupa mas de una pagina")

    # ---- Concatenacion ----
    libro = PdfWriter()
    libro.append(PORTADA_PDF, pages=(0, propias_delante), import_outline=False)
    for nombre, pagina in (("Portada", 0), ("Licencia", 1),
                           ("Declaración sobre el uso de IA", 2), ("Acceso al material", 3)):
        libro.add_outline_item(nombre, pagina)
    libro.add_outline_item("Índice de contenidos", 4)
    cursor = propias_delante  # siguiente pagina propia por usar
    for titulo, contenido, extras in secciones:
        n = len(libro.pages)
        libro.append(PORTADA_PDF, pages=(cursor, cursor + 1 + len(extras)), import_outline=False)
        cursor += 1 + len(extras)
        padre = libro.add_outline_item(titulo, n)

        def anadir(titulo_doc, pdf, parent):
            # El marcador se crea tras anadir las paginas a las que apunta
            n_doc = len(libro.pages)
            libro.append(pdf, import_outline=False)
            return libro.add_outline_item(titulo_doc, n_doc, parent=parent)

        if titulo.startswith("Ejercicios"):
            for grupo, docs in contenido:
                paginas_doc = []
                for t, pdf in docs:
                    paginas_doc.append((t, len(libro.pages)))
                    libro.append(pdf, import_outline=False)
                g = libro.add_outline_item(grupo, paginas_doc[0][1], parent=padre)
                for t, n_doc in paginas_doc:
                    libro.add_outline_item(t, n_doc, parent=g)
        else:
            for t, pdf in contenido:
                anadir(t, pdf, padre)
    libro.add_metadata({
        "/Title": "Materiales de la asignatura Desarrollo de Aplicaciones Distribuidas",
        "/Author": ", ".join(AUTORES),
        "/Subject": "Material docente en abierto de la Universidad Rey Juan Carlos. "
                    "Licencia CC BY-SA 4.0: https://creativecommons.org/licenses/by-sa/4.0/deed.es",
        "/Keywords": "CC BY-SA 4.0, acceso abierto, URJC, Desarrollo de Aplicaciones Distribuidas",
    })
    libro.page_mode = "/UseOutlines"
    BOOK.parent.mkdir(parents=True, exist_ok=True)
    destino = BOOK
    try:
        BOOK.unlink(missing_ok=True)
    except PermissionError:  # abierto en un visor de PDF
        destino = BOOK.with_name(BOOK.stem + "_nuevo.pdf")
        print(f"AVISO: {BOOK.name} esta abierto en otro programa; se escribe {destino.name}")
    with destino.open("wb") as f:
        libro.write(f)
    print(f"{destino.relative_to(ROOT)}: {len(libro.pages)} paginas, {destino.stat().st_size / 1e6:.1f} MB")


if __name__ == "__main__":
    main()
