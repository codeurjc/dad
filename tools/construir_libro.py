"""Compone el libro de la asignatura con los PDF de las transparencias.

Antes hay que ejecutar tools/exportar_pdf.py.

Opcionalmente se incorporan al capitulo de ejercicios y practicas los PDF de
practicas y examenes que viven fuera del repositorio:

    python tools/construir_libro.py --externos "<carpeta con Practicas y Examenes>"

Los PDF se copian a dist/externos/ (ignorado por git) y no entran en el
repositorio. Sin --externos el capitulo conserva su aviso de pendiente.
"""
import argparse
import json
import pathlib
import re
import shutil
import subprocess
import sys
import unicodedata

from pypdf import PdfReader

ROOT = pathlib.Path(__file__).resolve().parent.parent
PDFS = ROOT / "dist" / "pdf"
BOOK = ROOT / "dist" / "Desarrollo_de_Aplicaciones_Distribuidas.pdf"
EXTERNOS = ROOT / "dist" / "externos"
MESES = {"mayo": 5, "junio": 6, "julio": 7}
# Enunciados de la practica obligatoria que se incluyen (se omite la variante
# `_MICHEL`, que repite la del curso 25-26).
ENUNCIADOS = ("Enunciado Práctica obligatoria-24-25 v2.pdf",
              "Enunciado Práctica obligatoria-25-26.pdf")


def normaliza(texto):
    return unicodedata.normalize("NFC", texto)


def ascii_slug(texto):
    t = unicodedata.normalize("NFKD", texto).encode("ascii", "ignore").decode()
    return re.sub(r"[^A-Za-z0-9]+", "_", t).strip("_").lower()


def buscar(carpeta, nombre):
    """Busca un nombre de fichero sin depender de la normalizacion Unicode."""
    for f in carpeta.iterdir():
        if normaliza(f.name) == normaliza(nombre):
            return f
    return None


def externos(origen):
    """Copia a dist/externos los PDF de practicas y examenes y los describe."""
    origen = pathlib.Path(origen)
    carpetas = {normaliza(d.name): d for d in origen.iterdir() if d.is_dir()}
    practicas = carpetas.get("Prácticas")
    examenes = carpetas.get("Exámenes")
    if not practicas or not examenes:
        sys.exit(f"{origen} debe contener las carpetas 'Prácticas' y 'Exámenes'")
    examenes = next((d for d in examenes.iterdir()
                     if d.is_dir() and normaliza(d.name) == "Cursos anteriores"),
                    examenes)
    shutil.rmtree(EXTERNOS, ignore_errors=True)
    EXTERNOS.mkdir(parents=True)

    grupos = []  # (grupo, titulo, pdf)
    for f in practicas.glob("*.pdf"):
        m = re.match(r"Práctica (\d+) \((.*)\)\.pdf$", normaliza(f.name))
        if m:
            grupos.append((0, int(m.group(1)), "Guiones de las prácticas semanales",
                           f"Práctica {m.group(1)}: {m.group(2)}", f))
    for orden, nombre in enumerate(ENUNCIADOS):
        f = buscar(practicas, nombre)
        if f:
            curso = re.search(r"(\d\d-\d\d)", nombre).group(1)
            grupos.append((1, orden, "Enunciados de la práctica obligatoria",
                           f"Práctica obligatoria, curso 20{curso[:2]}-20{curso[3:]}", f))
    for f in examenes.glob("*.pdf"):
        n = normaliza(f.stem).lower()
        m = re.search(r"(mayo|junio|julio)[ -](\d{4})", n)
        if not m:
            continue
        sol = "soluciones" in n
        titulo = f"Examen de {m.group(1)} de {m.group(2)}" + (" (soluciones)" if sol else "")
        grupos.append((2, (int(m.group(2)), MESES[m.group(1)], sol),
                       "Exámenes de cursos anteriores", titulo, f))
    grupos.sort(key=lambda g: (g[0], g[1]))

    lista = []
    for _, _, grupo, titulo, f in grupos:
        destino = EXTERNOS / (ascii_slug(titulo) + ".pdf")
        shutil.copyfile(f, destino)
        lista.append({"grupo": grupo, "titulo": titulo,
                      "fichero": "/" + destino.relative_to(ROOT).as_posix(),
                      "paginas": len(PdfReader(destino).pages)})
    return lista


def title(deck):
    for line in deck.read_text(encoding="utf-8").splitlines():
        if line.startswith("title:"):
            text = line.split(":", 1)[1].strip().strip('"')
            return text.split(": ", 1)[1] if text.startswith("Tema ") else text
    return deck.stem


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--externos", metavar="CARPETA",
                    help="carpeta con 'Prácticas' y 'Exámenes' (por ejemplo la de OneDrive)")
    args = ap.parse_args()
    lista = externos(args.externos) if args.externos else []
    (ROOT / "libro" / "externos.json").write_text(
        json.dumps(lista, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    if lista:
        print(f"{len(lista)} PDF externos, {sum(d['paginas'] for d in lista)} paginas")
    decks = []
    for deck in sorted(ROOT.glob("parte_*/*/slides/*.qmd")):
        topic = deck.parents[1].name.split("_")[1]
        pdf = PDFS / f"{topic}_{deck.stem}.pdf"
        if not pdf.exists():
            sys.exit(f"Falta {pdf.name}: ejecuta antes tools/exportar_pdf.py")
        decks.append({"tema": topic, "titulo": title(deck), "deck": deck.stem,
                      "fichero": f"/dist/pdf/{pdf.name}",
                      "paginas": len(PdfReader(pdf).pages)})
    # Orden de explicacion dentro del tema 2.3
    order = {"rest": 0, "json": 1, "clientes-rest": 2}
    decks.sort(key=lambda d: (d["tema"], order.get(d["deck"], 0)))
    (ROOT / "libro" / "mazos.json").write_text(
        json.dumps(decks, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    subprocess.run([shutil.which("quarto"), "typst", "compile", "--root", str(ROOT),
                    str(ROOT / "libro" / "libro.typ"), str(BOOK)], check=True)
    print(f"{BOOK.relative_to(ROOT)}: {len(PdfReader(BOOK).pages)} paginas, "
          f"{BOOK.stat().st_size / 1e6:.1f} MB")


if __name__ == "__main__":
    main()
