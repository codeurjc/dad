"""Compone el libro de la asignatura con los PDF de las transparencias.

Antes hay que ejecutar tools/exportar_pdf.py.
"""
import json
import pathlib
import shutil
import subprocess
import sys

from pypdf import PdfReader

ROOT = pathlib.Path(__file__).resolve().parent.parent
PDFS = ROOT / "dist" / "pdf"
BOOK = ROOT / "dist" / "Desarrollo_de_Aplicaciones_Distribuidas.pdf"


def title(deck):
    for line in deck.read_text(encoding="utf-8").splitlines():
        if line.startswith("title:"):
            text = line.split(":", 1)[1].strip().strip('"')
            return text.split(": ", 1)[1] if text.startswith("Tema ") else text
    return deck.stem


def main():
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
