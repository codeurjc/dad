"""Genera un PDF por cada mazo del temario en dist/pdf/.

Renderiza con Quarto e imprime con Chrome o Edge en modo sin ventana.
Uso: python tools/exportar_pdf.py [filtro]
La variable CHROME indica otro navegador basado en Chromium.
"""
import functools
import http.server
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import threading

from pypdf import PdfReader

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / "dist" / "pdf"


def browser():
    candidates = [
        os.environ.get("CHROME"),
        shutil.which("chromium"),
        shutil.which("google-chrome"),
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    ]
    for candidate in candidates:
        if candidate and pathlib.Path(candidate).exists():
            return candidate
    sys.exit("No encuentro Chrome ni Edge: define la variable CHROME")


class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


def exportar(trabajos):
    """Renderiza e imprime a PDF una lista de (mazo.qmd, destino.pdf[, paginas]).

    Si se indica `paginas`, se reintenta hasta obtener exactamente esas.

    Devuelve la lista de fallos como (nombre, motivo)."""
    handler = functools.partial(Quiet, directory=str(ROOT))
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    exe = browser()
    failed = []
    for deck, pdf, *esperadas in trabajos:
        pdf.parent.mkdir(parents=True, exist_ok=True)
        pdf.unlink(missing_ok=True)
        render = subprocess.run([shutil.which("quarto"), "render", str(deck)], cwd=ROOT,
                                capture_output=True, encoding="utf-8", errors="replace")
        if render.returncode:
            failed.append((deck.name, render.stderr[-500:]))
            continue
        page = deck.with_suffix(".html").relative_to(ROOT).as_posix()
        url = f"http://127.0.0.1:{server.server_address[1]}/{page}?print-pdf"
        # A veces el navegador imprime antes de que la presentacion este lista y
        # sale una sola pagina en blanco: se reintenta (los mazos de una sola
        # diapositiva no tienen esa comprobacion).
        for _ in range(5 if esperadas else 3):
            with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as profile:
                subprocess.run([exe, "--headless=new", "--disable-gpu",
                                f"--user-data-dir={profile}", "--no-pdf-header-footer",
                                "--virtual-time-budget=30000",
                                "--run-all-compositor-stages-before-draw",
                                f"--print-to-pdf={pdf}", url],
                               capture_output=True, timeout=240)
            if pdf.exists() and (len(PdfReader(pdf).pages) == esperadas[0] if esperadas
                                 else len(PdfReader(pdf).pages) > 1):
                print(f"{pdf.name}: {pdf.stat().st_size / 1e6:.1f} MB", flush=True)
                break
        else:
            failed.append((deck.name, "el navegador no genero un PDF completo"))
    server.shutdown()
    return failed


def main():
    wanted = sys.argv[1] if len(sys.argv) > 1 else ""
    decks = [d for d in sorted(ROOT.glob("parte_*/*/slides/*.qmd")) if wanted in d.as_posix()]
    trabajos = [(d, OUT / f"{d.parents[1].name.split('_')[1]}_{d.stem}.pdf") for d in decks]
    failed = exportar(trabajos)
    for name, reason in failed:
        print(f"ERROR {name}: {reason}")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
