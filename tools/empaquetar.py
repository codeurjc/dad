"""Genera dist/codigo-fuente.zip con el codigo versionado de los temas del temario."""
import pathlib
import subprocess
import zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
EXTRA = ["LICENSE", "SOFTWARE.md"]


def main():
    listed = subprocess.check_output(["git", "ls-files", "-z", "parte_*"], cwd=ROOT).decode("utf-8")
    files = [f for f in listed.split("\0") if f and "/slides/" not in f]
    target = ROOT / "dist" / "codigo-fuente.zip"
    target.parent.mkdir(exist_ok=True)
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as archive:
        for name in EXTRA + files:
            archive.write(ROOT / name, name)
    print(f"{target.relative_to(ROOT)}: {len(EXTRA) + len(files)} ficheros, "
          f"{target.stat().st_size / 1e6:.1f} MB")


if __name__ == "__main__":
    main()
