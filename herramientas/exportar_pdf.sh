#!/usr/bin/env bash
# Renderiza las transparencias, las exporta a PDF, comprueba que salen bien y
# deja un PDF por presentación en slides-pdfs/, con el orden del curso en el nombre.
#
# Uso, desde la raíz o desde cualquier sitio:
#   herramientas/exportar_pdf.sh
#
# Pasos:
#   1. quarto render (todas las presentaciones, como dice _quarto.yml);
#   2. vacía slides-pdfs/;
#   3. exporta y comprueba cada presentación con exportar_pdf.mjs, en el orden del
#      curso, y deja el PDF en slides-pdfs/ con este nombre:
#        NN-guia.pdf                          la guía de la asignatura
#        NN-tema<X.Y>-<presentación>.pdf      un tema (2.3.1, 2.3.2... si tiene varias)
#        NN-complementario-<presentación>.pdf el material complementario, al final
#      donde NN es la posición en el curso (01, 02...).
#
# exportar_pdf.mjs (Node 22 o posterior, sin dependencias) maneja Chromium por
# DevTools: espera a reveal.js, a las fuentes y a las imágenes, comprueba el DOM de
# impresión y el PDF (una página por transparencia, todas iguales y en 16:9),
# reintenta y, si un PDF sigue mal, lo borra. Los solapes y lo que se sale de la
# página son avisos: el PDF se queda, pero cuentan como fallo.
# El script termina con error si falla el render, si una presentación no sale o
# tiene avisos, o si no hay tantos PDF como presentaciones.
# Chromium se elige con la variable CHROME (por defecto, chromium).
set -euo pipefail
cd "$(dirname "$0")/.."

# Orden de las presentaciones de un tema que tiene varias (el del README).
declare -A SUBTEMA=([2.3/rest]=1 [2.3/json]=2 [2.3/clientes-rest]=3)

quarto render

# Presentaciones: los .qmd de las carpetas slides/ que renderiza _quarto.yml
# (los que empiezan por _ son trozos que se incluyen en otros).
claves=()
while IFS= read -r -d '' qmd; do
  nombre=$(basename "$qmd" .qmd)
  case $qmd in
    guia/*) clave="0 0 0 $nombre"; etiqueta=guia ;;
    parte_*/tema_*/slides/*)
      [[ $qmd =~ ^parte_[0-9]+/tema_([0-9]+)\.([0-9]+)[^/]*/slides/ ]] || { echo "ERROR  no sé en qué tema va $qmd" >&2; exit 1; }
      tema=${BASH_REMATCH[1]}.${BASH_REMATCH[2]}
      hermanas=$(find "$(dirname "$qmd")" -maxdepth 1 -name '*.qmd' ! -name '_*' | wc -l)
      if [ "$hermanas" -gt 1 ]; then
        sub=${SUBTEMA[$tema/$nombre]:-}
        [ -n "$sub" ] || { echo "ERROR  el tema $tema tiene varias presentaciones: añade $nombre a SUBTEMA en $0" >&2; exit 1; }
        clave="1 ${BASH_REMATCH[1]} ${BASH_REMATCH[2]} $sub"; etiqueta=tema$tema.$sub-$nombre
      else
        clave="1 ${BASH_REMATCH[1]} ${BASH_REMATCH[2]} 0"; etiqueta=tema$tema-$nombre
      fi ;;
    material_complementario/*) clave="2 0 0 $nombre"; etiqueta=complementario-$nombre ;;
    *) continue ;;
  esac
  claves+=("$clave"$'\t'"$etiqueta"$'\t'"${qmd%.qmd}.html")
done < <(find guia parte_* material_complementario -path '*/slides/*.qmd' ! -name '_*' -print0)
[ ${#claves[@]} -gt 0 ] || { echo "No hay presentaciones" >&2; exit 1; }

rm -rf slides-pdfs
mkdir -p slides-pdfs
pares=()
n=0
while IFS=$'\t' read -r _ etiqueta html; do
  n=$((n + 1))
  [ -f "$html" ] || { echo "ERROR  falta $html: ¿ha fallado el render?" >&2; exit 1; }
  pares+=("$html" "$(printf 'slides-pdfs/%02d-%s.pdf' "$n" "$etiqueta")")
done < <(printf '%s\n' "${claves[@]}" | sort -t$'\t' -k1,1V)

estado=0
node herramientas/exportar_pdf.mjs "${pares[@]}" || estado=$?

hechos=$(find slides-pdfs -name '*.pdf' | wc -l)
echo "$hechos PDF de $n presentaciones en slides-pdfs/"
[ "$hechos" -eq "$n" ] || estado=1
exit "$estado"
