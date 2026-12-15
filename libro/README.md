# Libro para el depósito en BURJC Digital

```bash
python tools/exportar_pdf.py      # un PDF por mazo en dist/pdf/
python tools/construir_libro.py   # dist/Desarrollo_de_Aplicaciones_Distribuidas.pdf
python tools/empaquetar.py        # dist/codigo-fuente.zip
```

Para incluir en el capítulo de ejercicios y prácticas los PDF de prácticas y exámenes que
se guardan fuera del repositorio (por ejemplo en OneDrive), pasa la carpeta que contiene
`Prácticas` y `Exámenes`:

```bash
python tools/construir_libro.py --externos "<carpeta del curso>"
```

El script copia esos PDF a `dist/externos/` (ignorado por git) y los añade al libro: guiones
semanales, enunciados de la práctica obligatoria (cursos 24-25 y 25-26) y exámenes de
mayo/junio con sus soluciones. Para cambiar la selección, edita `ENUNCIADOS` y
`externos()` en `tools/construir_libro.py`. Los PDF originales no se publican en el repositorio.

Hacen falta Python con `pypdf`, Quarto (incluye Typst) y Chrome o Edge.

El texto del libro está en [`libro.typ`](libro.typ). Los huecos sin completar aparecen
en el PDF marcados como **PENDIENTE**.

## Antes de depositar

- Comparar la portada y las primeras páginas con el modelo oficial de la convocatoria.
- Completar la guía de estudio, la declaración de uso de IA, los ejercicios y prácticas, y
  los materiales del aula virtual.
- Añadir el *handle* del depósito y el SWHID de Software Heritage.
- Preparar el ZIP de fuentes editables (transparencias, `libro.typ` y el proceso seguido
  con las herramientas de IA).
- Revisar la atribución de las imágenes de terceros.
