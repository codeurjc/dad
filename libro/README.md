# Libro para el depósito en BURJC Digital

```bash
python tools/exportar_pdf.py      # un PDF por mazo en dist/pdf/
python tools/construir_libro.py   # dist/Desarrollo_de_Aplicaciones_Distribuidas.pdf
python tools/empaquetar.py        # dist/codigo-fuente.zip
```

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
