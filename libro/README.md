# Libro para el depósito en BURJC Digital

El libro sigue el formato de los libros de otras asignaturas en abierto: **portada, licencia,
declaración de uso de IA, diapositiva con el handle del depósito e índice**, seguidos de los
PDF de cada apartado (guía de estudio, transparencias, ejercicios y pruebas de evaluación),
cada uno con una diapositiva separadora. Es una simple concatenación de PDF con marcadores.

Handle del depósito: <https://hdl.handle.net/10115/539417>

```bash
python tools/exportar_pdf.py      # un PDF por mazo en dist/pdf/
python tools/construir_libro.py \
    --externos "<carpeta del curso con Prácticas y Exámenes>" \
    [--guia "<guia-de-estudio.pdf>"] [--swhid swh:1:...]
                                  # dist/Desarrollo_de_Aplicaciones_Distribuidas.pdf
python tools/empaquetar.py        # dist/codigo-fuente.zip
```

Hacen falta Python con `pypdf`, Quarto y Chrome o Edge.

- Las diapositivas propias (portada, licencia, handle, índice con números de página y
  separadores) las genera el script en `libro/portada.qmd` (no se versiona) con el mismo
  estilo que el resto de mazos.
- La declaración de uso de IA se escribe en [`declaracion-ia.md`](declaracion-ia.md) y sale en
  la tercera página, como pide el Anexo VI. Mientras contenga `PENDIENTE`, el script avisa.
- `--externos`: los PDF de prácticas y exámenes viven fuera del repositorio (OneDrive) y se
  añaden tal cual, sin copiarlos aquí. La selección está en `ENUNCIADOS` y `externos()` de
  `tools/construir_libro.py`.
- `--guia`: sin guía de estudio el libro no incluye ese apartado.
- Si el PDF de salida está abierto en un visor, se escribe `..._nuevo.pdf` al lado.

## Antes de depositar

- Comparar la portada y las primeras páginas con el modelo oficial de la convocatoria.
- Redactar la declaración de uso de IA y la guía de estudio.
- Añadir el SWHID de Software Heritage (`--swhid`).
- Preparar el ZIP de fuentes editables (transparencias, `libro/` y el proceso seguido con las
  herramientas de IA).
- Revisar la atribución de las imágenes de terceros.
