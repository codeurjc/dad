# Tema 2.0: Desarrollo software con IA

Transparencias «¿Cómo se desarrolla software con IA en octubre de 2026?», de Micael Gallego, convertidas a Quarto y ampliadas con un bloque de desarrollo multiagente.

Están en [`slides/ia.qmd`](slides/ia.qmd). Usan su propio diseño (1920×1080, `theme.scss`, `deck.css` y `pageno.html`), no la plantilla codeurjc:

```bash
cd slides
quarto render ia.qmd     # genera ia.html
```

La carpeta `original/`, que no se versiona, guarda la exportación original (HTML y PDF) y las herramientas de conversión.

## Ejemplos

| Proyecto | Contenido |
|---|---|
| [ia-ejem1-multiagente](ia-ejem1-multiagente) | Planificador, arquitecto y revisor de Claude Code diseñan la arquitectura de un gestor de VMs de un centro de datos (solo la arquitectura, sin código) |
