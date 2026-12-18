---
name: adr
description: Cómo escribir un registro de decisión de arquitectura (ADR). Úsala al documentar o revisar una decisión de arquitectura.
---
# Registros de decisión de arquitectura (ADR)

Un ADR por decisión, en `docs/adr/NNNN-titulo-en-minusculas.md`, numerados desde 0001.

Plantilla (formato de Michael Nygard):

```markdown
# NNNN. Título corto en forma de decisión

- Estado: propuesta | aceptada | sustituida por NNNN
- Fecha: AAAA-MM-DD

## Contexto
Qué problema hay que resolver y qué fuerzas hay en juego: requisitos, atributos de calidad del plan (cítalos por su nombre) y restricciones.

## Opciones consideradas
1. Opción A: una frase. A favor... En contra...
2. Opción B: ...

## Decisión
Qué se elige, en una o dos frases.

## Consecuencias
Qué mejora, qué empeora y qué hay que vigilar a partir de ahora.
```

Reglas:
- Siempre al menos **dos opciones** reales, con sus pros y sus contras.
- Las consecuencias incluyen lo **malo**, no solo lo bueno.
- Un ADR aceptado no se reescribe: si cambia la decisión, se crea uno nuevo que lo sustituye.
