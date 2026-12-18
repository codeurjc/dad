# ia-ejem1-multiagente: la arquitectura de un gestor de VMs con tres agentes

Ejemplo del bloque 8 del tema 2.0 (desarrollo multiagente). Tres subagentes de Claude Code diseñan, sin escribir código, la arquitectura de **VMDC**, una aplicación para gestionar las máquinas virtuales de un centro de datos:

| Agente | Fichero | Qué hace | Escribe |
|---|---|---|---|
| planificador | `.claude/agents/planificador.md` | Convierte el encargo en requisitos, casos de uso y atributos de calidad | `docs/plan.md` |
| arquitecto | `.claude/agents/arquitecto.md` | Diseña la arquitectura y documenta las decisiones | `docs/arquitectura.md`, `docs/adr/` |
| revisor | `.claude/agents/revisor.md` | Revisa la arquitectura contra el plan y da un veredicto | `docs/revision.md` |

## Qué hay en la carpeta

```text
ia-ejem1-multiagente/
├── AGENTS.md                 # normas del proyecto y flujo de trabajo
├── CLAUDE.md                 # importa AGENTS.md (Claude Code lee CLAUDE.md)
├── PROMPT.md                 # el encargo y la petición que se le hace a Claude
├── .claude/
│   ├── agents/               # los tres subagentes
│   ├── skills/
│   │   ├── adr/              # cómo escribir un ADR
│   │   └── diagramas-c4/     # cómo dibujar diagramas C4 con Mermaid
│   ├── commands/
│   │   └── arquitectura.md   # /arquitectura: ejecuta PROMPT.md
│   └── settings.json         # permite escribir en docs/ sin preguntar
└── docs/                     # aquí aparece el resultado
```

## Cómo se ejecuta

Desde esta carpeta:

```bash
claude
```

Y dentro de Claude Code, cualquiera de las dos:

```text
/arquitectura
```

o pega el contenido de `PROMPT.md`.

Tarda unos minutos. Mientras tanto, `/agents` enseña los subagentes del proyecto y, en la conversación, se ve cuándo se lanza cada uno. Al final, `docs/` tiene el plan, la arquitectura, los ADR y la revisión.

Para repetirlo desde cero:

```bash
git clean -fdx docs/
```

## Qué mirar en clase

- Cada agente tiene **su contexto**: el revisor no ha visto cómo pensó el arquitecto, solo lee lo que escribió.
- Los agentes se comunican **por ficheros** (`docs/`), no por el chat.
- Los permisos son **mínimos**: el planificador y el revisor no pueden editar ficheros, solo crear el suyo.
- El planificador y el revisor usan un modelo más barato (`sonnet`) que el arquitecto (`opus`).
- Las **skills** (`adr` y `diagramas-c4`) fijan el formato que el arquitecto sigue y el revisor comprueba.
- Las **preguntas abiertas** de `docs/plan.md`: lo que el encargo no dice y la IA no puede adivinar.
