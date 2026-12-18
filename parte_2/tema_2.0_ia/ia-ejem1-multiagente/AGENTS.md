# VMDC: gestor de máquinas virtuales de un centro de datos

Este repositorio contiene **solo la arquitectura** de VMDC. No se escribe código: el resultado son documentos Markdown con diagramas Mermaid en `docs/`.

## Idioma y formato
- Todos los documentos en español, en Markdown.
- Diagramas en Mermaid (bloques ```mermaid), nunca imágenes.
- Frases cortas. Cada decisión, con su porqué.

## Tecnologías permitidas
Las de la asignatura Desarrollo de Aplicaciones Distribuidas:
- Servicios en Java con Spring Boot y APIs REST.
- MySQL (con JPA) como base de datos; Redis solo para caché o sesiones.
- Mensajería con RabbitMQ (colas y publicación/suscripción).
- Contenedores Docker desplegados en Kubernetes.
- Observabilidad con logs estructurados, métricas (Micrometer y Prometheus), trazas (OpenTelemetry) y Grafana.

Si hace falta algo que no está en la lista, se propone en un ADR y se justifica.

## Ficheros que se generan
| Fichero | Lo escribe | Contenido |
|---|---|---|
| `docs/plan.md` | planificador | Requisitos, casos de uso, atributos de calidad y preguntas abiertas |
| `docs/arquitectura.md` | arquitecto | Contexto, contenedores, componentes, datos, comunicación, despliegue y riesgos |
| `docs/adr/NNNN-titulo.md` | arquitecto | Una decisión de arquitectura por fichero |
| `docs/revision.md` | revisor | Problemas encontrados, por prioridad, y veredicto |

Ningún agente modifica los ficheros de otro: si algo está mal, lo dice en su propio documento.

## Flujo de trabajo
1. El agente **planificador** analiza el encargo y escribe `docs/plan.md`.
2. El agente **arquitecto** lee el plan y escribe `docs/arquitectura.md` y los ADR.
3. El agente **revisor** revisa la arquitectura contra el plan y escribe `docs/revision.md`.
4. Si la revisión tiene problemas **bloqueantes**, el arquitecto los corrige y el revisor vuelve a revisar. Como mucho, **dos vueltas**.
5. Al terminar, resume qué se ha generado y qué queda abierto.

El agente principal solo coordina: lanza los subagentes, les pasa las rutas de los ficheros y no escribe ningún documento de `docs/`.
