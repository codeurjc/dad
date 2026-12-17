# Tareas pendientes

## Resolver el solape entre el tema 1.1 y el 5.5 (bases de datos distribuidas)

El [tema 1.1](parte_1/tema_1.1_introduccion/slides/introduccion.qmd) incluye, desde que absorbió el antiguo tema 1.5 de fundamentos, las secciones «Consistencia» y «Replicación». Gran parte de ese contenido vuelve a aparecer en el [tema 5.5](parte_5/tema_5.5_bd_distribuidas/slides/bd-distribuidas.qmd):

| Contenido | 1.1 Introducción | 5.5 Bases de datos distribuidas |
|---|---|---|
| Teorema CAP | Formulación precisa (Gilbert y Lynch) y PACELC | Versión más antigua y menos precisa, con un ejemplo |
| Modelos de consistencia | Visión general y linealizabilidad | En detalle con notación W/R: estricta, secuencial, causal, FIFO y débil, y los centrados en el cliente |
| Lecturas desactualizadas | *Read-your-writes* y lecturas monótonas | Las mismas, en la consistencia centrada en el cliente |
| Replicación | Síncrona/asíncrona, quórums, almacén sin líder y particionado | Topologías primario/secundario |

También hay solape con el [tema 5.3](parte_5/tema_5.3_replicacion/slides/replicacion.qmd) (primario/secundario y *sharding*).

Hay que decidir qué se explica en cada tema y quitar o resumir lo repetido. Por ejemplo, el 1.1 puede presentar el problema y dejar el detalle para el 5.5, o al revés, de modo que el 5.5 remita al 1.1 para CAP. Después hay que actualizar el informe y los diagramas de dependencias del README.
