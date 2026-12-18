# Tareas pendientes

## Integrar los fundamentos dentro del tema 5.5 (bases de datos distribuidas)

La parte de fundamentos que estaba en el tema 1.1 (desde «Modelos de fallo y de red» hasta el ejercicio y las referencias) se ha movido, tal cual, al final del [tema 5.5](parte_5/tema_5.5_bd_distribuidas/slides/bd-distribuidas.qmd), con sus ejemplos (`fund-ejem1` a `fund-ejem3`) y su ejercicio (`fund-ejer1`). El mazo tiene ahora dos partes que se solapan:

| Contenido | Parte original del 5.5 (Impress) | Parte de fundamentos (antes en el 1.1) |
|---|---|---|
| Teorema CAP | Versión más antigua y menos precisa, con un ejemplo | Formulación precisa (Gilbert y Lynch) y PACELC |
| Modelos de consistencia | En detalle con notación W/R: estricta, secuencial, causal, FIFO y débil, y los centrados en el cliente | Visión general y linealizabilidad |
| Lecturas desactualizadas | *Read-your-writes* y lecturas monótonas, en la consistencia centrada en el cliente | Las mismas |
| Replicación | Topologías primario/secundario | Síncrona/asíncrona, quórums, almacén sin líder y particionado |

También hay solape con el [tema 5.3](parte_5/tema_5.3_replicacion/slides/replicacion.qmd) (primario/secundario y *sharding*).

Hay que reordenar el mazo y fundir o quitar lo repetido. Por ejemplo, se pueden poner primero los modelos de fallo y el tiempo, luego una sola sección de consistencia (con CAP y PACELC), y después la replicación y el consenso. Después hay que actualizar el informe y los diagramas de dependencias del README.
