# Programas de ordenador de la asignatura

Índice del código de "Desarrollo de Aplicaciones Distribuidas" (Grado en Ingeniería de Computadores, ETSII, URJC). Cada carpeta tiene un README con sus proyectos y cómo ejecutarlos.

| Tema | Contenido | Carpeta |
|---|---|---|
| 1.1 | Introducción: relojes, quórums y consenso | [`parte_1/tema_1.1_introduccion`](parte_1/tema_1.1_introduccion) |
| 1.3 | Domain-Driven Design | [`parte_1/tema_1.3_ddd`](parte_1/tema_1.3_ddd) |
| 2.2 | Aplicaciones web con Spring | [`parte_2/tema_2.2_web`](parte_2/tema_2.2_web) |
| 2.3 | APIs REST | [`parte_2/tema_2.3_rest`](parte_2/tema_2.3_rest) |
| 2.5 | Bases de datos SQL | [`parte_2/tema_2.5_db`](parte_2/tema_2.5_db) |
| 2.6 | Construcción y despliegue | [`parte_2/tema_2.6_despliegue`](parte_2/tema_2.6_despliegue) |
| 3.1 | Mensajes | [`parte_3/tema_3.1_colas`](parte_3/tema_3.1_colas) |
| 3.2 | Arquitecturas dirigidas por eventos | [`parte_3/tema_3.2_eventos`](parte_3/tema_3.2_eventos) |
| 4.2 | Docker | [`parte_4/tema_4.2`](parte_4/tema_4.2) |
| 4.3 | Imágenes y Docker Compose | [`parte_4/tema_4.3`](parte_4/tema_4.3) |
| 4.4 | Kubernetes | [`parte_4/tema_4.4_kubernetes`](parte_4/tema_4.4_kubernetes) |
| 5.1–5.4, 5.6 | Arquitecturas escalables y pruebas de carga | [`parte_5`](parte_5) |
| 5.5 | Balanceo de carga y elasticidad | [`parte_5/tema_5.5_balanceo`](parte_5/tema_5.5_balanceo) |
| 5.8 | Observabilidad | [`parte_5/tema_5.8_observabilidad`](parte_5/tema_5.8_observabilidad) |

## Paquete de código fuente

```bash
python tools/empaquetar.py
```

Genera `dist/codigo-fuente.zip` con el código versionado de los temas del temario.

## Licencia

[Apache-2.0](LICENSE).
