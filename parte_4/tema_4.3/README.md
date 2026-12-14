# Tema 4.3: Creación de imágenes y aplicaciones con varios contenedores

Aplicaciones formadas por varios contenedores, orquestadas con Docker Compose.

## Transparencias

[`slides/imagenes-docker.qmd`](slides/imagenes-docker.qmd). Se generan con [Quarto](https://quarto.org) desde la raíz del repositorio (`quarto render`).

## Requisitos

Docker con Docker Compose.

## Ejemplos y ejercicios

| Proyecto | Contenido |
|---|---|
| [ejemplo-0-drupal](ejemplo-0-drupal) | Drupal y su base de datos |
| [ejemplo-1](ejemplo-1) | Productor y consumidor comunicados con RabbitMQ |
| [ejemplo-2](ejemplo-2) | Tablón de anuncios con MySQL; la aplicación espera a que la base de datos esté lista |
| [ejemplo-3](ejemplo-3) | Lo mismo esperando con un `healthcheck` de Compose |
| [ejercicio-1-enunciado](ejercicio-1-enunciado) | Aplicación de partida del ejercicio 1 |
| [ejercicio-1](ejercicio-1) | Solución del ejercicio 1, con `healthcheck` o con `restart: on-failure` |

## Cómo ejecutarlos

```bash
cd ejemplo-3
docker compose up
```

En `ejercicio-1` las alternativas se eligen con `-f docker-compose-healthcheck.yml` o `-f docker-compose-restart-on-failure.yml`.

## Licencia

El código se distribuye bajo licencia [Apache-2.0](../../LICENSE). Las transparencias, bajo [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/deed.es).
