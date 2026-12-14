# Tema 4.2: Docker

Distintas formas de crear la imagen Docker de una aplicación Java.

## Transparencias

[`slides/docker.qmd`](slides/docker.qmd). Se generan con [Quarto](https://quarto.org) desde la raíz del repositorio (`quarto render`).

## Requisitos

Docker. JDK 25 y Maven (o el entorno de [`shell.nix`](../../shell.nix)).

## Ejemplos y ejercicios

| Proyecto | Contenido |
|---|---|
| [aplicacion-java-enunciado](aplicacion-java-enunciado) | Tablón de anuncios que sirve de punto de partida de los ejercicios |
| [ejemplo-1](ejemplo-1) | El tablón con un `Dockerfile` a partir del JAR (`jar.Dockerfile`) y otro en varias etapas (`multistage.Dockerfile`) |
| [ejemplo-2](ejemplo-2) | Aplicación Java de línea de comandos en un contenedor, con `ENTRYPOINT` y `CMD` |
| [ejer4](ejer4) | Imagen que compila la aplicación dentro del `Dockerfile`, en una sola etapa |
| [ejer5](ejer5) | Construcción en varias etapas |
| [ejer6](ejer6) | Imagen creada con Jib |
| [ejer7](ejer7) | Imagen creada con *buildpacks* (`create_image.sh`) |
| [ejer8](ejer8) | Imagen nativa creada con *buildpacks* (`create_image.sh`) |

## Cómo ejecutarlos

```bash
cd ejer5
docker build -t tablon .
docker run --rm -p 8080:8080 tablon
```

En `ejemplo-1` indica el fichero con `-f multistage.Dockerfile`.

## Licencia

El código se distribuye bajo licencia [Apache-2.0](../../LICENSE). Las transparencias, bajo [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/deed.es).
