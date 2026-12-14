# Tema 2.6: Construcción y despliegue

Empaquetado de una aplicación Spring Boot como JAR y configuración al desplegarla.

## Transparencias

[`slides/despliegue.qmd`](slides/despliegue.qmd). Se generan con [Quarto](https://quarto.org) desde la raíz del repositorio (`quarto render`).

## Requisitos

JDK 25 y Maven (o el entorno de [`shell.nix`](../../shell.nix)).

## Ejemplos y ejercicios

| Proyecto | Contenido |
|---|---|
| [despliegue_ejem1](despliegue_ejem1) | Construcción del JAR y cambio de parámetros al arrancarlo |
| [despliegue_ejem2](despliegue_ejem2) | Perfiles `dev` (H2) y `prod` (MySQL) |

## Cómo ejecutarlos

```bash
cd despliegue_ejem1
mvn package
java -jar target/*.jar --server.port=8081
```

El perfil se elige con `-Dspring.profiles.active=dev` o `prod`.

## Licencia

El código se distribuye bajo licencia [Apache-2.0](../../LICENSE). Las transparencias, bajo [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/deed.es).
