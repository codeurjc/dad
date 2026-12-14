# Tema 2.5: Bases de datos SQL en Spring

Acceso a bases de datos relacionales con Spring Data JPA: entidades, relaciones, consultas, paginación e imágenes.

## Transparencias

[`slides/bd-spring.qmd`](slides/bd-spring.qmd). Se generan con [Quarto](https://quarto.org) desde la raíz del repositorio (`quarto render`).

## Requisitos

JDK 25 y Maven (o el entorno de [`shell.nix`](../../shell.nix)). Los ejemplos usan H2 en memoria salvo `bd_ejem20`, `bd_ejem21` y `bd_ejem22`, que necesitan MySQL.

## Ejemplos y ejercicios

| Proyecto | Contenido |
|---|---|
| [bd_ejem1](bd_ejem1) | Primer repositorio: operaciones sobre `Customer` sin interfaz web |
| [bd_ejem2](bd_ejem2) | API REST de *posts* guardados en base de datos |
| [bd_ejem3](bd_ejem3) | La API anterior con `orElseThrow` y un `@ControllerAdvice` para el error 404 |
| [bd_ejem4](bd_ejem4) | Gestión explícita de `Optional` y `ResponseEntity` |
| [bd_ejem5](bd_ejem5) | Relación 1:1 unidireccional entre estudiante y proyecto |
| [bd_ejem6](bd_ejem6) | Relación 1:1 con operaciones en cascada |
| [bd_ejem7](bd_ejem7) | Relación 1:1 bidireccional, con `@JsonView` |
| [bd_ejem8](bd_ejem8) | Relación 1:N unidireccional entre equipo y jugadores |
| [bd_ejem9](bd_ejem9) | Relación 1:N con cascada entre blog y comentarios |
| [bd_ejem10](bd_ejem10) | Relación 1:N bidireccional entre equipo y jugadores |
| [bd_ejem11](bd_ejem11) | Relación bidireccional entre *posts* y comentarios, con cascada y `orphanRemoval` |
| [bd_ejem12](bd_ejem12) | Relación N:M entre jugadores y equipos |
| [bd_ejem13](bd_ejem13) | Consultas derivadas del nombre del método |
| [bd_ejem14](bd_ejem14) | Consultas con `@Query` sobre una relación N:M |
| [bd_ejem15](bd_ejem15) | Variante de `bd_ejem11` para las consultas |
| [bd_ejem16](bd_ejem16) | Consultas JPQL sobre torneos, partidos y equipos |
| [bd_ejem17](bd_ejem17) | Consultas dinámicas con Querydsl |
| [bd_ejem18](bd_ejem18) | Paginación con `Pageable` |
| [bd_ejem19](bd_ejem19) | Paginación y ordenación, con serialización propia de la página a JSON |
| [bd_ejem20](bd_ejem20) | Paginación sobre MySQL, validando el esquema |
| [bd_ejem21](bd_ejem21) | *Posts* y comentarios en MySQL con capa de servicio y datos de ejemplo |
| [bd_ejem22](bd_ejem22) | Imágenes guardadas en la base de datos (MySQL) |
| [bd_ejer1](bd_ejer1) | Solución del ejercicio 1: la API de *items* con base de datos |
| [bd_ejer2](bd_ejer2) | Solución del ejercicio 2: tablón de *posts* con paginación |

## Cómo ejecutarlos

```bash
cd bd_ejem2
mvn spring-boot:run
```

La aplicación escucha en <http://localhost:8080>.

Para `bd_ejem20`, `bd_ejem21` y `bd_ejem22`, arranca antes MySQL:

```bash
docker run --rm -e MYSQL_ROOT_PASSWORD=password -e MYSQL_DATABASE=posts -p 3306:3306 mysql:9.6
```

## Licencia

El código se distribuye bajo licencia [Apache-2.0](../../LICENSE). Las transparencias, bajo [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/deed.es).
