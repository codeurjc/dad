# Tema 2.3: APIs REST con Spring

APIs REST, conversión entre objetos y JSON, clientes REST y documentación OpenAPI.

## Transparencias

[`slides/clientes-rest.qmd`](slides/clientes-rest.qmd), [`slides/json.qmd`](slides/json.qmd), [`slides/rest.qmd`](slides/rest.qmd). Se generan con [Quarto](https://quarto.org) desde la raíz del repositorio (`quarto render`).

## Requisitos

JDK 25 y Maven (o el entorno de [`shell.nix`](../../shell.nix)). Los clientes de Google Books necesitan conexión a Internet.

## Ejemplos y ejercicios

| Proyecto | Contenido |
|---|---|
| [rest-front-ejem1](rest-front-ejem1) | Página web que consulta la API de Google Books con AJAX (jQuery) |
| [rest-front-ejem2](rest-front-ejem2) | Segundo ejemplo de cliente web de la API de Google Books |
| [rest_ejem1](rest_ejem1) | API REST de *posts* en memoria, con colección de Postman |
| [rest_ejem2](rest_ejem2) | La misma API con la ruta común en `@RequestMapping` |
| [rest_ejem3](rest_ejem3) | API de libros y autores relacionados |
| [rest_ejem4](rest_ejem4) | Referencias circulares en JSON resueltas con `@JsonIgnore` |
| [rest_ejem5](rest_ejem5) | Selección de los atributos del JSON con `@JsonView` |
| [rest_ejem6](rest_ejem6) | `@JsonView` con vistas combinadas para listados y detalle |
| [rest_ejem7](rest_ejem7) | Cliente REST en el servidor con `RestTemplate` y clases para la respuesta |
| [rest_ejem8](rest_ejem8) | Cliente con `RestTemplate` que recorre el JSON como árbol |
| [rest_ejem9](rest_ejem9) | Cliente REST declarativo con OpenFeign |
| [rest_ejem10](rest_ejem10) | API de *posts* documentada con OpenAPI (springdoc) |
| [rest_ejem11](rest_ejem11) | API de *posts* con imágenes, documentada con OpenAPI |
| [rest_ejer1](rest_ejer1) | Solución del ejercicio 1: API REST de *items* con cliente web y colección de Postman |

## Cómo ejecutarlos

```bash
cd rest_ejem1
mvn spring-boot:run
```

La aplicación escucha en <http://localhost:8080>.

Los clientes `rest-front-*` se abren directamente en el navegador (`index.html`).

## Licencia

El código se distribuye bajo licencia [Apache-2.0](../../LICENSE). Las transparencias, bajo [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/deed.es).
