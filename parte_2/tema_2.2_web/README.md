# Tema 2.2: Aplicaciones web con Spring

Aplicaciones web con Spring MVC y plantillas Mustache: formularios, inyección de dependencias, sesiones e imágenes.

## Transparencias

[`slides/web.qmd`](slides/web.qmd). Se generan con [Quarto](https://quarto.org) desde la raíz del repositorio (`quarto render`).

## Requisitos

JDK 25 y Maven (o el entorno de [`shell.nix`](../../shell.nix)).

## Ejemplos y ejercicios

| Proyecto | Contenido |
|---|---|
| [web_ejem1](web_ejem1) | Controlador que genera una página de saludo con una plantilla Mustache |
| [web_ejem2](web_ejem2) | Plantillas Mustache: listas, objetos, fragmentos de cabecera y pie, atributos comunes y *logs* |
| [web_ejem3](web_ejem3) | Proceso de formularios y enlaces desde una página estática |
| [web_ejem4](web_ejem4) | Inyección de dependencias de un componente en el controlador |
| [web_ejem5](web_ejem5) | Segundo ejemplo de inyección de dependencias |
| [web_ejem6](web_ejem6) | Datos de cada usuario con `HttpSession` |
| [web_ejem7](web_ejem7) | Datos de cada usuario con un componente específico de sesión |
| [web_ejem8](web_ejem8) | Subida, visualización y descarga de una imagen |
| [web_ejem8b](web_ejem8b) | Variante del anterior que gestiona varias imágenes por nombre |
| [web_ejer1](web_ejer1) | Solución del ejercicio 1: formulario para enviar anuncios |
| [web_ejer1b](web_ejer1b) | Variante del ejercicio 1 que recibe el anuncio como un objeto |
| [web_ejer2](web_ejer2) | Solución del ejercicio 2: enlaces con parámetros a un mismo controlador |
| [web_ejer3](web_ejer3) | Solución del ejercicio 3: la información viaja en la propia URL |
| [web_ejer3_devtools](web_ejer3_devtools) | Ejercicio 3 con Spring Boot DevTools |
| [web_ejer4](web_ejer4) | Solución del ejercicio 4: tablón de mensajes |
| [web_ejer5](web_ejer5) | Solución del ejercicio 5: tablón separado en controlador y servicio |
| [web_ejer6](web_ejer6) | Solución del ejercicio 6: tablón con sesión de usuario |
| [web_ejer7](web_ejer7) | Solución del ejercicio 7: tablón con imágenes |

## Cómo ejecutarlos

```bash
cd web_ejem1
mvn spring-boot:run
```

La aplicación escucha en <http://localhost:8080>.

## Licencia

El código se distribuye bajo licencia [Apache-2.0](../../LICENSE). Las transparencias, bajo [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/deed.es).
