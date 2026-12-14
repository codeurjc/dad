# Tema 3.1: Comunicación de aplicaciones mediante mensajes

Productores y consumidores de mensajes con RabbitMQ y Spring AMQP.

## Transparencias

[`slides/mensajes.qmd`](slides/mensajes.qmd). Se generan con [Quarto](https://quarto.org) desde la raíz del repositorio (`quarto render`).

## Requisitos

JDK 25 y Maven (o el entorno de [`shell.nix`](../../shell.nix)). Un servidor RabbitMQ.

## Ejemplos y ejercicios

| Proyecto | Contenido |
|---|---|
| [comunicacion-rabbitmq-ejem1-producer](comunicacion-rabbitmq-ejem1-producer) | Productor de mensajes de texto |
| [comunicacion-rabbitmq-ejem1-consumer](comunicacion-rabbitmq-ejem1-consumer) | Consumidor de la cola `messages` |
| [comunicacion-rabbitmq-ejem2-producer](comunicacion-rabbitmq-ejem2-producer) | Productor de mensajes en formato JSON |
| [comunicacion-rabbitmq-ejem2-consumer](comunicacion-rabbitmq-ejem2-consumer) | Consumidor de mensajes JSON |
| [comunicacion-rabbitmq-ejem3-client](comunicacion-rabbitmq-ejem3-client) | API REST que pide por mensaje la creación de *items* y recibe la respuesta |
| [comunicacion-rabbitmq-ejem3-service](comunicacion-rabbitmq-ejem3-service) | Servicio que atiende las peticiones y responde por otra cola |

## Cómo ejecutarlos

```bash
docker run --rm -p 5672:5672 -p 15672:15672 rabbitmq:4-management
```

Después, en dos terminales, `mvn spring-boot:run` en el consumidor (o servicio) y en el productor (o cliente).

## Licencia

El código se distribuye bajo licencia [Apache-2.0](../../LICENSE). Las transparencias, bajo [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/deed.es).
