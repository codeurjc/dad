# Parte 5: ejemplos de escalabilidad y tolerancia a fallos

Los ejemplos de los temas 5.5 y 5.8 tienen su propio README en [`tema_5.5_balanceo`](tema_5.5_balanceo) y [`tema_5.8_observabilidad`](tema_5.8_observabilidad).

## Requisitos

JDK 25, Maven, Docker con Docker Compose y [Apache JMeter](https://jmeter.apache.org/).

## Ejemplos

| Proyecto | Contenido |
|---|---|
| [ejem0-jmeter](ejem0-jmeter) | API de empleados con consultas rápidas y lentas, para medir con JMeter y monitorizar con Prometheus y Grafana |
| [ejem1-jmeter](ejem1-jmeter) | Evolución de una arquitectura: servidor y base de datos, caché local y en Redis, balanceo con HAProxy y replicación de MySQL |
| [ejem3-cache-distribuida](ejem3-cache-distribuida) | Sesiones compartidas entre instancias con Spring Session JDBC |
| [ejem3-cache-distribuida2](ejem3-cache-distribuida2) | Variante con una aplicación de libros y autenticación |
| [ejem4-haproxy](ejem4-haproxy) | Tablón de anuncios detrás de HAProxy, con y sin TLS |
| [ejem4b-haproxy-ssl-passthrough](ejem4b-haproxy-ssl-passthrough) | HAProxy en modo *SSL passthrough* |
| [ejem5-jmeter](ejem5-jmeter) | Planes de prueba de JMeter para MySQL, caché y balanceador |

## Cómo ejecutarlos

Los proyectos con fichero `docker-compose*.yml` se arrancan con `docker compose -f <fichero> up`. Los demás, con `mvn spring-boot:run` (los `ejem3` escuchan en <https://localhost:8443> con un certificado autofirmado). Los ficheros `.jmx` se abren con JMeter.

## Licencia

El código se distribuye bajo licencia [Apache-2.0](../LICENSE). Las transparencias, bajo [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/deed.es).
