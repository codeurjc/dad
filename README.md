# Desarrollo de Aplicaciones Distribuidas

En este repositorio se encuentra el código con ejemplos y ejercicios resueltos de las diferentes partes de la asignatura "Desarrollo de Aplicaciones Distribuidas" del Grado en Ingeniería de Computadores de la ETSII de la URJC.

El contenido del repositorio se distribuye bajo licencia [Apache-2.0](https://github.com/codeurjc/dad2425/blob/main/LICENSE).

## El temario de la asignatura se divide en 5 partes

### Tema 1: Patrones arquitectónicos de aplicaciones distribuidas

* Tema 1.1: Introducción a las aplicaciones distribuidas
* Tema 1.2: Patrones arquitectónicos de aplicaciones distribuidas
* Tema 1.3: Domain-Driven Design

Las transparencias, ejemplos y ejercicios del tema 1.3 pueden encontrarse en [Parte 1](https://github.com/codeurjc/dad/tree/main/parte_1/tema_1.3_ddd)

### Tema 2. Desarrollo de aplicaciones y servicios web

* Tema 2.1: Spring y Maven
* Tema 2.2: Aplicaciones Web con Spring
* Tema 2.3: APIs REST con Spring
* Tema 2.4: Introducción a las Bases de datos
* Tema 2.5: Bases de datos SQL en Spring
* Tema 2.6: Construcción y despliegue

Los ejemplos y ejercicios de esta parte pueden encontrarse en [Parte 2](https://github.com/codeurjc/dad2425/tree/main/parte_2)

### Tema 3. Comunicación de aplicaciones distribuidas

* Tema 1: Comunicación de aplicaciones: Mensajes
* Tema 3: Arquitecturas dirigidas por eventos

Los ejemplos y ejercicios de esta parte pueden encontrarse en [Parte 3](https://github.com/codeurjc/dad2425/tree/main/parte_3)

Las transparencias, ejemplos y ejercicios del tema de arquitecturas dirigidas por eventos están en [parte_3/tema_3.3_eventos](https://github.com/codeurjc/dad/tree/main/parte_3/tema_3.3_eventos)

### Tema 4. Despliegue y actualización de aplicaciones

* Tema 4.1: Introducción
* Tema 4.2: Docker
* Tema 4.2.1: Docker Compose
* Tema 4.4: Kubernetes ([transparencias, ejemplos y ejercicios](https://github.com/codeurjc/dad/tree/main/parte_4/tema_4.4_kubernetes))

Los ejemplos y ejercicios de esta parte pueden encontrarse en [Parte 4](https://github.com/codeurjc/dad2425/tree/main/parte_4)

### Tema 5. Escalabilidad y tolerancia a fallos

* Tema 5.1: Introducción
* Tema 5.2: Topología centralizada
* Tema 5.3: Separación servidor y base de datos
* Tema 5.4: Servidor con caché y base de datos
* Tema 5.5: Balanceadores de carga: múltiples servidores
* Tema 5.6: Replicación de bases de datos
* Tema 5.7: Otras soluciones arquitectónicas
* Tema 5.8: Observabilidad en sistemas distribuidos ([transparencias, ejemplos y ejercicios](https://github.com/codeurjc/dad/tree/main/parte_5/tema_5.8_observabilidad))

Los ejemplos y ejercicios de esta parte pueden encontrarse en [Parte 5](https://github.com/codeurjc/dad2425/tree/main/parte_5)

Las transparencias, ejemplos y ejercicios ampliados del tema 5.5 (balanceo de carga, *sticky sessions*, *SSL passthrough* y elasticidad) están en [parte_5/tema_5.5_balanceo](https://github.com/codeurjc/dad/tree/main/parte_5/tema_5.5_balanceo)

### Material complementario

Temas que no forman parte del temario, para quien quiera ampliar:

* Seguridad en aplicaciones distribuidas ([transparencias, ejemplos y ejercicios](https://github.com/codeurjc/dad/tree/main/material_complementario/seguridad))

## Transparencias

Las transparencias de cada tema están en la carpeta `slides/` de su tema (por ejemplo, [`parte_2/tema_2.6_despliegue/slides/despliegue.qmd`](parte_2/tema_2.6_despliegue/slides/despliegue.qmd)) y se generan con [Quarto](https://quarto.org) como presentaciones [reveal.js](https://revealjs.com/). El HTML generado no se versiona.

### Entorno

El repositorio incluye un [`shell.nix`](shell.nix) con todo lo necesario para generar las transparencias y para compilar y ejecutar los ejemplos (JDK 25, Maven, Quarto, clientes de Docker y Kubernetes, herramientas de pruebas de carga...):

```bash
nix-shell
```

Sin Nix basta con tener instalado [Quarto](https://quarto.org/docs/get-started/) 1.4 o posterior.

### Generar las transparencias

Desde la raíz del repositorio:

```bash
quarto render                                                   # todas
quarto render parte_2/tema_2.6_despliegue/slides/despliegue.qmd  # una sola
quarto preview parte_2/tema_2.6_despliegue/slides/despliegue.qmd # con recarga automática
```

Cada `.qmd` genera un `.html` a su lado, que se abre directamente en el navegador.

Para obtener un PDF, una página por diapositiva: sirve el repositorio por HTTP (por ejemplo, con `python3 -m http.server`), abre la presentación añadiendo `?print-pdf` a la URL (`.../despliegue.html?print-pdf`) e imprímela a PDF desde el navegador, sin márgenes y con los gráficos de fondo activados.

### Estilo común

Todas las presentaciones comparten la plantilla de codeurjc, que viene de la extensión [codeurjc/quarto-codeurjc](https://github.com/codeurjc/quarto-codeurjc) instalada en [`_extensions/codeurjc/`](_extensions/codeurjc): tema, logotipos, portada, diapositiva de licencia, índices de sección, título en las diapositivas de continuación y ajuste del contenido que no cabe. La configuración común está en [`_quarto.yml`](_quarto.yml). Para actualizar la extensión: `quarto add codeurjc/quarto-codeurjc`.

En los `.qmd`:

* `#` abre una sección: con `show-index: true` (el valor por defecto) se genera antes una diapositiva de índice con la sección actual en negrita. Los mazos que ya tienen su propia diapositiva de contenidos lo desactivan con `show-index: false` en la cabecera.
* `##` abre una diapositiva con título.
* Una diapositiva que empieza con `---` continúa la anterior y repite su título.
* Las clases `.ejemplo`, `.ejercicio` y `.aviso` dan recuadros para el código de ejemplo, los ejercicios y los avisos.

## Informe: conceptos que se usan antes de definirse

Revisión de las presentaciones, hecha el 24 de noviembre de 2026, buscando los conceptos que una diapositiva usa como si el alumno ya los conociera, pero que no se han explicado antes.

Actualizada el 11 de diciembre de 2026 al quitar el tema 2.8 (pruebas de carga con Artillery), que se sustituye por el 5.1: quedan 26 presentaciones. Los casos del 2.8 salen del informe, y los conceptos que otros temas tomaban de él (latencia, percentiles y JMeter) se definen ahora en el 5.1. Para 3.2 y 3.3 eso es un tema posterior.

El mismo día, el tema 2.7 de seguridad pasó a [material complementario](material_complementario/seguridad). Su tabla sigue en el informe, en un apartado propio al final, y los demás temas lo citan como material complementario en vez de como 2.7.

También ese día, el contenido del tema 1.5 (fundamentos: fallos, relojes, consistencia, replicación y consenso), con sus ejemplos y su ejercicio, pasó al 1.1, detrás de «Qué son las aplicaciones distribuidas», en lugar de la sección sobre las falacias, que el 1.5 ya trataba. Quedan 25 presentaciones. Sus casos se han unido en la tabla del 1.1: los que solo aparecían en la sección borrada salen del informe, y lo que el 1.5 tomaba del 1.4 (Kubernetes) ahora es de un tema posterior. Los números de diapositiva del diagrama de dependencias para ese contenido son los del mazo fusionado.

### Cómo se ha hecho

* **Orden del curso**: el de la numeración de los temas (1.1, 1.2... 5.8). Cuando dos mazos comparten número, primero el que viene del material original: el 4.4 de Docker Compose va antes que el 4.4 de Kubernetes. El material complementario queda fuera de ese orden.
* **Lo que se da por sabido**: Java y orientación a objetos, estructuras de datos, redes básicas (IP, TCP, UDP, puertos, cliente/servidor, DNS), terminal de Linux, git y vocabulario general de sistemas (proceso, hilo, memoria...). Todo lo demás cuenta si se usa sin explicar.
* **Proceso**: primero se extrajo, mazo a mazo, qué conceptos define cada uno y cuáles usa sin definir. Después se cruzó todo en el orden del curso: un concepto sin definir no se anota si un tema anterior ya lo explica. Por último, se revisaron a mano los cruces dudosos y los términos clave se comprobaron en el texto de las diapositivas.
* **Límites**: el texto de los diagramas SVG sí cuenta, pero el de las imágenes PNG no. Algún concepto puede estar explicado dentro de una imagen, sobre todo en los mazos que vienen de Impress. Además, decidir si una frase "define" un concepto es una cuestión de criterio, así que el informe es una guía para revisar, no una lista cerrada.

En total hay **272 casos**: **148** conceptos que no se definen en ningún tema, **75** que se definen en un tema posterior al primero que los usa, **1** que solo se explica en el material complementario y **48** que se usan antes de definirse dentro del mismo mazo.

### Lo más importante

1. **El tema 1 adelanta tecnología de las partes 2 a 5.** Los mazos de DDD (1.3), microservicios (1.4) y la parte de fundamentos del 1.1 tienen ejemplos con Spring, JPA, Maven, H2, REST, JSON y códigos HTTP, y hablan de Docker Compose, imágenes de contenedor, Kubernetes, transacciones, ACID, consistencia eventual, sagas, balanceadores y caché. Todo eso no se presenta hasta los temas 2.1–2.5, 3.3, 4.2–4.4, 5.2–5.3 y 5.5. Las soluciones posibles son impartirlos después de la parte 2 o añadir al principio de cada uno una diapositiva con lo que se da por sabido y el tema donde se explica.
2. **El protocolo HTTP no se explica en ningún tema.** El 2.3.1 define los métodos y los códigos de estado, pero ya se usan antes, en 1.3, 1.4 y 2.2. Las cabeceras, `Content-Type` y los tipos MIME, el cuerpo de la petición y de la respuesta y las cookies no se definen nunca, aunque aparecen en 1.3, 1.4, 2.2, 2.3.1 y 2.5, y en el material complementario de seguridad.
3. **Faltan piezas básicas de Spring Boot.** `application.properties` se usa en 1.4, 2.2, 2.5 y 2.6, y en el material de seguridad, sin presentarse nunca. Tampoco se explican `@SpringBootApplication`, `@RestController` (que aparece desde 2.3.1), `@RequestMapping`, `ResponseEntity` (2.2, 2.3.1 y 2.5) ni `@Scheduled` (1.1 y 3.3).
4. **YAML no se presenta nunca.** Sin embargo, es el formato de la configuración de Spring Cloud Gateway (1.4), de Docker Compose (4.4) y de los manifiestos de Kubernetes (4.4).
5. **Docker aparece antes de la parte 4.** Hay `docker run`, imágenes o Docker Compose en 1.4, 2.5, 2.6, 3.2 y 3.3, y en el material de seguridad. Docker se explica en 4.2 y Compose en 4.4.
6. **El material complementario de seguridad da por sabida la criptografía y la seguridad web.** TLS/HTTPS y los certificados, el cifrado, las funciones hash, la criptografía asimétrica, HMAC, Base64, los atributos de las cookies, CORS, CSRF, XSS, SSO y LDAP se usan sin explicar. De TLS, solo la terminación se explica después, en 5.5.
7. **Las pruebas automáticas no se presentan.** JUnit, MockMvc y los dobles de prueba aparecen en 1.1, 1.3, 2.1 y 2.5, y en el material de seguridad. El 1.4 enumera los tipos de prueba, pero no explica las herramientas.
8. **La mensajería va por delante de su tema.** Las colas y la publicación/suscripción se usan en 1.2, 1.4 y 2.4, antes del 3.2. Dentro del propio 3.2, la publicación/suscripción, los consumidores competidores y los *topics* se nombran, pero solo se explican en 3.3. Los WebSockets aparecen de pasada en 2.1, 3.2 y 3.3 y no se explican en ningún mazo. El tema de WebSockets ya no forma parte del temario.
9. **La parte de cliente web no tiene base.** HTML, JavaScript, AJAX, SPA, `fetch` y jQuery se usan en 2.2, 2.3.1 y 2.3.3, y en el material de seguridad, sin explicarse.
10. **Otros huecos que se repiten en varios temas:**
    * *endpoint* (1.4 y 2.3.1);
    * clave primaria y clave ajena (2.5);
    * clúster (1.1 y 4.1);
    * transacción distribuida y 2PC (1.1, 1.4 y 3.3);
    * Redis (5.2 y 5.5);
    * punto único de fallo (5.5).

### Detalle por tema

En cada tabla, la diapositiva es la primera que usa el concepto. Primero van los conceptos que no se definen en ningún tema, después los que se definen en un tema posterior y al final los que se definen más adelante en el mismo mazo.


<details>
<summary><strong>Tema 1: Patrones arquitectónicos</strong> (89 casos)</summary>

#### Tema 1.1 · [`introduccion.qmd`](parte_1/tema_1.1_introduccion/slides/introduccion.qmd)

| Concepto | Primera diapositiva que lo usa | Dónde se define |
|---|---|---|
| Middleware | ¿Por qué construir apps distribuidas? | en ningún tema |
| Servicios web | ¿Por qué construir apps distribuidas? | en ningún tema |
| RPC | Caracterización | en ningún tema |
| DoS / DDoS | Caracterización | en ningún tema |
| Cerrojo distribuido | Linealizabilidad: un ejemplo | en ningún tema |
| Clúster | Linealizabilidad: un ejemplo | en ningún tema |
| Entrega diferida a réplicas caídas (hinted handoff) | Ejemplo 2: un almacén sin líder | en ningún tema |
| Transacción distribuida | El problema del consenso | en ningún tema (3.3 nombra el 2PC sin explicarlo) |
| Latido (heartbeat) | Raft: elección de líder | en ningún tema |
| JUnit (@ParameterizedTest, @ValueSource) | Raft en el código | en ningún tema |
| @Scheduled (Spring) | ¿Y yo para qué necesito esto? | en ningún tema |
| ACID | Linealizabilidad: un ejemplo | en un tema posterior: 5.3 (Propiedades ACID) |
| Transacción | Linealizabilidad: un ejemplo | en un tema posterior: 2.5 (Transacción) |
| etcd | PACELC | en un tema posterior: 4.4 (Plano de control y nodos de trabajo (kube-apiserver, etcd, scheduler, controller-manager, kubelet, kube-proxy)) |
| Hash consistente | Particionado | en un tema posterior: 5.5 (Hash consistente (anillo, nodos virtuales)) |
| Maven | Ejemplos del tema | en un tema posterior: 2.1 (Maven) |
| Kubernetes | El problema del consenso | en un tema posterior: 1.4 (Descubrimiento de servicios) |
| Replicación de datos | Caracterización | más adelante en el mismo tema: Tres formas de replicar |
| Líder (de un clúster) | ¿Caído o lento? | más adelante en el mismo tema: Tres formas de replicar |
| Consenso | ¿Caído o lento? | más adelante en el mismo tema: El problema del consenso |
| Orden total | Ejemplo 1: los dos relojes en Java | más adelante en el mismo tema: Ejercicio 1: chat con entrega causal (II) |
| Réplica / replicación asíncrona | Linealizabilidad: un ejemplo | más adelante en el mismo tema: Replicación síncrona y asíncrona |
| Log replicado / state machine replication | El problema del consenso | más adelante en el mismo tema: Raft: replicación del log |


#### Tema 1.2 · [`patrones.qmd`](parte_1/tema_1.2_patrones/slides/patrones.qmd)

| Concepto | Primera diapositiva que lo usa | Dónde se define |
|---|---|---|
| Idiom (en diseño) | Patrones Arquitectónicos | en ningún tema |
| IDL | Broker | en ningún tema |
| API | Broker | en ningún tema |
| Marshalling | Broker | en ningún tema |
| Llamada a procedimiento remoto (RPC) | Broker | en ningún tema |
| Colas de mensajes | Broker | en un tema posterior: 3.2 |
| Publish/subscribe | Broker | en un tema posterior: 3.3 |
| Escalado horizontal | Microservicios | en un tema posterior: 5.5 (Escalado horizontal (scale out)) |
| Entrega y despliegue continuo (CI/CD) | Microservicios - Ventajas | en un tema posterior: 1.4 (Pipeline de CI/CD) |
| Aplicación monolítica / monolito | Broker | más adelante en el mismo tema: Beneficios y problemas del monolito |


#### Tema 1.3 · [`ddd.qmd`](parte_1/tema_1.3_ddd/slides/ddd.qmd)

| Concepto | Primera diapositiva que lo usa | Dónde se define |
|---|---|---|
| JUnit (@Test, assertThrows) | Probar el dominio sin infraestructura | en ningún tema (1.4 presenta los tipos de prueba, pero JUnit no se explica) |
| CRUD | Tipos de subdominio | en un tema posterior: 2.3.1 (Operaciones CRUD) |
| SaaS | Tipos de subdominio | en un tema posterior: 4.1 (SaaS) |
| Transacción | Reglas de diseño de agregados | en un tema posterior: 2.5 (Transacción) |
| Consistencia eventual | Reglas de diseño de agregados | en un tema posterior: 3.3 (Consistencia eventual) |
| JPA | Ejemplo 2: el agregado Order | en un tema posterior: 2.5 (JPA (Java Persistence API)) |
| API REST | Ejemplo 2: el agregado Order | en un tema posterior: 2.3.1 (API REST) |
| Spring / Spring Data (@Repository) | Repositorios | en un tema posterior: 2.1 (Spring (framework)) |
| Anotaciones JPA (@Entity, @Embeddable) y mapping objeto-relacional | Modelo de dominio vs modelo de persistencia | en un tema posterior: 2.5 (JPA (Java Persistence API)) |
| @Service y @Transactional (Spring) | Servicios | en un tema posterior: 2.1 (Spring (framework)) |
| H2 | Ejemplo 2: estructura del proyecto | en un tema posterior: 2.5 (Base de datos en memoria (H2)) |
| HTTP (métodos, cabecera Content-Type) y curl | Ejemplo 2: estructura del proyecto | en un tema posterior: 2.3.1 (solo métodos y códigos de estado; cabeceras y curl, en ninguno) |
| Broker de mensajes (RabbitMQ) | Del monolito modular a servicios | en un tema posterior: 3.2 (RabbitMQ) |
| Maven y Spring Boot | Ejemplos del tema | en un tema posterior: 2.1 (Spring (framework)) |
| Inyección de dependencias | Ejercicio 1: préstamos de una biblioteca (II) | en un tema posterior: 2.2 (Inyección de dependencias) |
| Monolito modular | Ejemplo 3: contextos y ACL | más adelante en el mismo tema: Bounded contexts y microservicios |
| Puerto | Ejemplo 3: contextos y ACL | más adelante en el mismo tema: Arquitectura hexagonal (puertos y adaptadores) |
| Repositorio | Ejemplo 3: contextos y ACL | más adelante en el mismo tema: Repositorios |
| Infraestructura (capa) | Ejemplo 3: contextos y ACL | más adelante en el mismo tema: Arquitectura en capas |
| Adaptador | La Anti-Corruption Layer | más adelante en el mismo tema: Arquitectura hexagonal (puertos y adaptadores) |
| Servicio de aplicación | Agregados | más adelante en el mismo tema: Servicios |
| Arquitectura hexagonal | Ejemplo 2: el agregado Order | más adelante en el mismo tema: Arquitectura hexagonal (puertos y adaptadores) |


#### Tema 1.4 · [`microservicios.qmd`](parte_1/tema_1.4_microservicios/slides/microservicios.qmd)

| Concepto | Primera diapositiva que lo usa | Dónde se define |
|---|---|---|
| Smart endpoints and dumb pipes | ¿Qué es un microservicio? | en ningún tema |
| Transacciones distribuidas (2PC) | Consultas y transacciones que cruzan servicios | en ningún tema |
| Endpoint | Contratos y versionado de APIs | en ningún tema |
| Cabeceras HTTP (Accept, tipos MIME) | Contratos y versionado de APIs | en ningún tema |
| TLS y CORS | API Gateway | en ningún tema (solo la terminación TLS, en 5.5) |
| Configuración YAML de Spring Cloud Gateway (rutas, predicados, filtros) | Ejemplo 2: Spring Cloud Gateway | en ningún tema (YAML no se presenta en ningún tema) |
| Configuración de pruebas en Spring (@TestConfiguration, @Bean, @Primary) y doble de prueba | Pruebas | en ningún tema |
| HTTP | ¿Qué es un microservicio? | en un tema posterior: 2.3.1 (Métodos HTTP (GET, DELETE, POST, PUT, PATCH)) |
| Transacción | Ventajas y costes | en un tema posterior: 2.5 (Transacción) |
| Consistencia eventual | Ventajas y costes | en un tema posterior: 3.3 (Consistencia eventual) |
| Esquema de BD, JOIN y tipos de BD (SQL, documentos, grafos) | Una base de datos por servicio | en un tema posterior: 2.4 (SQL) |
| H2 | Ejemplo 1: dos servicios, dos bases de datos | en un tema posterior: 2.5 (Base de datos en memoria (H2)) |
| REST | Ejemplo 1: dos servicios, dos bases de datos | en un tema posterior: 2.3.1 (API REST) |
| Spring (@Component, @Value, propiedades, RestClient) | Ejemplo 1: dos servicios, dos bases de datos | en un tema posterior: 2.1 (Spring (framework)) |
| Códigos de estado HTTP (404, 409, 503, 4xx/5xx) | Ejemplo 1: dos servicios, dos bases de datos | en un tema posterior: 2.3.1 (Códigos de estado HTTP) |
| Anotaciones JPA (@Entity, @Table, @Id, @GeneratedValue) | Copias locales de datos de otros servicios | en un tema posterior: 2.5 (JPA (Java Persistence API)) |
| JSON y Jackson (@JsonIgnoreProperties) | Copias locales de datos de otros servicios | en un tema posterior: 2.3.1 (JSON) |
| Saga y compensación | Consultas y transacciones que cruzan servicios | en un tema posterior: 3.3 (Saga) |
| ACID | Consultas y transacciones que cruzan servicios | en un tema posterior: 5.3 (Propiedades ACID) |
| Broker de mensajes | Síncrona vs asíncrona | en un tema posterior: 3.2 |
| Autenticación JWT / OAuth2 | API Gateway | en el material complementario: seguridad (Autenticación) |
| Dependencias Maven / starters de Spring Boot | Ejemplo 2: Spring Cloud Gateway | en un tema posterior: 2.1 (Spring (framework)) |
| Publicar un puerto (contenedores) | Ejemplo 2: Spring Cloud Gateway | en un tema posterior: 4.2 |
| Balanceador de carga | Descubrimiento de servicios | en un tema posterior: 5.2 (Balanceador de carga) |
| Docker Compose | Descubrimiento de servicios | en un tema posterior: 4.4 (Docker Compose) |
| Imagen (de contenedor) | Configuración externalizada | en un tema posterior: 4.2 |
| ConfigMaps y Secrets de Kubernetes | Configuración externalizada | en un tema posterior: 4.4 (Kubernetes) |
| Caché | Patrones de resiliencia | en un tema posterior: 5.2 |
| Operación idempotente | Reintentos: con cuidado | en un tema posterior: 3.3 (en el propio 1.4 solo se da la clave de idempotencia) |
| Rolling update, blue/green, canary | Despliegue | en un tema posterior: 4.4 (Rolling update (maxSurge, maxUnavailable)) |
| Observabilidad | Ventajas y costes | más adelante en el mismo tema: Despliegue |
| CI/CD | ¿Cuándo tiene sentido? | más adelante en el mismo tema: Despliegue |
| API Gateway | Consultas y transacciones que cruzan servicios | más adelante en el mismo tema: API Gateway |
| Kubernetes | Descubrimiento de servicios | más adelante en el mismo tema: Despliegue |


</details>


<details>
<summary><strong>Tema 2: Aplicaciones y servicios web</strong> (66 casos)</summary>

#### Tema 2.1 · [`spring.qmd`](parte_2/tema_2.1_spring/slides/spring.qmd)

| Concepto | Primera diapositiva que lo usa | Dónde se define |
|---|---|---|
| WebSockets | Spring | en ningún tema |
| Arquetipo Maven (plantilla de proyecto) | Maven | en ningún tema |
| Versión SNAPSHOT | Maven | en ningún tema |
| Ámbito (scope) de dependencia / JUnit | Maven | en ningún tema |
| Fases/objetivos de Maven (clean, install, test) | Crear proyecto Spring | en ningún tema |
| Servicios REST | Spring | en un tema posterior: 2.3.1 (REST (REpresentational State Transfer)) |
| Bases de datos relacionales (SQL) y NoSQL | Spring | en un tema posterior: 2.4 (SQL) |
| XML | Maven | en un tema posterior: 2.3.1 (Formatos alternativos (XML, Protocol Buffers)) |


#### Tema 2.2 · [`web.qmd`](parte_2/tema_2.2_web/slides/web.qmd)

| Concepto | Primera diapositiva que lo usa | Dónde se define |
|---|---|---|
| HTML | Spring MVC | en ningún tema |
| @SpringBootApplication / SpringApplication.run | Spring MVC | en ningún tema |
| Logger (LoggerFactory) | Spring MVC | en ningún tema |
| Contenido estático (carpeta static) | Proceso de formularios y enlaces | en ningún tema |
| @RequestMapping | Proceso de formularios y enlaces | en ningún tema |
| Cuerpo de la petición HTTP | Proceso de formularios y enlaces | en ningún tema |
| Codificación multipart/form-data | Imágenes | en ningún tema |
| MultipartFile | Imágenes | en ningún tema |
| ResponseEntity | Imágenes | en ningún tema (2.5 solo usa ResponseEntity.of) |
| Cabecera HTTP Content-Type / tipo MIME | Imágenes | en ningún tema |
| application.properties (configuración de Spring Boot) | Spring MVC | en ningún tema (se usa también en 1.4, 2.5, 2.6 y en el material de seguridad) |
| Protocolo HTTP / petición HTTP | Spring MVC | en un tema posterior: 2.3.1 (solo métodos y códigos de estado; el protocolo no se explica) |
| @ControllerAdvice y @ModelAttribute | Generación de HTML con Mustache | en un tema posterior: 2.5 (@ControllerAdvice para errores; @ModelAttribute, en ninguno) |
| Método HTTP GET | Spring MVC | más adelante en el mismo tema: Proceso de formularios y enlaces |
| @Controller | Spring MVC | más adelante en el mismo tema: Inyección de dependencias |


#### Tema 2.3.1 · [`rest.qmd`](parte_2/tema_2.3_rest/slides/rest.qmd)

| Concepto | Primera diapositiva que lo usa | Dónde se define |
|---|---|---|
| Protocolo HTTP | Introducción | en ningún tema (se usan sus métodos, códigos y cabeceras, pero el protocolo no se presenta) |
| AJAX | Introducción | en ningún tema |
| SPA (Single Page Application) | Introducción | en ningún tema |
| Servicio web | APIs REST | en ningún tema |
| URI (frente a URL) | Características de una API REST | en ningún tema |
| Cabeceras HTTP | Características de una API REST | en ningún tema |
| Cuerpo de la petición HTTP | Características de una API REST | en ningún tema |
| Cabecera Content-Type | Características de una API REST | en ningún tema |
| JavaScript | Clientes de APIs REST | en ningún tema |
| API estándar del navegador para peticiones (fetch/XMLHttpRequest) | Clientes de APIs REST | en ningún tema |
| jQuery ($.ajax, $(document).ready) | Clientes de APIs REST | en ningún tema |
| Endpoint REST | APIs REST con Spring | en ningún tema |
| @RestController | APIs REST con Spring | en ningún tema |
| ResponseEntity | APIs REST con Spring | en ningún tema |
| API REST | Introducción | más adelante en el mismo tema: APIs REST |


#### Tema 2.3.2 · [`json.qmd`](parte_2/tema_2.3_rest/slides/json.qmd)

| Concepto | Primera diapositiva que lo usa | Dónde se define |
|---|---|---|
| Data binding | Conversión entre objetos y JSON | en ningún tema |
| Procesador de anotaciones (annotation processor) | MapStruct | en ningún tema |
| Relaciones entre entidades | Patrón DTO en APIs REST | en un tema posterior: 2.5 (Relaciones entre entidades (1:1, 1:N, M:N; uni/bidireccionales)) |
| Anotaciones JPA (@Entity, @Id, @GeneratedValue, @ManyToMany, mappedBy) | Referencias circulares en entidades | en un tema posterior: 2.5 (JPA (Java Persistence API)) |
| Relación muchos a muchos | Referencias circulares en entidades | en un tema posterior: 2.5 |


#### Tema 2.3.3 · [`clientes-rest.qmd`](parte_2/tema_2.3_rest/slides/clientes-rest.qmd)

| Concepto | Primera diapositiva que lo usa | Dónde se define |
|---|---|---|
| fetch (API del navegador) | Clientes REST en el servidor | en ningún tema |
| Cuerpo de la respuesta HTTP | Clientes REST en el servidor | en ningún tema |


#### Tema 2.4 · [`bd.qmd`](parte_2/tema_2.4_bd/slides/bd.qmd)

| Concepto | Primera diapositiva que lo usa | Dónde se define |
|---|---|---|
| Bases de datos documentales (tipos de NoSQL) | Bases de datos NoSQL | en ningún tema |
| Colas de mensajes | Bases de datos NoSQL | en un tema posterior: 3.2 |


#### Tema 2.5 · [`bd-spring.qmd`](parte_2/tema_2.5_db/slides/bd-spring.qmd)

| Concepto | Primera diapositiva que lo usa | Dónde se define |
|---|---|---|
| Clave primaria | Bases de datos SQL en Spring | en ningún tema |
| ResponseEntity | Bases de datos SQL en Spring | en ningún tema |
| application.properties | Bases de datos SQL en Spring | en ningún tema |
| JDBC / URL JDBC | Bases de datos SQL en Spring | en ningún tema |
| Clave ajena (foreign key) | Relación 1:1 unidireccional | en ningún tema |
| Restricción unique | Generación de tablas desde entidades | en ningún tema |
| Carga perezosa (lazy loading) / Hibernate.initialize | Generación de tablas desde entidades | en ningún tema |
| Subida de ficheros multipart (MultipartFile) | Imágenes | en ningún tema |
| Cabeceras HTTP y Content-Type (tipo MIME) | Imágenes | en ningún tema |
| Test unitario y dobles de test | — | en ningún tema (1.4 presenta los tipos de prueba, pero no JUnit ni los dobles) |
| Docker (docker run) | MySQL | en un tema posterior: 4.2 |
| JPA | Bases de datos SQL en Spring | más adelante en el mismo tema: Java Persistence API (JPA) |
| JPQL | Java Persistence API (JPA) | más adelante en el mismo tema: Consultas |


#### Tema 2.6 · [`despliegue.qmd`](parte_2/tema_2.6_despliegue/slides/despliegue.qmd)

| Concepto | Primera diapositiva que lo usa | Dónde se define |
|---|---|---|
| Servidor de aplicaciones | Construcción en Spring Boot | en ningún tema |
| Señal SIGTERM | Jar con Spring Boot | en ningún tema |
| application.properties | Jar con Spring Boot | en ningún tema |
| Propiedades del sistema de la JVM (-D) | Jar con Spring Boot | en ningún tema |
| Proveedor cloud | Construcción en Spring Boot | en un tema posterior: 4.1 |
| Imagen Docker | Otros formatos de empaquetado | en un tema posterior: 4.2 |


</details>


<details>
<summary><strong>Tema 3: Comunicación</strong> (31 casos)</summary>

#### Tema 3.2 · [`mensajes.qmd`](parte_3/tema_3.2_colas/slides/mensajes.qmd)

| Concepto | Primera diapositiva que lo usa | Dónde se define |
|---|---|---|
| Notificaciones one-way | Patrón de mensajes asíncronos | en ningún tema |
| Código no bloqueante | Petición/Respuesta asíncrona | en ningún tema |
| Persistencia y durabilidad de mensajes | Patrón de mensajes asíncronos | en ningún tema |
| WebSockets | AMQP | en ningún tema |
| Streaming / eventos | — | en ningún tema |
| Publicación/Suscripción | Patrón de mensajes asíncronos | en un tema posterior: 3.3 (Llamadas síncronas vs publicación/suscripción) |
| Publicación/respuestas asíncronas | Patrón de mensajes asíncronos | en un tema posterior: 3.3 (Llamadas síncronas vs publicación/suscripción) |
| Consumidores competidores (competing consumers) | Patrón de mensajes asíncronos | en un tema posterior: 3.3 (Publicación/suscripción vs consumidores competidores) |
| Canal de mensajes / topic | Patrón de mensajes asíncronos | en un tema posterior: 3.3 (Tipos de exchange (direct, fanout, topic, headers)) |
| Productor/consumidor de mensajes | AMQP | en un tema posterior: 3.3 (Productor, consumidor y broker de eventos) |
| Latencia | Patrón de mensajes asíncronos | en un tema posterior: 5.1 (Introducción a pruebas de carga) |
| Especificación de API asíncrona (AsyncAPI) | Petición/Respuesta asíncrona | más adelante en el mismo tema: AMQP |
| AMQP | Patrón de mensajes asíncronos | más adelante en el mismo tema: AMQP |
| STOMP | Patrón de mensajes asíncronos | más adelante en el mismo tema: AMQP |


#### Tema 3.3 · [`eventos.qmd`](parte_3/tema_3.3_eventos/slides/eventos.qmd)

| Concepto | Primera diapositiva que lo usa | Dónde se define |
|---|---|---|
| curl y peticiones HTTP POST | Tres formas de escuchar | en ningún tema |
| RabbitTemplate (convertAndSend) | El productor no conoce a los consumidores | en ningún tema |
| Cola durable | Cada consumidor declara sus colas | en ningún tema |
| @RabbitListener | Cada consumidor declara sus colas | en ningún tema |
| @Scheduled y polling | El relay del outbox | en ningún tema |
| Two-phase commit (2PC/XA) | Transacciones que cruzan servicios | en ningún tema |
| WebSocket | Consistencia eventual | en ningún tema |
| Bloqueos semánticos | Consistencia eventual | en ningún tema |
| Snapshots y streams de eventos | Event sourcing: ventajas e inconvenientes | en ningún tema |
| Streaming | RabbitMQ vs Kafka | en ningún tema |
| Modelo desnormalizado | — | en ningún tema |
| Escalado horizontal | Publicación/suscripción vs consumidores competidores | en un tema posterior: 5.5 (Escalado horizontal (scale out)) |
| Docker Compose | Probar el ejemplo 2 | en un tema posterior: 4.4 (Docker Compose) |
| Latencia | Tipos de acoplamiento | en un tema posterior: 5.1 (Introducción a pruebas de carga) |
| Particionar | Publicación/suscripción vs consumidores competidores | más adelante en el mismo tema: Orden de los mensajes |
| Outbox y relay | ¿Cuántas veces llega un mensaje? | más adelante en el mismo tema: El problema de la doble escritura |
| Kafka | Orden de los mensajes | más adelante en el mismo tema: RabbitMQ vs Kafka |


</details>


<details>
<summary><strong>Tema 4: Despliegue</strong> (25 casos)</summary>

#### Tema 4.1 · [`introduccion.qmd`](parte_4/tema_4.1_introduccion/slides/introduccion.qmd)

| Concepto | Primera diapositiva que lo usa | Dónde se define |
|---|---|---|
| CPD (centro de proceso de datos) | Ventajas e inconvenientes de la virtualización | en ningún tema |
| HPC | Desventajas del Cloud | en ningún tema |
| Vendor lock-in | Nubes privadas | en ningún tema |
| Cluster | Nubes privadas | en ningún tema |
| Calidad de servicio (QoS) | — | en ningún tema |
| Balanceador de carga | Computación en la nube | en un tema posterior: 5.2 (Balanceador de carga) |
| Imagen de contenedor / repositorio de imágenes | — | en un tema posterior: 4.2 |


#### Tema 4.2 · [`docker.qmd`](parte_4/tema_4.2/slides/docker.qmd)

| Concepto | Primera diapositiva que lo usa | Dónde se define |
|---|---|---|
| namespaces y cgroups | ¿Cómo funciona Docker? | en ningún tema |


#### Tema 4.3 · [`imagenes-docker.qmd`](parte_4/tema_4.3/slides/imagenes-docker.qmd)

| Concepto | Primera diapositiva que lo usa | Dónde se define |
|---|---|---|
| Instrucción RUN | Construir la imagen | en ningún tema |
| Builder (de Buildpacks) | Buildpacks | en ningún tema |
| Capa de imagen | Creación de imágenes | más adelante en el mismo tema: Caché de construcción por capas |


#### Tema 4.4 · [`compose.qmd`](parte_4/tema_4.4_compose/slides/compose.qmd)

| Concepto | Primera diapositiva que lo usa | Dónde se define |
|---|---|---|
| YAML | Introducción | en ningún tema |
| Volumen | Introducción | más adelante en el mismo tema: Introducción |


#### Tema 4.4 · [`kubernetes.qmd`](parte_4/tema_4.4_kubernetes/slides/kubernetes.qmd)

| Concepto | Primera diapositiva que lo usa | Dónde se define |
|---|---|---|
| YAML | Kubernetes | en ningún tema |
| CRD (Custom Resource Definition) | Kubernetes | en ningún tema |
| Sidecar | Pod y Deployment | en ningún tema |
| 12-factor app | ConfigMap y Secret | en ningún tema |
| RBAC | ConfigMap y Secret | en ningún tema |
| Balanceo de carga / balanceador | Lo que Docker Compose no resuelve | en un tema posterior: 5.2 (Balanceador de carga) |
| Afinidad de sesión (sticky sessions) | Ejercicio 1: colas en Kubernetes (II) | en un tema posterior: 5.2 (Balanceo por IP de origen (persistencia, sticky sessions)) |
| TLS / terminación TLS | — | en un tema posterior: 5.5 |
| Réplica | Lo que Docker Compose no resuelve | más adelante en el mismo tema: Pod y Deployment |
| kubectl apply | Estado deseado y bucles de control | más adelante en el mismo tema: kubectl: lo imprescindible |
| Rolling update | Pod y Deployment | más adelante en el mismo tema: Actualizaciones progresivas (rolling update) |
| Pod listo (Ready) / readiness | Pod y Deployment | más adelante en el mismo tema: Sondas (probes) |


</details>


<details>
<summary><strong>Tema 5: Escalabilidad y tolerancia a fallos</strong> (27 casos)</summary>

#### Tema 5.1 · [`pruebas-carga.qmd`](parte_5/tema_5.1_pruebas_carga/slides/pruebas-carga.qmd)

| Concepto | Primera diapositiva que lo usa | Dónde se define |
|---|---|---|
| Artillery (escenario de prueba e informe) | Introducción a pruebas de carga | en ningún tema (se nombra junto a JMeter, Gatling y k6 y se enseña un informe suyo; lo explicaba el 2.8) |


#### Tema 5.2 · [`arquitecturas.qmd`](parte_5/tema_5.2_arquitecturas/slides/arquitecturas.qmd)

| Concepto | Primera diapositiva que lo usa | Dónde se define |
|---|---|---|
| Redis | Balanceadores de carga | en ningún tema (5.5 lo usa para la sesión, sin presentarlo) |
| Balanceador de carga | Introducción | más adelante en el mismo tema: Balanceadores de carga |
| Replicación de bases de datos | Introducción | más adelante en el mismo tema: Replicación de bases de datos |


#### Tema 5.3 · [`bd-distribuidas.qmd`](parte_5/tema_5.3_bd_distribuidas/slides/bd-distribuidas.qmd)

| Concepto | Primera diapositiva que lo usa | Dónde se define |
|---|---|---|
| Herramientas de sincronización / variables sincronizadas | Consistencia basada en los datos | en ningún tema |
| Notación WS(x1;x2) (conjunto de escrituras) | Consistencia basada en el cliente | en ningún tema |
| Conflictos escritura-escritura | Consistencia basada en el cliente | en ningún tema |


#### Tema 5.5 · [`balanceo.qmd`](parte_5/tema_5.5_balanceo/slides/balanceo.qmd)

| Concepto | Primera diapositiva que lo usa | Dónde se define |
|---|---|---|
| Punto único de fallo | Escalar hacia arriba o hacia fuera | en ningún tema |
| TTL de DNS | Niveles de balanceo | en ningún tema |
| Redis | Ejemplo 2: sesión en Redis | en ningún tema |
| SNI | Comparativa | en ningún tema |
| Cabecera X-Forwarded-For | Comparativa | en ningún tema |
| WAF | ¿Cuándo usar SSL passthrough? | en ningún tema |
| Anycast | El balanceador no puede ser el punto único de fallo | en ningún tema |
| CDS/AOT y GraalVM native image | Cómo conseguir elasticidad (I): la aplicación | en ningún tema |
| Serverless / escalar a cero | Elasticidad: más allá de las instancias | en ningún tema |
| Autoescalado | Apagado ordenado (graceful shutdown) | más adelante en el mismo tema: Cómo conseguir elasticidad (II): la plataforma |


#### Tema 5.8 · [`observabilidad.qmd`](parte_5/tema_5.8_observabilidad/slides/observabilidad.qmd)

| Concepto | Primera diapositiva que lo usa | Dónde se define |
|---|---|---|
| SLF4J | Logs estructurados en Spring Boot | en ningún tema |
| Formato ECS | Logs estructurados en Spring Boot | en ningún tema |
| MDC (Mapped Diagnostic Context) | Identificador de correlación | en ningún tema |
| Serie temporal | Métricas con Micrometer | en ningún tema |
| Etiquetas (dimensiones) de una métrica | Métricas con Micrometer | en ningún tema |
| traceId | Identificador de correlación | más adelante en el mismo tema: Propagación del contexto |
| Grafana | Centralizar los logs | más adelante en el mismo tema: Grafana |
| Prometheus | Métricas con Micrometer | más adelante en el mismo tema: Prometheus |
| Histograma de métricas | Ejemplo 2: métricas de negocio | más adelante en el mismo tema: PromQL |
| Reglas de alerta | Ejemplo 2: métricas de negocio | más adelante en el mismo tema: Alertas que sirven |

</details>


<details>
<summary><strong>Material complementario</strong> (34 casos)</summary>

#### Seguridad · [`seguridad.qmd`](material_complementario/seguridad/slides/seguridad.qmd)

| Concepto | Primera diapositiva que lo usa | Dónde se define |
|---|---|---|
| Certificado digital | ¿Por qué es más difícil? | en ningún tema |
| CORS | OWASP API Security Top 10 (2023) | en ningún tema |
| Segundo factor (2FA) y passkey | Autenticación y autorización | en ningún tema |
| RBAC / ABAC | Autenticación y autorización | en ningún tema |
| Cifrado | Contraseñas | en ningún tema |
| Función hash (MD5, SHA-1, SHA-256) | Contraseñas | en ningún tema |
| Cookie | Sesiones o tokens | en ningún tema |
| CSRF | Sesiones o tokens | en ningún tema |
| Base64 / Base64URL | Anatomía de un JWT | en ningún tema |
| Cabecera Authorization: Bearer | Anatomía de un JWT | en ningún tema |
| Criptografía asimétrica (clave pública/privada, RSA) | Anatomía de un JWT | en ningún tema |
| JWKS | Anatomía de un JWT | en ningún tema |
| HMAC | Firma simétrica o asimétrica | en ningún tema |
| Token introspection | Problemas habituales con los JWT | en ningún tema |
| localStorage del navegador | Problemas habituales con los JWT | en ningún tema |
| XSS | Problemas habituales con los JWT | en ningún tema |
| Atributos de cookie HttpOnly, Secure, SameSite | Problemas habituales con los JWT | en ningún tema |
| SPA (Single Page Application) | Authorization code + PKCE | en ningún tema |
| Single sign-on (SSO) | OpenID Connect y Keycloak | en ningún tema |
| Federación de identidades (LDAP) | OpenID Connect y Keycloak | en ningún tema |
| Cliente público/confidencial y service account | OpenID Connect y Keycloak | en ningún tema |
| curl | Probar la seguridad | en ningún tema |
| Tests con JUnit y MockMvc | Probar la seguridad | en ningún tema |
| Validación de entradas (@Valid) | Otras defensas | en ningún tema |
| UUID | BOLA: el fallo más común en APIs | en ningún tema |
| Cabeceras de seguridad HSTS y CSP | Otras defensas | en ningún tema |
| TLS / HTTPS | Principios | en un tema posterior: 5.5 (solo la terminación TLS; el protocolo no se explica) |
| Sticky sessions | Sesiones o tokens | en un tema posterior: 5.2 (Balanceo por IP de origen (persistencia, sticky sessions)) |
| Docker Compose | Ejemplo 2: un resource server | en un tema posterior: 4.4 (Docker Compose) |
| Servidor de identidades / de autorización | ¿Por qué es más difícil? | más adelante en el mismo tema: OAuth 2: roles |
| OAuth 2 | Principios | más adelante en el mismo tema: OAuth 2: roles |
| OpenID Connect (OIDC) | Principios | más adelante en el mismo tema: OpenID Connect y Keycloak |
| Sesión y token como credencial | Autenticación y autorización | más adelante en el mismo tema: Sesiones o tokens |
| Scopes | Autenticación y autorización | más adelante en el mismo tema: OAuth 2: roles |


</details>


## Dependencias entre transparencias

El diagrama muestra qué presentaciones dependen de cuáles:

* **Cada nodo** es una presentación (un fichero `.qmd`), con el número de enlaces que salen de ella y el de enlaces que llegan.
* **Cada enlace** va de la presentación que *usa* un concepto a la que lo *define*. La etiqueta indica el concepto y la diapositiva del origen donde aparece. Si un concepto se usa en varias presentaciones, hay un enlace por cada una.
* **Los colores**: cada presentación tiene el suyo, y sus enlaces salientes van en ese mismo color.

Los datos salen de la revisión del [informe anterior](#informe-conceptos-que-se-usan-antes-de-definirse). Los conceptos que no se definen en ningún tema no tienen destino, así que no aparecen. Los que se definen más adelante dentro del mismo mazo tampoco, porque serían enlaces de un nodo a sí mismo.

En total hay **205 enlaces**. 117 apuntan a una presentación anterior, que es lo normal, y **76** a una **posterior**: el concepto se usa antes de que el curso lo explique. Los otros 12 tocan el material complementario de seguridad: 11 salen de él y 1 llega desde 1.4. Las presentaciones de las que más se depende son 2.3.1 (`rest.qmd`, 32 enlaces entrantes) y 2.1 (`spring.qmd`, 27). Las que más dependen de otras son 2.5 (`bd-spring.qmd`, 27 salientes) y 1.4 (`microservicios.qmd`, 24).

### Graphviz

Es la versión que mejor se lee. Se usa el motor `sfdp`: `dot` rompía los grupos por parte de la asignatura y estiraba el dibujo hasta los 10.000 píxeles.

![Dependencias entre transparencias (Graphviz)](docs/dependencias/dependencias-graphviz.png)

<details>
<summary>Fuente Graphviz (<code>docs/dependencias/dependencias.dot</code>)</summary>

```dot
digraph dependencias {
  graph [rankdir=LR, newrank=true, fontname="Helvetica", fontsize=22, nodesep=0.5, ranksep=2.2, splines=true, overlap=false, labelloc=t, layout=sfdp, start=7, sep="+60", K=4, repulsiveforce=1.6, label="Dependencias entre transparencias: concepto usado en el origen y definido en el destino"];
  node [shape=box, style="rounded,filled", fontname="Helvetica", fontsize=14, fontcolor=white, penwidth=0, margin="0.25,0.12"];
  edge [fontname="Helvetica", fontsize=10, arrowsize=0.7, penwidth=1.1];
    m0 [label=<<b>Tema 1.1 · introduccion.qmd</b><br/>salientes: 7 · entrantes: 14>, fillcolor="#8e1414"];
    m1 [label=<<b>Tema 1.2 · patrones.qmd</b><br/>salientes: 6 · entrantes: 7>, fillcolor="#284ca3"];
    m2 [label=<<b>Tema 1.3 · ddd.qmd</b><br/>salientes: 15 · entrantes: 6>, fillcolor="#4e7f0a"];
    m3 [label=<<b>Tema 1.4 · microservicios.qmd</b><br/>salientes: 24 · entrantes: 15>, fillcolor="#8e147f"];
    m4 [label=<<b>Tema 2.1 · spring.qmd</b><br/>salientes: 3 · entrantes: 27>, fillcolor="#28a38e"];
    m5 [label=<<b>Tema 2.2 · web.qmd</b><br/>salientes: 4 · entrantes: 11>, fillcolor="#7f490a"];
    m6 [label=<<b>Tema 2.3.1 · rest.qmd</b><br/>salientes: 2 · entrantes: 32>, fillcolor="#32148e"];
    m7 [label=<<b>Tema 2.3.2 · json.qmd</b><br/>salientes: 11 · entrantes: 1>, fillcolor="#2ea328"];
    m8 [label=<<b>Tema 2.3.3 · clientes-rest.qmd</b><br/>salientes: 2 · entrantes: 1>, fillcolor="#7f0a31"];
    m9 [label=<<b>Tema 2.4 · bd.qmd</b><br/>salientes: 3 · entrantes: 10>, fillcolor="#14618e"];
    m10 [label=<<b>Tema 2.5 · bd-spring.qmd</b><br/>salientes: 27 · entrantes: 16>, fillcolor="#99a328"];
    m11 [label=<<b>Tema 2.6 · despliegue.qmd</b><br/>salientes: 6 · entrantes: 0>, fillcolor="#660a7f"];
    m12 [label=<<b>Tema 3.2 · mensajes.qmd</b><br/>salientes: 12 · entrantes: 5>, fillcolor="#148e51"];
    m13 [label=<<b>Tema 3.3 · eventos.qmd</b><br/>salientes: 18 · entrantes: 10>, fillcolor="#a34228"];
    m14 [label=<<b>Tema 4.1 · introduccion.qmd</b><br/>salientes: 7 · entrantes: 7>, fillcolor="#0a147f"];
    m15 [label=<<b>Tema 4.2 · docker.qmd</b><br/>salientes: 8 · entrantes: 13>, fillcolor="#428e14"];
    m16 [label=<<b>Tema 4.3 · imagenes-docker.qmd</b><br/>salientes: 8 · entrantes: 0>, fillcolor="#a3287a"];
    m17 [label=<<b>Tema 4.4 · compose.qmd</b><br/>salientes: 3 · entrantes: 3>, fillcolor="#0a7a7f"];
    m18 [label=<<b>Tema 4.4 · kubernetes.qmd</b><br/>salientes: 10 · entrantes: 5>, fillcolor="#8e6f14"];
    m19 [label=<<b>Tema 5.1 · pruebas-carga.qmd</b><br/>salientes: 0 · entrantes: 6>, fillcolor="#6028a3"];
    m20 [label=<<b>Tema 5.2 · arquitecturas.qmd</b><br/>salientes: 8 · entrantes: 7>, fillcolor="#0a7f1d"];
    m21 [label=<<b>Tema 5.3 · bd-distribuidas.qmd</b><br/>salientes: 2 · entrantes: 2>, fillcolor="#8e1424"];
    m22 [label=<<b>Tema 5.5 · balanceo.qmd</b><br/>salientes: 7 · entrantes: 6>, fillcolor="#285ca3"];
    m23 [label=<<b>Tema 5.8 · observabilidad.qmd</b><br/>salientes: 1 · entrantes: 0>, fillcolor="#5d7f0a"];
    m24 [label=<<b>Material complementario · seguridad.qmd</b><br/>salientes: 11 · entrantes: 1>, fillcolor="#8e148e"];
  m0 -> m21 [label="ACID · diap. 47", color="#8e1414", fontcolor="#8e1414"];
  m0 -> m10 [label="Transacción · diap. 47", color="#8e1414", fontcolor="#8e1414"];
  m0 -> m18 [label="etcd · diap. 49", color="#8e1414", fontcolor="#8e1414"];
  m0 -> m22 [label="Hash consistente · diap. 57", color="#8e1414", fontcolor="#8e1414"];
  m0 -> m3 [label="Kubernetes · diap. 61", color="#8e1414", fontcolor="#8e1414"];
  m0 -> m18 [label="Control plane de Kubernetes · diap. 66", color="#8e1414", fontcolor="#8e1414"];
  m0 -> m4 [label="Maven · diap. 68", color="#8e1414", fontcolor="#8e1414"];
  m1 -> m0 [label="Escalabilidad · diap. 39", color="#284ca3", fontcolor="#284ca3"];
  m1 -> m12 [label="Colas de mensajes · diap. 54", color="#284ca3", fontcolor="#284ca3"];
  m1 -> m13 [label="Publish/subscribe · diap. 54", color="#284ca3", fontcolor="#284ca3"];
  m1 -> m0 [label="Tolerancia a fallos · diap. 56", color="#284ca3", fontcolor="#284ca3"];
  m1 -> m22 [label="Escalado horizontal · diap. 62", color="#284ca3", fontcolor="#284ca3"];
  m1 -> m3 [label="Entrega y despliegue continuo · diap. 76", color="#284ca3", fontcolor="#284ca3"];
  m2 -> m6 [label="CRUD · diap. 10", color="#4e7f0a", fontcolor="#4e7f0a"];
  m2 -> m14 [label="SaaS · diap. 10", color="#4e7f0a", fontcolor="#4e7f0a"];
  m2 -> m10 [label="Transacción · diap. 26", color="#4e7f0a", fontcolor="#4e7f0a"];
  m2 -> m13 [label="Consistencia eventual · diap. 26", color="#4e7f0a", fontcolor="#4e7f0a"];
  m2 -> m10 [label="JPA · diap. 27", color="#4e7f0a", fontcolor="#4e7f0a"];
  m2 -> m6 [label="API REST · diap. 27", color="#4e7f0a", fontcolor="#4e7f0a"];
  m2 -> m4 [label="Spring / Spring Data · diap. 31", color="#4e7f0a", fontcolor="#4e7f0a"];
  m2 -> m10 [label="Anotaciones JPA y mapping objeto-… · diap. 32", color="#4e7f0a", fontcolor="#4e7f0a"];
  m2 -> m4 [label="@Service y @Transactional · diap. 33", color="#4e7f0a", fontcolor="#4e7f0a"];
  m2 -> m10 [label="H2 · diap. 38", color="#4e7f0a", fontcolor="#4e7f0a"];
  m2 -> m6 [label="HTTP y curl · diap. 38", color="#4e7f0a", fontcolor="#4e7f0a"];
  m2 -> m1 [label="Microservicios · diap. 44", color="#4e7f0a", fontcolor="#4e7f0a"];
  m2 -> m12 [label="Broker de mensajes · diap. 45", color="#4e7f0a", fontcolor="#4e7f0a"];
  m2 -> m4 [label="Maven y Spring Boot · diap. 48", color="#4e7f0a", fontcolor="#4e7f0a"];
  m2 -> m5 [label="Inyección de dependencias · diap. 51", color="#4e7f0a", fontcolor="#4e7f0a"];
  m3 -> m6 [label="HTTP · diap. 5", color="#8e147f", fontcolor="#8e147f"];
  m3 -> m10 [label="Transacción · diap. 7", color="#8e147f", fontcolor="#8e147f"];
  m3 -> m13 [label="Consistencia eventual · diap. 7", color="#8e147f", fontcolor="#8e147f"];
  m3 -> m2 [label="Bounded context · diap. 8", color="#8e147f", fontcolor="#8e147f"];
  m3 -> m9 [label="Esquema de BD, JOIN y tipos de BD · diap. 13", color="#8e147f", fontcolor="#8e147f"];
  m3 -> m10 [label="H2 · diap. 14", color="#8e147f", fontcolor="#8e147f"];
  m3 -> m6 [label="REST · diap. 14", color="#8e147f", fontcolor="#8e147f"];
  m3 -> m4 [label="Spring · diap. 14", color="#8e147f", fontcolor="#8e147f"];
  m3 -> m6 [label="Códigos de estado HTTP · diap. 14", color="#8e147f", fontcolor="#8e147f"];
  m3 -> m10 [label="Anotaciones JPA · diap. 15", color="#8e147f", fontcolor="#8e147f"];
  m3 -> m6 [label="JSON y Jackson · diap. 15", color="#8e147f", fontcolor="#8e147f"];
  m3 -> m13 [label="Saga y compensación · diap. 16", color="#8e147f", fontcolor="#8e147f"];
  m3 -> m21 [label="ACID · diap. 16", color="#8e147f", fontcolor="#8e147f"];
  m3 -> m12 [label="Broker de mensajes · diap. 18", color="#8e147f", fontcolor="#8e147f"];
  m3 -> m24 [label="Autenticación JWT / OAuth2 · diap. 20", color="#8e147f", fontcolor="#8e147f"];
  m3 -> m4 [label="Dependencias Maven / starters de… · diap. 22", color="#8e147f", fontcolor="#8e147f"];
  m3 -> m15 [label="Publicar un puerto · diap. 22", color="#8e147f", fontcolor="#8e147f"];
  m3 -> m20 [label="Balanceador de carga · diap. 23", color="#8e147f", fontcolor="#8e147f"];
  m3 -> m17 [label="Docker Compose · diap. 23", color="#8e147f", fontcolor="#8e147f"];
  m3 -> m15 [label="Imagen · diap. 24", color="#8e147f", fontcolor="#8e147f"];
  m3 -> m18 [label="ConfigMaps y Secrets de Kubernetes · diap. 24", color="#8e147f", fontcolor="#8e147f"];
  m3 -> m20 [label="Caché · diap. 27", color="#8e147f", fontcolor="#8e147f"];
  m3 -> m13 [label="Operación idempotente · diap. 31", color="#8e147f", fontcolor="#8e147f"];
  m3 -> m18 [label="Rolling update, blue/green, canary · diap. 36", color="#8e147f", fontcolor="#8e147f"];
  m4 -> m9 [label="Bases de datos relacionales y NoS… · diap. 3", color="#28a38e", fontcolor="#28a38e"];
  m4 -> m6 [label="Servicios REST · diap. 4", color="#28a38e", fontcolor="#28a38e"];
  m4 -> m6 [label="XML · diap. 13", color="#28a38e", fontcolor="#28a38e"];
  m5 -> m6 [label="Protocolo HTTP / petición HTTP · diap. 4", color="#7f490a", fontcolor="#7f490a"];
  m5 -> m4 [label="Proyecto padre Maven · diap. 11", color="#7f490a", fontcolor="#7f490a"];
  m5 -> m10 [label="@ControllerAdvice y @ModelAttribu… · diap. 33", color="#7f490a", fontcolor="#7f490a"];
  m5 -> m4 [label="Java EE · diap. 84", color="#7f490a", fontcolor="#7f490a"];
  m6 -> m5 [label="HTML · diap. 4", color="#32148e", fontcolor="#32148e"];
  m6 -> m5 [label="@Autowired · diap. 55", color="#32148e", fontcolor="#32148e"];
  m7 -> m6 [label="API REST · diap. 2", color="#2ea328", fontcolor="#2ea328"];
  m7 -> m6 [label="JSON · diap. 2", color="#2ea328", fontcolor="#2ea328"];
  m7 -> m4 [label="Capas de una aplicación · diap. 3", color="#2ea328", fontcolor="#2ea328"];
  m7 -> m2 [label="Modelo del dominio / entidad · diap. 4", color="#2ea328", fontcolor="#2ea328"];
  m7 -> m2 [label="Repositorio · diap. 4", color="#2ea328", fontcolor="#2ea328"];
  m7 -> m10 [label="Relaciones entre entidades · diap. 5", color="#2ea328", fontcolor="#2ea328"];
  m7 -> m6 [label="Anotaciones REST de Spring MVC · diap. 8", color="#2ea328", fontcolor="#2ea328"];
  m7 -> m4 [label="Plugin de Maven · diap. 17", color="#2ea328", fontcolor="#2ea328"];
  m7 -> m5 [label="@Autowired · diap. 19", color="#2ea328", fontcolor="#2ea328"];
  m7 -> m10 [label="Anotaciones JPA · diap. 21", color="#2ea328", fontcolor="#2ea328"];
  m7 -> m10 [label="Relación muchos a muchos · diap. 21", color="#2ea328", fontcolor="#2ea328"];
  m8 -> m6 [label="API REST / servicio REST · diap. 2", color="#7f0a31", fontcolor="#7f0a31"];
  m8 -> m6 [label="JSON · diap. 8", color="#7f0a31", fontcolor="#7f0a31"];
  m9 -> m0 [label="Escalabilidad · diap. 5", color="#14618e", fontcolor="#14618e"];
  m9 -> m0 [label="Escalabilidad horizontal / cluste… · diap. 19", color="#14618e", fontcolor="#14618e"];
  m9 -> m12 [label="Colas de mensajes · diap. 22", color="#14618e", fontcolor="#14618e"];
  m10 -> m4 [label="Maven y pom.xml · diap. 3", color="#99a328", fontcolor="#99a328"];
  m10 -> m4 [label="Spring Boot · diap. 3", color="#99a328", fontcolor="#99a328"];
  m10 -> m5 [label="Controlador REST · diap. 3", color="#99a328", fontcolor="#99a328"];
  m10 -> m6 [label="Cabecera Location / URI del recur… · diap. 3", color="#99a328", fontcolor="#99a328"];
  m10 -> m9 [label="Base de datos relacional / no rel… · diap. 4", color="#99a328", fontcolor="#99a328"];
  m10 -> m9 [label="Esquema de la base de datos · diap. 4", color="#99a328", fontcolor="#99a328"];
  m10 -> m5 [label="Inyección de dependencias / @Auto… · diap. 7", color="#99a328", fontcolor="#99a328"];
  m10 -> m5 [label="Componente de Spring · diap. 7", color="#99a328", fontcolor="#99a328"];
  m10 -> m5 [label="Controlador · diap. 8", color="#99a328", fontcolor="#99a328"];
  m10 -> m6 [label="API REST · diap. 10", color="#99a328", fontcolor="#99a328"];
  m10 -> m6 [label="Métodos HTTP · diap. 15", color="#99a328", fontcolor="#99a328"];
  m10 -> m6 [label="Recurso REST · diap. 17", color="#99a328", fontcolor="#99a328"];
  m10 -> m6 [label="Códigos de estado HTTP · diap. 24", color="#99a328", fontcolor="#99a328"];
  m10 -> m4 [label="Java EE · diap. 33", color="#99a328", fontcolor="#99a328"];
  m10 -> m9 [label="SQL DDL · diap. 39", color="#99a328", fontcolor="#99a328"];
  m10 -> m6 [label="JSON · diap. 39", color="#99a328", fontcolor="#99a328"];
  m10 -> m6 [label="@JsonIgnore / serialización JSON… · diap. 69", color="#99a328", fontcolor="#99a328"];
  m10 -> m9 [label="SQL SELECT · diap. 80", color="#99a328", fontcolor="#99a328"];
  m10 -> m4 [label="Plugin de Maven / procesamiento d… · diap. 80", color="#99a328", fontcolor="#99a328"];
  m10 -> m5 [label="Parámetros en la URL y @RequestPa… · diap. 88", color="#99a328", fontcolor="#99a328"];
  m10 -> m9 [label="JOIN · diap. 93", color="#99a328", fontcolor="#99a328"];
  m10 -> m4 [label="Spring MVC · diap. 110", color="#99a328", fontcolor="#99a328"];
  m10 -> m6 [label="Serializador JSON personalizado · diap. 115", color="#99a328", fontcolor="#99a328"];
  m10 -> m15 [label="Docker · diap. 122", color="#99a328", fontcolor="#99a328"];
  m10 -> m9 [label="Driver de base de datos · diap. 125", color="#99a328", fontcolor="#99a328"];
  m10 -> m0 [label="Escalabilidad y replicación · diap. 148", color="#99a328", fontcolor="#99a328"];
  m10 -> m6 [label="Postman · diap. 151", color="#99a328", fontcolor="#99a328"];
  m11 -> m4 [label="Maven / Gradle · diap. 2", color="#660a7f", fontcolor="#660a7f"];
  m11 -> m14 [label="Proveedor cloud · diap. 4", color="#660a7f", fontcolor="#660a7f"];
  m11 -> m4 [label="Plugin de Maven · diap. 6", color="#660a7f", fontcolor="#660a7f"];
  m11 -> m4 [label="Fases de Maven y carpeta target · diap. 7", color="#660a7f", fontcolor="#660a7f"];
  m11 -> m6 [label="Endpoint REST de apagado remoto · diap. 8", color="#660a7f", fontcolor="#660a7f"];
  m11 -> m15 [label="Imagen Docker · diap. 13", color="#660a7f", fontcolor="#660a7f"];
  m12 -> m6 [label="REST · diap. 2", color="#148e51", fontcolor="#148e51"];
  m12 -> m13 [label="Canal de mensajes / topic · diap. 3", color="#148e51", fontcolor="#148e51"];
  m12 -> m13 [label="Publicación/Suscripción · diap. 5", color="#148e51", fontcolor="#148e51"];
  m12 -> m13 [label="Publicación/respuestas asíncronas · diap. 5", color="#148e51", fontcolor="#148e51"];
  m12 -> m0 [label="Escalabilidad · diap. 10", color="#148e51", fontcolor="#148e51"];
  m12 -> m19 [label="Latencia · diap. 10", color="#148e51", fontcolor="#148e51"];
  m12 -> m13 [label="Consumidores competidores · diap. 10", color="#148e51", fontcolor="#148e51"];
  m12 -> m3 [label="Idempotencia · diap. 12", color="#148e51", fontcolor="#148e51"];
  m12 -> m13 [label="Productor/consumidor de mensajes · diap. 14", color="#148e51", fontcolor="#148e51"];
  m12 -> m6 [label="JSON, XML y Protocol Buffers · diap. 22", color="#148e51", fontcolor="#148e51"];
  m12 -> m15 [label="Docker · diap. 24", color="#148e51", fontcolor="#148e51"];
  m12 -> m4 [label="Spring Boot · diap. 25", color="#148e51", fontcolor="#148e51"];
  m13 -> m6 [label="REST · diap. 4", color="#a34228", fontcolor="#a34228"];
  m13 -> m19 [label="Latencia · diap. 5", color="#a34228", fontcolor="#a34228"];
  m13 -> m12 [label="RabbitMQ / colas de mensajes · diap. 5", color="#a34228", fontcolor="#a34228"];
  m13 -> m2 [label="Eventos de dominio / DDD · diap. 7", color="#a34228", fontcolor="#a34228"];
  m13 -> m6 [label="JSON · diap. 8", color="#a34228", fontcolor="#a34228"];
  m13 -> m10 [label="Transacción, commit y rollback · diap. 12", color="#a34228", fontcolor="#a34228"];
  m13 -> m4 [label="Spring · diap. 12", color="#a34228", fontcolor="#a34228"];
  m13 -> m1 [label="Monolito · diap. 12", color="#a34228", fontcolor="#a34228"];
  m13 -> m2 [label="Bounded context · diap. 12", color="#a34228", fontcolor="#a34228"];
  m13 -> m4 [label="@Bean y configuración Spring AMQP · diap. 18", color="#a34228", fontcolor="#a34228"];
  m13 -> m22 [label="Escalado horizontal · diap. 21", color="#a34228", fontcolor="#a34228"];
  m13 -> m17 [label="Docker Compose · diap. 22", color="#a34228", fontcolor="#a34228"];
  m13 -> m4 [label="Maven · diap. 22", color="#a34228", fontcolor="#a34228"];
  m13 -> m10 [label="Transacción ACID · diap. 35", color="#a34228", fontcolor="#a34228"];
  m13 -> m2 [label="Agregado · diap. 40", color="#a34228", fontcolor="#a34228"];
  m13 -> m3 [label="Proyecciones CQRS · diap. 40", color="#a34228", fontcolor="#a34228"];
  m13 -> m6 [label="CRUD · diap. 43", color="#a34228", fontcolor="#a34228"];
  m13 -> m1 [label="Throughput · diap. 47", color="#a34228", fontcolor="#a34228"];
  m14 -> m6 [label="API REST · diap. 27", color="#0a147f", fontcolor="#0a147f"];
  m14 -> m0 [label="Escalabilidad · diap. 28", color="#0a147f", fontcolor="#0a147f"];
  m14 -> m20 [label="Balanceador de carga · diap. 35", color="#0a147f", fontcolor="#0a147f"];
  m14 -> m15 [label="Imagen de contenedor / repositori… · diap. 57", color="#0a147f", fontcolor="#0a147f"];
  m14 -> m15 [label="Imagen de contenedor / repositori… · diap. 57", color="#0a147f", fontcolor="#0a147f"];
  m14 -> m1 [label="Microservicios · diap. 59", color="#0a147f", fontcolor="#0a147f"];
  m14 -> m3 [label="Kubernetes · diap. 62", color="#0a147f", fontcolor="#0a147f"];
  m15 -> m14 [label="Virtualización ligera · diap. 9", color="#428e14", fontcolor="#428e14"];
  m15 -> m14 [label="Host · diap. 9", color="#428e14", fontcolor="#428e14"];
  m15 -> m14 [label="Máquina virtual · diap. 16", color="#428e14", fontcolor="#428e14"];
  m15 -> m14 [label="Sistema operativo huésped · diap. 17", color="#428e14", fontcolor="#428e14"];
  m15 -> m14 [label="Hipervisor · diap. 18", color="#428e14", fontcolor="#428e14"];
  m15 -> m6 [label="API REST · diap. 30", color="#428e14", fontcolor="#428e14"];
  m15 -> m4 [label="Maven · diap. 78", color="#428e14", fontcolor="#428e14"];
  m15 -> m9 [label="SQL · diap. 79", color="#428e14", fontcolor="#428e14"];
  m16 -> m15 [label="Imagen Docker · diap. 2", color="#a3287a", fontcolor="#a3287a"];
  m16 -> m3 [label="Contenedor · diap. 2", color="#a3287a", fontcolor="#a3287a"];
  m16 -> m15 [label="Mapeo/binding de puertos al host · diap. 3", color="#a3287a", fontcolor="#a3287a"];
  m16 -> m4 [label="Spring / Spring Boot · diap. 5", color="#a3287a", fontcolor="#a3287a"];
  m16 -> m4 [label="Maven · diap. 8", color="#a3287a", fontcolor="#a3287a"];
  m16 -> m15 [label="Repositorio de imágenes · diap. 13", color="#a3287a", fontcolor="#a3287a"];
  m16 -> m15 [label="Opción -p de docker run · diap. 15", color="#a3287a", fontcolor="#a3287a"];
  m16 -> m4 [label="JAR con capas · diap. 35", color="#a3287a", fontcolor="#a3287a"];
  m17 -> m15 [label="Contenedor / imagen Docker · diap. 5", color="#0a7a7f", fontcolor="#0a7a7f"];
  m17 -> m4 [label="Configuración de Spring por varia… · diap. 23", color="#0a7a7f", fontcolor="#0a7a7f"];
  m17 -> m15 [label="Repositorio · diap. 46", color="#0a7a7f", fontcolor="#0a7a7f"];
  m18 -> m3 [label="Clúster de Kubernetes · diap. 2", color="#8e6f14", fontcolor="#8e6f14"];
  m18 -> m20 [label="Balanceo de carga / balanceador · diap. 4", color="#8e6f14", fontcolor="#8e6f14"];
  m18 -> m3 [label="Operador de Kubernetes · diap. 5", color="#8e6f14", fontcolor="#8e6f14"];
  m18 -> m10 [label="Aplicación sin estado / con estado · diap. 11", color="#8e6f14", fontcolor="#8e6f14"];
  m18 -> m10 [label="JPA · diap. 22", color="#8e6f14", fontcolor="#8e6f14"];
  m18 -> m22 [label="TLS / terminación TLS · diap. 23", color="#8e6f14", fontcolor="#8e6f14"];
  m18 -> m22 [label="TLS / terminación TLS · diap. 23", color="#8e6f14", fontcolor="#8e6f14"];
  m18 -> m0 [label="Elasticidad · diap. 25", color="#8e6f14", fontcolor="#8e6f14"];
  m18 -> m3 [label="Pipeline CI/CD · diap. 31", color="#8e6f14", fontcolor="#8e6f14"];
  m18 -> m20 [label="Afinidad de sesión · diap. 36", color="#8e6f14", fontcolor="#8e6f14"];
  m20 -> m0 [label="Elasticidad / autoescalado · diap. 7", color="#0a7f1d", fontcolor="#0a7f1d"];
  m20 -> m0 [label="Sharding · diap. 11", color="#0a7f1d", fontcolor="#0a7f1d"];
  m20 -> m3 [label="Métricas · diap. 12", color="#0a7f1d", fontcolor="#0a7f1d"];
  m20 -> m19 [label="JMeter · diap. 14", color="#0a7f1d", fontcolor="#0a7f1d"];
  m20 -> m0 [label="Tolerancia a fallos · diap. 16", color="#0a7f1d", fontcolor="#0a7f1d"];
  m20 -> m19 [label="Ley de Little · diap. 20", color="#0a7f1d", fontcolor="#0a7f1d"];
  m20 -> m1 [label="Proxy · diap. 43", color="#0a7f1d", fontcolor="#0a7f1d"];
  m20 -> m1 [label="Disponibilidad · diap. 68", color="#0a7f1d", fontcolor="#0a7f1d"];
  m21 -> m0 [label="Elasticidad · diap. 5", color="#8e1424", fontcolor="#8e1424"];
  m21 -> m0 [label="Base de datos replicada / réplica… · diap. 6", color="#8e1424", fontcolor="#8e1424"];
  m22 -> m20 [label="HAProxy · diap. 5", color="#285ca3", fontcolor="#285ca3"];
  m22 -> m3 [label="Service mesh · diap. 7", color="#285ca3", fontcolor="#285ca3"];
  m22 -> m5 [label="Sesión HTTP · diap. 17", color="#285ca3", fontcolor="#285ca3"];
  m22 -> m19 [label="Percentil de latencia · diap. 35", color="#285ca3", fontcolor="#285ca3"];
  m22 -> m3 [label="Kubernetes y HPA · diap. 37", color="#285ca3", fontcolor="#285ca3"];
  m22 -> m18 [label="Pod · diap. 39", color="#285ca3", fontcolor="#285ca3"];
  m22 -> m3 [label="Réplicas de lectura · diap. 39", color="#285ca3", fontcolor="#285ca3"];
  m23 -> m19 [label="Percentiles p95/p99 · diap. 14", color="#5d7f0a", fontcolor="#5d7f0a"];
  m24 -> m1 [label="Monolito · diap. 4", color="#8e148e", fontcolor="#8e148e"];
  m24 -> m0 [label="Falacias de la computación distri… · diap. 4", color="#8e148e", fontcolor="#8e148e"];
  m24 -> m3 [label="Gateway · diap. 4", color="#8e148e", fontcolor="#8e148e"];
  m24 -> m22 [label="TLS / HTTPS · diap. 5", color="#8e148e", fontcolor="#8e148e"];
  m24 -> m20 [label="Sticky sessions · diap. 10", color="#8e148e", fontcolor="#8e148e"];
  m24 -> m17 [label="Docker Compose · diap. 22", color="#8e148e", fontcolor="#8e148e"];
  m24 -> m5 [label="@Configuration y @Bean · diap. 23", color="#8e148e", fontcolor="#8e148e"];
  m24 -> m8 [label="RestClient de Spring · diap. 29", color="#8e148e", fontcolor="#8e148e"];
  m24 -> m3 [label="Kubernetes · diap. 32", color="#8e148e", fontcolor="#8e148e"];
  m24 -> m9 [label="Inyección SQL y consultas paramet… · diap. 33", color="#8e148e", fontcolor="#8e148e"];
  m24 -> m7 [label="DTO · diap. 33", color="#8e148e", fontcolor="#8e148e"];
}
```

</details>

### Mermaid

Con tantos enlaces, Mermaid reparte los nodos por un lienzo muy grande, parte las etiquetas en varias líneas y las curvas se cruzan mucho más. Se incluye la imagen y también el diagrama vivo, que GitHub dibuja al abrir el bloque.

![Dependencias entre transparencias (Mermaid)](docs/dependencias/dependencias-mermaid.png)

<details>
<summary>Diagrama Mermaid (<code>docs/dependencias/dependencias.mmd</code>)</summary>

```mermaid
flowchart LR
    m0["<b>Tema 1.1 · introduccion.qmd</b><br/>salientes: 7 · entrantes: 14"]
    m1["<b>Tema 1.2 · patrones.qmd</b><br/>salientes: 6 · entrantes: 7"]
    m2["<b>Tema 1.3 · ddd.qmd</b><br/>salientes: 15 · entrantes: 6"]
    m3["<b>Tema 1.4 · microservicios.qmd</b><br/>salientes: 24 · entrantes: 15"]
    m4["<b>Tema 2.1 · spring.qmd</b><br/>salientes: 3 · entrantes: 27"]
    m5["<b>Tema 2.2 · web.qmd</b><br/>salientes: 4 · entrantes: 11"]
    m6["<b>Tema 2.3.1 · rest.qmd</b><br/>salientes: 2 · entrantes: 32"]
    m7["<b>Tema 2.3.2 · json.qmd</b><br/>salientes: 11 · entrantes: 1"]
    m8["<b>Tema 2.3.3 · clientes-rest.qmd</b><br/>salientes: 2 · entrantes: 1"]
    m9["<b>Tema 2.4 · bd.qmd</b><br/>salientes: 3 · entrantes: 10"]
    m10["<b>Tema 2.5 · bd-spring.qmd</b><br/>salientes: 27 · entrantes: 16"]
    m11["<b>Tema 2.6 · despliegue.qmd</b><br/>salientes: 6 · entrantes: 0"]
    m12["<b>Tema 3.2 · mensajes.qmd</b><br/>salientes: 12 · entrantes: 5"]
    m13["<b>Tema 3.3 · eventos.qmd</b><br/>salientes: 18 · entrantes: 10"]
    m14["<b>Tema 4.1 · introduccion.qmd</b><br/>salientes: 7 · entrantes: 7"]
    m15["<b>Tema 4.2 · docker.qmd</b><br/>salientes: 8 · entrantes: 13"]
    m16["<b>Tema 4.3 · imagenes-docker.qmd</b><br/>salientes: 8 · entrantes: 0"]
    m17["<b>Tema 4.4 · compose.qmd</b><br/>salientes: 3 · entrantes: 3"]
    m18["<b>Tema 4.4 · kubernetes.qmd</b><br/>salientes: 10 · entrantes: 5"]
    m19["<b>Tema 5.1 · pruebas-carga.qmd</b><br/>salientes: 0 · entrantes: 6"]
    m20["<b>Tema 5.2 · arquitecturas.qmd</b><br/>salientes: 8 · entrantes: 7"]
    m21["<b>Tema 5.3 · bd-distribuidas.qmd</b><br/>salientes: 2 · entrantes: 2"]
    m22["<b>Tema 5.5 · balanceo.qmd</b><br/>salientes: 7 · entrantes: 6"]
    m23["<b>Tema 5.8 · observabilidad.qmd</b><br/>salientes: 1 · entrantes: 0"]
    m24["<b>Material complementario · seguridad.qmd</b><br/>salientes: 11 · entrantes: 1"]
    m0 -->|"ACID · diap. 47"| m21
    m0 -->|"Transacción · diap. 47"| m10
    m0 -->|"etcd · diap. 49"| m18
    m0 -->|"Hash consistente · diap. 57"| m22
    m0 -->|"Kubernetes · diap. 61"| m3
    m0 -->|"Control plane de Kubernetes · diap. 66"| m18
    m0 -->|"Maven · diap. 68"| m4
    m1 -->|"Escalabilidad · diap. 39"| m0
    m1 -->|"Colas de mensajes · diap. 54"| m12
    m1 -->|"Publish/subscribe · diap. 54"| m13
    m1 -->|"Tolerancia a fallos · diap. 56"| m0
    m1 -->|"Escalado horizontal · diap. 62"| m22
    m1 -->|"Entrega y despliegue continuo · diap. 76"| m3
    m2 -->|"CRUD · diap. 10"| m6
    m2 -->|"SaaS · diap. 10"| m14
    m2 -->|"Transacción · diap. 26"| m10
    m2 -->|"Consistencia eventual · diap. 26"| m13
    m2 -->|"JPA · diap. 27"| m10
    m2 -->|"API REST · diap. 27"| m6
    m2 -->|"Spring / Spring Data · diap. 31"| m4
    m2 -->|"Anotaciones JPA y mapping objeto-… · diap. 32"| m10
    m2 -->|"@Service y @Transactional · diap. 33"| m4
    m2 -->|"H2 · diap. 38"| m10
    m2 -->|"HTTP y curl · diap. 38"| m6
    m2 -->|"Microservicios · diap. 44"| m1
    m2 -->|"Broker de mensajes · diap. 45"| m12
    m2 -->|"Maven y Spring Boot · diap. 48"| m4
    m2 -->|"Inyección de dependencias · diap. 51"| m5
    m3 -->|"HTTP · diap. 5"| m6
    m3 -->|"Transacción · diap. 7"| m10
    m3 -->|"Consistencia eventual · diap. 7"| m13
    m3 -->|"Bounded context · diap. 8"| m2
    m3 -->|"Esquema de BD, JOIN y tipos de BD · diap. 13"| m9
    m3 -->|"H2 · diap. 14"| m10
    m3 -->|"REST · diap. 14"| m6
    m3 -->|"Spring · diap. 14"| m4
    m3 -->|"Códigos de estado HTTP · diap. 14"| m6
    m3 -->|"Anotaciones JPA · diap. 15"| m10
    m3 -->|"JSON y Jackson · diap. 15"| m6
    m3 -->|"Saga y compensación · diap. 16"| m13
    m3 -->|"ACID · diap. 16"| m21
    m3 -->|"Broker de mensajes · diap. 18"| m12
    m3 -->|"Autenticación JWT / OAuth2 · diap. 20"| m24
    m3 -->|"Dependencias Maven / starters de… · diap. 22"| m4
    m3 -->|"Publicar un puerto · diap. 22"| m15
    m3 -->|"Balanceador de carga · diap. 23"| m20
    m3 -->|"Docker Compose · diap. 23"| m17
    m3 -->|"Imagen · diap. 24"| m15
    m3 -->|"ConfigMaps y Secrets de Kubernetes · diap. 24"| m18
    m3 -->|"Caché · diap. 27"| m20
    m3 -->|"Operación idempotente · diap. 31"| m13
    m3 -->|"Rolling update, blue/green, canary · diap. 36"| m18
    m4 -->|"Bases de datos relacionales y NoS… · diap. 3"| m9
    m4 -->|"Servicios REST · diap. 4"| m6
    m4 -->|"XML · diap. 13"| m6
    m5 -->|"Protocolo HTTP / petición HTTP · diap. 4"| m6
    m5 -->|"Proyecto padre Maven · diap. 11"| m4
    m5 -->|"@ControllerAdvice y @ModelAttribu… · diap. 33"| m10
    m5 -->|"Java EE · diap. 84"| m4
    m6 -->|"HTML · diap. 4"| m5
    m6 -->|"@Autowired · diap. 55"| m5
    m7 -->|"API REST · diap. 2"| m6
    m7 -->|"JSON · diap. 2"| m6
    m7 -->|"Capas de una aplicación · diap. 3"| m4
    m7 -->|"Modelo del dominio / entidad · diap. 4"| m2
    m7 -->|"Repositorio · diap. 4"| m2
    m7 -->|"Relaciones entre entidades · diap. 5"| m10
    m7 -->|"Anotaciones REST de Spring MVC · diap. 8"| m6
    m7 -->|"Plugin de Maven · diap. 17"| m4
    m7 -->|"@Autowired · diap. 19"| m5
    m7 -->|"Anotaciones JPA · diap. 21"| m10
    m7 -->|"Relación muchos a muchos · diap. 21"| m10
    m8 -->|"API REST / servicio REST · diap. 2"| m6
    m8 -->|"JSON · diap. 8"| m6
    m9 -->|"Escalabilidad · diap. 5"| m0
    m9 -->|"Escalabilidad horizontal / cluste… · diap. 19"| m0
    m9 -->|"Colas de mensajes · diap. 22"| m12
    m10 -->|"Maven y pom.xml · diap. 3"| m4
    m10 -->|"Spring Boot · diap. 3"| m4
    m10 -->|"Controlador REST · diap. 3"| m5
    m10 -->|"Cabecera Location / URI del recur… · diap. 3"| m6
    m10 -->|"Base de datos relacional / no rel… · diap. 4"| m9
    m10 -->|"Esquema de la base de datos · diap. 4"| m9
    m10 -->|"Inyección de dependencias / @Auto… · diap. 7"| m5
    m10 -->|"Componente de Spring · diap. 7"| m5
    m10 -->|"Controlador · diap. 8"| m5
    m10 -->|"API REST · diap. 10"| m6
    m10 -->|"Métodos HTTP · diap. 15"| m6
    m10 -->|"Recurso REST · diap. 17"| m6
    m10 -->|"Códigos de estado HTTP · diap. 24"| m6
    m10 -->|"Java EE · diap. 33"| m4
    m10 -->|"SQL DDL · diap. 39"| m9
    m10 -->|"JSON · diap. 39"| m6
    m10 -->|"@JsonIgnore / serialización JSON… · diap. 69"| m6
    m10 -->|"SQL SELECT · diap. 80"| m9
    m10 -->|"Plugin de Maven / procesamiento d… · diap. 80"| m4
    m10 -->|"Parámetros en la URL y @RequestPa… · diap. 88"| m5
    m10 -->|"JOIN · diap. 93"| m9
    m10 -->|"Spring MVC · diap. 110"| m4
    m10 -->|"Serializador JSON personalizado · diap. 115"| m6
    m10 -->|"Docker · diap. 122"| m15
    m10 -->|"Driver de base de datos · diap. 125"| m9
    m10 -->|"Escalabilidad y replicación · diap. 148"| m0
    m10 -->|"Postman · diap. 151"| m6
    m11 -->|"Maven / Gradle · diap. 2"| m4
    m11 -->|"Proveedor cloud · diap. 4"| m14
    m11 -->|"Plugin de Maven · diap. 6"| m4
    m11 -->|"Fases de Maven y carpeta target · diap. 7"| m4
    m11 -->|"Endpoint REST de apagado remoto · diap. 8"| m6
    m11 -->|"Imagen Docker · diap. 13"| m15
    m12 -->|"REST · diap. 2"| m6
    m12 -->|"Canal de mensajes / topic · diap. 3"| m13
    m12 -->|"Publicación/Suscripción · diap. 5"| m13
    m12 -->|"Publicación/respuestas asíncronas · diap. 5"| m13
    m12 -->|"Escalabilidad · diap. 10"| m0
    m12 -->|"Latencia · diap. 10"| m19
    m12 -->|"Consumidores competidores · diap. 10"| m13
    m12 -->|"Idempotencia · diap. 12"| m3
    m12 -->|"Productor/consumidor de mensajes · diap. 14"| m13
    m12 -->|"JSON, XML y Protocol Buffers · diap. 22"| m6
    m12 -->|"Docker · diap. 24"| m15
    m12 -->|"Spring Boot · diap. 25"| m4
    m13 -->|"REST · diap. 4"| m6
    m13 -->|"Latencia · diap. 5"| m19
    m13 -->|"RabbitMQ / colas de mensajes · diap. 5"| m12
    m13 -->|"Eventos de dominio / DDD · diap. 7"| m2
    m13 -->|"JSON · diap. 8"| m6
    m13 -->|"Transacción, commit y rollback · diap. 12"| m10
    m13 -->|"Spring · diap. 12"| m4
    m13 -->|"Monolito · diap. 12"| m1
    m13 -->|"Bounded context · diap. 12"| m2
    m13 -->|"@Bean y configuración Spring AMQP · diap. 18"| m4
    m13 -->|"Escalado horizontal · diap. 21"| m22
    m13 -->|"Docker Compose · diap. 22"| m17
    m13 -->|"Maven · diap. 22"| m4
    m13 -->|"Transacción ACID · diap. 35"| m10
    m13 -->|"Agregado · diap. 40"| m2
    m13 -->|"Proyecciones CQRS · diap. 40"| m3
    m13 -->|"CRUD · diap. 43"| m6
    m13 -->|"Throughput · diap. 47"| m1
    m14 -->|"API REST · diap. 27"| m6
    m14 -->|"Escalabilidad · diap. 28"| m0
    m14 -->|"Balanceador de carga · diap. 35"| m20
    m14 -->|"Imagen de contenedor / repositori… · diap. 57"| m15
    m14 -->|"Imagen de contenedor / repositori… · diap. 57"| m15
    m14 -->|"Microservicios · diap. 59"| m1
    m14 -->|"Kubernetes · diap. 62"| m3
    m15 -->|"Virtualización ligera · diap. 9"| m14
    m15 -->|"Host · diap. 9"| m14
    m15 -->|"Máquina virtual · diap. 16"| m14
    m15 -->|"Sistema operativo huésped · diap. 17"| m14
    m15 -->|"Hipervisor · diap. 18"| m14
    m15 -->|"API REST · diap. 30"| m6
    m15 -->|"Maven · diap. 78"| m4
    m15 -->|"SQL · diap. 79"| m9
    m16 -->|"Imagen Docker · diap. 2"| m15
    m16 -->|"Contenedor · diap. 2"| m3
    m16 -->|"Mapeo/binding de puertos al host · diap. 3"| m15
    m16 -->|"Spring / Spring Boot · diap. 5"| m4
    m16 -->|"Maven · diap. 8"| m4
    m16 -->|"Repositorio de imágenes · diap. 13"| m15
    m16 -->|"Opción -p de docker run · diap. 15"| m15
    m16 -->|"JAR con capas · diap. 35"| m4
    m17 -->|"Contenedor / imagen Docker · diap. 5"| m15
    m17 -->|"Configuración de Spring por varia… · diap. 23"| m4
    m17 -->|"Repositorio · diap. 46"| m15
    m18 -->|"Clúster de Kubernetes · diap. 2"| m3
    m18 -->|"Balanceo de carga / balanceador · diap. 4"| m20
    m18 -->|"Operador de Kubernetes · diap. 5"| m3
    m18 -->|"Aplicación sin estado / con estado · diap. 11"| m10
    m18 -->|"JPA · diap. 22"| m10
    m18 -->|"TLS / terminación TLS · diap. 23"| m22
    m18 -->|"TLS / terminación TLS · diap. 23"| m22
    m18 -->|"Elasticidad · diap. 25"| m0
    m18 -->|"Pipeline CI/CD · diap. 31"| m3
    m18 -->|"Afinidad de sesión · diap. 36"| m20
    m20 -->|"Elasticidad / autoescalado · diap. 7"| m0
    m20 -->|"Sharding · diap. 11"| m0
    m20 -->|"Métricas · diap. 12"| m3
    m20 -->|"JMeter · diap. 14"| m19
    m20 -->|"Tolerancia a fallos · diap. 16"| m0
    m20 -->|"Ley de Little · diap. 20"| m19
    m20 -->|"Proxy · diap. 43"| m1
    m20 -->|"Disponibilidad · diap. 68"| m1
    m21 -->|"Elasticidad · diap. 5"| m0
    m21 -->|"Base de datos replicada / réplica… · diap. 6"| m0
    m22 -->|"HAProxy · diap. 5"| m20
    m22 -->|"Service mesh · diap. 7"| m3
    m22 -->|"Sesión HTTP · diap. 17"| m5
    m22 -->|"Percentil de latencia · diap. 35"| m19
    m22 -->|"Kubernetes y HPA · diap. 37"| m3
    m22 -->|"Pod · diap. 39"| m18
    m22 -->|"Réplicas de lectura · diap. 39"| m3
    m23 -->|"Percentiles p95/p99 · diap. 14"| m19
    m24 -->|"Monolito · diap. 4"| m1
    m24 -->|"Falacias de la computación distri… · diap. 4"| m0
    m24 -->|"Gateway · diap. 4"| m3
    m24 -->|"TLS / HTTPS · diap. 5"| m22
    m24 -->|"Sticky sessions · diap. 10"| m20
    m24 -->|"Docker Compose · diap. 22"| m17
    m24 -->|"@Configuration y @Bean · diap. 23"| m5
    m24 -->|"RestClient de Spring · diap. 29"| m8
    m24 -->|"Kubernetes · diap. 32"| m3
    m24 -->|"Inyección SQL y consultas paramet… · diap. 33"| m9
    m24 -->|"DTO · diap. 33"| m7
    style m0 fill:#8e1414,stroke:#8e1414,color:#ffffff
    style m1 fill:#284ca3,stroke:#284ca3,color:#ffffff
    style m2 fill:#4e7f0a,stroke:#4e7f0a,color:#ffffff
    style m3 fill:#8e147f,stroke:#8e147f,color:#ffffff
    style m4 fill:#28a38e,stroke:#28a38e,color:#ffffff
    style m5 fill:#7f490a,stroke:#7f490a,color:#ffffff
    style m6 fill:#32148e,stroke:#32148e,color:#ffffff
    style m7 fill:#2ea328,stroke:#2ea328,color:#ffffff
    style m8 fill:#7f0a31,stroke:#7f0a31,color:#ffffff
    style m9 fill:#14618e,stroke:#14618e,color:#ffffff
    style m10 fill:#99a328,stroke:#99a328,color:#ffffff
    style m11 fill:#660a7f,stroke:#660a7f,color:#ffffff
    style m12 fill:#148e51,stroke:#148e51,color:#ffffff
    style m13 fill:#a34228,stroke:#a34228,color:#ffffff
    style m14 fill:#0a147f,stroke:#0a147f,color:#ffffff
    style m15 fill:#428e14,stroke:#428e14,color:#ffffff
    style m16 fill:#a3287a,stroke:#a3287a,color:#ffffff
    style m17 fill:#0a7a7f,stroke:#0a7a7f,color:#ffffff
    style m18 fill:#8e6f14,stroke:#8e6f14,color:#ffffff
    style m19 fill:#6028a3,stroke:#6028a3,color:#ffffff
    style m20 fill:#0a7f1d,stroke:#0a7f1d,color:#ffffff
    style m21 fill:#8e1424,stroke:#8e1424,color:#ffffff
    style m22 fill:#285ca3,stroke:#285ca3,color:#ffffff
    style m23 fill:#5d7f0a,stroke:#5d7f0a,color:#ffffff
    style m24 fill:#8e148e,stroke:#8e148e,color:#ffffff
    linkStyle 0 stroke:#8e1414,color:#8e1414
    linkStyle 1 stroke:#8e1414,color:#8e1414
    linkStyle 2 stroke:#8e1414,color:#8e1414
    linkStyle 3 stroke:#8e1414,color:#8e1414
    linkStyle 4 stroke:#8e1414,color:#8e1414
    linkStyle 5 stroke:#8e1414,color:#8e1414
    linkStyle 6 stroke:#8e1414,color:#8e1414
    linkStyle 7 stroke:#284ca3,color:#284ca3
    linkStyle 8 stroke:#284ca3,color:#284ca3
    linkStyle 9 stroke:#284ca3,color:#284ca3
    linkStyle 10 stroke:#284ca3,color:#284ca3
    linkStyle 11 stroke:#284ca3,color:#284ca3
    linkStyle 12 stroke:#284ca3,color:#284ca3
    linkStyle 13 stroke:#4e7f0a,color:#4e7f0a
    linkStyle 14 stroke:#4e7f0a,color:#4e7f0a
    linkStyle 15 stroke:#4e7f0a,color:#4e7f0a
    linkStyle 16 stroke:#4e7f0a,color:#4e7f0a
    linkStyle 17 stroke:#4e7f0a,color:#4e7f0a
    linkStyle 18 stroke:#4e7f0a,color:#4e7f0a
    linkStyle 19 stroke:#4e7f0a,color:#4e7f0a
    linkStyle 20 stroke:#4e7f0a,color:#4e7f0a
    linkStyle 21 stroke:#4e7f0a,color:#4e7f0a
    linkStyle 22 stroke:#4e7f0a,color:#4e7f0a
    linkStyle 23 stroke:#4e7f0a,color:#4e7f0a
    linkStyle 24 stroke:#4e7f0a,color:#4e7f0a
    linkStyle 25 stroke:#4e7f0a,color:#4e7f0a
    linkStyle 26 stroke:#4e7f0a,color:#4e7f0a
    linkStyle 27 stroke:#4e7f0a,color:#4e7f0a
    linkStyle 28 stroke:#8e147f,color:#8e147f
    linkStyle 29 stroke:#8e147f,color:#8e147f
    linkStyle 30 stroke:#8e147f,color:#8e147f
    linkStyle 31 stroke:#8e147f,color:#8e147f
    linkStyle 32 stroke:#8e147f,color:#8e147f
    linkStyle 33 stroke:#8e147f,color:#8e147f
    linkStyle 34 stroke:#8e147f,color:#8e147f
    linkStyle 35 stroke:#8e147f,color:#8e147f
    linkStyle 36 stroke:#8e147f,color:#8e147f
    linkStyle 37 stroke:#8e147f,color:#8e147f
    linkStyle 38 stroke:#8e147f,color:#8e147f
    linkStyle 39 stroke:#8e147f,color:#8e147f
    linkStyle 40 stroke:#8e147f,color:#8e147f
    linkStyle 41 stroke:#8e147f,color:#8e147f
    linkStyle 42 stroke:#8e147f,color:#8e147f
    linkStyle 43 stroke:#8e147f,color:#8e147f
    linkStyle 44 stroke:#8e147f,color:#8e147f
    linkStyle 45 stroke:#8e147f,color:#8e147f
    linkStyle 46 stroke:#8e147f,color:#8e147f
    linkStyle 47 stroke:#8e147f,color:#8e147f
    linkStyle 48 stroke:#8e147f,color:#8e147f
    linkStyle 49 stroke:#8e147f,color:#8e147f
    linkStyle 50 stroke:#8e147f,color:#8e147f
    linkStyle 51 stroke:#8e147f,color:#8e147f
    linkStyle 52 stroke:#28a38e,color:#28a38e
    linkStyle 53 stroke:#28a38e,color:#28a38e
    linkStyle 54 stroke:#28a38e,color:#28a38e
    linkStyle 55 stroke:#7f490a,color:#7f490a
    linkStyle 56 stroke:#7f490a,color:#7f490a
    linkStyle 57 stroke:#7f490a,color:#7f490a
    linkStyle 58 stroke:#7f490a,color:#7f490a
    linkStyle 59 stroke:#32148e,color:#32148e
    linkStyle 60 stroke:#32148e,color:#32148e
    linkStyle 61 stroke:#2ea328,color:#2ea328
    linkStyle 62 stroke:#2ea328,color:#2ea328
    linkStyle 63 stroke:#2ea328,color:#2ea328
    linkStyle 64 stroke:#2ea328,color:#2ea328
    linkStyle 65 stroke:#2ea328,color:#2ea328
    linkStyle 66 stroke:#2ea328,color:#2ea328
    linkStyle 67 stroke:#2ea328,color:#2ea328
    linkStyle 68 stroke:#2ea328,color:#2ea328
    linkStyle 69 stroke:#2ea328,color:#2ea328
    linkStyle 70 stroke:#2ea328,color:#2ea328
    linkStyle 71 stroke:#2ea328,color:#2ea328
    linkStyle 72 stroke:#7f0a31,color:#7f0a31
    linkStyle 73 stroke:#7f0a31,color:#7f0a31
    linkStyle 74 stroke:#14618e,color:#14618e
    linkStyle 75 stroke:#14618e,color:#14618e
    linkStyle 76 stroke:#14618e,color:#14618e
    linkStyle 77 stroke:#99a328,color:#99a328
    linkStyle 78 stroke:#99a328,color:#99a328
    linkStyle 79 stroke:#99a328,color:#99a328
    linkStyle 80 stroke:#99a328,color:#99a328
    linkStyle 81 stroke:#99a328,color:#99a328
    linkStyle 82 stroke:#99a328,color:#99a328
    linkStyle 83 stroke:#99a328,color:#99a328
    linkStyle 84 stroke:#99a328,color:#99a328
    linkStyle 85 stroke:#99a328,color:#99a328
    linkStyle 86 stroke:#99a328,color:#99a328
    linkStyle 87 stroke:#99a328,color:#99a328
    linkStyle 88 stroke:#99a328,color:#99a328
    linkStyle 89 stroke:#99a328,color:#99a328
    linkStyle 90 stroke:#99a328,color:#99a328
    linkStyle 91 stroke:#99a328,color:#99a328
    linkStyle 92 stroke:#99a328,color:#99a328
    linkStyle 93 stroke:#99a328,color:#99a328
    linkStyle 94 stroke:#99a328,color:#99a328
    linkStyle 95 stroke:#99a328,color:#99a328
    linkStyle 96 stroke:#99a328,color:#99a328
    linkStyle 97 stroke:#99a328,color:#99a328
    linkStyle 98 stroke:#99a328,color:#99a328
    linkStyle 99 stroke:#99a328,color:#99a328
    linkStyle 100 stroke:#99a328,color:#99a328
    linkStyle 101 stroke:#99a328,color:#99a328
    linkStyle 102 stroke:#99a328,color:#99a328
    linkStyle 103 stroke:#99a328,color:#99a328
    linkStyle 104 stroke:#660a7f,color:#660a7f
    linkStyle 105 stroke:#660a7f,color:#660a7f
    linkStyle 106 stroke:#660a7f,color:#660a7f
    linkStyle 107 stroke:#660a7f,color:#660a7f
    linkStyle 108 stroke:#660a7f,color:#660a7f
    linkStyle 109 stroke:#660a7f,color:#660a7f
    linkStyle 110 stroke:#148e51,color:#148e51
    linkStyle 111 stroke:#148e51,color:#148e51
    linkStyle 112 stroke:#148e51,color:#148e51
    linkStyle 113 stroke:#148e51,color:#148e51
    linkStyle 114 stroke:#148e51,color:#148e51
    linkStyle 115 stroke:#148e51,color:#148e51
    linkStyle 116 stroke:#148e51,color:#148e51
    linkStyle 117 stroke:#148e51,color:#148e51
    linkStyle 118 stroke:#148e51,color:#148e51
    linkStyle 119 stroke:#148e51,color:#148e51
    linkStyle 120 stroke:#148e51,color:#148e51
    linkStyle 121 stroke:#148e51,color:#148e51
    linkStyle 122 stroke:#a34228,color:#a34228
    linkStyle 123 stroke:#a34228,color:#a34228
    linkStyle 124 stroke:#a34228,color:#a34228
    linkStyle 125 stroke:#a34228,color:#a34228
    linkStyle 126 stroke:#a34228,color:#a34228
    linkStyle 127 stroke:#a34228,color:#a34228
    linkStyle 128 stroke:#a34228,color:#a34228
    linkStyle 129 stroke:#a34228,color:#a34228
    linkStyle 130 stroke:#a34228,color:#a34228
    linkStyle 131 stroke:#a34228,color:#a34228
    linkStyle 132 stroke:#a34228,color:#a34228
    linkStyle 133 stroke:#a34228,color:#a34228
    linkStyle 134 stroke:#a34228,color:#a34228
    linkStyle 135 stroke:#a34228,color:#a34228
    linkStyle 136 stroke:#a34228,color:#a34228
    linkStyle 137 stroke:#a34228,color:#a34228
    linkStyle 138 stroke:#a34228,color:#a34228
    linkStyle 139 stroke:#a34228,color:#a34228
    linkStyle 140 stroke:#0a147f,color:#0a147f
    linkStyle 141 stroke:#0a147f,color:#0a147f
    linkStyle 142 stroke:#0a147f,color:#0a147f
    linkStyle 143 stroke:#0a147f,color:#0a147f
    linkStyle 144 stroke:#0a147f,color:#0a147f
    linkStyle 145 stroke:#0a147f,color:#0a147f
    linkStyle 146 stroke:#0a147f,color:#0a147f
    linkStyle 147 stroke:#428e14,color:#428e14
    linkStyle 148 stroke:#428e14,color:#428e14
    linkStyle 149 stroke:#428e14,color:#428e14
    linkStyle 150 stroke:#428e14,color:#428e14
    linkStyle 151 stroke:#428e14,color:#428e14
    linkStyle 152 stroke:#428e14,color:#428e14
    linkStyle 153 stroke:#428e14,color:#428e14
    linkStyle 154 stroke:#428e14,color:#428e14
    linkStyle 155 stroke:#a3287a,color:#a3287a
    linkStyle 156 stroke:#a3287a,color:#a3287a
    linkStyle 157 stroke:#a3287a,color:#a3287a
    linkStyle 158 stroke:#a3287a,color:#a3287a
    linkStyle 159 stroke:#a3287a,color:#a3287a
    linkStyle 160 stroke:#a3287a,color:#a3287a
    linkStyle 161 stroke:#a3287a,color:#a3287a
    linkStyle 162 stroke:#a3287a,color:#a3287a
    linkStyle 163 stroke:#0a7a7f,color:#0a7a7f
    linkStyle 164 stroke:#0a7a7f,color:#0a7a7f
    linkStyle 165 stroke:#0a7a7f,color:#0a7a7f
    linkStyle 166 stroke:#8e6f14,color:#8e6f14
    linkStyle 167 stroke:#8e6f14,color:#8e6f14
    linkStyle 168 stroke:#8e6f14,color:#8e6f14
    linkStyle 169 stroke:#8e6f14,color:#8e6f14
    linkStyle 170 stroke:#8e6f14,color:#8e6f14
    linkStyle 171 stroke:#8e6f14,color:#8e6f14
    linkStyle 172 stroke:#8e6f14,color:#8e6f14
    linkStyle 173 stroke:#8e6f14,color:#8e6f14
    linkStyle 174 stroke:#8e6f14,color:#8e6f14
    linkStyle 175 stroke:#8e6f14,color:#8e6f14
    linkStyle 176 stroke:#0a7f1d,color:#0a7f1d
    linkStyle 177 stroke:#0a7f1d,color:#0a7f1d
    linkStyle 178 stroke:#0a7f1d,color:#0a7f1d
    linkStyle 179 stroke:#0a7f1d,color:#0a7f1d
    linkStyle 180 stroke:#0a7f1d,color:#0a7f1d
    linkStyle 181 stroke:#0a7f1d,color:#0a7f1d
    linkStyle 182 stroke:#0a7f1d,color:#0a7f1d
    linkStyle 183 stroke:#0a7f1d,color:#0a7f1d
    linkStyle 184 stroke:#8e1424,color:#8e1424
    linkStyle 185 stroke:#8e1424,color:#8e1424
    linkStyle 186 stroke:#285ca3,color:#285ca3
    linkStyle 187 stroke:#285ca3,color:#285ca3
    linkStyle 188 stroke:#285ca3,color:#285ca3
    linkStyle 189 stroke:#285ca3,color:#285ca3
    linkStyle 190 stroke:#285ca3,color:#285ca3
    linkStyle 191 stroke:#285ca3,color:#285ca3
    linkStyle 192 stroke:#285ca3,color:#285ca3
    linkStyle 193 stroke:#5d7f0a,color:#5d7f0a
    linkStyle 194 stroke:#8e148e,color:#8e148e
    linkStyle 195 stroke:#8e148e,color:#8e148e
    linkStyle 196 stroke:#8e148e,color:#8e148e
    linkStyle 197 stroke:#8e148e,color:#8e148e
    linkStyle 198 stroke:#8e148e,color:#8e148e
    linkStyle 199 stroke:#8e148e,color:#8e148e
    linkStyle 200 stroke:#8e148e,color:#8e148e
    linkStyle 201 stroke:#8e148e,color:#8e148e
    linkStyle 202 stroke:#8e148e,color:#8e148e
    linkStyle 203 stroke:#8e148e,color:#8e148e
    linkStyle 204 stroke:#8e148e,color:#8e148e
```

</details>

### Regenerar los diagramas

Los enlaces están en [`docs/dependencias/enlaces.json`](docs/dependencias/enlaces.json). [`generar.py`](docs/dependencias/generar.py) escribe a partir de ellos los ficheros `.dot` y `.mmd`, y las imágenes se generan dentro de `nix-shell`:

```bash
python3 docs/dependencias/generar.py
dot -Tpng -Gdpi=90 docs/dependencias/dependencias.dot -o docs/dependencias/dependencias-graphviz.png
mmdc -i docs/dependencias/dependencias.mmd -o docs/dependencias/dependencias-mermaid.png -c docs/dependencias/mermaid-config.json -b white -w 4000
```
