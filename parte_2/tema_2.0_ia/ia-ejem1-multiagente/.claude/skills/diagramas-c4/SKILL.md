---
name: diagramas-c4
description: Cómo dibujar diagramas de arquitectura C4 y de secuencia con Mermaid. Úsala al crear o revisar diagramas de arquitectura.
---
# Diagramas C4 con Mermaid

Se usan tres niveles del modelo C4 de Simon Brown, cada uno en un bloque ```mermaid:

1. **Contexto**: el sistema como una caja, sus actores y los sistemas externos.
2. **Contenedores**: lo que se despliega por separado (servicios, bases de datos, colas, frontales).
3. **Componentes**: las piezas internas de un contenedor.

Se dibujan con `flowchart` (más portable que la sintaxis C4 de Mermaid):

```mermaid
flowchart LR
    operador["Operador<br/>[Persona]"]
    api["API de VMs<br/>[Spring Boot]<br/>Gestiona el ciclo de vida de las VMs"]
    bd[("Base de datos de VMs<br/>[MySQL]")]
    cola[["Eventos de VMs<br/>[RabbitMQ]"]]

    operador -- "Crea y para VMs<br/>[REST/JSON]" --> api
    api -- "Lee y escribe<br/>[JPA]" --> bd
    api -- "Publica eventos<br/>[AMQP]" --> cola
```

Reglas:
- Cada caja dice **qué es**, **con qué tecnología** (entre corchetes) y **qué hace**.
- Cada flecha dice **qué** se envía y **cómo** (REST, AMQP, JDBC...).
- Bases de datos con `[( )]` y colas con `[[ ]]`.
- Como mucho, unas 12 cajas por diagrama. Si hay más, hay que partirlo.
- Para los flujos entre servicios, `sequenceDiagram` con los mismos nombres que en el diagrama de contenedores.
