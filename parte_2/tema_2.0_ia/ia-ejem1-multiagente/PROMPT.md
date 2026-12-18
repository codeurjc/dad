Queremos diseñar la arquitectura de **VMDC**, una aplicación para gestionar las máquinas virtuales (VMs) de un centro de datos. Solo la arquitectura: no se implementa nada.

El encargo del cliente:

- El centro de datos tiene unos **200 servidores físicos** (hipervisores KVM, gestionados con libvirt) y unas **5000 VMs**.
- Los **usuarios** pertenecen a **proyectos**. Cada proyecto tiene una **cuota** de CPU, memoria y disco.
- Un usuario puede **crear, arrancar, parar, redimensionar y borrar** las VMs de sus proyectos, desde una web y desde una API REST.
- Al crear una VM, el sistema elige en qué servidor físico colocarla según los recursos libres.
- Los **administradores** dan de alta y de baja servidores físicos y los ponen en **mantenimiento**: entonces sus VMs se migran a otros servidores.
- Se guarda un **historial de auditoría**: quién hizo qué, sobre qué VM y cuándo.
- Se muestran **métricas** de uso (CPU, memoria, red) de cada VM y de cada servidor físico.
- El sistema tiene que seguir funcionando si cae uno de sus servicios o un servidor físico. Las operaciones largas, como crear o migrar una VM, no pueden bloquear al usuario.

Trabaja como dice AGENTS.md, usando los subagentes
del proyecto:

1. Lanza el subagente planificador para que escriba
   docs/plan.md a partir de este encargo.
2. Lanza el subagente arquitecto para que escriba
   docs/arquitectura.md y los ADR en docs/adr/.
3. Lanza el subagente revisor para que escriba
   docs/revision.md.
4. Si la revisión tiene problemas bloqueantes, vuelve
   a lanzar el arquitecto para que los corrija y
   después el revisor. Como mucho, dos vueltas.

No escribas tú ningún documento de docs/. Al terminar, dime qué ficheros se han generado, el veredicto del revisor y las preguntas abiertas que habría que hacer al cliente.
