# k8s-ejer2: solución del ejercicio 2

Paso a Kubernetes del tablón de anuncios con MySQL del
[ejercicio 1 del tema 4.3](../../tema_4.3/ejercicio-1), que se despliega con Docker Compose
(`docker-compose-healthcheck.yml`). El enunciado está en las transparencias.

```
k8s/secret.yaml     # credenciales de MySQL (el bloque `environment` del Compose)
k8s/mysql.yaml      # servicio `db`: StatefulSet + volumen persistente + Service headless "db"
k8s/web.yaml        # servicio `web`: Deployment (2 réplicas) + Service
k8s/ingress.yaml    # http://tablon.localhost (necesita un controlador de Ingress)
verificar.sh        # construye la imagen, despliega y comprueba que los anuncios persisten
```

```bash
docker build -t codeurjc/k8s-ejer2:v1 ../../tema_4.3/ejercicio-1
kind load docker-image codeurjc/k8s-ejer2:v1      # o: minikube image load codeurjc/k8s-ejer2:v1

kubectl apply -f k8s/
kubectl get pods --watch                         # web espera en Init:0/1 hasta que MySQL responde
kubectl port-forward service/web 8080:80         # http://localhost:8080

./verificar.sh                                   # todo lo anterior, comprobado

kubectl delete -f k8s/                           # el PVC no se borra: kubectl delete pvc datos-db-0
```

## Del Compose a Kubernetes

| `docker-compose-healthcheck.yml` | Kubernetes |
|---|---|
| `services: db` | `StatefulSet` `db` + `Service` headless `db` |
| `services: web` | `Deployment` `web` + `Service` `web` |
| Nombre del servicio como nombre DNS (`jdbc:mysql://db/test`) | El nombre del `Service`: la URL no cambia |
| `build: .` | Imagen construida antes y cargada en el clúster (o subida a un registro) |
| `ports: - 8080:8080` | `Service` (dentro del clúster) + `Ingress` o `port-forward` (desde fuera) |
| `environment` con contraseñas | `Secret` (`envFrom` en MySQL, `secretKeyRef` en la aplicación) |
| `volumes: - ./mysql:/var/lib/mysql` | `volumeClaimTemplates`: un `PersistentVolumeClaim` por pod |
| `healthcheck` de MySQL | `readinessProbe` con `mysqladmin ping` |
| `depends_on: condition: service_healthy` | `initContainer` que espera a que MySQL responda |
| `restart: on-failure` | Lo hace Kubernetes siempre (`restartPolicy: Always`) |
| Una réplica (o `--scale`) | `replicas: 2`, con el `Service` repartiendo entre ellas |

Decisiones:

* **MySQL en un StatefulSet**: el pod `db-0` conserva su volumen aunque se borre o cambie de nodo.
  Un bind mount a una carpeta del anfitrión no sirve en un clúster de varios nodos
* **Usuario propio** (`tablon`) en vez de `root` para la aplicación: la imagen de MySQL lo crea
  a partir de `MYSQL_USER` y `MYSQL_PASSWORD`
* **Sondas sin Actuator**: la aplicación no lo incluye. La de arranque y la de vida comprueban el
  puerto; la de disponibilidad pide la página principal, que consulta la base de datos
* **initContainer** para esperar a MySQL. No es imprescindible: sin él, la aplicación falla al
  arrancar y Kubernetes la reinicia hasta que la base de datos está lista, pero los reinicios
  ensucian los registros y retrasan el arranque (*back-off*)
* **Dos réplicas** de la aplicación: el `Service` reparte las peticiones entre ellas sin necesidad
  de un balanceador aparte (tema 5.5)
