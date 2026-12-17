#!/bin/bash
# Construye la imagen del tablón, la despliega y comprueba que los anuncios se guardan
# en MySQL y sobreviven a un reinicio de la base de datos
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
APP="$DIR/../../tema_4.3/ejercicio-1"
IMAGEN=codeurjc/k8s-ejer2:v1

docker build -t $IMAGEN "$APP"
case "$(kubectl config current-context)" in
  kind-*)   kind load docker-image $IMAGEN --name "$(kubectl config current-context | sed 's/^kind-//')" ;;
  minikube) minikube image load $IMAGEN ;;
esac

kubectl apply -f "$DIR/k8s/secret.yaml" -f "$DIR/k8s/mysql.yaml" -f "$DIR/k8s/web.yaml"
kubectl rollout status statefulset/db --timeout=300s
kubectl rollout status deployment/web --timeout=300s

kubectl port-forward service/web 8080:80 >/dev/null &
PF=$!
trap 'kill $PF 2>/dev/null || true' EXIT
sleep 3

ASUNTO="prueba-$RANDOM"
curl -sf -o /dev/null -d "nombre=k8s&asunto=$ASUNTO&comentario=hola" localhost:8080/anuncio/nuevo
curl -sf localhost:8080/ | grep -q "$ASUNTO" && echo "OK: el anuncio se ha guardado"

# El volumen persistente conserva los datos aunque se borre el pod de MySQL
kill $PF; wait $PF 2>/dev/null || true
kubectl delete pod db-0
kubectl rollout status statefulset/db --timeout=300s
kubectl wait --for=condition=Ready pod -l app=web --timeout=120s
kubectl port-forward service/web 8080:80 >/dev/null &
PF=$!
sleep 3
if curl -sf localhost:8080/ | grep -q "$ASUNTO"; then
  echo "OK: el anuncio sigue ahí tras reiniciar MySQL"
else
  echo "ERROR: el anuncio se ha perdido" >&2
  exit 1
fi
