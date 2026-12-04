#!/usr/bin/env bash
set -euo pipefail

CONTAINER_NAME="onos"
ONOS_IMAGE="onosproject/onos:2.7.0"
ONOS_URL="http://127.0.0.1:8181/onos/v1"
ONOS_AUTH="onos:rocks"

echo "============================================================"
echo " [1/3] Iniciando contenedor Docker ONOS 2.7.0..."
echo "============================================================"
if docker ps -a --format '{{.Names}}' | grep -qx "$CONTAINER_NAME"; then
    echo "Contenedor '$CONTAINER_NAME' ya existe. Asegurando que este corriendo..."
    docker start "$CONTAINER_NAME" >/dev/null
else
    docker run -d \
        --name "$CONTAINER_NAME" \
        --restart unless-stopped \
        -p 8181:8181 \
        -p 8101:8101 \
        -p 6653:6653 \
        -p 9876:9876 \
        "$ONOS_IMAGE"
fi

echo "============================================================"
echo " [2/3] Esperando a que ONOS termine de registrar sus apps..."
echo "       (El primer arranque tarda entre 60 y 90 segundos)"
echo "============================================================"
MAX_TRIES=50
COUNT=0
until [ "$(curl -s -u "$ONOS_AUTH" "$ONOS_URL/applications/org.onosproject.fwd" | jq -r '.state // empty' 2>/dev/null)" != "" ]; do
    COUNT=$((COUNT + 1))
    if [ "$COUNT" -ge "$MAX_TRIES" ]; then
        echo ""
        echo "ERROR: ONOS no termino de cargar sus modulos tras $((MAX_TRIES * 3)) segundos."
        echo "Revisa logs con: docker logs onos"
        exit 1
    fi
    printf "  Cargando catalogo OSGi de ONOS... intento %d/%d\r" "$COUNT" "$MAX_TRIES"
    sleep 3
done
echo ""
echo "¡Catalogo de aplicaciones ONOS 2.7.0 listo!"

echo "============================================================"
echo " [3/3] Configurando aplicaciones SDN (Modo Zero-Trust)..."
echo "============================================================"
# Activar suite OpenFlow y esperar hasta que su estado sea ACTIVE
for i in {1..10}; do
    curl -s -X POST -u "$ONOS_AUTH" \
        "$ONOS_URL/applications/org.onosproject.openflow/active" >/dev/null || true
    STATE=$(curl -s -u "$ONOS_AUTH" "$ONOS_URL/applications/org.onosproject.openflow" | jq -r '.state // empty')
    if [ "$STATE" = "ACTIVE" ]; then
        break
    fi
    sleep 2
done

# Asegurar que Reactive Forwarding (fwd) este DESACTIVADO para ocultar 10.0.0.10
curl -s -X DELETE -u "$ONOS_AUTH" \
    "$ONOS_URL/applications/org.onosproject.fwd/active" >/dev/null || true

sleep 2

echo "Aplicaciones clave verificadas:"
echo "  - org.onosproject.openflow : $(curl -s -u "$ONOS_AUTH" "$ONOS_URL/applications/org.onosproject.openflow" | jq -r '.state')"
echo "  - org.onosproject.fwd      : $(curl -s -u "$ONOS_AUTH" "$ONOS_URL/applications/org.onosproject.fwd" | jq -r '.state') (debe ser INSTALLED, no ACTIVE)"
echo ""
echo "GUI Web disponible en: http://127.0.0.1:8181/onos/ui (usuario: onos / clave: rocks)"
echo "Canal OpenFlow 1.3 escuchando en TCP 6653."
