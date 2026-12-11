#!/usr/bin/env bash
set -euo pipefail

echo "============================================================"
echo " [1/6] Actualizando repositorios e instalando utilidades..."
echo "============================================================"
sudo apt-get update -y
sudo apt-get install -y \
    curl \
    git \
    jq \
    net-tools \
    iproute2 \
    iputils-ping \
    python3-pip \
    python3-venv \
    nmap \
    hping3 \
    dnsutils \
    epiphany-browser

echo "============================================================"
echo " [2/6] Instalando Mininet y Open vSwitch..."
echo "============================================================"
sudo apt-get install -y mininet openvswitch-switch

# Evitar conflicto en puerto TCP 6653/6633 si se instalo testcontroller
if systemctl list-unit-files | grep -q openvswitch-testcontroller; then
    sudo systemctl stop openvswitch-testcontroller || true
    sudo systemctl disable openvswitch-testcontroller || true
fi
sudo systemctl enable --now openvswitch-switch

echo "============================================================"
echo " [3/6] Instalando Wireshark (captura sin root)..."
echo "============================================================"
echo "wireshark-common wireshark-common/install-setuid boolean true" | sudo debconf-set-selections
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y wireshark
sudo usermod -aG wireshark "$USER" || true

echo "============================================================"
echo " [4/6] Instalando Docker Engine..."
echo "============================================================"
sudo apt-get install -y docker.io
sudo systemctl enable --now docker
sudo usermod -aG docker "$USER" || true

echo "============================================================"
echo " [5/6] Descargando imagen oficial ONOS 2.7.0..."
echo "============================================================"
sudo docker pull onosproject/onos:2.7.0

echo "============================================================"
echo " [6/6] Creando entorno virtual Python del proyecto..."
echo "============================================================"
mkdir -p "$HOME/sdn-proyecto"
python3 -m venv "$HOME/sdn-proyecto/.venv"
"$HOME/sdn-proyecto/.venv/bin/pip" install --upgrade pip
"$HOME/sdn-proyecto/.venv/bin/pip" install requests pyyaml streamlit pandas

echo ""
echo "============================================================"
echo " INSTALACION COMPLETADA EXITOSAMENTE"
echo " Versiones instaladas:"
echo "  - OVS:     $(ovs-vsctl --version | head -n 1)"
echo "  - Mininet: $(mn --version)"
echo "  - Docker:  $(sudo docker --version)"
echo "  - Python:  $(python3 --version)"
echo "============================================================"
echo "NOTA: Cierra sesion SSH (o reinicia la VM una vez) para aplicar"
echo "los permisos de grupo de Docker y Wireshark sin usar sudo."
