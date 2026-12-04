#!/usr/bin/env python3
"""
Topologia SDN para ONOS 2.7.0 + OpenFlow 1.3
Proyecto: NetOps-as-Code con Defensa Activa (MTD) y Cuarentena Automatica

Puertos deterministas en s1 (of:0000000000000001):
  - Puerto 1 -> h1 (10.0.0.10, MAC 00:00:00:00:00:10) : Servidor Critico HTTP (IP oculta)
  - Puerto 2 -> h2 (10.0.0.1,  MAC 00:00:00:00:00:01) : Cliente Legitimo
  - Puerto 3 -> h3 (10.0.0.2,  MAC 00:00:00:00:00:02) : Host Atacante (nmap / hping3)
"""

import os
import time
from mininet.net import Mininet
from mininet.node import RemoteController, OVSSwitch
from mininet.cli import CLI
from mininet.log import setLogLevel, info

VIP_POOL = [
    "10.0.0.100",
    "10.0.0.101",
    "10.0.0.102",
    "10.0.0.103",
    "10.0.0.104",
]
SERVER_MAC = "00:00:00:00:00:10"


def preparar_pagina_servidor() -> str:
    web_dir = "/tmp/h1_servidor_critico"
    os.makedirs(web_dir, exist_ok=True)
    index_path = os.path.join(web_dir, "index.html")
    with open(index_path, "w", encoding="utf-8") as f:
        f.write(
            "<!DOCTYPE html>\n"
            "<html lang='es'>\n"
            "<head><meta charset='utf-8'><title>Servidor Critico SDN</title></head>\n"
            "<body>\n"
            "  <h1>[OK] SERVIDOR CRITICO CORPORATIVO (h1)</h1>\n"
            "  <p>Acceso autorizado mediante VIP dinamica (MTD + OpenFlow 1.3).</p>\n"
            "  <p>IP real interna oculta detras de ONOS 2.7.0.</p>\n"
            "</body>\n"
            "</html>\n"
        )
    return web_dir


def iniciar_topologia():
    info("*** Limpiando restos previos de Mininet si existen...\n")
    os.system("mn -c > /dev/null 2>&1")

    net = Mininet(
        controller=None,
        switch=OVSSwitch,
        autoSetMacs=False,
        autoStaticArp=False,
    )

    info("*** Agregando controlador remoto ONOS (127.0.0.1:6653)...\n")
    c0 = net.addController(
        "c0",
        controller=RemoteController,
        ip="127.0.0.1",
        port=6653,
    )

    info("*** Creando switch s1 (OpenFlow 1.3, DPID 0000000000000001)...\n")
    s1 = net.addSwitch(
        "s1",
        dpid="0000000000000001",
        protocols="OpenFlow13",
    )

    info("*** Creando hosts h1 (Servidor), h2 (Cliente), h3 (Atacante)...\n")
    h1 = net.addHost("h1", ip="10.0.0.10/24", mac=SERVER_MAC)
    h2 = net.addHost("h2", ip="10.0.0.1/24", mac="00:00:00:00:00:01")
    h3 = net.addHost("h3", ip="10.0.0.2/24", mac="00:00:00:00:00:02")

    info("*** Conectando enlaces con puertos OpenFlow fijos en s1...\n")
    net.addLink(s1, h1, port1=1, port2=0)
    net.addLink(s1, h2, port1=2, port2=0)
    net.addLink(s1, h3, port1=3, port2=0)

    info("*** Iniciando red y configurando tablas ARP estaticas...\n")
    net.start()
    net.staticArp()

    # Forzar OpenFlow 1.3 explicitamente en OVS
    s1.cmd("ovs-vsctl set Bridge s1 protocols=OpenFlow13")

    # Pre-cargar entradas ARP estaticas para las VIPs del MTD en h2 y h3
    info("*** Pre-cargando ARP estatico del pool de IPs Virtuales (MTD)...\n")
    for client in (h2, h3):
        for vip in VIP_POOL:
            client.cmd(f"arp -s {vip} {SERVER_MAC}")

    # Levantar servidor HTTP en h1 (puerto 80)
    web_dir = preparar_pagina_servidor()
    info("*** Iniciando servidor HTTP critico en h1:80...\n")
    h1.cmd(f"python3 -m http.server 80 --directory {web_dir} > /tmp/h1_http.log 2>&1 &")
    time.sleep(1)

    info("\n============================================================\n")
    info(" TOPOLOGIA ACTIVA Y CONECTADA A ONOS 2.7.0\n")
    info("  - s1 : of:0000000000000001 (OpenFlow 1.3)\n")
    info("  - h1 : 10.0.0.10 (Puerto 1) -> HTTP Server en :80\n")
    info("  - h2 : 10.0.0.1  (Puerto 2) -> Cliente Legitimo\n")
    info("  - h3 : 10.0.0.2  (Puerto 3) -> Host Atacante\n")
    info(f"  - Pool VIPs ARP listas: {', '.join(VIP_POOL[:3])}...\n")
    info("============================================================\n")
    info("NOTA: En modo Zero-Trust (sin fwd), el ping directo a 10.0.0.10\n")
    info("      DEBE FALLAR hasta que el motor NetOps/MTD inyecte flujos.\n\n")

    CLI(net)

    info("*** Deteniendo servidor HTTP y red Mininet...\n")
    h1.cmd("pkill -f 'http.server 80' || true")
    net.stop()


if __name__ == "__main__":
    setLogLevel("info")
    iniciar_topologia()
