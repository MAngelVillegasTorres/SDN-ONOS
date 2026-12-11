#!/usr/bin/env python3
"""
Topologia SDN para ONOS 2.7.0 + OpenFlow 1.3
Proyecto: NetOps-as-Code con Defensa Activa (MTD), DNS Dinamico y Cuarentena Automatica

Puertos deterministas en s1 (of:0000000000000001):
  - Puerto 1 -> h1 (10.0.0.10, MAC 00:00:00:00:00:10) : Servidor Critico Web (IP oculta)
  - Puerto 2 -> h2 (10.0.0.1,  MAC 00:00:00:00:00:01) : Cliente Legitimo
  - Puerto 3 -> h3 (10.0.0.2,  MAC 00:00:00:00:00:02) : Host Atacante (nmap / hping3)
  - Puerto 4 -> h4 (10.0.0.53, MAC 00:00:00:00:00:53) : Servidor DNS Dinamico (UDP/53)
"""

import json
import os
import shlex
import shutil
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from mininet.cli import CLI
from mininet.log import info, setLogLevel
from mininet.net import Mininet
from mininet.node import OVSSwitch, RemoteController

VIP_POOL = [
    "10.0.0.100",
    "10.0.0.101",
    "10.0.0.102",
    "10.0.0.103",
    "10.0.0.104",
]
SERVER_MAC = "00:00:00:00:00:10"
DNS_IP = "10.0.0.53"
DNS_MAC = "00:00:00:00:00:53"
DEFAULT_DOMAIN = "portal.corp.local"
DNS_STATE_FILE = Path("/tmp/sdn_mtd_dns.json")
DNS_STUB_DIR = Path("/tmp/sdn_dns_stub")
SCRIPT_DIR = Path(__file__).resolve().parent


def preparar_archivos_dns() -> None:
    """Prepara el resolv.conf aislado para h2/h3 y el estado inicial del DNS MTD."""
    DNS_STUB_DIR.mkdir(parents=True, exist_ok=True)
    resolv_content = (
        f"# DNS interno SDN MTD (aislado solo para hosts Mininet)\n"
        f"nameserver {DNS_IP}\n"
        f"options timeout:1 attempts:2\n"
    )
    (DNS_STUB_DIR / "resolv.conf").write_text(resolv_content, encoding="utf-8")
    (DNS_STUB_DIR / "stub-resolv.conf").write_text(resolv_content, encoding="utf-8")

    if not DNS_STATE_FILE.exists():
        DNS_STATE_FILE.write_text(
            json.dumps(
                {
                    "domain": DEFAULT_DOMAIN,
                    "active_vip": VIP_POOL[0],
                    "ttl": 1,
                },
                indent=2,
            ),
            encoding="utf-8",
        )


def configurar_resolv_host(host) -> None:
    """
    Asegura que el host Mininet resuelva via 10.0.0.53 sin modificar el host Ubuntu.
    En Ubuntu 22.04 /etc/resolv.conf es symlink a /run/systemd/resolve/stub-resolv.conf
    (ya aislado por privateDirs). Si fuera un archivo regular, aplicamos mount --bind
    dentro del mount namespace privado del host.
    """
    if not os.path.islink("/etc/resolv.conf"):
        host.cmd(f"mount --bind {DNS_STUB_DIR / 'resolv.conf'} /etc/resolv.conf")


def detectar_navegador() -> str:
    """Busca un navegador grafico instalado en la VM Ubuntu."""
    for binario in ("epiphany-browser", "epiphany", "falkon", "firefox", "chromium-browser", "chromium", "google-chrome"):
        if shutil.which(binario):
            return binario
    return ""


def iniciar_puente_visor_web(net: Mininet, puerto: int = 8502) -> ThreadingHTTPServer:
    """
    Servidor puente local (127.0.0.1:8502) para que el Dashboard Streamlit (en Windows/Ubuntu)
    pueda ejecutar peticiones HTTP reales desde h2 o h3 pasando por DNS (h4) + OVS (s1) + h1,
    sin cache DNS del navegador y sin interferir con el prompt mininet>.
    """

    class ProxyHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:
            return  # Silencioso para no ensuciar el prompt mininet>

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            if parsed.path != "/proxy":
                self.send_response(404)
                self.end_headers()
                return

            qs = parse_qs(parsed.query)
            host_name = (qs.get("host", ["h2"])[0] or "h2").strip()
            url = (qs.get("url", [f"http://{DEFAULT_DOMAIN}"])[0] or f"http://{DEFAULT_DOMAIN}").strip()

            if host_name not in ("h2", "h3") or host_name not in net:
                payload = {"ok": False, "error": f"Host no permitido: {host_name}"}
            elif not url.startswith("http://"):
                payload = {"ok": False, "error": "Solo se permiten URLs http://"}
            else:
                host_node = net[host_name]
                cmd = [
                    "mnexec",
                    "-a",
                    str(host_node.pid),
                    "curl",
                    "-sS",
                    "-m",
                    "2",
                    "-A",
                    "Mozilla/5.0 SDN-Portal-Viewer",
                    "-w",
                    "\n__HTTP_CODE__:%{http_code}\n__REMOTE_IP__:%{remote_ip}",
                    url,
                ]
                try:
                    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=4)
                    out = proc.stdout or ""
                    http_code = 0
                    remote_ip = ""
                    html = out
                    marker = "\n__HTTP_CODE__:"
                    if marker in out:
                        html, tail = out.rsplit(marker, 1)
                        for linea in ("__HTTP_CODE__:" + tail).splitlines():
                            if linea.startswith("__HTTP_CODE__:"):
                                try:
                                    http_code = int(linea.split(":", 1)[1].strip())
                                except ValueError:
                                    http_code = 0
                            elif linea.startswith("__REMOTE_IP__:"):
                                remote_ip = linea.split(":", 1)[1].strip()

                    ok = proc.returncode == 0 and http_code == 200
                    payload = {
                        "ok": ok,
                        "host": host_name,
                        "url": url,
                        "resolved_ip": remote_ip,
                        "http_code": http_code,
                        "html": html if ok else "",
                        "error": "" if ok else (proc.stderr.strip() or f"Timeout o bloqueo SDN (HTTP {http_code})"),
                    }
                except Exception as exc:
                    payload = {
                        "ok": False,
                        "host": host_name,
                        "url": url,
                        "resolved_ip": "",
                        "http_code": 0,
                        "html": "",
                        "error": str(exc),
                    }

            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", puerto), ProxyHandler)
    hilo = threading.Thread(target=server.serve_forever, daemon=True)
    hilo.start()
    return server


class SDNCLI(CLI):
    """CLI de Mininet extendida con comando rapido para abrir el portal web visual."""

    def do_abrir_web(self, line: str) -> None:
        """
        Abre un navegador grafico dentro de h2 (o el host indicado) apuntando al portal corporativo.
        Uso:
          abrir_web
          abrir_web h2 http://portal.corp.local
          abrir_web h3 http://portal.corp.local
        """
        args = shlex.split(line) if line.strip() else []
        host_name = args[0] if len(args) >= 1 else "h2"
        url = args[1] if len(args) >= 2 else f"http://{DEFAULT_DOMAIN}"

        if host_name not in self.mn:
            info(f"*** Error: Host '{host_name}' no existe en la topologia.\n")
            return

        navegador = detectar_navegador()
        if not navegador:
            info(
                "*** No se encontro navegador grafico (epiphany-browser / firefox / chromium).\n"
                "    Instala uno con: sudo apt-get install -y epiphany-browser\n"
                f"    Mientras tanto puedes probar con: {host_name} curl -s http://{DEFAULT_DOMAIN}\n"
            )
            return

        display = os.environ.get("DISPLAY", ":0")
        sudo_user = os.environ.get("SUDO_USER", "")
        xauth = os.environ.get("XAUTHORITY", "")
        if not xauth and sudo_user:
            cand = f"/home/{sudo_user}/.Xauthority"
            if os.path.exists(cand):
                xauth = cand

        perfil_dir = f"/tmp/sdn_browser_{host_name}"
        os.makedirs(perfil_dir, exist_ok=True)
        if sudo_user:
            os.system(f"chown -R {shlex.quote(sudo_user)}:{shlex.quote(sudo_user)} {shlex.quote(perfil_dir)}")

        if navegador == "firefox":
            browser_cmd = f"firefox --no-remote --profile {shlex.quote(perfil_dir)} {shlex.quote(url)}"
        elif navegador in ("epiphany-browser", "epiphany"):
            browser_cmd = f"{navegador} --profile={shlex.quote(perfil_dir)} {shlex.quote(url)}"
        elif navegador in ("chromium-browser", "chromium", "google-chrome"):
            browser_cmd = (
                f"{navegador} --no-sandbox --user-data-dir={shlex.quote(perfil_dir)} "
                f"--disable-gpu {shlex.quote(url)}"
            )
        else:
            browser_cmd = f"{navegador} {shlex.quote(url)}"

        env_prefix = f"DISPLAY={shlex.quote(display)}"
        if xauth:
            env_prefix += f" XAUTHORITY={shlex.quote(xauth)}"

        host = self.mn[host_name]
        if sudo_user:
            full_cmd = f"su -s /bin/bash {shlex.quote(sudo_user)} -c {shlex.quote(env_prefix + ' ' + browser_cmd)} >/tmp/browser_{host_name}.log 2>&1 &"
        else:
            full_cmd = f"{env_prefix} {browser_cmd} >/tmp/browser_{host_name}.log 2>&1 &"

        host.cmd(full_cmd)
        info(f"*** Abriendo {navegador} dentro de {host_name} -> {url}\n")


def iniciar_topologia() -> None:
    info("*** Limpiando restos previos de Mininet si existen...\n")
    os.system("mn -c > /dev/null 2>&1")
    preparar_archivos_dns()

    net = Mininet(
        controller=None,
        switch=OVSSwitch,
        autoSetMacs=False,
        autoStaticArp=False,
    )

    info("*** Agregando controlador remoto ONOS (127.0.0.1:6653)...\n")
    net.addController(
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

    # Directorios privados para aislar la resolucion DNS de h2 y h3 sin tocar Ubuntu
    dns_private_dirs = [("/run/systemd/resolve", str(DNS_STUB_DIR))]

    info("*** Creando hosts h1 (Web), h2 (Cliente), h3 (Atacante), h4 (DNS)...\n")
    h1 = net.addHost("h1", ip="10.0.0.10/24", mac=SERVER_MAC)
    h2 = net.addHost("h2", ip="10.0.0.1/24", mac="00:00:00:00:00:01", privateDirs=dns_private_dirs)
    h3 = net.addHost("h3", ip="10.0.0.2/24", mac="00:00:00:00:00:02", privateDirs=dns_private_dirs)
    h4 = net.addHost("h4", ip=f"{DNS_IP}/24", mac=DNS_MAC)

    info("*** Conectando enlaces con puertos OpenFlow fijos en s1...\n")
    net.addLink(s1, h1, port1=1, port2=0)
    net.addLink(s1, h2, port1=2, port2=0)
    net.addLink(s1, h3, port1=3, port2=0)
    net.addLink(s1, h4, port1=4, port2=0)

    info("*** Iniciando red y configurando tablas ARP estaticas...\n")
    net.start()
    net.staticArp()

    # Forzar OpenFlow 1.3 explicitamente en OVS
    s1.cmd("ovs-vsctl set Bridge s1 protocols=OpenFlow13")

    # Configurar resolv.conf aislado y ARP estatico del pool de VIPs en h2 y h3
    info("*** Configurando DNS aislado (10.0.0.53) y ARP estatico de VIPs en h2 y h3...\n")
    for client in (h2, h3):
        configurar_resolv_host(client)
        for vip in VIP_POOL:
            client.cmd(f"arp -s {vip} {SERVER_MAC}")

    # Levantar Portal Web Corporativo en h1 (puerto 80)
    web_script = SCRIPT_DIR / "web_server.py"
    info("*** Iniciando Portal Web Corporativo en h1:80...\n")
    h1.cmd(f"python3 {shlex.quote(str(web_script))} > /tmp/h1_http.log 2>&1 &")

    # Levantar Servidor DNS Dinamico en h4 (puerto UDP 53)
    dns_script = SCRIPT_DIR / "dns_server.py"
    info(f"*** Iniciando Servidor DNS Dinamico en h4 ({DNS_IP}:53)...\n")
    h4.cmd(f"python3 {shlex.quote(str(dns_script))} > /tmp/h4_dns.log 2>&1 &")

    # Levantar puente local para visor web en Streamlit (127.0.0.1:8502)
    puente_web = iniciar_puente_visor_web(net, puerto=8502)
    time.sleep(1)

    info("\n============================================================\n")
    info(" TOPOLOGIA ACTIVA Y CONECTADA A ONOS 2.7.0\n")
    info("  - s1 : of:0000000000000001 (OpenFlow 1.3)\n")
    info("  - h1 : 10.0.0.10 (Puerto 1) -> Portal Web Corporativo :80\n")
    info("  - h2 : 10.0.0.1  (Puerto 2) -> Cliente Legitimo (DNS -> 10.0.0.53)\n")
    info("  - h3 : 10.0.0.2  (Puerto 3) -> Host Atacante    (DNS -> 10.0.0.53)\n")
    info(f"  - h4 : {DNS_IP} (Puerto 4) -> Servidor DNS Dinamico ({DEFAULT_DOMAIN})\n")
    info(f"  - Pool VIPs ARP listas: {', '.join(VIP_POOL[:3])}...\n")
    info("============================================================\n")
    info("COMANDOS RAPIDOS EN MININET:\n")
    info(f"  - Portal visual en navegador : abrir_web\n")
    info(f"  - Prueba por dominio (curl)  : h2 curl -s http://{DEFAULT_DOMAIN}\n")
    info(f"  - Consultar DNS en vivo      : h2 getent hosts {DEFAULT_DOMAIN}\n\n")

    SDNCLI(net)

    info("*** Deteniendo servicios (Web h1, DNS h4, Puente Visor) y red Mininet...\n")
    puente_web.shutdown()
    puente_web.server_close()
    h1.cmd("pkill -f 'web_server.py' || true")
    h4.cmd("pkill -f 'dns_server.py' || true")
    net.stop()


if __name__ == "__main__":
    setLogLevel("info")
    iniciar_topologia()
