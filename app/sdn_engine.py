#!/usr/bin/env python3
"""
Orquestador Central SDN (Modulos 1, 2 y 3):
  - Modulo 1: NetOps-as-Code (GitHub politicas.yaml -> ONOS 2.7.0 OpenFlow 1.3)
  - Modulo 2: Defensa Activa MTD (Rotacion de IP Virtual con SET_FIELD L3)
  - Modulo 3: Telemetria cada 3s, Reglas Trampa (Canary), Cuarentena IPS (50000) y Alertas Discord
"""

import base64
import hashlib
import json
import os
import re
import signal
import sys
import time
from collections import defaultdict, deque
from datetime import datetime
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Set, Tuple

import requests
import yaml

from alerter import DiscordAlerter
from onos_client import ONOSClient, crear_regla_base

# AppIds separados en ONOS para visibilidad clara en GUI y reconciliacion sin colisiones
APP_QUARANTINE = "org.sdn.quarantine"  # Prioridad 50000
APP_GITOPS = "org.sdn.gitops"          # Prioridad 46000 (DROP) / 30000 (ALLOW)
APP_MTD = "org.sdn.mtd"                # Prioridad 45000 (NAT VIP <-> Servidor Real)
APP_CANARY = "org.sdn.canary"          # Prioridad 25000 (Trampa VIPs caducadas + IP real)
APP_TELEMETRY = "org.sdn.telemetry"    # Prioridad 10000 (Default Zero-Trust DROP + Conteo PPS)

PRIO_QUARANTINE = 50000
PRIO_GITOPS_DROP = 46000
PRIO_MTD = 45000
PRIO_GITOPS_ALLOW = 30000
PRIO_CANARY = 25000
PRIO_DEFAULT_DROP = 10000


def cargar_env(ruta_env: Path) -> None:
    if not ruta_env.exists():
        return
    for linea in ruta_env.read_text(encoding="utf-8").splitlines():
        linea = linea.strip()
        if not linea or linea.startswith("#") or "=" not in linea:
            continue
        k, v = linea.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


class GitHubPolicyLoader:
    """
    Descarga politicas.yaml desde GitHub evitando la cache de 5 minutos del CDN
    mediante consultas condicionales ETag a la API de GitHub (304 Not Modified = 0 cuota),
    con fallback transparente a la URL Raw y al archivo local.
    """

    RAW_REGEX = re.compile(
        r"^https://raw\.githubusercontent\.com/([^/]+)/([^/]+)/(?:refs/heads/)?([^/]+)/(.+)$"
    )

    def __init__(self, raw_url: str, local_fallback: Path) -> None:
        self.raw_url = (raw_url or "").strip()
        self.local_fallback = local_fallback
        self.etag: Optional[str] = None
        self.cached_text: Optional[str] = None
        self.last_source: str = "local"

    def _construir_api_url(self) -> Optional[str]:
        m = self.RAW_REGEX.match(self.raw_url)
        if not m:
            return None
        owner, repo, branch, filepath = m.groups()
        return f"https://api.github.com/repos/{owner}/{repo}/contents/{filepath}?ref={branch}"

    def obtener_yaml_texto(self) -> Tuple[str, str, bool]:
        """Retorna (texto_yaml, fuente, es_api_autoritativa)."""
        api_url = self._construir_api_url()
        if api_url:
            headers = {"Accept": "application/vnd.github+json"}
            if self.etag and self.cached_text is not None:
                headers["If-None-Match"] = self.etag
            try:
                resp = requests.get(api_url, headers=headers, timeout=5)
                if resp.status_code == 304 and self.cached_text is not None:
                    return self.cached_text, self.last_source, True
                if resp.status_code == 200:
                    payload = resp.json()
                    contenido_b64 = payload.get("content", "")
                    if contenido_b64:
                        texto = base64.b64decode(contenido_b64).decode("utf-8")
                        self.etag = resp.headers.get("ETag")
                        self.cached_text = texto
                        self.last_source = f"GitHub API ({self.raw_url})"
                        return self.cached_text, self.last_source, True
            except Exception:
                pass

        if self.raw_url.startswith("http"):
            try:
                sep = "&" if "?" in self.raw_url else "?"
                resp = requests.get(
                    f"{self.raw_url}{sep}t={int(time.time())}",
                    headers={"Cache-Control": "no-cache", "Pragma": "no-cache"},
                    timeout=5,
                )
                if resp.status_code == 200 and resp.text.strip():
                    self.cached_text = resp.text
                    self.last_source = f"GitHub Raw ({self.raw_url})"
                    return self.cached_text, self.last_source, False
            except requests.RequestException:
                pass

        if self.cached_text is not None:
            return self.cached_text, f"{self.last_source} (cache)", False

        if self.local_fallback.exists():
            texto = self.local_fallback.read_text(encoding="utf-8")
            self.cached_text = texto
            self.last_source = f"Archivo Local ({self.local_fallback.name})"
            return texto, self.last_source, True

        raise RuntimeError("No se pudo cargar politicas.yaml ni de GitHub ni localmente.")


class SDNEngine:
    def __init__(self, base_dir: Path) -> None:
        self.base_dir = base_dir
        cargar_env(base_dir / ".env")

        self.onos = ONOSClient(
            base_url=os.getenv("ONOS_BASE_URL", "http://127.0.0.1:8181/onos/v1"),
            username=os.getenv("ONOS_USER", "onos"),
            password=os.getenv("ONOS_PASS", "rocks"),
        )
        self.alerter = DiscordAlerter(os.getenv("DISCORD_WEBHOOK_URL", ""))
        self.policy_loader = GitHubPolicyLoader(
            raw_url=os.getenv("GITHUB_RAW_URL", ""),
            local_fallback=base_dir.parent / "politicas.yaml"
            if (base_dir.parent / "politicas.yaml").exists()
            else base_dir / "politicas.yaml",
        )
        self.state_path = base_dir / "runtime_state.json"
        self.dns_state_path = Path(os.getenv("SDN_DNS_STATE_FILE", "/tmp/sdn_mtd_dns.json"))

        # Estado interno
        self.running = True
        self.policy_hash: Optional[str] = None
        self.prev_policy_hash: Optional[str] = None
        self.last_policy_transition_ts: float = 0.0
        self.candidate_cdn_hash: Optional[str] = None
        self.candidate_cdn_hits: int = 0
        self.policy: Dict[str, Any] = {}
        self.policy_source: str = "inicializando"
        self.last_gitops_sync_ts: float = 0.0
        self.last_gitops_change_str: str = "-"

        # Estado MTD
        self.vip_index: int = 0
        self.active_vip: str = "10.0.0.100"
        self.last_mtd_rotation_ts: float = 0.0
        self.mtd_rotations_count: int = 0

        # Estado Telemetria / Cuarentena
        self.last_telemetry_ts: float = 0.0
        self.first_telemetry_sample: bool = True
        self.prev_flow_packets: Dict[str, int] = {}
        self.canary_events: Dict[str, Deque[Tuple[float, int]]] = defaultdict(deque)
        self.quarantined_hosts: Dict[str, Dict[str, Any]] = {}
        self.pps_by_host: Dict[str, float] = {}
        self.pps_history: Deque[Dict[str, Any]] = deque(maxlen=40)
        self.events_log: Deque[Dict[str, str]] = deque(maxlen=25)

    def registrar_evento(self, nivel: str, mensaje: str) -> None:
        ahora = datetime.now().strftime("%H:%M:%S")
        print(f"[{ahora}] [{nivel}] {mensaje}", flush=True)
        self.events_log.appendleft({"hora": ahora, "nivel": nivel, "mensaje": mensaje})

    # ------------------------------------------------------------------
    # Reconciliacion diferencial de flujos en ONOS sin condiciones race
    # ------------------------------------------------------------------
    def sincronizar_flujos_app(
        self, app_id: str, switch_id: str, flujos_deseados: List[Dict[str, Any]]
    ) -> None:
        flujos_actuales = self.onos.obtener_flujos(switch_id)
        ids_existentes: Set[str] = {
            str(f["id"]) for f in flujos_actuales if f.get("appId") == app_id
        }

        ids_nuevos: Set[str] = set()
        if flujos_deseados:
            creados = self.onos.instalar_flujos(app_id, flujos_deseados)
            ids_nuevos = {str(item["flowId"]) for item in creados if "flowId" in item}

        obsoletos = ids_existentes - ids_nuevos
        for flow_id in obsoletos:
            self.onos.eliminar_flujo_individual(switch_id, flow_id)

    # ------------------------------------------------------------------
    # Mapas auxiliares de topologia desde politicas.yaml
    # ------------------------------------------------------------------
    def _mapa_hosts_por_ip(self) -> Dict[str, Dict[str, Any]]:
        red = self.policy.get("red", {})
        mapa: Dict[str, Dict[str, Any]] = {}
        srv = red.get("servidor_critico", {})
        if srv.get("ip_real"):
            mapa[srv["ip_real"]] = {
                "nombre": "h1_servidor",
                "ip": srv["ip_real"],
                "mac": srv.get("mac", "00:00:00:00:00:10"),
                "puerto_ovs": int(srv.get("puerto_ovs", 1)),
            }
        for nombre, datos in red.get("hosts", {}).items():
            ip = datos.get("ip")
            if ip:
                mapa[ip] = {
                    "nombre": nombre,
                    "ip": ip,
                    "mac": datos.get("mac", ""),
                    "puerto_ovs": int(datos.get("puerto_ovs", 2)),
                    "rol": datos.get("rol", "host"),
                }
        return mapa

    def _ips_infraestructura(self) -> Set[str]:
        """IPs de servidores de infraestructura (web h1, DNS h4) excluidos de cuarentena/canarios."""
        infra: Set[str] = set()
        srv_ip = self.policy.get("red", {}).get("servidor_critico", {}).get("ip_real")
        if srv_ip:
            infra.add(srv_ip)
        for datos in self.policy.get("red", {}).get("hosts", {}).values():
            rol = str(datos.get("rol", "")).lower()
            if rol in ("servidor_dns_dinamico", "infraestructura") and datos.get("ip"):
                infra.add(str(datos["ip"]))
        return infra

    def actualizar_dns_dinamico(self) -> None:
        """Publica la VIP activa al servidor DNS dinamico (h4) de forma atomica."""
        mtd_cfg = self.policy.get("mtd", {})
        dominio = str(mtd_cfg.get("dominio_dns", "portal.corp.local")).strip()
        ttl = max(1, int(mtd_cfg.get("dns_ttl_seg", 1)))
        payload = {
            "domain": dominio,
            "active_vip": self.active_vip,
            "ttl": ttl,
            "updated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        }
        try:
            self.dns_state_path.parent.mkdir(parents=True, exist_ok=True)
            tmp_dns = self.dns_state_path.with_suffix(".tmp")
            tmp_dns.write_text(json.dumps(payload, indent=2), encoding="utf-8")
            tmp_dns.replace(self.dns_state_path)
        except Exception as exc:
            self.registrar_evento("DNS-WARN", f"No se pudo actualizar estado DNS en {self.dns_state_path}: {exc}")

    @staticmethod
    def _criterios_protocolo(regla: Dict[str, Any], invertir_puerto: bool = False) -> List[Dict[str, Any]]:
        proto = str(regla.get("protocolo", "ANY")).upper()
        criterios: List[Dict[str, Any]] = []
        if proto == "TCP":
            criterios.append({"type": "IP_PROTO", "protocol": 6})
            if regla.get("puerto_destino"):
                tipo_puerto = "TCP_SRC" if invertir_puerto else "TCP_DST"
                criterios.append({"type": tipo_puerto, "tcpPort": int(regla["puerto_destino"])})
        elif proto == "UDP":
            criterios.append({"type": "IP_PROTO", "protocol": 17})
            if regla.get("puerto_destino"):
                tipo_puerto = "UDP_SRC" if invertir_puerto else "UDP_DST"
                criterios.append({"type": tipo_puerto, "udpPort": int(regla["puerto_destino"])})
        elif proto == "ICMP":
            criterios.append({"type": "IP_PROTO", "protocol": 1})
        return criterios

    # ------------------------------------------------------------------
    # Modulo 1: Reconciliacion GitOps (ACLs + Telemetria Base + Desbloqueo)
    # ------------------------------------------------------------------
    def aplicar_politicas_gitops(self) -> None:
        switch_id = self.policy["red"]["switch_id"]
        hosts_ip = self._mapa_hosts_por_ip()
        infra_ips = self._ips_infraestructura()

        # 1. Reglas base Zero-Trust por host (permiten medir PPS de cualquier puerto/protocolo)
        flujos_telemetria: List[Dict[str, Any]] = []
        for ip, info_host in hosts_ip.items():
            if ip in infra_ips:
                continue
            flujos_telemetria.append(
                crear_regla_base(
                    device_id=switch_id,
                    priority=PRIO_DEFAULT_DROP,
                    criteria=[
                        {"type": "ETH_TYPE", "ethType": "0x0800"},
                        {"type": "IPV4_SRC", "ip": f"{ip}/32"},
                    ],
                    instructions=[],  # DROP por defecto
                )
            )
        self.sincronizar_flujos_app(APP_TELEMETRY, switch_id, flujos_telemetria)

        # 2. Reglas explicitas de politicas_acceso (no-VIP y DROPs explicitos a VIP)
        flujos_gitops: List[Dict[str, Any]] = []
        for regla in self.policy.get("politicas_acceso", []):
            origen = str(regla.get("origen", ""))
            destino = str(regla.get("destino", ""))
            accion = str(regla.get("accion", "DROP")).upper()
            es_vip = destino in ("VIP_ACTIVA", "VIP_SERVIDOR")

            if es_vip and accion == "ALLOW":
                # Las reglas ALLOW hacia VIP_ACTIVA las gestiona dinamicamente el Modulo MTD
                continue

            if es_vip and accion == "DROP":
                # DROP explicito sobre VIP activa (prioridad 46000 > MTD 45000)
                criterios = [
                    {"type": "ETH_TYPE", "ethType": "0x0800"},
                    {"type": "IPV4_SRC", "ip": f"{origen}/32"},
                    {"type": "IPV4_DST", "ip": f"{self.active_vip}/32"},
                ] + self._criterios_protocolo(regla)
                flujos_gitops.append(
                    crear_regla_base(switch_id, PRIO_GITOPS_DROP, criterios, [])
                )
                continue

            # Trafico directo host-a-host (ej. h2 <-> h3 ICMP)
            criterios_ida = [
                {"type": "ETH_TYPE", "ethType": "0x0800"},
                {"type": "IPV4_SRC", "ip": f"{origen}/32"},
                {"type": "IPV4_DST", "ip": f"{destino}/32"},
            ] + self._criterios_protocolo(regla)

            if accion == "DROP":
                flujos_gitops.append(
                    crear_regla_base(switch_id, PRIO_GITOPS_DROP, criterios_ida, [])
                )
            elif accion == "ALLOW" and destino in hosts_ip:
                dst_port = hosts_ip[destino]["puerto_ovs"]
                flujos_gitops.append(
                    crear_regla_base(
                        switch_id,
                        PRIO_GITOPS_ALLOW,
                        criterios_ida,
                        [{"type": "OUTPUT", "port": str(dst_port)}],
                    )
                )
                if regla.get("bidireccional", False) and origen in hosts_ip:
                    src_port = hosts_ip[origen]["puerto_ovs"]
                    criterios_vuelta = [
                        {"type": "ETH_TYPE", "ethType": "0x0800"},
                        {"type": "IPV4_SRC", "ip": f"{destino}/32"},
                        {"type": "IPV4_DST", "ip": f"{origen}/32"},
                    ] + self._criterios_protocolo(regla, invertir_puerto=True)
                    flujos_gitops.append(
                        crear_regla_base(
                            switch_id,
                            PRIO_GITOPS_ALLOW,
                            criterios_vuelta,
                            [{"type": "OUTPUT", "port": str(src_port)}],
                        )
                    )

        self.sincronizar_flujos_app(APP_GITOPS, switch_id, flujos_gitops)

        # 3. Verificar rehabilitacion declarativa de hosts en cuarentena
        liberar_ips = set(
            self.policy.get("seguridad_cuarentena", {}).get("liberar_cuarentena", []) or []
        )
        hubo_liberacion = False
        for ip_lib in liberar_ips:
            if ip_lib in self.quarantined_hosts:
                del self.quarantined_hosts[ip_lib]
                self.canary_events.pop(ip_lib, None)
                hubo_liberacion = True
                self.registrar_evento("GITOPS", f"Host {ip_lib} liberado de cuarentena via politicas.yaml")
                self.alerter.alertar_liberacion(ip_lib, switch_id)
        if hubo_liberacion:
            self.sincronizar_cuarentena()

    # ------------------------------------------------------------------
    # Modulo 2: Motor MTD (NAT con SET_FIELD) + Reglas Trampa (Canary)
    # ------------------------------------------------------------------
    def aplicar_mtd_y_canarios(self) -> None:
        switch_id = self.policy["red"]["switch_id"]
        srv = self.policy["red"]["servidor_critico"]
        srv_ip = srv["ip_real"]
        srv_mac = srv["mac"]
        srv_port = int(srv["puerto_ovs"])
        hosts_ip = self._mapa_hosts_por_ip()
        pool_vips: List[str] = self.policy.get("mtd", {}).get("pool_vips", ["10.0.0.100"])

        if self.active_vip not in pool_vips:
            self.vip_index = 0
            self.active_vip = pool_vips[0]

        flujos_mtd: List[Dict[str, Any]] = []
        clientes_con_retorno: Set[str] = set()

        # Reglas NAT de ida (Cliente -> VIP_ACTIVA traducida a 10.0.0.10)
        for regla in self.policy.get("politicas_acceso", []):
            destino = str(regla.get("destino", ""))
            accion = str(regla.get("accion", "")).upper()
            origen = str(regla.get("origen", ""))
            if destino not in ("VIP_ACTIVA", "VIP_SERVIDOR") or accion != "ALLOW":
                continue
            if origen not in hosts_ip:
                continue

            criterios_ida = [
                {"type": "ETH_TYPE", "ethType": "0x0800"},
                {"type": "IPV4_SRC", "ip": f"{origen}/32"},
                {"type": "IPV4_DST", "ip": f"{self.active_vip}/32"},
            ] + self._criterios_protocolo(regla)

            instrucciones_ida = [
                {"type": "L2MODIFICATION", "subtype": "ETH_DST", "mac": srv_mac},
                {"type": "L3MODIFICATION", "subtype": "IPV4_DST", "ip": srv_ip},
                {"type": "OUTPUT", "port": str(srv_port)},
            ]
            flujos_mtd.append(
                crear_regla_base(switch_id, PRIO_MTD, criterios_ida, instrucciones_ida)
            )
            clientes_con_retorno.add(origen)

        # Reglas NAT de vuelta (Servidor 10.0.0.10 -> Cliente reescribiendo IPV4_SRC = VIP_ACTIVA)
        for client_ip in sorted(clientes_con_retorno):
            info_cli = hosts_ip[client_ip]
            criterios_vuelta = [
                {"type": "IN_PORT", "port": srv_port},
                {"type": "ETH_TYPE", "ethType": "0x0800"},
                {"type": "IPV4_SRC", "ip": f"{srv_ip}/32"},
                {"type": "IPV4_DST", "ip": f"{client_ip}/32"},
            ]
            instrucciones_vuelta = [
                {"type": "L2MODIFICATION", "subtype": "ETH_DST", "mac": info_cli["mac"]},
                {"type": "L3MODIFICATION", "subtype": "IPV4_SRC", "ip": self.active_vip},
                {"type": "OUTPUT", "port": str(info_cli["puerto_ovs"])},
            ]
            flujos_mtd.append(
                crear_regla_base(switch_id, PRIO_MTD, criterios_vuelta, instrucciones_vuelta)
            )

        # Reemplazo explicito de APP_MTD (genera OFPT_FLOW_MOD DELETE + ADD limpios en Wireshark
        # y garantiza que la regla inversa actualice su L3MODIFICATION IPV4_SRC a la nueva VIP)
        self.onos.eliminar_flujos_por_app(APP_MTD)
        time.sleep(0.25)
        self.onos.instalar_flujos(APP_MTD, flujos_mtd)
        self.actualizar_dns_dinamico()

        # Reglas Trampa / Canary (Prioridad 25000): VIPs caducadas + IP real directa 10.0.0.10
        infra_ips = self._ips_infraestructura()
        vips_inactivas = [v for v in pool_vips if v != self.active_vip]
        ips_trampa = vips_inactivas + [srv_ip]
        flujos_canary: List[Dict[str, Any]] = []
        for ip_cli in hosts_ip:
            if ip_cli in infra_ips:
                continue
            for ip_trampa in ips_trampa:
                flujos_canary.append(
                    crear_regla_base(
                        device_id=switch_id,
                        priority=PRIO_CANARY,
                        criteria=[
                            {"type": "ETH_TYPE", "ethType": "0x0800"},
                            {"type": "IPV4_SRC", "ip": f"{ip_cli}/32"},
                            {"type": "IPV4_DST", "ip": f"{ip_trampa}/32"},
                        ],
                        instructions=[],  # DROP silencioso + contador OpenFlow por host
                    )
                )

        self.sincronizar_flujos_app(APP_CANARY, switch_id, flujos_canary)

        # Actualizar tambien posibles reglas DROP explicitas a VIP_ACTIVA en GitOps
        if any(
            str(r.get("destino")) in ("VIP_ACTIVA", "VIP_SERVIDOR")
            and str(r.get("accion", "")).upper() == "DROP"
            for r in self.policy.get("politicas_acceso", [])
        ):
            self.aplicar_politicas_gitops()

    def verificar_rotacion_mtd(self, ahora: float) -> None:
        mtd_cfg = self.policy.get("mtd", {})
        pool_vips: List[str] = mtd_cfg.get("pool_vips", ["10.0.0.100"])
        intervalo = max(10, int(mtd_cfg.get("intervalo_rotacion_seg", 45)))
        mtd_activo = bool(mtd_cfg.get("mtd_defensa_activa", True))

        if not mtd_activo:
            if self.active_vip != pool_vips[0]:
                self.vip_index = 0
                self.active_vip = pool_vips[0]
                self.aplicar_mtd_y_canarios()
                self.registrar_evento("MTD", f"MTD deshabilitado en YAML: VIP fija en {self.active_vip}")
            self.last_mtd_rotation_ts = ahora
            return

        if self.last_mtd_rotation_ts == 0.0:
            self.last_mtd_rotation_ts = ahora
            return

        if (ahora - self.last_mtd_rotation_ts) >= intervalo and len(pool_vips) > 1:
            vip_anterior = self.active_vip
            self.vip_index = (self.vip_index + 1) % len(pool_vips)
            self.active_vip = pool_vips[self.vip_index]
            self.last_mtd_rotation_ts = ahora
            self.mtd_rotations_count += 1
            self.aplicar_mtd_y_canarios()
            self.registrar_evento(
                "MTD",
                f"Rotacion VIP #{self.mtd_rotations_count}: {vip_anterior} (caducada) -> {self.active_vip} (activa)",
            )

    # ------------------------------------------------------------------
    # Modulo 3: Telemetria OpenFlow, Deteccion de Ataques y Cuarentena
    # ------------------------------------------------------------------
    def sincronizar_cuarentena(self) -> None:
        switch_id = self.policy["red"]["switch_id"]
        flujos_q: List[Dict[str, Any]] = []
        for ip_atacante in sorted(self.quarantined_hosts.keys()):
            flujos_q.append(
                crear_regla_base(
                    device_id=switch_id,
                    priority=PRIO_QUARANTINE,
                    criteria=[
                        {"type": "ETH_TYPE", "ethType": "0x0800"},
                        {"type": "IPV4_SRC", "ip": f"{ip_atacante}/32"},
                    ],
                    instructions=[],  # DROP absoluto prioridad 50000
                )
            )
        self.sincronizar_flujos_app(APP_QUARANTINE, switch_id, flujos_q)

    def poner_en_cuarentena(self, ip_host: str, motivo: str, metrica: str) -> None:
        if ip_host in self.quarantined_hosts:
            return
        switch_id = self.policy["red"]["switch_id"]
        ahora_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.quarantined_hosts[ip_host] = {
            "ip": ip_host,
            "motivo": motivo,
            "metrica": metrica,
            "timestamp": ahora_str,
            "prioridad": PRIO_QUARANTINE,
        }
        self.sincronizar_cuarentena()
        self.registrar_evento("ALERTA-IPS", f"CUARENTENA {ip_host} | {motivo} ({metrica})")
        enviado = self.alerter.alertar_cuarentena(
            ip_atacante=ip_host,
            motivo=motivo,
            switch_id=switch_id,
            vip_activa=self.active_vip,
            metrica=metrica,
        )
        if enviado:
            self.registrar_evento("DISCORD", f"Alerta enviada a Discord para {ip_host}")

    @staticmethod
    def _extraer_criterio(flujo: Dict[str, Any], tipo: str) -> Optional[str]:
        for c in flujo.get("selector", {}).get("criteria", []):
            if c.get("type") == tipo:
                val = c.get("ip") or c.get("ethType") or c.get("port")
                return str(val) if val is not None else None
        return None

    def auditar_telemetria(self, ahora: float) -> None:
        sec_cfg = self.policy.get("seguridad_cuarentena", {})
        intervalo = max(2, int(sec_cfg.get("intervalo_monitoreo_seg", 3)))
        if self.last_telemetry_ts and (ahora - self.last_telemetry_ts) < intervalo:
            return

        dt = (ahora - self.last_telemetry_ts) if self.last_telemetry_ts else float(intervalo)
        self.last_telemetry_ts = ahora

        switch_id = self.policy["red"]["switch_id"]
        infra_ips = self._ips_infraestructura()
        hosts_conocidos = {ip for ip in self._mapa_hosts_por_ip() if ip not in infra_ips}
        liberar_ips = set(sec_cfg.get("liberar_cuarentena", []) or [])

        flujos = self.onos.obtener_flujos(switch_id)
        nuevos_contadores: Dict[str, int] = {}
        delta_por_host: Dict[str, int] = {ip: 0 for ip in hosts_conocidos}
        delta_canary_por_host: Dict[str, int] = defaultdict(int)

        for f in flujos:
            fid = str(f.get("id", ""))
            pkts = int(f.get("packets", 0))
            app_id = str(f.get("appId", ""))
            nuevos_contadores[fid] = pkts

            if self.first_telemetry_sample:
                continue

            # Ignorar contadores de la propia regla de cuarentena ya activa
            if app_id == APP_QUARANTINE:
                continue

            src_cidr = self._extraer_criterio(f, "IPV4_SRC")
            if not src_cidr:
                continue
            src_ip = src_cidr.split("/")[0]
            if src_ip in infra_ips:
                continue

            if fid in self.prev_flow_packets:
                delta = max(0, pkts - self.prev_flow_packets[fid])
            else:
                # Flujo recien instalado tras rotacion MTD (< intervalo)
                delta = pkts if int(f.get("life", 0)) <= (intervalo + 4) else 0

            if delta > 0:
                delta_por_host[src_ip] = delta_por_host.get(src_ip, 0) + delta
                if app_id == APP_CANARY:
                    delta_canary_por_host[src_ip] += delta

        self.prev_flow_packets = nuevos_contadores
        if self.first_telemetry_sample:
            self.first_telemetry_sample = False
            return

        # Calcular PPS por host y guardar serie temporal para Streamlit
        muestra_pps: Dict[str, Any] = {"hora": datetime.now().strftime("%H:%M:%S")}
        for ip in sorted(hosts_conocidos):
            pps = round(delta_por_host.get(ip, 0) / max(dt, 1.0), 2)
            self.pps_by_host[ip] = pps
            muestra_pps[ip] = pps
        self.pps_history.append(muestra_pps)

        if not bool(sec_cfg.get("habilitado", True)):
            return

        umbral_pps = float(sec_cfg.get("umbral_pps", 50))
        umbral_canary = int(sec_cfg.get("umbral_toques_vip_caducada", 3))
        ventana_canary_seg = 15.0

        for src_ip in sorted(hosts_conocidos):
            if src_ip in self.quarantined_hosts or src_ip in liberar_ips:
                continue

            # 1. Evaluar toques a VIPs caducadas / IP real oculta en ventana movil de 15s
            #    (con 6s de gracia justo tras una rotacion MTD para paquetes en vuelo)
            en_gracia_rotacion = (
                self.mtd_rotations_count > 0
                and (ahora - self.last_mtd_rotation_ts) < 6.0
            )
            dq = self.canary_events[src_ip]
            if not en_gracia_rotacion and delta_canary_por_host.get(src_ip, 0) > 0:
                dq.append((ahora, delta_canary_por_host[src_ip]))
            while dq and (ahora - dq[0][0]) > ventana_canary_seg:
                dq.popleft()
            total_canary = sum(cant for _, cant in dq)

            if total_canary >= umbral_canary:
                self.poner_en_cuarentena(
                    ip_host=src_ip,
                    motivo="Intrusión / Escaneo sobre IP Virtual caducada o IP real oculta",
                    metrica=f"{total_canary} paquetes trampa en {int(ventana_canary_seg)}s (umbral: {umbral_canary})",
                )
                continue

            # 2. Evaluar ataque volumétrico DoS / Flood (PPS)
            pps_actual = self.pps_by_host.get(src_ip, 0.0)
            if pps_actual >= umbral_pps:
                self.poner_en_cuarentena(
                    ip_host=src_ip,
                    motivo="Ataque DoS / Flood detectado por exceso de tasa de paquetes",
                    metrica=f"{pps_actual:.1f} pkt/s (umbral permitido: {umbral_pps:.0f} pkt/s)",
                )

    # ------------------------------------------------------------------
    # Sincronizacion periodica con GitHub + Exportacion de estado JSON
    # ------------------------------------------------------------------
    def verificar_sincronizacion_github(self, ahora: float, forzar: bool = False) -> None:
        if not forzar and (ahora - self.last_gitops_sync_ts) < 6.0:
            return
        self.last_gitops_sync_ts = ahora

        texto_yaml, fuente, es_autoritativa = self.policy_loader.obtener_yaml_texto()
        nuevo_hash = hashlib.sha256(texto_yaml.encode("utf-8")).hexdigest()[:12]
        self.policy_source = fuente

        if nuevo_hash == self.policy_hash and not forzar:
            self.candidate_cdn_hash = None
            self.candidate_cdn_hits = 0
            return

        # Filtro anti-rebote para el CDN de GitHub Raw (evita alertas duplicadas mientras
        # los nodos de Fastly terminan de propagar el nuevo commit durante ~30s)
        if not es_autoritativa and not forzar and self.policy_hash is not None:
            if (
                nuevo_hash == self.prev_policy_hash
                and (ahora - self.last_policy_transition_ts) < 60.0
            ):
                return
            if nuevo_hash != self.candidate_cdn_hash:
                self.candidate_cdn_hash = nuevo_hash
                self.candidate_cdn_hits = 1
                return
            self.candidate_cdn_hits += 1
            if self.candidate_cdn_hits < 2:
                return

        datos = yaml.safe_load(texto_yaml)
        if not isinstance(datos, dict) or "red" not in datos:
            raise ValueError("El archivo politicas.yaml no contiene la clave raiz 'red'.")

        es_carga_inicial = self.policy_hash is None
        self.prev_policy_hash = self.policy_hash
        self.policy = datos
        self.policy_hash = nuevo_hash
        self.last_policy_transition_ts = ahora
        self.candidate_cdn_hash = None
        self.candidate_cdn_hits = 0
        self.last_gitops_change_str = datetime.now().strftime("%H:%M:%S")

        pool_vips = self.policy.get("mtd", {}).get("pool_vips", ["10.0.0.100"])
        if es_carga_inicial:
            self.vip_index = 0
            self.active_vip = pool_vips[0]
            self.last_mtd_rotation_ts = ahora

        self.aplicar_politicas_gitops()
        self.aplicar_mtd_y_canarios()
        self.sincronizar_cuarentena()

        self.registrar_evento(
            "GITOPS",
            f"Politicas aplicadas (hash={nuevo_hash}) desde {fuente}",
        )
        if not es_carga_inicial:
            self.alerter.alertar_gitops_sync(
                fuente=fuente,
                mtd_activo=bool(self.policy.get("mtd", {}).get("mtd_defensa_activa", True)),
                num_politicas=len(self.policy.get("politicas_acceso", [])),
                umbral_pps=int(self.policy.get("seguridad_cuarentena", {}).get("umbral_pps", 50)),
            )

    def guardar_estado_compartido(self, ahora: float) -> None:
        if not self.policy:
            return
        switch_id = self.policy["red"]["switch_id"]
        mtd_cfg = self.policy.get("mtd", {})
        intervalo_mtd = max(10, int(mtd_cfg.get("intervalo_rotacion_seg", 45)))
        mtd_activo = bool(mtd_cfg.get("mtd_defensa_activa", True))
        seg_restantes = (
            max(0, int(round(intervalo_mtd - (ahora - self.last_mtd_rotation_ts))))
            if mtd_activo
            else 0
        )

        resumen_flujos: List[Dict[str, Any]] = []
        try:
            for f in self.onos.obtener_flujos(switch_id):
                app_id = str(f.get("appId", ""))
                if not app_id.startswith("org.sdn."):
                    continue
                criterios_txt = ", ".join(
                    f"{c.get('type')}={c.get('ip') or c.get('tcpPort') or c.get('udpPort') or c.get('protocol') or c.get('port') or c.get('ethType')}"
                    for c in f.get("selector", {}).get("criteria", [])
                    if c.get("type") != "ETH_TYPE"
                )
                inst_list = f.get("treatment", {}).get("instructions", [])
                acciones_txt = (
                    "DROP"
                    if not inst_list
                    else ", ".join(
                        f"{i.get('subtype') or i.get('type')}={i.get('ip') or i.get('port') or i.get('mac')}"
                        for i in inst_list
                    )
                )
                resumen_flujos.append(
                    {
                        "appId": app_id,
                        "prioridad": f.get("priority"),
                        "estado": f.get("state"),
                        "paquetes": f.get("packets", 0),
                        "bytes": f.get("bytes", 0),
                        "match": criterios_txt,
                        "acciones": acciones_txt,
                    }
                )
        except Exception:
            pass

        estado = {
            "actualizado": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "switch_id": switch_id,
            "servidor_real_oculto": self.policy["red"]["servidor_critico"]["ip_real"],
            "gitops": {
                "fuente": self.policy_source,
                "hash": self.policy_hash,
                "ultimo_cambio": self.last_gitops_change_str,
                "num_politicas": len(self.policy.get("politicas_acceso", [])),
            },
            "mtd": {
                "activo": mtd_activo,
                "vip_activa": self.active_vip,
                "dominio_dns": str(mtd_cfg.get("dominio_dns", "portal.corp.local")),
                "dns_ttl_seg": max(1, int(mtd_cfg.get("dns_ttl_seg", 1))),
                "pool_vips": mtd_cfg.get("pool_vips", []),
                "intervalo_seg": intervalo_mtd,
                "segundos_restantes": seg_restantes,
                "rotaciones_totales": self.mtd_rotations_count,
            },
            "seguridad": {
                "habilitado": bool(self.policy.get("seguridad_cuarentena", {}).get("habilitado", True)),
                "umbral_pps": self.policy.get("seguridad_cuarentena", {}).get("umbral_pps", 50),
                "umbral_canary": self.policy.get("seguridad_cuarentena", {}).get("umbral_toques_vip_caducada", 3),
                "discord_configurado": self.alerter.habilitado,
                "hosts_cuarentena": list(self.quarantined_hosts.values()),
            },
            "telemetria": {
                "pps_actual": self.pps_by_host,
                "historial_pps": list(self.pps_history),
                "flujos_sdn": sorted(
                    resumen_flujos, key=lambda x: (-int(x["prioridad"] or 0), x["appId"])
                ),
            },
            "eventos": list(self.events_log),
        }

        tmp_path = self.state_path.with_suffix(".tmp")
        tmp_path.write_text(json.dumps(estado, indent=2, ensure_ascii=False), encoding="utf-8")
        tmp_path.replace(self.state_path)

    # ------------------------------------------------------------------
    # Bucle Principal
    # ------------------------------------------------------------------
    def ejecutar(self) -> None:
        self.registrar_evento("INIT", "Iniciando Motor NetOps + MTD + IPS sobre ONOS 2.7.0...")

        while self.running and not self.onos.switch_disponible("of:0000000000000001"):
            self.registrar_evento("WAIT", "Esperando conexion del switch of:0000000000000001 en ONOS...")
            time.sleep(2)

        if self.onos.configurar_frecuencia_estadisticas(segundos=2):
            self.registrar_evento("INIT", "Frecuencia OpenFlow stats de ONOS ajustada a 2s.")

        ahora = time.time()
        self.verificar_sincronizacion_github(ahora, forzar=True)
        self.registrar_evento(
            "READY",
            f"VIP activa inicial: {self.active_vip} | Discord Webhook: {'ACTIVO' if self.alerter.habilitado else 'NO CONFIGURADO'}",
        )

        while self.running:
            try:
                ahora = time.time()
                self.verificar_sincronizacion_github(ahora)
                self.verificar_rotacion_mtd(ahora)
                self.auditar_telemetria(ahora)
                self.guardar_estado_compartido(ahora)
            except Exception as exc:
                self.registrar_evento("ERROR", f"Excepcion en ciclo principal: {exc}")
            time.sleep(1.0)


def main() -> None:
    engine = SDNEngine(Path(__file__).resolve().parent)

    def manejar_salida(signum: int, frame: Any) -> None:
        print("\nDeteniendo motor SDN...", flush=True)
        engine.running = False
        sys.exit(0)

    signal.signal(signal.SIGINT, manejar_salida)
    signal.signal(signal.SIGTERM, manejar_salida)
    engine.ejecutar()


if __name__ == "__main__":
    main()
