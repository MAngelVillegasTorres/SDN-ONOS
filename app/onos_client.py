#!/usr/bin/env python3
"""
Cliente REST para ONOS 2.7.0 (OpenFlow 1.3).
Gestiona flujos por appId, estadisticas de paquetes y afinamiento de telemetria.
"""

from typing import Any, Dict, List
from urllib.parse import quote
import requests


class ONOSClient:
    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8181/onos/v1",
        username: str = "onos",
        password: str = "rocks",
        timeout: int = 5,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.session = requests.Session()
        self.session.auth = (username, password)
        # Solo Accept en sesion global; Content-Type lo agrega requests automaticamente en POST json=...
        self.session.headers.update({"Accept": "application/json"})

    def configurar_frecuencia_estadisticas(self, segundos: int = 2) -> bool:
        """
        Ajusta flowPollFrequency en OpenFlowRuleProvider de ONOS (por defecto 5s)
        a 2s para que los contadores de paquetes se actualicen casi en tiempo real.
        """
        url = (
            f"{self.base_url}/configuration/"
            "org.onosproject.provider.of.flow.impl.OpenFlowRuleProvider"
        )
        try:
            resp = self.session.post(
                url,
                json={"flowPollFrequency": str(segundos)},
                timeout=self.timeout,
            )
            return resp.status_code in (200, 201, 204)
        except requests.RequestException:
            return False

    def obtener_dispositivos(self) -> List[Dict[str, Any]]:
        resp = self.session.get(f"{self.base_url}/devices", timeout=self.timeout)
        resp.raise_for_status()
        return resp.json().get("devices", [])

    def switch_disponible(self, device_id: str) -> bool:
        try:
            for dev in self.obtener_dispositivos():
                if dev.get("id") == device_id and dev.get("available") is True:
                    return True
            return False
        except requests.RequestException as exc:
            print(f"[WARN] Error consultando /devices en ONOS: {exc}", flush=True)
            return False

    def obtener_flujos(self, device_id: str) -> List[Dict[str, Any]]:
        """
        Consulta /onos/v1/flows/{deviceId}, que en ONOS 2.7.0 devuelve cada flujo
        instalado junto con sus estadisticas en vivo ('packets', 'bytes', 'life', 'state').
        """
        encoded_id = quote(device_id, safe="")
        resp = self.session.get(
            f"{self.base_url}/flows/{encoded_id}",
            timeout=self.timeout,
        )
        if resp.status_code == 200:
            return resp.json().get("flows", [])

        # Fallback por listado general si la version de Jetty rechaza el path codificado
        resp_all = self.session.get(f"{self.base_url}/flows", timeout=self.timeout)
        resp_all.raise_for_status()
        return [
            f for f in resp_all.json().get("flows", []) if f.get("deviceId") == device_id
        ]

    def obtener_estadisticas_puertos(self, device_id: str) -> List[Dict[str, Any]]:
        try:
            encoded_id = quote(device_id, safe="")
            resp = self.session.get(
                f"{self.base_url}/statistics/ports/{encoded_id}",
                timeout=self.timeout,
            )
            if resp.status_code != 200:
                return []
            stats = resp.json().get("statistics", [])
            return stats[0].get("ports", []) if stats else []
        except requests.RequestException:
            return []

    def instalar_flujos(
        self, app_id: str, flows: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        """
        Inyecta un lote de reglas OpenFlow 1.3 bajo un appId especifico.
        """
        if not flows:
            return []
        resp = self.session.post(
            f"{self.base_url}/flows",
            params={"appId": app_id},
            json={"flows": flows},
            timeout=self.timeout,
        )
        if resp.status_code not in (200, 201):
            raise RuntimeError(
                f"Error ONOS POST /flows (HTTP {resp.status_code}): {resp.text}"
            )
        return resp.json().get("flows", [])

    def eliminar_flujos_por_app(self, app_id: str) -> bool:
        """
        Elimina todos los flujos asociados a un appId en ONOS.
        """
        encoded_app = quote(app_id, safe="")
        resp = self.session.delete(
            f"{self.base_url}/flows/application/{encoded_app}",
            timeout=self.timeout,
        )
        return resp.status_code in (200, 204)

    def eliminar_flujo_individual(self, device_id: str, flow_id: str) -> bool:
        encoded_dev = quote(device_id, safe="")
        encoded_flow = quote(str(flow_id), safe="")
        resp = self.session.delete(
            f"{self.base_url}/flows/{encoded_dev}/{encoded_flow}",
            timeout=self.timeout,
        )
        return resp.status_code in (200, 204, 404)


# ----------------------------------------------------------------------------
# Constructores auxiliares de reglas OpenFlow 1.3 compatibles con ONOS 2.7.0
# ----------------------------------------------------------------------------

def crear_regla_base(
    device_id: str,
    priority: int,
    criteria: List[Dict[str, Any]],
    instructions: List[Dict[str, Any]],
) -> Dict[str, Any]:
    return {
        "priority": int(priority),
        "timeout": 0,
        "isPermanent": True,
        "deviceId": device_id,
        "selector": {"criteria": criteria},
        "treatment": {"instructions": instructions},
    }
