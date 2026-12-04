#!/usr/bin/env python3
"""
Modulo de Alertas ChatOps via Discord Webhook (Rich Embeds).
"""

from datetime import datetime, timezone
from typing import Dict, List, Optional
import requests


class DiscordAlerter:
    COLOR_DANGER = 0xE74C3C   # Rojo: Cuarentena / Ataque
    COLOR_INFO = 0x3498DB     # Azul: Sincronizacion GitOps
    COLOR_SUCCESS = 0x2ECC71  # Verde: Rehabilitacion / Inicio

    def __init__(self, webhook_url: Optional[str]) -> None:
        self.webhook_url = (webhook_url or "").strip().strip('"').strip("'")

    @property
    def habilitado(self) -> bool:
        return self.webhook_url.startswith("http")

    def _enviar_embed(
        self,
        titulo: str,
        descripcion: str,
        color: int,
        campos: List[Dict[str, object]],
    ) -> bool:
        if not self.habilitado:
            return False

        payload = {
            "username": "ONOS SecOps Guardian",
            "embeds": [
                {
                    "title": titulo,
                    "description": descripcion,
                    "color": color,
                    "fields": campos,
                    "footer": {
                        "text": "SDN ONOS 2.7.0 + OpenFlow 1.3 | NetOps & MTD"
                    },
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                }
            ],
        }
        try:
            resp = requests.post(self.webhook_url, json=payload, timeout=5)
            return resp.status_code in (200, 204)
        except requests.RequestException as exc:
            print(f"[WARN] No se pudo enviar alerta a Discord: {exc}")
            return False

    def alertar_cuarentena(
        self,
        ip_atacante: str,
        motivo: str,
        switch_id: str,
        vip_activa: str,
        metrica: str,
    ) -> bool:
        return self._enviar_embed(
            titulo="🚨 ALERTA CRÍTICA: Host Aislado en Cuarentena",
            descripcion=(
                "El motor de ciberseguridad SDN detectó comportamiento hostil "
                "e inyectó una regla **DROP (Prioridad 50000)** en el plano de datos."
            ),
            color=self.COLOR_DANGER,
            campos=[
                {"name": "Host Atacante", "value": f"`{ip_atacante}`", "inline": True},
                {"name": "Switch OpenFlow", "value": f"`{switch_id}`", "inline": True},
                {"name": "VIP Activa MTD", "value": f"`{vip_activa}`", "inline": True},
                {"name": "Motivo de Disparo", "value": motivo, "inline": False},
                {"name": "Evidencia Telemetría", "value": f"`{metrica}`", "inline": False},
            ],
        )

    def alertar_gitops_sync(
        self,
        fuente: str,
        mtd_activo: bool,
        num_politicas: int,
        umbral_pps: int,
    ) -> bool:
        return self._enviar_embed(
            titulo="🔄 GitOps Sync: Políticas Actualizadas en ONOS",
            descripcion="Se detectó un cambio en `politicas.yaml` y se convergieron los flujos OpenFlow 1.3.",
            color=self.COLOR_INFO,
            campos=[
                {"name": "Fuente", "value": fuente, "inline": False},
                {"name": "MTD Activo", "value": f"`{mtd_activo}`", "inline": True},
                {"name": "Reglas ACL", "value": f"`{num_politicas}`", "inline": True},
                {"name": "Umbral Cuarentena", "value": f"`{umbral_pps} pkt/s`", "inline": True},
            ],
        )

    def alertar_liberacion(self, ip_host: str, switch_id: str) -> bool:
        return self._enviar_embed(
            titulo="✅ Host Rehabilitado desde GitOps",
            descripcion="Se retiró la regla DROP de prioridad 50000 por orden declarativa en `politicas.yaml`.",
            color=self.COLOR_SUCCESS,
            campos=[
                {"name": "Host Liberado", "value": f"`{ip_host}`", "inline": True},
                {"name": "Switch OpenFlow", "value": f"`{switch_id}`", "inline": True},
            ],
        )
