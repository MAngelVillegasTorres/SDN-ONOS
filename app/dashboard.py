#!/usr/bin/env python3
"""
Modulo 4: Dashboard de Observabilidad SDN en Tiempo Real (Streamlit)
Muestra: VIP activa MTD, cuenta regresiva, trafico PPS en vivo, estado GitOps,
tabla de flujos OpenFlow 1.3 y lista de hosts aislados en cuarentena.
"""

import json
import time
from pathlib import Path

import pandas as pd
import streamlit as st

st.set_page_config(
    page_title="SDN ONOS | NetOps, MTD & SecOps",
    page_icon="🛡️",
    layout="wide",
)

STATE_FILE = Path(__file__).resolve().parent / "runtime_state.json"

st.title("Centro de Comando SDN")
st.caption("Plano de Control: ONOS 2.7.0 | Plano de Datos: Mininet + OVS (OpenFlow 1.3)")

if not STATE_FILE.exists():
    st.warning(
        "Esperando datos de `runtime_state.json`... Asegúrate de que `sdn_engine.py` esté en ejecución."
    )
    time.sleep(2)
    st.rerun()

try:
    state = json.loads(STATE_FILE.read_text(encoding="utf-8"))
except Exception:
    time.sleep(0.5)
    st.rerun()

mtd = state.get("mtd", {})
gitops = state.get("gitops", {})
sec = state.get("seguridad", {})
tel = state.get("telemetria", {})
cuarentena = sec.get("hosts_cuarentena", [])

# ----------------------------------------------------------------------------
# Fila 1: KPIs principales
# ----------------------------------------------------------------------------
col1, col2, col3, col4 = st.columns(4)

with col1:
    dominio_dns = mtd.get("dominio_dns", "portal.corp.local")
    dns_ttl = mtd.get("dns_ttl_seg", 1)
    st.metric(
        label="🎯 IP Virtual Activa (MTD + DNS)",
        value=mtd.get("vip_activa", "-"),
        delta=f"DNS: {dominio_dns} (TTL {dns_ttl}s) | Real: {state.get('servidor_real_oculto', '10.0.0.10')}",
        delta_color="off",
    )

with col2:
    if mtd.get("activo", True):
        st.metric(
            label="⏱️ Próxima Rotación VIP",
            value=f"{mtd.get('segundos_restantes', 0)} seg",
            delta=f"Rotaciones ejecutadas: {mtd.get('rotaciones_totales', 0)}",
        )
    else:
        st.metric(label="⏱️ Estado MTD", value="PAUSADO (VIP Fija)", delta="Deshabilitado en YAML")

with col3:
    st.metric(
        label="🔄 Contrato GitOps (GitHub)",
        value=f"Hash {gitops.get('hash', '-')[:8]}",
        delta=f"Último sync: {gitops.get('ultimo_cambio', '-')}",
        delta_color="off",
    )

with col4:
    num_q = len(cuarentena)
    st.metric(
        label="🚨 Hosts en Cuarentena (Prio 50000)",
        value=str(num_q),
        delta="ALERTA ACTIVA" if num_q > 0 else "Red Limpia",
        delta_color="inverse" if num_q > 0 else "normal",
    )

# Barra de progreso de rotacion MTD
if mtd.get("activo", True):
    intervalo = max(1, int(mtd.get("intervalo_seg", 45)))
    restantes = int(mtd.get("segundos_restantes", 0))
    progreso = max(0.0, min(1.0, (intervalo - restantes) / intervalo))
    st.progress(
        progreso,
        text=(
            f"DNS Activo: {mtd.get('dominio_dns', 'portal.corp.local')} → {mtd.get('vip_activa', '-')}  |  "
            f"Pool MTD: {', '.join(mtd.get('pool_vips', []))}  |  "
            f"Rotando en {restantes}s  |  "
            f"GitOps: {gitops.get('fuente', '-')}"
        ),
    )

st.divider()

# ----------------------------------------------------------------------------
# Fila 2: Grafica de Trafico PPS en Vivo + Panel de Cuarentena
# ----------------------------------------------------------------------------
left_col, right_col = st.columns([3, 2])

with left_col:
    st.subheader("📈 Telemetría de Tráfico por Host (Paquetes / Segundo)")
    historial = tel.get("historial_pps", [])
    if historial:
        df_pps = pd.DataFrame(historial).set_index("hora")
        st.line_chart(df_pps, height=280)
    else:
        st.info("Recolectando primeras muestras de estadísticas OpenFlow...")

    st.caption(
        f"Umbral DoS configurado: **{sec.get('umbral_pps', 50)} pkt/s** | "
        f"Umbral toques VIP caducada (Canary): **{sec.get('umbral_canary', 3)} paquetes** | "
        f"Alertas Discord: **{'Conectado' if sec.get('discord_configurado') else 'Sin Webhook'}**"
    )

with right_col:
    st.subheader("🔒 Estado de Aislamiento Automático (IPS)")
    if cuarentena:
        for host in cuarentena:
            st.error(
                f"**HOST BLOQUEADO: `{host['ip']}`** *(Prioridad {host['prioridad']} - DROP)*\n\n"
                f"- **Motivo:** {host['motivo']}\n"
                f"- **Evidencia:** `{host['metrica']}`\n"
                f"- **Hora:** {host['timestamp']}"
            )
    else:
        st.success(
            "Ningún host en cuarentena actualmente. Todos los nodos cumplen las políticas de seguridad."
        )

    st.markdown("##### 📜 Bitácora en Vivo del Orquestador")
    eventos = state.get("eventos", [])[:8]
    if eventos:
        df_ev = pd.DataFrame(eventos)
        st.dataframe(df_ev, width="stretch", hide_index=True, height=210)

st.divider()

# ----------------------------------------------------------------------------
# Fila 3: Tabla de Reglas OpenFlow 1.3 instaladas en s1
# ----------------------------------------------------------------------------
st.subheader(f"⚡ Tabla de Flujos OpenFlow 1.3 Activos en `{state.get('switch_id', 'of:0000000000000001')}`")
flujos_sdn = tel.get("flujos_sdn", [])
if flujos_sdn:
    df_flows = pd.DataFrame(flujos_sdn)
    st.dataframe(df_flows, width="stretch", hide_index=True)
else:
    st.info("Sin flujos personalizados reportados.")

# Auto-refresco cada 1.5 segundos
time.sleep(1.5)
st.rerun()
