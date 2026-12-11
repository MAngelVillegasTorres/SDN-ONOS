#!/usr/bin/env python3
"""
Modulo 4: Dashboard de Observabilidad SDN en Tiempo Real (Streamlit)
Muestra:
  - Pestana 1: Centro de Comando SDN (VIP activa MTD, DNS dinamico, PPS en vivo,
    estado GitOps, tabla de flujos OpenFlow 1.3 y panel de cuarentena).
  - Pestana 2: Visor del Portal Web Cliente (h2 / h3) ejecutando peticiones reales
    a traves del plano de datos Mininet/OVS (DNS h4 + NAT s1 + Portal h1).
"""

import json
import time
from pathlib import Path

import pandas as pd
import requests
import streamlit as st
import streamlit.components.v1 as components

st.set_page_config(
    page_title="SDN ONOS | NetOps, MTD & SecOps",
    page_icon="🛡️",
    layout="wide",
)

STATE_FILE = Path(__file__).resolve().parent / "runtime_state.json"
PROXY_URL = "http://127.0.0.1:8502/proxy"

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
dominio_dns = mtd.get("dominio_dns", "portal.corp.local")
dns_ttl = mtd.get("dns_ttl_seg", 1)


def consultar_portal_desde_mininet(host_name: str, url: str) -> dict:
    try:
        resp = requests.get(
            PROXY_URL,
            params={"host": host_name, "url": url},
            timeout=5,
        )
        return resp.json()
    except Exception as exc:
        return {
            "ok": False,
            "host": host_name,
            "url": url,
            "resolved_ip": "",
            "http_code": 0,
            "html": "",
            "error": f"Puente de topologia.py no disponible en {PROXY_URL}: {exc}",
        }


tab_cmd, tab_web = st.tabs(
    ["🛡️ Centro de Comando SDN", "🌐 Portal Web Cliente (h2 / h3)"]
)

# ============================================================================
# PESTANA 1: CENTRO DE COMANDO SDN
# ============================================================================
with tab_cmd:
    col1, col2, col3, col4 = st.columns(4)

    with col1:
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

    if mtd.get("activo", True):
        intervalo = max(1, int(mtd.get("intervalo_seg", 45)))
        restantes = int(mtd.get("segundos_restantes", 0))
        progreso = max(0.0, min(1.0, (intervalo - restantes) / intervalo))
        st.progress(
            progreso,
            text=(
                f"DNS Activo: {dominio_dns} → {mtd.get('vip_activa', '-')}  |  "
                f"Pool MTD: {', '.join(mtd.get('pool_vips', []))}  |  "
                f"Rotando en {restantes}s  |  "
                f"GitOps: {gitops.get('fuente', '-')}"
            ),
        )

    st.divider()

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

    st.subheader(f"⚡ Tabla de Flujos OpenFlow 1.3 Activos en `{state.get('switch_id', 'of:0000000000000001')}`")
    flujos_sdn = tel.get("flujos_sdn", [])
    if flujos_sdn:
        df_flows = pd.DataFrame(flujos_sdn)
        st.dataframe(df_flows, width="stretch", hide_index=True)
    else:
        st.info("Sin flujos personalizados reportados.")

# ============================================================================
# PESTANA 2: PORTAL WEB CLIENTE REAL (h2 / h3) SIN CACHE DNS
# ============================================================================
with tab_web:
    st.subheader("🌐 Simulador de Navegador Real desde Hosts Mininet (sin caché DNS)")
    st.caption(
        "Cada consulta se ejecuta realmente dentro del host seleccionado (via `mnexec`), "
        "resolviendo el DNS en `h4 (10.0.0.53)` y cruzando el switch OVS `s1` con NAT OpenFlow 1.3 hasta `h1`."
    )

    c_host, c_url, c_btn = st.columns([2, 3, 1.5])
    with c_host:
        host_sel = st.selectbox(
            "Host origen en Mininet",
            options=["h2", "h3"],
            format_func=lambda x: "h2 (10.0.0.1 — Cliente Legítimo)" if x == "h2" else "h3 (10.0.0.2 — Host Atacante)",
        )
    with c_url:
        url_opciones = [
            f"http://{dominio_dns}",
            f"http://{state.get('servidor_real_oculto', '10.0.0.10')}",
        ]
        url_sel = st.selectbox("Destino a consultar", options=url_opciones)
    with c_btn:
        st.write("")
        st.write("")
        forzar_consulta = st.button("🔄 Consultar Portal", use_container_width=True)

    es_consulta_segura_auto = host_sel == "h2" and url_sel == f"http://{dominio_dns}"
    auto_live = st.checkbox(
        "Actualizar automáticamente cada 4s (solo recomendado para h2 → dominio DNS)",
        value=es_consulta_segura_auto,
        disabled=not es_consulta_segura_auto,
    )

    cache_key = f"{host_sel}|{url_sel}"
    ahora_ts = time.time()
    ultimo_ts = st.session_state.get("portal_last_ts", 0.0)
    ultima_key = st.session_state.get("portal_last_key", "")
    debe_consultar = (
        forzar_consulta
        or ultima_key != cache_key
        or (es_consulta_segura_auto and auto_live and (ahora_ts - ultimo_ts) >= 4.0)
    )

    if debe_consultar:
        res_portal = consultar_portal_desde_mininet(host_sel, url_sel)
        st.session_state["portal_last_result"] = res_portal
        st.session_state["portal_last_ts"] = ahora_ts
        st.session_state["portal_last_key"] = cache_key
    else:
        res_portal = st.session_state.get("portal_last_result")

    if res_portal:
        if res_portal.get("ok"):
            ip_resuelta = res_portal.get("resolved_ip") or mtd.get("vip_activa", "-")
            st.success(
                f"**CONEXIÓN EXITOSA** desde **`{host_sel}`** → `{url_sel}` "
                f"(DNS resuelto a VIP **`{ip_resuelta}`** | HTTP 200 OK)"
            )
            components.html(res_portal["html"], height=640, scrolling=True)
        else:
            st.error(
                f"**ACCESO BLOQUEADO / SIN CONEXIÓN** desde **`{host_sel}`** → `{url_sel}`\n\n"
                f"- **Detalle:** `{res_portal.get('error', 'Timeout')}`\n"
                f"- Si consultaste `10.0.0.10`, confirma que la IP real está oculta (Zero-Trust).\n"
                f"- Si consultaste desde `h3`, confirma que está aislado en Cuarentena (Prioridad 50000)."
            )

# Auto-refresco cada 1.5 segundos
time.sleep(1.5)
st.rerun()
