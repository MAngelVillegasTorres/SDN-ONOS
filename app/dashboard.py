#!/usr/bin/env python3
"""
Modulo 4: Dashboard de Observabilidad SDN en Tiempo Real (Streamlit)
"""

import json
import time
from pathlib import Path

import pandas as pd
import requests
import streamlit as st
import streamlit.components.v1 as components

st.set_page_config(
    page_title="SDN Control Center",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed",
)

# Estilo visual profesional tipo SOC / NOC
st.markdown(
    """
    <style>
      .stApp {
        background-color: #090d16;
        color: #f1f5f9;
      }
      .block-container {
        padding-top: 1.5rem;
        padding-bottom: 1.5rem;
        max-width: 1400px;
      }
      header[data-testid="stHeader"] {
        background: transparent;
      }
      .soc-header {
        display: flex;
        justify-content: space-between;
        align-items: center;
        padding: 14px 20px;
        background: #111827;
        border: 1px solid rgba(148, 163, 184, 0.14);
        border-radius: 12px;
        margin-bottom: 18px;
      }
      .soc-title {
        font-size: 20px;
        font-weight: 700;
        color: #f8fafc;
        letter-spacing: -0.3px;
        margin: 0;
      }
      .soc-sub {
        font-size: 12px;
        color: #94a3b8;
        margin-top: 2px;
      }
      .soc-badge {
        font-size: 12px;
        font-weight: 600;
        padding: 5px 12px;
        border-radius: 999px;
        letter-spacing: 0.4px;
      }
      .soc-badge-ok {
        background: rgba(16, 185, 129, 0.14);
        color: #6ee7b7;
        border: 1px solid rgba(16, 185, 129, 0.3);
      }
      .soc-badge-alert {
        background: rgba(239, 68, 68, 0.16);
        color: #fca5a5;
        border: 1px solid rgba(239, 68, 68, 0.35);
      }
      div[data-testid="stMetric"] {
        background: #111827;
        border: 1px solid rgba(148, 163, 184, 0.14);
        border-radius: 12px;
        padding: 14px 16px;
      }
      div[data-testid="stMetricLabel"] {
        font-size: 12px;
        text-transform: uppercase;
        letter-spacing: 0.5px;
        color: #94a3b8;
      }
      div[data-testid="stMetricValue"] {
        font-size: 24px;
        font-weight: 700;
        color: #f8fafc;
      }
      button[data-baseweb="tab"] {
        font-size: 14px;
        font-weight: 600;
        padding: 8px 18px;
      }
      .section-title {
        font-size: 14px;
        font-weight: 600;
        text-transform: uppercase;
        letter-spacing: 0.6px;
        color: #cbd5e1;
        margin: 6px 0 12px 0;
      }
      .quarantine-card {
        background: rgba(239, 68, 68, 0.10);
        border: 1px solid rgba(239, 68, 68, 0.35);
        border-left: 4px solid #ef4444;
        border-radius: 10px;
        padding: 12px 14px;
        margin-bottom: 10px;
        font-size: 13px;
      }
      .clean-card {
        background: rgba(16, 185, 129, 0.08);
        border: 1px solid rgba(16, 185, 129, 0.28);
        border-left: 4px solid #10b981;
        border-radius: 10px;
        padding: 12px 14px;
        margin-bottom: 10px;
        font-size: 13px;
        color: #a7f3d0;
      }
      .portal-bar-ok {
        background: rgba(16, 185, 129, 0.10);
        border: 1px solid rgba(16, 185, 129, 0.3);
        border-radius: 10px;
        padding: 10px 14px;
        margin: 10px 0 14px 0;
        font-size: 13px;
        color: #a7f3d0;
      }
      .portal-bar-err {
        background: rgba(239, 68, 68, 0.12);
        border: 1px solid rgba(239, 68, 68, 0.35);
        border-radius: 10px;
        padding: 12px 16px;
        margin: 10px 0 14px 0;
        font-size: 13px;
        color: #fecaca;
      }
    </style>
    """,
    unsafe_allow_html=True,
)

STATE_FILE = Path(__file__).resolve().parent / "runtime_state.json"
PROXY_URL = "http://127.0.0.1:8502/proxy"

if not STATE_FILE.exists():
    st.warning("Esperando telemetría de `sdn_engine.py`...")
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
num_q = len(cuarentena)

badge_cls = "soc-badge-alert" if num_q > 0 else "soc-badge-ok"
badge_txt = f"CUARENTENA ACTIVA ({num_q})" if num_q > 0 else "RED OPERATIVA"

st.markdown(
    f"""
    <div class="soc-header">
      <div>
        <div class="soc-title">Centro de Comando SDN</div>
        <div class="soc-sub">ONOS 2.7.0 · OpenFlow 1.3 · {state.get('switch_id', 'of:0000000000000001')}</div>
      </div>
      <div class="soc-badge {badge_cls}">{badge_txt}</div>
    </div>
    """,
    unsafe_allow_html=True,
)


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
            "error": str(exc),
        }


tab_cmd, tab_web = st.tabs(["Centro de Comando", "Portal Cliente"])

# ============================================================================
# PESTANA 1: CENTRO DE COMANDO
# ============================================================================
with tab_cmd:
    col1, col2, col3, col4 = st.columns(4)

    with col1:
        st.metric(
            label="IP Virtual Activa",
            value=mtd.get("vip_activa", "-"),
            delta=f"{dominio_dns} (TTL {dns_ttl}s)",
            delta_color="off",
        )

    with col2:
        if mtd.get("activo", True):
            st.metric(
                label="Próxima Rotación MTD",
                value=f"{mtd.get('segundos_restantes', 0)} s",
                delta=f"Rotaciones: {mtd.get('rotaciones_totales', 0)}",
                delta_color="off",
            )
        else:
            st.metric(label="Estado MTD", value="PAUSADO", delta="VIP fija", delta_color="off")

    with col3:
        st.metric(
            label="Política GitOps",
            value=f"{gitops.get('hash', '-')[:8]}",
            delta=f"Sync {gitops.get('ultimo_cambio', '-')}",
            delta_color="off",
        )

    with col4:
        st.metric(
            label="Hosts en Cuarentena",
            value=str(num_q),
            delta="Prioridad 50000" if num_q > 0 else "Sin bloqueos",
            delta_color="inverse" if num_q > 0 else "off",
        )

    if mtd.get("activo", True):
        intervalo = max(1, int(mtd.get("intervalo_seg", 45)))
        restantes = int(mtd.get("segundos_restantes", 0))
        progreso = max(0.0, min(1.0, (intervalo - restantes) / intervalo))
        st.progress(
            progreso,
            text=f"{dominio_dns} → {mtd.get('vip_activa', '-')}   |   Pool: {', '.join(mtd.get('pool_vips', []))}   |   {restantes}s",
        )

    st.write("")
    left_col, right_col = st.columns([3, 2], gap="large")

    with left_col:
        st.markdown('<div class="section-title">Tráfico por Host (PPS)</div>', unsafe_allow_html=True)
        historial = tel.get("historial_pps", [])
        if historial:
            df_pps = pd.DataFrame(historial).set_index("hora")
            st.line_chart(df_pps, height=290)
        else:
            st.info("Recolectando muestras...")

    with right_col:
        st.markdown('<div class="section-title">Aislamiento IPS</div>', unsafe_allow_html=True)
        if cuarentena:
            for host in cuarentena:
                st.markdown(
                    f"""
                    <div class="quarantine-card">
                      <strong>{host['ip']}</strong> · Prioridad {host['prioridad']} (DROP)<br/>
                      <span style="color:#fca5a5;">{host['motivo']}</span><br/>
                      <span style="color:#94a3b8;font-size:12px;">{host['metrica']} · {host['timestamp']}</span>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
        else:
            st.markdown('<div class="clean-card">Sin hosts en cuarentena</div>', unsafe_allow_html=True)

        st.markdown('<div class="section-title">Eventos</div>', unsafe_allow_html=True)
        eventos = state.get("eventos", [])[:8]
        if eventos:
            df_ev = pd.DataFrame(eventos)
            st.dataframe(df_ev, width="stretch", hide_index=True, height=200)

    st.write("")
    st.markdown('<div class="section-title">Flujos OpenFlow 1.3</div>', unsafe_allow_html=True)
    flujos_sdn = tel.get("flujos_sdn", [])
    if flujos_sdn:
        df_flows = pd.DataFrame(flujos_sdn)
        st.dataframe(df_flows, width="stretch", hide_index=True)
    else:
        st.info("Sin flujos activos.")

# ============================================================================
# PESTANA 2: PORTAL CLIENTE
# ============================================================================
with tab_web:
    c_host, c_url, c_auto, c_btn = st.columns([2, 2.5, 1.5, 1.3])
    with c_host:
        host_sel = st.selectbox(
            "Host",
            options=["h2", "h3"],
            format_func=lambda x: "h2 · Cliente (10.0.0.1)" if x == "h2" else "h3 · Atacante (10.0.0.2)",
        )
    with c_url:
        pool_vips = mtd.get("pool_vips", ["10.0.0.100", "10.0.0.101", "10.0.0.102"])
        url_opciones = (
            [f"http://{dominio_dns}"]
            + [f"http://{vip}" for vip in pool_vips]
            + [f"http://{state.get('servidor_real_oculto', '10.0.0.10')}"]
        )
        url_sel = st.selectbox("Destino", options=url_opciones)
    with c_auto:
        es_consulta_segura_auto = host_sel == "h2" and url_sel == f"http://{dominio_dns}"
        st.write("")
        st.write("")
        auto_live = st.checkbox(
            "Auto (4s)",
            value=es_consulta_segura_auto,
            disabled=not es_consulta_segura_auto,
        )
    with c_btn:
        st.write("")
        st.write("")
        forzar_consulta = st.button("Consultar", use_container_width=True)

    cache_key = f"{host_sel}|{url_sel}"
    vip_actual = mtd.get("vip_activa", "")
    ahora_ts = time.time()
    ultimo_ts = st.session_state.get("portal_last_ts", 0.0)
    ultima_key = st.session_state.get("portal_last_key", "")
    ultima_vip = st.session_state.get("portal_last_vip", "")
    cambio_vip = bool(vip_actual and ultima_vip and vip_actual != ultima_vip)
    debe_consultar = (
        forzar_consulta
        or ultima_key != cache_key
        or cambio_vip
        or (es_consulta_segura_auto and auto_live and (ahora_ts - ultimo_ts) >= 4.0)
    )

    if debe_consultar:
        res_portal = consultar_portal_desde_mininet(host_sel, url_sel)
        st.session_state["portal_last_result"] = res_portal
        st.session_state["portal_last_ts"] = ahora_ts
        st.session_state["portal_last_key"] = cache_key
        st.session_state["portal_last_vip"] = vip_actual
    else:
        res_portal = st.session_state.get("portal_last_result")

    if res_portal:
        if res_portal.get("ok"):
            ip_resuelta = res_portal.get("resolved_ip") or mtd.get("vip_activa", "-")
            st.markdown(
                f'<div class="portal-bar-ok"><strong>200 OK</strong> · {host_sel} → {url_sel} · VIP resuelta: <strong>{ip_resuelta}</strong></div>',
                unsafe_allow_html=True,
            )
            components.html(res_portal["html"], height=560, scrolling=True)
        else:
            st.markdown(
                f'<div class="portal-bar-err"><strong>ACCESO DENEGADO / TIMEOUT</strong> · {host_sel} → {url_sel}</div>',
                unsafe_allow_html=True,
            )
            blocked_html = f"""<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="utf-8" />
  <style>
    * {{ box-sizing: border-box; margin: 0; padding: 0; }}
    body {{
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, sans-serif;
      background: #090d16;
      color: #f1f5f9;
      min-height: 520px;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 24px;
    }}
    .box {{
      width: 100%;
      max-width: 520px;
      background: #111827;
      border: 1px solid rgba(239, 68, 68, 0.35);
      border-radius: 14px;
      padding: 36px 32px;
      text-align: center;
    }}
    .icon {{
      width: 54px;
      height: 54px;
      border-radius: 50%;
      background: rgba(239, 68, 68, 0.14);
      border: 1px solid rgba(239, 68, 68, 0.4);
      color: #f87171;
      font-size: 24px;
      font-weight: 700;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      margin-bottom: 16px;
    }}
    h2 {{ font-size: 18px; font-weight: 700; color: #f8fafc; margin-bottom: 8px; }}
    p {{ font-size: 13px; color: #94a3b8; margin-bottom: 18px; }}
    .meta {{
      display: inline-block;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 12px;
      color: #fca5a5;
      background: rgba(239, 68, 68, 0.10);
      border: 1px solid rgba(239, 68, 68, 0.25);
      padding: 6px 12px;
      border-radius: 8px;
    }}
  </style>
</head>
<body>
  <div class="box">
    <div class="icon">✕</div>
    <h2>No se puede acceder a este sitio</h2>
    <p>Conexión rechazada o agotada por política de seguridad SDN.</p>
    <div class="meta">{host_sel} → {url_sel} · ERR_CONNECTION_TIMED_OUT</div>
  </div>
</body>
</html>"""
            components.html(blocked_html, height=560, scrolling=False)

time.sleep(1.5)
st.rerun()
