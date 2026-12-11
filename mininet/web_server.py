#!/usr/bin/env python3
"""
Servidor Web Corporativo Critico para h1 (10.0.0.10:80).
Sirve un portal web visual con CSS embebido (100% offline) para navegadores en h2,
una respuesta limpia en texto/JSON para curl y un endpoint /api/status en vivo.
"""

import json
import os
import threading
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

LISTEN_HOST = os.getenv("SDN_WEB_HOST", "0.0.0.0")
LISTEN_PORT = int(os.getenv("SDN_WEB_PORT", "80"))
DNS_STATE_FILE = Path(os.getenv("SDN_DNS_STATE_FILE", "/tmp/sdn_mtd_dns.json"))

_lock = threading.Lock()
_request_count = 0


def _siguiente_contador() -> int:
    global _request_count
    with _lock:
        _request_count += 1
        return _request_count


def _leer_info_mtd() -> dict:
    """Lee metadatos informativos del estado DNS/MTD (solo para mostrar en la UI)."""
    try:
        if DNS_STATE_FILE.exists():
            return json.loads(DNS_STATE_FILE.read_text(encoding="utf-8"))
    except Exception:
        pass
    return {"domain": "portal.corp.local", "active_vip": "10.0.0.100", "ttl": 1}


def _render_html(client_ip: str, host_header: str, req_num: int, ahora: str, mtd: dict) -> str:
    dominio = mtd.get("domain", "portal.corp.local")
    vip_actual = mtd.get("active_vip", "10.0.0.100")
    return f"""<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>FinTech Corp — Portal Financiero Crítico</title>
  <style>
    :root {{
      --bg: #0b1220;
      --card: #121c30;
      --border: #233352;
      --text: #e6eefc;
      --muted: #93a6c8;
      --accent: #38bdf8;
      --ok: #22c55e;
      --ok-bg: rgba(34, 197, 94, 0.14);
    }}
    * {{ box-sizing: border-box; margin: 0; padding: 0; }}
    body {{
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Ubuntu, sans-serif;
      background: radial-gradient(circle at top right, #162544, var(--bg) 60%);
      color: var(--text);
      min-height: 100vh;
      padding: 28px 20px;
    }}
    .container {{ max-width: 960px; margin: 0 auto; }}
    header {{
      display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center;
      gap: 12px; padding-bottom: 18px; border-bottom: 1px solid var(--border);
      margin-bottom: 24px;
    }}
    .brand {{ display: flex; align-items: center; gap: 12px; }}
    .logo {{
      width: 42px; height: 42px; border-radius: 10px;
      background: linear-gradient(135deg, #0ea5e9, #2563eb);
      display: flex; align-items: center; justify-content: center;
      font-weight: 800; font-size: 18px; color: white;
      box-shadow: 0 6px 18px rgba(14, 165, 233, 0.35);
    }}
    .brand h1 {{ font-size: 20px; letter-spacing: 0.2px; }}
    .brand p {{ font-size: 13px; color: var(--muted); }}
    .badge {{
      display: inline-flex; align-items: center; gap: 8px;
      background: var(--ok-bg); color: #86efac;
      border: 1px solid rgba(34, 197, 94, 0.4);
      padding: 7px 14px; border-radius: 999px; font-size: 13px; font-weight: 600;
    }}
    .dot {{
      width: 9px; height: 9px; border-radius: 50%; background: var(--ok);
      box-shadow: 0 0 10px var(--ok);
    }}
    .grid {{
      display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
      gap: 16px; margin-bottom: 24px;
    }}
    .card {{
      background: var(--card); border: 1px solid var(--border);
      border-radius: 14px; padding: 18px;
      box-shadow: 0 10px 24px rgba(0, 0, 0, 0.25);
    }}
    .card .label {{ font-size: 12px; text-transform: uppercase; letter-spacing: 0.6px; color: var(--muted); }}
    .card .value {{ font-size: 20px; font-weight: 700; margin-top: 6px; color: var(--text); word-break: break-all; }}
    .card .sub {{ font-size: 12px; color: var(--accent); margin-top: 4px; }}
    .panel {{
      background: var(--card); border: 1px solid var(--border);
      border-radius: 14px; padding: 20px; margin-bottom: 20px;
    }}
    .panel-head {{
      display: flex; justify-content: space-between; align-items: center;
      margin-bottom: 14px; flex-wrap: wrap; gap: 10px;
    }}
    .panel h2 {{ font-size: 16px; }}
    .controls {{ display: flex; gap: 10px; align-items: center; }}
    button {{
      background: #0ea5e9; color: #041322; border: none; border-radius: 8px;
      padding: 8px 14px; font-weight: 700; font-size: 13px; cursor: pointer;
    }}
    button:hover {{ background: #38bdf8; }}
    button.secondary {{
      background: transparent; color: var(--text); border: 1px solid var(--border);
    }}
    table {{ width: 100%; border-collapse: collapse; font-size: 14px; }}
    th, td {{ text-align: left; padding: 11px 10px; border-bottom: 1px solid var(--border); }}
    th {{ color: var(--muted); font-weight: 600; font-size: 12px; text-transform: uppercase; }}
    .tag-ok {{
      background: var(--ok-bg); color: #86efac; padding: 3px 9px;
      border-radius: 6px; font-size: 12px; font-weight: 600;
    }}
    .footer {{
      display: flex; justify-content: space-between; flex-wrap: wrap; gap: 8px;
      color: var(--muted); font-size: 12px; margin-top: 10px;
    }}
    #statusMsg {{ font-size: 13px; color: #86efac; }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div class="brand">
        <div class="logo">FC</div>
        <div>
          <h1>FinTech Corp — Portal Financiero Crítico</h1>
          <p>Protegido por SDN Zero-Trust (ONOS 2.7.0 + OpenFlow 1.3 + MTD + DNS Dinámico)</p>
        </div>
      </div>
      <div class="badge"><span class="dot"></span> SERVICIO ACTIVO Y AUTORIZADO</div>
    </header>

    <div class="grid">
      <div class="card">
        <div class="label">Dominio / Host Accedido</div>
        <div class="value" id="vHost">{host_header}</div>
        <div class="sub">DNS Dinámico: {dominio} (TTL 1s)</div>
      </div>
      <div class="card">
        <div class="label">IP Virtual Activa (MTD)</div>
        <div class="value" id="vVip">{vip_actual}</div>
        <div class="sub">Traducción L3 NAT en Switch OVS s1</div>
      </div>
      <div class="card">
        <div class="label">Cliente Autenticado</div>
        <div class="value" id="vClient">{client_ip}</div>
        <div class="sub">Servidor interno oculto: h1 (10.0.0.10)</div>
      </div>
      <div class="card">
        <div class="label">Última Respuesta</div>
        <div class="value" id="vTime">{ahora}</div>
        <div class="sub">Petición atendida #<span id="vReq">{req_num}</span></div>
      </div>
    </div>

    <div class="panel">
      <div class="panel-head">
        <h2>Operaciones Críticas en Tiempo Real</h2>
        <div class="controls">
          <span id="statusMsg">Conectado al servidor crítico</span>
          <button id="btnCheck" onclick="consultarEstado()">Verificar conexión</button>
          <button class="secondary" id="btnAuto" onclick="toggleAuto()">Auto-refresco: OFF</button>
        </div>
      </div>
      <table>
        <thead>
          <tr>
            <th>ID Operación</th>
            <th>Módulo Corporativo</th>
            <th>Integridad</th>
            <th>Estado</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td>TX-9041</td>
            <td>Cámara de Compensación Interbancaria</td>
            <td>TLS/NAT Verificado</td>
            <td><span class="tag-ok">OPERATIVO</span></td>
          </tr>
          <tr>
            <td>TX-9042</td>
            <td>Motor de Liquidación ERP</td>
            <td>Zero-Trust ONOS</td>
            <td><span class="tag-ok">OPERATIVO</span></td>
          </tr>
          <tr>
            <td>TX-9043</td>
            <td>Bóveda de Credenciales y Auditoría</td>
            <td>IP Real Oculta</td>
            <td><span class="tag-ok">PROTEGIDO</span></td>
          </tr>
        </tbody>
      </table>
    </div>

    <div class="footer">
      <span>Nota: Aunque la VIP rote cada 45s, este portal sigue respondiendo vía <strong>{dominio}</strong>.</span>
      <span>Si este host entra en cuarentena (Prio 50000), la verificación fallará inmediatamente.</span>
    </div>
  </div>

  <script>
    let autoRefresh = false;
    let timer = null;

    async function consultarEstado() {{
      const msg = document.getElementById("statusMsg");
      try {{
        const controller = new AbortController();
        const timeoutId = setTimeout(() => controller.abort(), 2500);
        const res = await fetch("/api/status?t=" + Date.now(), {{ signal: controller.signal, cache: "no-store" }});
        clearTimeout(timeoutId);
        if (!res.ok) throw new Error("HTTP " + res.status);
        const data = await res.json();
        document.getElementById("vHost").textContent = data.host_header;
        document.getElementById("vVip").textContent = data.active_vip;
        document.getElementById("vClient").textContent = data.client_ip;
        document.getElementById("vTime").textContent = data.timestamp;
        document.getElementById("vReq").textContent = data.requests_served;
        msg.style.color = "#86efac";
        msg.textContent = "OK (" + data.timestamp + ") — VIP " + data.active_vip;
      }} catch (err) {{
        msg.style.color = "#f87171";
        msg.textContent = "SIN CONEXIÓN (VIP caducada o host en cuarentena)";
      }}
    }}

    function toggleAuto() {{
      autoRefresh = !autoRefresh;
      const btn = document.getElementById("btnAuto");
      btn.textContent = autoRefresh ? "Auto-refresco: ON (5s)" : "Auto-refresco: OFF";
      if (autoRefresh) {{
        iniciarTimer();
      }} else if (timer) {{
        clearInterval(timer);
        timer = null;
      }}
    }}

    function iniciarTimer() {{
      if (timer) clearInterval(timer);
      timer = setInterval(consultarEstado, 5000);
    }}

    // Si se renderiza embebido dentro del Dashboard Streamlit, ocultar botones internos
    // (el refresco real se controla desde los botones superiores de Streamlit via h2/h3)
    if (window.self !== window.top) {{
      const b1 = document.getElementById("btnCheck");
      const b2 = document.getElementById("btnAuto");
      if (b1) b1.style.display = "none";
      if (b2) b2.style.display = "none";
      const msg = document.getElementById("statusMsg");
      if (msg) msg.textContent = "Conectado en vivo via DNS Dinámico + OpenFlow 1.3";
    }}
  </script>
</body>
</html>
"""


class PortalHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:
        ahora = datetime.now().strftime("%H:%M:%S")
        print(f"[{ahora}] [HTTP-h1] {self.client_address[0]} - {format % args}", flush=True)

    def do_GET(self) -> None:
        if self.path.startswith("/favicon.ico"):
            self.send_response(204)
            self.end_headers()
            return

        client_ip = self.client_address[0]
        host_header = self.headers.get("Host", "portal.corp.local")
        user_agent = (self.headers.get("User-Agent") or "").lower()
        ahora = datetime.now().strftime("%H:%M:%S")
        req_num = _siguiente_contador()
        mtd = _leer_info_mtd()

        if self.path.startswith("/api/status"):
            payload = {
                "status": "OK",
                "service": "FinTech Corp - Servidor Critico (h1)",
                "client_ip": client_ip,
                "host_header": host_header,
                "domain": mtd.get("domain", "portal.corp.local"),
                "active_vip": mtd.get("active_vip", "10.0.0.100"),
                "server_internal": "h1 (10.0.0.10 - oculta por MTD)",
                "timestamp": ahora,
                "requests_served": req_num,
            }
            body = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        # Si se consulta desde curl/wget, devolver resumen limpio en consola
        if "curl" in user_agent or "wget" in user_agent:
            texto = (
                "============================================================\n"
                " [OK 200] FINTECH CORP - PORTAL FINANCIERO CRITICO (h1)\n"
                "============================================================\n"
                f"  Host / Dominio  : {host_header}\n"
                f"  VIP Activa MTD  : {mtd.get('active_vip', '10.0.0.100')}\n"
                f"  Cliente Origen  : {client_ip}\n"
                f"  Servidor Oculto : 10.0.0.10 (NAT OpenFlow 1.3 en ONOS)\n"
                f"  Hora / Peticion : {ahora} (#{req_num})\n"
                "============================================================\n"
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(texto)))
            self.end_headers()
            self.wfile.write(texto)
            return

        # Para navegadores web: portal HTML/CSS completo
        html = _render_html(client_ip, host_header, req_num, ahora, mtd).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.send_header("Content-Length", str(len(html)))
        self.end_headers()
        self.wfile.write(html)


def main() -> None:
    server = ThreadingHTTPServer((LISTEN_HOST, LISTEN_PORT), PortalHandler)
    print(f"[HTTP-h1] Portal Corporativo escuchando en {LISTEN_HOST}:{LISTEN_PORT}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
