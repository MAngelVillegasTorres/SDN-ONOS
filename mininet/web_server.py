#!/usr/bin/env python3
"""
Servidor Web Corporativo Critico para h1 (10.0.0.10:80).
Sirve un portal web corporativo de diseño limpio (100% offline) para navegadores,
una respuesta resumida en texto plano para curl y un endpoint /api/status en JSON.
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
  <title>FinTech Corp — Portal Corporativo</title>
  <style>
    :root {{
      --bg: #090d16;
      --surface: #111827;
      --surface-2: #161f32;
      --border: rgba(148, 163, 184, 0.14);
      --text: #f1f5f9;
      --muted: #94a3b8;
      --brand: #3b82f6;
      --brand-soft: rgba(59, 130, 246, 0.14);
      --ok: #10b981;
      --ok-soft: rgba(16, 185, 129, 0.14);
      --warn: #f59e0b;
      --danger: #ef4444;
    }}
    * {{ box-sizing: border-box; margin: 0; padding: 0; }}
    body {{
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, Ubuntu, sans-serif;
      background:
        radial-gradient(900px 420px at 85% -10%, rgba(37, 99, 235, 0.18), transparent 65%),
        radial-gradient(600px 300px at 10% 110%, rgba(16, 185, 129, 0.08), transparent 60%),
        var(--bg);
      color: var(--text);
      min-height: 100vh;
      line-height: 1.45;
    }}
    .topbar {{
      background: rgba(17, 24, 39, 0.88);
      backdrop-filter: blur(10px);
      border-bottom: 1px solid var(--border);
      padding: 14px 28px;
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 16px;
    }}
    .brand {{
      display: flex;
      align-items: center;
      gap: 12px;
    }}
    .brand-mark {{
      width: 36px;
      height: 36px;
      border-radius: 9px;
      background: linear-gradient(135deg, #2563eb, #0ea5e9);
      display: flex;
      align-items: center;
      justify-content: center;
      font-weight: 800;
      font-size: 14px;
      letter-spacing: 0.5px;
      color: #ffffff;
      box-shadow: 0 4px 14px rgba(37, 99, 235, 0.35);
    }}
    .brand-name {{
      font-size: 16px;
      font-weight: 700;
      letter-spacing: -0.2px;
    }}
    .brand-sub {{
      font-size: 11px;
      color: var(--muted);
      letter-spacing: 0.4px;
      text-transform: uppercase;
    }}
    .status-pill {{
      display: inline-flex;
      align-items: center;
      gap: 8px;
      padding: 6px 13px;
      border-radius: 999px;
      background: var(--ok-soft);
      border: 1px solid rgba(16, 185, 129, 0.32);
      color: #6ee7b7;
      font-size: 12px;
      font-weight: 600;
      letter-spacing: 0.3px;
    }}
    .status-dot {{
      width: 7px;
      height: 7px;
      border-radius: 50%;
      background: var(--ok);
      box-shadow: 0 0 8px var(--ok);
    }}
    .main {{
      max-width: 1080px;
      margin: 0 auto;
      padding: 24px 28px 32px;
    }}
    .kpi-grid {{
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 14px;
      margin-bottom: 22px;
    }}
    @media (max-width: 760px) {{
      .kpi-grid {{ grid-template-columns: repeat(2, minmax(0, 1fr)); }}
    }}
    .kpi {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 16px 18px;
    }}
    .kpi-label {{
      font-size: 11px;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.7px;
      color: var(--muted);
    }}
    .kpi-value {{
      font-size: 20px;
      font-weight: 700;
      margin-top: 6px;
      color: var(--text);
      font-variant-numeric: tabular-nums;
      word-break: break-all;
    }}
    .kpi-meta {{
      font-size: 12px;
      color: #60a5fa;
      margin-top: 4px;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    }}
    .panel {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      overflow: hidden;
    }}
    .panel-header {{
      padding: 16px 20px;
      border-bottom: 1px solid var(--border);
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 12px;
      background: var(--surface-2);
    }}
    .panel-title {{
      font-size: 14px;
      font-weight: 600;
      letter-spacing: 0.2px;
    }}
    .controls {{
      display: flex;
      align-items: center;
      gap: 10px;
    }}
    #statusMsg {{
      font-size: 12px;
      font-weight: 500;
      color: #6ee7b7;
    }}
    button {{
      background: var(--brand);
      color: #ffffff;
      border: none;
      border-radius: 7px;
      padding: 7px 13px;
      font-size: 12px;
      font-weight: 600;
      cursor: pointer;
      transition: opacity 0.15s ease;
    }}
    button:hover {{ opacity: 0.9; }}
    button.secondary {{
      background: transparent;
      color: var(--muted);
      border: 1px solid var(--border);
    }}
    button.secondary:hover {{
      color: var(--text);
      border-color: rgba(148, 163, 184, 0.35);
    }}
    table {{
      width: 100%;
      border-collapse: collapse;
      font-size: 13px;
    }}
    th {{
      text-align: left;
      padding: 12px 20px;
      font-size: 11px;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.6px;
      color: var(--muted);
      border-bottom: 1px solid var(--border);
    }}
    td {{
      padding: 13px 20px;
      border-bottom: 1px solid var(--border);
      color: var(--text);
    }}
    tbody tr:last-child td {{ border-bottom: none; }}
    tbody tr:hover {{ background: rgba(255, 255, 255, 0.02); }}
    .mono {{
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      color: #cbd5e1;
    }}
    .pill {{
      display: inline-block;
      padding: 3px 10px;
      border-radius: 999px;
      font-size: 11px;
      font-weight: 600;
      letter-spacing: 0.4px;
    }}
    .pill-ok {{
      background: var(--ok-soft);
      color: #6ee7b7;
      border: 1px solid rgba(16, 185, 129, 0.25);
    }}
    .pill-sec {{
      background: var(--brand-soft);
      color: #93c5fd;
      border: 1px solid rgba(59, 130, 246, 0.25);
    }}
  </style>
</head>
<body>
  <header class="topbar">
    <div class="brand">
      <div class="brand-mark">FC</div>
      <div>
        <div class="brand-name">FinTech Corp</div>
        <div class="brand-sub">Portal Financiero Corporativo</div>
      </div>
    </div>
    <div class="status-pill"><span class="status-dot"></span> EN LÍNEA</div>
  </header>

  <main class="main">
    <section class="kpi-grid">
      <div class="kpi">
        <div class="kpi-label">Dominio</div>
        <div class="kpi-value" id="vHost">{host_header}</div>
        <div class="kpi-meta">{dominio}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">IP Virtual Activa</div>
        <div class="kpi-value" id="vVip">{vip_actual}</div>
        <div class="kpi-meta">NAT OpenFlow 1.3</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Cliente</div>
        <div class="kpi-value" id="vClient">{client_ip}</div>
        <div class="kpi-meta">Sesión Autorizada</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Última Respuesta</div>
        <div class="kpi-value" id="vTime">{ahora}</div>
        <div class="kpi-meta">Req #<span id="vReq">{req_num}</span></div>
      </div>
    </section>

    <section class="panel">
      <div class="panel-header">
        <div class="panel-title">Servicios Corporativos</div>
        <div class="controls">
          <span id="statusMsg">Operativo</span>
          <button id="btnCheck" onclick="consultarEstado()">Actualizar</button>
          <button class="secondary" id="btnAuto" onclick="toggleAuto()">Auto: OFF</button>
        </div>
      </div>
      <table>
        <thead>
          <tr>
            <th>Referencia</th>
            <th>Módulo</th>
            <th>Canal</th>
            <th>Estado</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td class="mono">TX-9041</td>
            <td>Cámara de Compensación Interbancaria</td>
            <td class="mono">TCP/80 · NAT</td>
            <td><span class="pill pill-ok">OPERATIVO</span></td>
          </tr>
          <tr>
            <td class="mono">TX-9042</td>
            <td>Motor de Liquidación ERP</td>
            <td class="mono">Zero-Trust</td>
            <td><span class="pill pill-ok">OPERATIVO</span></td>
          </tr>
          <tr>
            <td class="mono">TX-9043</td>
            <td>Bóveda de Credenciales y Auditoría</td>
            <td class="mono">MTD Activo</td>
            <td><span class="pill pill-sec">PROTEGIDO</span></td>
          </tr>
        </tbody>
      </table>
    </section>
  </main>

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
        msg.style.color = "#6ee7b7";
        msg.textContent = "Operativo · " + data.timestamp;
      }} catch (err) {{
        msg.style.color = "#f87171";
        msg.textContent = "Sin conexión";
      }}
    }}

    function toggleAuto() {{
      autoRefresh = !autoRefresh;
      const btn = document.getElementById("btnAuto");
      btn.textContent = autoRefresh ? "Auto: ON (5s)" : "Auto: OFF";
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

    if (window.self !== window.top) {{
      const b1 = document.getElementById("btnCheck");
      const b2 = document.getElementById("btnAuto");
      if (b1) b1.style.display = "none";
      if (b2) b2.style.display = "none";
      const msg = document.getElementById("statusMsg");
      if (msg) msg.textContent = "Operativo";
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
                "service": "FinTech Corp",
                "client_ip": client_ip,
                "host_header": host_header,
                "domain": mtd.get("domain", "portal.corp.local"),
                "active_vip": mtd.get("active_vip", "10.0.0.100"),
                "server_internal": "10.0.0.10",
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

        if "curl" in user_agent or "wget" in user_agent:
            texto = (
                "============================================================\n"
                " [200 OK] FINTECH CORP - PORTAL FINANCIERO CORPORATIVO\n"
                "============================================================\n"
                f"  Dominio        : {host_header}\n"
                f"  VIP Activa     : {mtd.get('active_vip', '10.0.0.100')}\n"
                f"  Cliente        : {client_ip}\n"
                f"  Hora / Req     : {ahora} (#{req_num})\n"
                "============================================================\n"
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            self.send_header("Content-Length", str(len(texto)))
            self.end_headers()
            self.wfile.write(texto)
            return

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
