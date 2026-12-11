# NetOps-as-Code con Defensa Activa (MTD) y Cuarentena Automática

**Curso:** Redes y Comunicaciones — Tema 12: SDN con ONOS y OpenFlow 1.3  
**Controlador SDN:** ONOS 2.7.0 (Docker) | **Plano de Datos:** Mininet + Open vSwitch (OpenFlow 1.3)

---

## 1. Descripción del Proyecto

Este proyecto implementa una arquitectura híbrida de **Redes Definidas por Software (SDN)** orientada a **NetDevOps y Ciberseguridad Activa** bajo un modelo *Zero-Trust* (con `org.onosproject.fwd` desactivado):

1. **NetOps-as-Code (GitOps):** Sincronización declarativa continua desde GitHub (`politicas.yaml`) hacia el plano de control ONOS mediante su API REST Norte (`/onos/v1/flows`), aplicando políticas `ALLOW`/`DROP` y parámetros operativos en caliente.
2. **Moving Target Defense (MTD) + DNS Dinámico:** Protección de un portal web corporativo crítico (`h1: 10.0.0.10`) ocultando por completo su IP real y rotando su IP Virtual pública (`10.0.0.100`, `10.0.0.101`, `10.0.0.102`) cada 45 segundos mediante traducción en línea `OFPAT_SET_FIELD` (`IPV4_DST` / `IPV4_SRC`) en OpenFlow 1.3. Un servidor DNS interno (`h4: 10.0.0.53`) actualiza en tiempo real el registro `A` de `portal.corp.local` (`TTL = 1s`) para que el cliente legítimo acceda de forma transparente por navegador o `curl`.
3. **Observabilidad, Detección de Intrusiones y Cuarentena Automática (IPS):** Auditoría de contadores OpenFlow cada 3 segundos. Ante ataques volumétricos DoS/Flood (`hping3` > umbral PPS) o escaneos sobre VIPs caducadas / IP oculta (`nmap` sobre reglas trampa *Canary*), inyecta automáticamente una regla `DROP` de máxima prioridad (`50000`) y notifica en tiempo real vía **Webhook de Discord**.
4. **Dashboard en Tiempo Real (Streamlit):** Visualización en vivo de la VIP activa, cuenta regresiva de rotación, estado del contrato GitOps, serie temporal de paquetes/segundo por host, tabla de flujos OpenFlow 1.3 y panel de cuarentena.

---

## 2. Arquitectura de Tres Planos SDN

```mermaid
flowchart TB
    subgraph APP["Plano de Aplicación y Orquestación (Python 3)"]
        GH["GitHub Repo (politicas.yaml)"]
        ENG["Orquestador SDN (sdn_engine.py)<br/>GitOps + MTD + IPS Canary"]
        ST["Dashboard Observabilidad (Streamlit :8501)"]
        DC["Alertas SecOps (Discord Webhook)"]
        GH -->|"HTTPS + ETag Sync"| ENG
        ENG -->|"runtime_state.json"| ST
        ENG -->|"Rich Embeds"| DC
    end

    subgraph CTRL["Plano de Control (Docker)"]
        ONOS["ONOS 2.7.0<br/>API Norte REST :8181 | Canal Sur OF 1.3 :6653"]
    end

    subgraph DATA["Plano de Datos (Mininet + Open vSwitch)"]
        S1["Switch OVS s1 (of:0000000000000001)<br/>OpenFlow 1.3 - Modo Zero-Trust"]
        H1["h1: Portal Web Corporativo :80<br/>IP Real Oculta: 10.0.0.10 (Puerto 1)"]
        H2["h2: Cliente Legítimo<br/>10.0.0.1 (Puerto 2)"]
        H3["h3: Host Auditoría / Atacante<br/>10.0.0.2 (Puerto 3)"]
        H4["h4: DNS Dinámico UDP :53<br/>10.0.0.53 (Puerto 4)"]
        S1 --- H1
        S1 --- H2
        S1 --- H3
        S1 --- H4
    end

    ENG <-->|"REST API (/onos/v1/flows)"| ONOS
    ONOS <-->|"OpenFlow 1.3 (OFPT_FLOW_MOD / STATS)"| S1
```

---

## 3. Topología y Jerarquía de Prioridades OpenFlow 1.3

### Direccionamiento de Red
| Nodo | Rol | IP Real | MAC | Puerto OVS (`s1`) | Observaciones |
| :--- | :--- | :---: | :---: | :---: | :--- |
| `s1` | Switch OpenFlow 1.3 | — | — | `of:0000000000000001` | Controlado por ONOS (`TCP 6653`) |
| `h1` | Portal Web Crítico | `10.0.0.10/24` | `00:00:00:00:00:10` | `1` | Corre `web_server.py` en `:80`; IP real inaccesible directo |
| `h2` | Cliente Legítimo | `10.0.0.1/24` | `00:00:00:00:00:01` | `2` | Consume `http://portal.corp.local` (navegador o `curl`) |
| `h3` | Host Atacante | `10.0.0.2/24` | `00:00:00:00:00:02` | `3` | Ejecuta pruebas con `nmap` y `hping3` |
| `h4` | Servidor DNS Dinámico | `10.0.0.53/24` | `00:00:00:00:00:53` | `4` | Resuelve `portal.corp.local` $\rightarrow$ VIP activa (`TTL 1s`) |
| **VIP Pool** | IPs Virtuales MTD | `10.0.0.100–102` | *(ARP -> MAC `h1`)* | Virtual (NAT en `s1`) | Rotación automática cada `45 s` |

### Tabla de Prioridades en `s1`
| Prioridad | `appId` en ONOS | Propósito | Acción OpenFlow 1.3 |
| :---: | :--- | :--- | :--- |
| **`50000`** | `org.sdn.quarantine` | Aislamiento total de atacantes detectados | `DROP` por `IPV4_SRC` |
| **`46000`** | `org.sdn.gitops` | Bloqueos administrativos explícitos en `politicas.yaml` | `DROP` |
| **`45000`** | `org.sdn.mtd` | Traducción NAT dinámica VIP activa $\leftrightarrow$ `10.0.0.10` | `SET_FIELD (IPV4_DST / IPV4_SRC)` + `OUTPUT` |
| **`30000`** | `org.sdn.gitops` | Reglas explícitas `ALLOW` host-a-host | `OUTPUT` |
| **`25000`** | `org.sdn.canary` | Reglas trampa (*Honeypot*) en VIPs caducadas e IP `10.0.0.10` | `DROP` + Conteo por host |
| **`10000`** | `org.sdn.telemetry` | Regla base *Zero-Trust Default-Deny* y medición global de PPS | `DROP` + Conteo por host |

---

## 4. Estructura del Repositorio

```text
├── politicas.yaml          # Contrato declarativo NetOps-as-Code (GitOps)
├── scripts/
│   ├── setup_lab.sh        # Aprovisionamiento automatizado sobre Ubuntu 22.04 LTS
│   └── start_onos.sh       # Despliegue Docker ONOS 2.7.0 y activación Zero-Trust
├── mininet/
│   ├── topologia.py        # Topología OVS OF1.3, ARP estático, DNS aislado y comando abrir_web
│   ├── web_server.py       # Portal Web Corporativo visual en h1 (:80) + endpoint /api/status
│   └── dns_server.py       # Servidor DNS Dinámico UDP/53 en h4 (TTL 1s sincronizado con MTD)
└── app/
    ├── .env                # Variables locales (URL GitHub y Discord Webhook privado)
    ├── onos_client.py      # Cliente REST para ONOS 2.7.0 y ajuste de telemetría a 2s
    ├── alerter.py          # Notificaciones Rich Embed hacia Discord
    ├── sdn_engine.py       # Motor central (Módulos 1: GitOps, 2: MTD y 3: IPS/Canary)
    └── dashboard.py        # Módulo 4: Dashboard interactivo en tiempo real (Streamlit)
```

---

## 5. Puesta en Marcha del Laboratorio

### Requisitos Previos
* Ubuntu 22.04 LTS (4 vCPUs, 8 GB RAM recomendados; sesión gráfica **Ubuntu on Xorg**).
* Instalación inicial ejecutando una única vez `./scripts/setup_lab.sh`.
* Configurar `GITHUB_RAW_URL` y `DISCORD_WEBHOOK_URL` en `app/.env`.

### Ejecución en 3 Terminales

**Terminal 1 — Plano de Control (ONOS) y Plano de Datos (Mininet):**
```bash
~/sdn-proyecto/start_onos.sh
sudo python3 ~/sdn-proyecto/topologia.py
```

**Terminal 2 — Orquestador Central SDN (GitOps + MTD + IPS):**
```bash
~/sdn-proyecto/.venv/bin/python ~/sdn-proyecto/app/sdn_engine.py
```

**Terminal 3 — Dashboard de Observabilidad (Streamlit):**
```bash
~/sdn-proyecto/.venv/bin/streamlit run ~/sdn-proyecto/app/dashboard.py --server.address 0.0.0.0 --server.port 8501 --server.headless true
```
* **Dashboard Streamlit:** `http://127.0.0.1:8501`
* **ONOS Web GUI:** `http://127.0.0.1:8181/onos/ui` *(Credenciales: `onos` / `rocks`)*

### Apagado Limpio
1. `Ctrl + C` en Terminal 3 (Streamlit) y Terminal 2 (`sdn_engine.py`).
2. Ejecutar `exit` en `mininet>` (Terminal 1) y apagar la VM con `sudo poweroff`.

---

## 6. Protocolo de Pruebas y Validación

1. **Ocultamiento, DNS Dinámico y Portal Web Visual (MTD):**
   * `mininet> abrir_web` $\rightarrow$ Abre el navegador dentro de `h2` cargando `http://portal.corp.local` (Portal Financiero Crítico con auto-refresco cada 5 s).
   * `mininet> h2 curl -m 1 http://10.0.0.10` $\rightarrow$ *Connection timed out* (IP real oculta).
   * `mininet> h2 curl -m 2 http://portal.corp.local` $\rightarrow$ *HTTP 200 OK* sin escribir la IP manualmente.
   * `mininet> h2 dig +short portal.corp.local` $\rightarrow$ Muestra la VIP activa actual; tras 45 s cambia automáticamente a la siguiente VIP del pool mientras el navegador de `h2` sigue operativo.
2. **Cambio Declarativo GitOps:**
   * Cambiar `allow-h2-h3-icmp` de `ALLOW` a `DROP` en GitHub (`politicas.yaml`).
   * En < 6 s llega notificación azul a Discord y `h2 ping -c 2 10.0.0.2` pasa de `0%` a `100% packet loss`.
3. **Detección de Ataques, Cuarentena (`50000`) y Rehabilitación:**
   * Escenario A — Reconocimiento / Escaneo sobre VIPs caducadas (Canary MTD):
     `mininet> h3 nmap -Pn -p 22,80,443,8080 10.0.0.100-102`
   * Escenario B — Flood DoS directo al dominio o VIP activa (IPS Volumétrico):
     `mininet> h3 timeout 3 hping3 -S -p 80 -i u5000 portal.corp.local`
   * En < 3 s se aísla `10.0.0.2` con prioridad `50000`, llega alerta roja crítica a Discord y el navegador de `h2` en `http://portal.corp.local` continúa operando sin interrupción.
   * Agregar `"10.0.0.2"` en `liberar_cuarentena` en GitHub retira el bloqueo y emite alerta verde de rehabilitación.
4. **Auditoría de Protocolo en Wireshark:**
   * **Canal de Control (`lo`):** Filtro `openflow_v4.type == 14` para inspeccionar `OFPT_FLOW_MOD` (`OFPFC_ADD` / `OFPFC_DELETE`) y las instrucciones `Set Field` (`ipv4_dst` / `ipv4_src`).
   * **Plano de Datos (`s1-eth2` + `s1-eth1` + `s1-eth4`):** Filtro `dns || http` para evidenciar las consultas DNS dinámicas (`portal.corp.local -> VIP`, `TTL=1`) y el paquete HTTP entrando hacia la VIP en `s1-eth2` y saliendo traducido hacia `10.0.0.10` en `s1-eth1`.
