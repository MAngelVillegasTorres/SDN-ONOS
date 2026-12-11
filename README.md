# NetOps-as-Code con Defensa Activa (MTD), DNS Dinámico y Cuarentena Automática

**Curso:** Redes y Comunicaciones — Tema 12: SDN con ONOS y OpenFlow 1.3  
**Controlador SDN:** ONOS 2.7.0 (Docker) | **Plano de Datos:** Mininet + Open vSwitch (OpenFlow 1.3)

---

## 1. Descripción y Problemática que Resuelve

En una red tradicional, los servidores críticos mantienen direcciones IP estáticas, las reglas de firewall se configuran manualmente dispositivo por dispositivo y la respuesta ante intrusiones o ataques de denegación de servicio (DoS) suele ser reactiva y lenta. Esto otorga ventaja al atacante, quien dispone de tiempo ilimitado para realizar reconocimiento, mapear servicios y lanzar ataques dirigidos.

Este proyecto implementa una arquitectura integral de **Redes Definidas por Software (SDN)** orientada a **NetDevOps y Ciberseguridad Activa** bajo un modelo **Zero-Trust** (con el módulo de reenvío reactivo `org.onosproject.fwd` desactivado), integrando cinco capacidades clave:

1. **NetOps-as-Code (GitOps):** Gestión declarativa de políticas de red desde GitHub (`politicas.yaml`). Un orquestador Python sincroniza los cambios cada 6 segundos contra la API REST Norte de ONOS (`/onos/v1/flows`), aplicando reglas `ALLOW`/`DROP`, parámetros MTD y rehabilitaciones en caliente sin intervención manual sobre el switch.
2. **Moving Target Defense (MTD) en Capa 3/2:** Protección de un portal web corporativo crítico (`FinTech Corp` en `h1: 10.0.0.10`) ocultando por completo su IP real. El plano de datos rota dinámicamente su IP Virtual pública (`10.0.0.100`, `10.0.0.101`, `10.0.0.102`) cada 45 segundos mediante traducción NAT en línea `OFPAT_SET_FIELD` (`IPV4_DST`, `IPV4_SRC`, `ETH_DST`) en OpenFlow 1.3.
3. **DNS Dinámico Interno (`TTL = 1s`):** Un servidor DNS autoritativo (`h4: 10.0.0.53`, UDP/53) sincronizado en tiempo real con el motor MTD actualiza el registro `A` del dominio `portal.corp.local` en cada rotación. Así, el cliente legítimo accede de forma transparente por nombre de dominio sin conocer las IPs cambiantes ni sufrir interrupciones.
4. **Detección de Intrusiones y Cuarentena Automática (IPS + Canary):** Auditoría de contadores OpenFlow cada 3 segundos. Ante ataques volumétricos DoS/Flood (`hping3` ≥ 50 pkt/s) o escaneos/accesos sobre VIPs caducadas o la IP real oculta (`nmap`/`curl` sobre reglas trampa *Canary*), el sistema aísla automáticamente al atacante con una regla `DROP` de máxima prioridad (`50000`) y envía alertas enriquecidas en tiempo real vía **Webhook de Discord**.
5. **Centro de Comando SDN y Visor Cliente en Tiempo Real (Streamlit):** Interfaz web estilo SOC con dos vistas integradas:
   - **Centro de Comando:** VIP activa, dominio DNS, cuenta regresiva MTD, hash GitOps, gráfica de tráfico por host (PPS), estado de cuarentena IPS, bitácora de eventos y tabla de flujos OpenFlow 1.3.
   - **Portal Cliente:** Simulador de navegador real que ejecuta consultas HTTP desde `h2` o `h3` vía `mnexec` (sin caché DNS), permitiendo comprobar en vivo la continuidad del servicio para `h2`, el vencimiento automático de VIPs rotadas y el bloqueo inmediato de hosts en cuarentena.

---

## 2. Arquitectura de Tres Planos SDN

La solución separa estrictamente el **Plano de Aplicación**, el **Plano de Control** y el **Plano de Datos**, comunicados mediante la **API Norte (REST/JSON)** y el **Protocolo Sur (OpenFlow 1.3)**:

```mermaid
flowchart TB
    subgraph APP["Plano de Aplicación y Orquestación (Python 3)"]
        GH["GitHub Repo (politicas.yaml)"]
        ENG["Orquestador SDN (sdn_engine.py)<br/>GitOps + MTD + IPS Canary"]
        ST["Centro de Comando & Portal Cliente<br/>(Streamlit :8501)"]
        DC["Alertas SecOps (Discord Webhook)"]
        GH -->|"HTTPS + ETag Sync (6s)"| ENG
        ENG -->|"runtime_state.json"| ST
        ENG -->|"sdn_mtd_dns.json (VIP activa)"| H4
        ENG -->|"Rich Embeds"| DC
    end

    subgraph CTRL["Plano de Control (Docker)"]
        ONOS["ONOS 2.7.0<br/>API Norte REST :8181 | Canal Sur OF 1.3 :6653"]
    end

    subgraph DATA["Plano de Datos (Mininet + Open vSwitch)"]
        S1["Switch OVS s1 (of:0000000000000001)<br/>OpenFlow 1.3 - Modo Zero-Trust"]
        H1["h1: Portal Web FinTech Corp :80<br/>IP Real Oculta: 10.0.0.10 (Puerto 1)"]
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
    ST -.->|"Puente mnexec (:8502)"| H2
    ST -.->|"Puente mnexec (:8502)"| H3
```

---

## 3. Topología de Red y Direccionamiento

| Nodo | Rol | IP Real | MAC | Puerto OVS (`s1`) | Función en la Arquitectura |
| :--- | :--- | :---: | :---: | :---: | :--- |
| `s1` | Switch OpenFlow 1.3 | — | — | `of:0000000000000001` | Conmutación programable y NAT L3/L2 controlado por ONOS (`TCP 6653`) |
| `h1` | Portal Web Crítico | `10.0.0.10/24` | `00:00:00:00:00:10` | `1` | Ejecuta `web_server.py` (`FinTech Corp` en `:80`); IP real inaccesible directamente |
| `h2` | Cliente Legítimo | `10.0.0.1/24` | `00:00:00:00:00:01` | `2` | Consume `http://portal.corp.local` con resolución DNS aislada hacia `h4` |
| `h3` | Host Atacante / Auditoría | `10.0.0.2/24` | `00:00:00:00:00:02` | `3` | Ejecuta escaneos (`nmap`) y ataques volumétricos (`hping3`) |
| `h4` | Servidor DNS Dinámico | `10.0.0.53/24` | `00:00:00:00:00:53` | `4` | Ejecuta `dns_server.py` (UDP/53); resuelve `portal.corp.local` $\rightarrow$ VIP activa (`TTL 1s`) |
| **VIP Pool** | IPs Virtuales MTD | `10.0.0.100–102` | *(ARP $\rightarrow$ MAC `h1`)* | Virtual (NAT en `s1`) | Direcciones rotativas cada `45 s`; las inactivas actúan como trampas *Canary* |

---

## 4. Funcionamiento Técnico Detallado

### 4.1 Ciclo de Vida de una Conexión Legítima (DNS + MTD NAT)
1. **Resolución DNS (`h2` $\rightarrow$ `h4`):** El cliente solicita `http://portal.corp.local`. Su `/etc/resolv.conf` aislado consulta por UDP/53 a `h4` (`10.0.0.53`), tráfico permitido por la regla GitOps bidireccional (`UDP_DST=53` / `UDP_SRC=53`, prioridad `30000`). `h4` devuelve la VIP activa del momento (por ejemplo `10.0.0.101`) con `TTL = 1s`.
2. **Traducción de Ida (`h2` $\rightarrow$ `s1` $\rightarrow$ `h1`):** `h2` envía tráfico HTTP (`TCP/80`) hacia `10.0.0.101`. El switch `s1` aplica la regla MTD (prioridad `45000`), reescribiendo `ETH_DST` a la MAC de `h1` e `IPV4_DST` de `10.0.0.101` a `10.0.0.10`, y reenviando el paquete por el puerto `1`.
3. **Traducción de Vuelta (`h1` $\rightarrow$ `s1` $\rightarrow$ `h2`):** `h1` responde con origen `10.0.0.10`. Al entrar por el puerto `1`, `s1` reescribe `IPV4_SRC` de `10.0.0.10` a `10.0.0.101` y entrega la respuesta por el puerto `2`. El cliente nunca ve la IP real del servidor.
4. **Rotación Transparente (cada 45 s):** El orquestador rota la VIP (`10.0.0.100` $\rightarrow$ `10.0.0.101` $\rightarrow$ `10.0.0.102`), actualiza atómicamente las reglas OpenFlow (`OFPT_FLOW_MOD DELETE + ADD`), publica la nueva VIP en `/tmp/sdn_mtd_dns.json` para `h4` y convierte la VIP anterior en regla trampa *Canary* (`25000`).

### 4.2 Defensa en Profundidad: Dos Niveles de Bloqueo
El motor de seguridad combina bloqueo preventivo inmediato y aislamiento automático ante reincidencia o ataques volumétricos:

| Nivel | Mecanismo OpenFlow | Condición de Activación | Efecto sobre el Host |
| :--- | :--- | :--- | :--- |
| **Nivel 1 — Bloqueo Puntual** | Reglas Trampa **Canary** (`Prio 25000`, `DROP`) | Desde el **paquete #1** hacia la IP real `10.0.0.10` o cualquier VIP caducada | Descarta esos paquetes silenciosamente (el destino prohibido nunca responde) e incrementa el contador de intrusión del host. |
| **Nivel 2 — Cuarentena Total** | **Quarantine IPS** (`Prio 50000`, `DROP` por `IPV4_SRC`) | Al acumular **$\ge$ 3 paquetes trampa** en 15 s (excluyendo 6 s de gracia tras rotación MTD) **o** superar **$\ge$ 50 pkt/s** | Aísla completamente al host atacante: bloquea HTTP, DNS, ICMP y cualquier tráfico nuevo, manteniendo a `h2` operativo sin interrupción. |

### 4.3 Jerarquía de Prioridades OpenFlow 1.3 en `s1`
| Prioridad | `appId` en ONOS | Propósito | Acción OpenFlow 1.3 |
| :---: | :--- | :--- | :--- |
| **`50000`** | `org.sdn.quarantine` | Aislamiento total de atacantes detectados por el IPS | `DROP` por `IPV4_SRC` |
| **`46000`** | `org.sdn.gitops` | Bloqueos administrativos explícitos declarados en `politicas.yaml` | `DROP` |
| **`45000`** | `org.sdn.mtd` | Traducción NAT dinámica VIP activa $\leftrightarrow$ `10.0.0.10` | `SET_FIELD (ETH_DST, IPV4_DST / IPV4_SRC)` + `OUTPUT` |
| **`30000`** | `org.sdn.gitops` | Reglas explícitas `ALLOW` host-a-host (ej. ICMP `h2↔h3` y DNS UDP/53) | `OUTPUT` |
| **`25000`** | `org.sdn.canary` | Reglas trampa (*Honeypot*) en VIPs caducadas e IP real `10.0.0.10` | `DROP` + Conteo por host |
| **`10000`** | `org.sdn.telemetry` | Regla base *Zero-Trust Default-Deny* y medición global de PPS | `DROP` + Conteo por host |

### 4.4 NetOps-as-Code (GitOps) y Notificaciones SecOps
- **Sincronización eficiente:** `sdn_engine.py` consulta la API de GitHub usando cabeceras condicionales `ETag` (`304 Not Modified` sin consumir cuota), con respaldo hacia GitHub Raw (con filtro anti-rebote de caché CDN) y archivo local.
- **Reconciliación diferencial:** Solo se crean o eliminan los flujos que realmente cambiaron por `appId`, evitando cortes innecesarios en el plano de datos.
- **Alertas automáticas en Discord:**
  - **Roja (Crítica):** Activación de cuarentena automática (`50000`) con IP atacante, motivo, métrica de evidencia y VIP activa.
  - **Azul (Informativa):** Sincronización de cambios declarativos desde `politicas.yaml` en GitHub.
  - **Verde (Rehabilitación):** Retiro de cuarentena al incluir una IP en `liberar_cuarentena`.

---

## 5. Stack Tecnológico y Estructura del Repositorio

### Tecnologías Utilizadas
- **Plano de Control:** ONOS 2.7.0 en contenedor Docker (API REST Norte `:8181`, OpenFlow 1.3 `:6653`).
- **Plano de Datos:** Mininet + Open vSwitch (OVS) con protocolo OpenFlow 1.3 forzado.
- **Plano de Aplicación:** Python 3, `requests`, `PyYAML`, `Streamlit`, `pandas`.
- **Servicios de Red emulados:** Servidor HTTP `ThreadingHTTPServer` (`FinTech Corp`), servidor DNS UDP/53 en Python puro.
- **Pruebas y Auditoría:** `curl`, `dig` (`dnsutils`), `nmap`, `hping3`, `epiphany-browser`, Wireshark y `ovs-ofctl`.

### Estructura de Archivos
```text
├── politicas.yaml            # Contrato declarativo NetOps-as-Code (GitOps)
├── COMANDOS_DEMO_CLASE.txt   # Guía rápida de despliegue y pruebas paso a paso
├── scripts/
│   ├── setup_lab.sh          # Aprovisionamiento automatizado sobre Ubuntu 22.04 LTS
│   └── start_onos.sh         # Despliegue Docker ONOS 2.7.0 y activación Zero-Trust
├── mininet/
│   ├── topologia.py          # Topología OVS OF1.3, h4 DNS aislado, puente mnexec (:8502) y abrir_web
│   ├── web_server.py         # Portal Web Corporativo FinTech Corp en h1 (:80) + /api/status
│   └── dns_server.py         # Servidor DNS Dinámico UDP/53 en h4 (TTL 1s sincronizado con MTD)
└── app/
    ├── .env                  # Variables locales (URL GitHub y Discord Webhook privado)
    ├── onos_client.py        # Cliente REST para ONOS 2.7.0 y ajuste de telemetría a 2s
    ├── alerter.py            # Notificaciones Rich Embed hacia Discord
    ├── sdn_engine.py         # Motor central (GitOps, MTD, DNS sync, Canary e IPS Cuarentena)
    └── dashboard.py          # Centro de Comando SDN + Portal Cliente en tiempo real (Streamlit)
```

---

## 6. Puesta en Marcha del Laboratorio

### Requisitos Previos
* Ubuntu 22.04 LTS (4 vCPUs, 8 GB RAM recomendados; sesión gráfica **Ubuntu on Xorg**).
* Instalación inicial ejecutando una única vez `./scripts/setup_lab.sh` (incluye Docker, ONOS 2.7.0, Mininet, OVS, Wireshark, `nmap`, `hping3`, `dnsutils`, `epiphany-browser` y entorno virtual Python).
* Configurar `GITHUB_RAW_URL` y `DISCORD_WEBHOOK_URL` en `app/.env`.

### Ejecución en 3 Terminales

**Terminal 1 — Plano de Control (ONOS) y Plano de Datos (Mininet):**
```bash
~/sdn-proyecto/start_onos.sh
sudo python3 ~/sdn-proyecto/topologia.py
```

**Terminal 2 — Orquestador Central SDN (GitOps + MTD + DNS + IPS):**
```bash
~/sdn-proyecto/.venv/bin/python ~/sdn-proyecto/app/sdn_engine.py
```

**Terminal 3 — Centro de Comando SDN y Portal Cliente (Streamlit):**
```bash
~/sdn-proyecto/.venv/bin/streamlit run ~/sdn-proyecto/app/dashboard.py --server.address 0.0.0.0 --server.port 8501 --server.headless true
```
* **Centro de Comando & Portal Cliente:** `http://127.0.0.1:8501`
* **ONOS Web GUI:** `http://127.0.0.1:8181/onos/ui` *(Credenciales: `onos` / `rocks`)*

### Apagado Limpio
1. `Ctrl + C` en Terminal 3 (Streamlit) y Terminal 2 (`sdn_engine.py`).
2. Ejecutar `exit` en `mininet>` (Terminal 1) y apagar la VM con `sudo poweroff`.

---

## 7. Protocolo de Pruebas y Resultados Esperados

| # | Escenario de Validación | Acción / Comando | Resultado Esperado |
| :-: | :--- | :--- | :--- |
| **1** | **Ocultamiento IP real (Zero-Trust)** | `mininet> h2 curl -m 1 http://10.0.0.10` | *Connection timed out*. La IP real `10.0.0.10` está bloqueada por regla Canary (`25000`). |
| **2** | **DNS Dinámico + Portal Web Visual** | Pestaña **Portal Cliente** (`h2` $\rightarrow$ `http://portal.corp.local`, Auto 4s) o `mininet> abrir_web` | Carga el portal **FinTech Corp** (`200 OK`). `h2 dig +short portal.corp.local` cambia automáticamente cada 45 s (`10.0.0.100` $\rightarrow$ `101` $\rightarrow$ `102`) sin pérdida de servicio. |
| **3** | **Caducidad de VIP en vivo (MTD)** | Seleccionar `http://10.0.0.100` en **Portal Cliente** y esperar rotación a `10.0.0.101` | Al rotar, `http://10.0.0.100` cambia automáticamente a *ERR_CONNECTION_TIMED_OUT*, mientras `http://portal.corp.local` sigue operativo. |
| **4** | **Cambio Declarativo GitOps** | Cambiar `allow-h2-h3-icmp` de `ALLOW` a `DROP` en `politicas.yaml` (GitHub) | En < 6 s llega alerta azul a Discord y `h2 ping -c 2 10.0.0.2` pasa de `0%` a `100% packet loss`. |
| **5** | **Ataque Escaneo / Canary MTD** | `mininet> h3 nmap -Pn -p 22,80,443,8080 10.0.0.100-102` | En < 3 s se inyecta regla `DROP` prioridad `50000` para `10.0.0.2`, alerta roja en Discord, `h3` queda aislado y `h2` sigue operando normal. |
| **6** | **Ataque DoS / Flood al Dominio** | `mininet> h3 timeout 3 hping3 -S -p 80 -i u5000 portal.corp.local` | Supera `50 pkt/s`, el IPS aísla a `10.0.0.2` (`50000`), alerta roja en Discord y `h2` continúa navegando sin interrupción. |
| **7** | **Rehabilitación Declarativa** | Agregar `"10.0.0.2"` en `liberar_cuarentena` (`politicas.yaml`) y esperar sync | Se elimina la regla `50000`, llega alerta verde a Discord y `h3` recupera conectividad. |
| **8** | **Auditoría en Wireshark** | Canal Control (`lo`): `openflow_v4.type == 14`<br/>Plano Datos (`s1-eth1/2/4`): `dns \|\| http` | Se evidencian mensajes `OFPT_FLOW_MOD` con `Set Field` (`ipv4_dst`/`ipv4_src`), consultas DNS (`TTL=1`) y la traducción NAT de paquetes HTTP. |
