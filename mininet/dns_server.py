#!/usr/bin/env python3
"""
Servidor DNS Dinamico ligero (UDP/53) para Moving Target Defense (MTD).
Responde consultas DNS tipo A para el dominio corporativo (ej. portal.corp.local)
leyendo en tiempo real la VIP activa publicada por sdn_engine.py con TTL bajo (1s).
Sin dependencias externas (solo biblioteca estandar de Python).
"""

import json
import os
import socket
import struct
import sys
from pathlib import Path
from typing import Tuple

DNS_STATE_FILE = Path(os.getenv("SDN_DNS_STATE_FILE", "/tmp/sdn_mtd_dns.json"))
DEFAULT_DOMAIN = os.getenv("SDN_DNS_DOMAIN", "portal.corp.local")
DEFAULT_VIP = os.getenv("SDN_DNS_DEFAULT_VIP", "10.0.0.100")
DEFAULT_TTL = int(os.getenv("SDN_DNS_TTL", "1"))
LISTEN_HOST = os.getenv("SDN_DNS_HOST", "0.0.0.0")
LISTEN_PORT = int(os.getenv("SDN_DNS_PORT", "53"))


def cargar_estado_dns() -> Tuple[str, str, int]:
    """Lee dominio, VIP activa y TTL desde el archivo compartido con sdn_engine.py."""
    try:
        if DNS_STATE_FILE.exists():
            data = json.loads(DNS_STATE_FILE.read_text(encoding="utf-8"))
            domain = str(data.get("domain", DEFAULT_DOMAIN)).strip().lower().rstrip(".")
            vip = str(data.get("active_vip", DEFAULT_VIP)).strip()
            ttl = max(1, int(data.get("ttl", DEFAULT_TTL)))
            if domain and vip:
                return domain, vip, ttl
    except Exception:
        pass
    return DEFAULT_DOMAIN.lower().rstrip("."), DEFAULT_VIP, max(1, DEFAULT_TTL)


def parsear_pregunta(packet: bytes) -> Tuple[str, int, int, int]:
    """
    Extrae (qname, qtype, qclass, end_offset) de la primera pregunta DNS.
    Lanza ValueError si el paquete esta malformado.
    """
    if len(packet) < 12:
        raise ValueError("Paquete DNS demasiado corto")

    offset = 12
    labels = []
    while offset < len(packet):
        length = packet[offset]
        offset += 1
        if length == 0:
            break
        if (length & 0xC0) != 0:
            raise ValueError("Compresion no soportada en seccion de pregunta")
        if offset + length > len(packet):
            raise ValueError("Etiqueta DNS truncada")
        labels.append(packet[offset : offset + length].decode("ascii", errors="ignore"))
        offset += length

    if offset + 4 > len(packet):
        raise ValueError("Faltan QTYPE/QCLASS")

    qtype, qclass = struct.unpack("!HH", packet[offset : offset + 4])
    end_offset = offset + 4
    qname = ".".join(labels).lower().rstrip(".")
    return qname, qtype, qclass, end_offset


def construir_respuesta(packet: bytes) -> Tuple[bytes, str]:
    """Construye la respuesta DNS binaria y un texto de log."""
    txid, req_flags, qdcount, _, _, _ = struct.unpack("!HHHHHH", packet[:12])
    if qdcount < 1:
        raise ValueError("Consulta sin preguntas")

    qname, qtype, qclass, q_end = parsear_pregunta(packet)
    question_section = packet[12:q_end]
    rd_flag = req_flags & 0x0100  # Preservar bit Recursion Desired

    domain_activo, vip_activa, ttl = cargar_estado_dns()

    # Coincidencia con el dominio corporativo protegido por MTD
    if qname == domain_activo and qclass == 1:
        if qtype in (1, 255):  # A o ANY
            # QR=1 (0x8000), AA=1 (0x0400), RCODE=0 (NOERROR)
            resp_flags = 0x8400 | rd_flag
            header = struct.pack("!HHHHHH", txid, resp_flags, 1, 1, 0, 0)
            # Puntero al nombre en offset 12 (0xC00C), TYPE=A(1), CLASS=IN(1), TTL, RDLENGTH=4
            answer = struct.pack(
                "!HHHLH",
                0xC00C,
                1,
                1,
                ttl,
                4,
            ) + socket.inet_aton(vip_activa)
            return header + question_section + answer, f"A {qname} -> {vip_activa} (TTL={ttl}s)"

        if qtype == 28:  # AAAA -> responder NOERROR sin registros para evitar esperas IPv6
            resp_flags = 0x8400 | rd_flag
            header = struct.pack("!HHHHHH", txid, resp_flags, 1, 0, 0, 0)
            return header + question_section, f"AAAA {qname} -> NODATA"

    # Cualquier otro dominio: NXDOMAIN (RCODE=3) inmediato
    resp_flags = 0x8403 | rd_flag
    header = struct.pack("!HHHHHH", txid, resp_flags, 1, 0, 0, 0)
    return header + question_section, f"TYPE={qtype} {qname} -> NXDOMAIN"


def main() -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((LISTEN_HOST, LISTEN_PORT))

    domain, vip, ttl = cargar_estado_dns()
    print(
        f"[DNS-MTD] Escuchando en {LISTEN_HOST}:{LISTEN_PORT} | "
        f"{domain} -> {vip} (TTL={ttl}s) | Estado: {DNS_STATE_FILE}",
        flush=True,
    )

    while True:
        try:
            data, addr = sock.recvfrom(512)
            resp, detalle = construir_respuesta(data)
            sock.sendto(resp, addr)
            print(f"[DNS-MTD] {addr[0]}:{addr[1]} | {detalle}", flush=True)
        except KeyboardInterrupt:
            break
        except Exception as exc:
            print(f"[DNS-MTD] Error procesando paquete: {exc}", file=sys.stderr, flush=True)


if __name__ == "__main__":
    main()
