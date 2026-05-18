"""
Mini E-Money HSM Server
Remote SAM over TCP/TLS - Windows (Python 3.10+)
Library: cryptography

FIX:
  - Tambah mode MUTUAL_TLS (env: REQUIRE_CLIENT_CERT=1) vs SERVER_ONLY TLS
  - Default: server-side TLS saja (klien tidak perlu kirim cert)
  - Agar bisa diaktifkan mutual TLS ketika Android sudah bawa client.p12
"""

import ssl
import socket
import threading
import json
import logging
import os
from handler import EMoneyHandler

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler("hsm_server.log"),
        logging.StreamHandler()
    ]
)
log = logging.getLogger(__name__)

HOST = "0.0.0.0"
PORT = 7443
CERT_FILE = "certs/server.crt"
KEY_FILE  = "certs/server.key"
CA_FILE   = "certs/ca.crt"   # untuk mutual TLS (client cert)

# ─── KONTROL MODE TLS ────────────────────────────────────────────────────────
# Set env REQUIRE_CLIENT_CERT=1 untuk aktifkan mutual TLS (production)
# Default: 0 = server-side TLS saja (klien bebas tanpa cert)
REQUIRE_CLIENT_CERT = os.environ.get("REQUIRE_CLIENT_CERT", "0") == "1"


def create_tls_context() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=CERT_FILE, keyfile=KEY_FILE)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2

    if REQUIRE_CLIENT_CERT:
        # Mutual TLS: klien WAJIB kirim client certificate
        ctx.load_verify_locations(cafile=CA_FILE)
        ctx.verify_mode = ssl.CERT_REQUIRED
        log.info("TLS mode: MUTUAL (client cert REQUIRED)")
    else:
        # Server-side TLS saja: klien boleh tidak bawa cert
        # Load CA tetap diperlukan jika ingin validasi opsional
        try:
            ctx.load_verify_locations(cafile=CA_FILE)
        except Exception:
            pass
        ctx.verify_mode = ssl.CERT_OPTIONAL   # ← kunci fix! Tidak wajib client cert
        log.info("TLS mode: SERVER-ONLY (client cert optional)")

    return ctx


def handle_client(conn: ssl.SSLSocket, addr: tuple):
    peer_cert = conn.getpeercert()
    if peer_cert:
        cn = dict(x[0] for x in peer_cert.get("subject", [])).get("commonName", "?")
        log.info(f"Connected: {addr}  [client cert CN={cn}]")
    else:
        log.info(f"Connected: {addr}  [no client cert]")

    handler = EMoneyHandler()
    try:
        while True:
            # Frame: 4-byte length header + JSON payload
            raw_len = _recv_exact(conn, 4)
            if not raw_len:
                break
            length = int.from_bytes(raw_len, "big")
            if length > 65536:
                log.warning(f"Oversized frame from {addr}: {length} bytes")
                break
            payload = _recv_exact(conn, length)
            if not payload:
                break

            request = json.loads(payload.decode("utf-8"))
            log.info(f"REQ [{addr}] cmd={request.get('cmd')}")

            response = handler.dispatch(request)
            log.info(f"RSP [{addr}] status={response.get('status')}")

            resp_bytes = json.dumps(response).encode("utf-8")
            conn.sendall(len(resp_bytes).to_bytes(4, "big") + resp_bytes)

    except json.JSONDecodeError as e:
        log.error(f"Client {addr} JSON error: {e}")
    except Exception as e:
        log.error(f"Client {addr} error: {e}")
    finally:
        conn.close()
        log.info(f"Disconnected: {addr}")


def _recv_exact(conn: ssl.SSLSocket, n: int) -> bytes | None:
    buf = b""
    while len(buf) < n:
        try:
            chunk = conn.recv(n - len(buf))
        except Exception:
            return None
        if not chunk:
            return None
        buf += chunk
    return buf


def main():
    ctx = create_tls_context()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((HOST, PORT))
        sock.listen(10)
        log.info(f"HSM Server listening on {HOST}:{PORT} (TLS)")

        # ✅ FIX: wrap socket SEBELUM accept() bukan sesudah
        # Cara lama dengan ctx.wrap_socket(sock) di level accept → error mutual TLS
        # Cara baru: bungkus tiap koneksi masuk satu per satu
        while True:
            try:
                raw_conn, addr = sock.accept()
                try:
                    tls_conn = ctx.wrap_socket(raw_conn, server_side=True)
                    t = threading.Thread(
                        target=handle_client,
                        args=(tls_conn, addr),
                        daemon=True
                    )
                    t.start()
                except ssl.SSLError as e:
                    log.warning(f"TLS handshake failed from {addr}: {e}")
                    raw_conn.close()
            except KeyboardInterrupt:
                log.info("Server shutting down...")
                break
            except Exception as e:
                log.error(f"Accept error: {e}")


if __name__ == "__main__":
    main()