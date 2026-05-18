"""
gen_certs.py  (FIXED - v3)
Generate semua sertifikat TLS untuk HSM Server + Android Client

🔧 FIX v3:
  ❌ v2: Server cert SAN hanya berisi IP 127.0.0.1 + DNS:localhost
         → Android connect ke 192.168.88.x → hostname verification GAGAL
         → SSL error: SSLV3_ALERT_CERTIFICATE_UNKNOWN
  ✅ v3: Server cert SAN berisi IP LAN (192.168.88.x), IP loopback,
         dan DNS agar Android bisa verifikasi server cert dengan benar.

CARA PAKAI:
  1. Edit SERVER_LAN_IP di bawah sesuai IP laptop/server di jaringan LAN.
  2. Jalankan: python gen_certs.py
  3. Copy ke Android project:
       cp certs/ca.crt     app/src/main/assets/certs/
       cp certs/client.p12 app/src/main/assets/certs/
  4. Jalankan server: python server.py

Output:
  certs/
    ca.crt / ca.key           ← CA root (tanda tangan semua cert)
    server.crt / server.key   ← Server certificate (SAN sudah include LAN IP)
    client.crt / client.key   ← Client certificate (PEM)
    client.p12                ← Client cert dalam format PKCS12 (untuk Android)
"""

import os
import ipaddress
import datetime
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs12, BestAvailableEncryption

# ─────────────────────────────────────────────────────────────────────────────
#  ⚙️  KONFIGURASI — sesuaikan dengan jaringan Anda
# ─────────────────────────────────────────────────────────────────────────────
# IP LAN laptop/server tempat python server.py berjalan.
# Cek dengan: ipconfig (Windows) atau ip a (Linux)
# Ini WAJIB sama persis dengan HsmClient.HSM_HOST di Android.
SERVER_LAN_IP   = "192.168.88.231"   # ← GANTI sesuai IP laptop Anda!

# IP tambahan (opsional) — tambahkan semua IP yang mungkin diakses Android
ADDITIONAL_IPS  = [
    "127.0.0.1",     # loopback
    "192.168.88.1",  # contoh gateway, hapus jika tidak perlu
]

# DNS alternatif (opsional)
ADDITIONAL_DNS  = [
    "localhost",
    "hsm-server.local",   # mDNS jika pakai Bonjour/Avahi
]

CLIENT_P12_PASS = b"spectra123"   # password client.p12 — harus sama di HsmClient.kt
CERT_DIR        = "certs"
VALIDITY_DAYS   = 365 * 5        # 5 tahun
# ─────────────────────────────────────────────────────────────────────────────

os.makedirs(CERT_DIR, exist_ok=True)


def gen_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def save_key(key, path: str):
    with open(path, "wb") as f:
        f.write(key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption()
        ))


def save_cert(cert, path: str):
    with open(path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))


def now():
    return datetime.datetime.now(datetime.timezone.utc)


def validity(days=VALIDITY_DAYS):
    return now(), now() + datetime.timedelta(days=days)


# ─── 1. CA ────────────────────────────────────────────────────────────────────

ca_key  = gen_key()
nb, na  = validity(365 * 10)
ca_name = x509.Name([
    x509.NameAttribute(NameOID.COUNTRY_NAME, "ID"),
    x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SPECTRA EDC"),
    x509.NameAttribute(NameOID.COMMON_NAME, "SPECTRA-EMoney-CA"),
])
ca_cert = (
    x509.CertificateBuilder()
    .subject_name(ca_name)
    .issuer_name(ca_name)
    .public_key(ca_key.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(nb)
    .not_valid_after(na)
    .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    .add_extension(
        x509.KeyUsage(
            digital_signature=True, key_cert_sign=True, crl_sign=True,
            content_commitment=False, key_encipherment=False,
            data_encipherment=False, key_agreement=False,
            encipher_only=False, decipher_only=False
        ), critical=True
    )
    .sign(ca_key, hashes.SHA256())
)

save_key(ca_key,   f"{CERT_DIR}/ca.key")
save_cert(ca_cert, f"{CERT_DIR}/ca.crt")
print(f"✅ CA cert  → {CERT_DIR}/ca.crt")


# ─── 2. Server Certificate (FIX: SAN dengan LAN IP) ─────────────────────────

server_key = gen_key()
nb, na     = validity()

# ✅ FIX: Kumpulkan semua IP dan DNS ke dalam SAN
san_entries = []

# Tambahkan SERVER_LAN_IP (wajib)
try:
    san_entries.append(x509.IPAddress(ipaddress.IPv4Address(SERVER_LAN_IP)))
    print(f"  SAN IP: {SERVER_LAN_IP}  ← IP utama server")
except Exception as e:
    print(f"⚠️  SERVER_LAN_IP tidak valid: {e}")

# Tambahkan IP tambahan
for ip_str in ADDITIONAL_IPS:
    try:
        san_entries.append(x509.IPAddress(ipaddress.IPv4Address(ip_str)))
        print(f"  SAN IP: {ip_str}")
    except Exception:
        pass

# Tambahkan DNS
for dns_name in ADDITIONAL_DNS:
    san_entries.append(x509.DNSName(dns_name))
    print(f"  SAN DNS: {dns_name}")

server_cert = (
    x509.CertificateBuilder()
    .subject_name(x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "ID"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SPECTRA EDC"),
        x509.NameAttribute(NameOID.COMMON_NAME, "HSM-Server"),
    ]))
    .issuer_name(ca_cert.subject)
    .public_key(server_key.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(nb)
    .not_valid_after(na)
    .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
    .add_extension(
        x509.KeyUsage(
            digital_signature=True, key_encipherment=True,
            content_commitment=False, data_encipherment=False,
            key_agreement=False, key_cert_sign=False,
            crl_sign=False, encipher_only=False, decipher_only=False
        ), critical=True
    )
    .add_extension(
        x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]),
        critical=False
    )
    .add_extension(
        x509.SubjectAlternativeName(san_entries),
        critical=False
    )
    .sign(ca_key, hashes.SHA256())
)

save_key(server_key,   f"{CERT_DIR}/server.key")
save_cert(server_cert, f"{CERT_DIR}/server.crt")
print(f"✅ Server cert → {CERT_DIR}/server.crt  [SAN sudah include LAN IP]")


# ─── 3. Client Certificate ────────────────────────────────────────────────────

client_key  = gen_key()
nb, na      = validity()
client_cert = (
    x509.CertificateBuilder()
    .subject_name(x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "ID"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SPECTRA EDC"),
        x509.NameAttribute(NameOID.COMMON_NAME, "EDC-spectra-s1"),
    ]))
    .issuer_name(ca_cert.subject)
    .public_key(client_key.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(nb)
    .not_valid_after(na)
    .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
    .add_extension(
        x509.KeyUsage(
            digital_signature=True, key_encipherment=False,
            content_commitment=False, data_encipherment=False,
            key_agreement=False, key_cert_sign=False,
            crl_sign=False, encipher_only=False, decipher_only=False
        ), critical=True
    )
    .add_extension(
        x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH]),
        critical=False
    )
    .sign(ca_key, hashes.SHA256())
)

save_key(client_key,   f"{CERT_DIR}/client.key")
save_cert(client_cert, f"{CERT_DIR}/client.crt")
print(f"✅ Client cert → {CERT_DIR}/client.crt")


# ─── 4. client.p12  (PKCS12 untuk Android assets) ────────────────────────────

p12_bytes = pkcs12.serialize_key_and_certificates(
    name                 = b"EDC-spectra-s1",
    key                  = client_key,
    cert                 = client_cert,
    cas                  = [ca_cert],
    encryption_algorithm = BestAvailableEncryption(CLIENT_P12_PASS)
)
p12_path = f"{CERT_DIR}/client.p12"
with open(p12_path, "wb") as f:
    f.write(p12_bytes)
print(f"✅ client.p12  → {p12_path}  [password: {CLIENT_P12_PASS.decode()}]")

print()
print("═" * 65)
print("✅ SEMUA SERTIFIKAT BERHASIL DIBUAT")
print("═" * 65)
print(f"  Server LAN IP di SAN : {SERVER_LAN_IP}")
print()
print("Langkah selanjutnya:")
print("  1. Copy ke Android project:")
print(f"     copy certs\\ca.crt      app\\src\\main\\assets\\certs\\")
print(f"     copy certs\\client.p12  app\\src\\main\\assets\\certs\\")
print()
print("  2. Jalankan server (server-only TLS, default):")
print("     python server.py")
print()
print("  3. Jika IP laptop berubah, jalankan ulang gen_certs.py")
print("     setelah edit SERVER_LAN_IP, lalu copy ulang ke Android.")
print("═" * 65)
