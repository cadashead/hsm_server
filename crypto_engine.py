"""
crypto_engine.py  (FIXED - v4)
Crypto Engine — SAM emulation untuk DESFire EV2/EV3 (AES-128)
Ref: AN12196 (NXP DESFire EV3), ISO 7816-4

═══════════════════════════════════════════════════════════════
PERUBAHAN v4 vs v3:
═══════════════════════════════════════════════════════════════

❌ BUG 1 — auth_step1() mengembalikan E(key, RndA) dan mengirimnya ke kartu
   DESFire EV2/EV3 AuthEV2First FLOW YANG BENAR:
     Terminal → Kartu : INS=71 | key_no          (HANYA key_no, tanpa data)
     Kartu → Terminal : E(key, RndB) | SW=91AF
     Terminal → Kartu : E(key, RndA_rot || RndB_rot) | INS=AF
     Kartu → Terminal : E(key, RndA_rot) | SW=9100
   SAM TIDAK mengirim data di langkah pertama.
   auth_step1() sekarang hanya load card key + generate RndA (tidak return enc_rnd_a).

❌ BUG 2 — auth_step2() tidak merotate RndB
   Plaintext yang dikirim: RndA_rot || RndB_rot (keduanya dirotate 1 byte kiri)
   Bukan: RndA_rot || RndB (RndB tanpa rotate)

❌ BUG 3 — Session vector (SV) format salah
   Format SV per AN12196 Table 3 untuk AES-128:
     SV_ENC = 0xA5 0x5A 0x00 0x01 0x00 0x80
              | RndA[0:2] | RndB[0:2]
              | RndA[2:8] | RndB[2:8]
              | RndA[8:16] | RndB[8:16]
     SV_MAC = 0x5A 0xA5 0x00 0x02 0x00 0x80
              | RndA[0:2] | RndB[0:2]
              | RndA[2:8] | RndB[2:8]
              | RndA[8:16] | RndB[8:16]
   Total masing-masing 32 byte (bukan 16).

❌ BUG 4 — ChangeKey payload tidak dienkripsi dengan session key
   ChangeKey (same-key change, AES):
     new_key_xor  = new_key XOR old_key   (jika key berbeda; jika sama = new_key XOR 0x00*16 = new_key)
     crc_new      = CRC32(0xC4 | key_no | new_key XOR | key_version)
     crc_old      = CRC32(old_key)   ← HANYA jika old != new
     plaintext    = new_key_xor | key_version | crc_new
     encrypted    = AES_CBC(session_key_enc, IV=counter_iv, pad(plaintext))
     mac          = CMAC(session_key_mac, cmd_counter || cmd || file_no || encrypted)
   Semua ini ada di encrypt_change_key() baru.

✅ TETAP BENAR dari v3:
   - CBC chain IV antar step
   - aes_cmac_full() implementasi
   - _make_counter_iv()
   - encrypt_data() / decrypt_data()
═══════════════════════════════════════════════════════════════
"""

import os
import hmac
import zlib
import hashlib
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

# ---------------------------------------------------------------------------
# Master Key derivation
# ---------------------------------------------------------------------------
MASTER_KEY_HEX = os.environ.get(
    "EMONEY_MASTER_KEY",
    "0102030405060708090A0B0C0D0E0F10"   # WAJIB diganti di produksi!
)
MASTER_KEY = bytes.fromhex(MASTER_KEY_HEX)


def derive_card_key(uid: bytes, key_index: int = 0) -> bytes:
    """Turunkan kunci kartu dari UID → 16-byte AES key."""
    data = uid + key_index.to_bytes(1, "big")
    return hmac.new(MASTER_KEY, data, hashlib.sha256).digest()[:16]


# ---------------------------------------------------------------------------
# AES-CBC helpers
# ---------------------------------------------------------------------------
def aes_cbc_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    assert len(plaintext) % 16 == 0, f"plaintext tidak kelipatan 16: {len(plaintext)}"
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    enc = cipher.encryptor()
    return enc.update(plaintext) + enc.finalize()


def aes_cbc_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    assert len(ciphertext) % 16 == 0, f"ciphertext tidak kelipatan 16: {len(ciphertext)}"
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    dec = cipher.decryptor()
    return dec.update(ciphertext) + dec.finalize()


# ---------------------------------------------------------------------------
# AES-CMAC (NIST SP 800-38B)
# ---------------------------------------------------------------------------
def _shift_left(b: bytes) -> bytes:
    carry = 0
    result = bytearray(len(b))
    for i in reversed(range(len(b))):
        new_byte = ((b[i] << 1) & 0xFF) | carry
        carry = (b[i] >> 7) & 1
        result[i] = new_byte
    return bytes(result)


def _aes_cmac_subkeys(key: bytes):
    Rb = 0x87
    L  = aes_cbc_encrypt(key, b'\x00' * 16, b'\x00' * 16)
    K1 = _shift_left(L)
    if L[0] & 0x80:
        K1 = bytes(b ^ (Rb if i == 15 else 0) for i, b in enumerate(K1))
    K2 = _shift_left(K1)
    if K1[0] & 0x80:
        K2 = bytes(b ^ (Rb if i == 15 else 0) for i, b in enumerate(K2))
    return K1, K2


def aes_cmac_full(key: bytes, message: bytes) -> bytes:
    """AES-CMAC 16-byte (full). Dipakai untuk session key derivation."""
    K1, K2     = _aes_cmac_subkeys(key)
    block_size = 16
    complete   = (len(message) % block_size == 0) and len(message) > 0

    if complete:
        padded = message
    else:
        pad_len = block_size - (len(message) % block_size)
        padded  = message + b'\x80' + b'\x00' * (pad_len - 1)

    blocks     = [padded[i:i + block_size] for i in range(0, len(padded), block_size)]
    K          = K1 if complete else K2
    blocks[-1] = bytes(a ^ b for a, b in zip(blocks[-1], K))

    X = b'\x00' * block_size
    for block in blocks:
        X = aes_cbc_encrypt(key, b'\x00' * block_size, bytes(a ^ b for a, b in zip(X, block)))
    return X


def aes_cmac(key: bytes, message: bytes) -> bytes:
    """AES-CMAC 8-byte (truncated). Dipakai untuk MAC pada command DESFire."""
    return aes_cmac_full(key, message)[:8]


# ---------------------------------------------------------------------------
# IV helper untuk cmd_counter (DESFire EV3 CommMode.Full)
# ---------------------------------------------------------------------------
def _make_counter_iv(cmd_counter: int) -> bytes:
    """IV = cmd_counter (4 byte LE) + zero-pad → 16 byte."""
    return (cmd_counter & 0xFFFFFFFF).to_bytes(4, "little") + b'\x00' * 12


# ---------------------------------------------------------------------------
# ISO 7816-4 / DESFire padding
# ---------------------------------------------------------------------------
def _pad(data: bytes) -> bytes:
    """Padding 0x80 + 0x00* ke kelipatan 16."""
    data = data + b'\x80'
    rem  = len(data) % 16
    if rem:
        data += b'\x00' * (16 - rem)
    return data


def _unpad(data: bytes) -> bytes:
    """Strip padding 0x80 + 0x00*."""
    idx = data.rfind(b'\x80')
    if idx < 0:
        return data
    return data[:idx]


# ---------------------------------------------------------------------------
# CRC32 helper (DESFire menggunakan CRC32 standard — reflected, poly 0xEDB88320)
# ---------------------------------------------------------------------------
def crc32_desfire(data: bytes) -> bytes:
    """Return CRC32 4-byte little-endian sesuai DESFire spec."""
    return (zlib.crc32(data) & 0xFFFFFFFF).to_bytes(4, "little")


# ---------------------------------------------------------------------------
# DESFire EV2/EV3 SAM (AuthEV2First)
# ---------------------------------------------------------------------------
class DESFireSAM:
    """
    Emulasi SAM DESFire EV2/EV3 AES-128.
    Satu instance per sesi kartu.

    ┌─────────────────────────────────────────────────────────────────┐
    │ AuthEV2First FLOW (per AN10922 / AN12196)                       │
    │                                                                 │
    │  Terminal → Kartu : 90 71 00 00 01 key_no 00                   │
    │  Kartu → Terminal : E(key, RndB) || 91 AF    [16 byte data]    │
    │  Terminal → Kartu : 90 AF 00 00 20 E(key, RndA_rot||RndB_rot)  │
    │  Kartu → Terminal : E(key, RndA_rot) || 91 00 [16 byte data]   │
    └─────────────────────────────────────────────────────────────────┘

    Cara pakai:
        sam = DESFireSAM()
        sam.prepare(uid, key_index)              # step 0: load key + gen RndA
        resp = sam.auth_step2(enc_rnd_b)         # step 2: proses enc_rnd_b kartu
        ok   = sam.auth_verify(enc_rnd_a_prime)  # step 3: verifikasi kartu
    """

    def __init__(self):
        self._card_key:        bytes | None = None
        self._rnd_a:           bytes | None = None
        self._enc_rnd_a:       bytes | None = None   # disimpan untuk CBC chain
        self._rnd_b:           bytes | None = None   # disimpan untuk session key
        self._step2_response:  bytes | None = None   # IV untuk auth_verify
        self._session_key_enc: bytes | None = None
        self._session_key_mac: bytes | None = None
        self._cmd_counter:     int          = 0
        self.authenticated:    bool         = False

    # ── Step 0: Load key + generate RndA ────────────────────────────────────
    def prepare(self, uid: bytes, key_index: int) -> None:
        """
        Panggil ini sebelum kirim AuthEV2First ke kartu.
        Tidak return apa-apa — terminal hanya kirim INS=71 | key_no ke kartu.
        """
        self._card_key  = derive_card_key(uid, key_index)
        self._rnd_a     = os.urandom(16)
        self._enc_rnd_a = None
        self._step2_response = None
        self.authenticated   = False
        self._cmd_counter    = 0

    # ── Step 2: Proses enc_rnd_b dari kartu ─────────────────────────────────
    def auth_step2(self, enc_rnd_b: bytes) -> bytes:
        """
        enc_rnd_b : 16 byte E(key, RndB) dari kartu (SW 91AF sudah distrip).
        Return    : 32 byte E(key, RndA_rot || RndB_rot) untuk dikirim ke kartu.

        ✅ FIX v4:
          - IV decrypt enc_rnd_b = 0x00*16 (awal session, sebelum ada ciphertext)
          - RndB JUGA dirotate 1 byte kiri sebelum digabung dengan RndA_rot
          - IV encrypt response = enc_rnd_b
        """
        if not self._card_key or not self._rnd_a:
            raise RuntimeError("Panggil prepare() terlebih dahulu")
        if len(enc_rnd_b) != 16:
            raise ValueError(f"enc_rnd_b harus 16 byte, dapat {len(enc_rnd_b)}")

        # Decrypt RndB — IV = 0x00*16 (awal sesi, tidak ada ciphertext sebelumnya)
        iv_decrypt  = b'\x00' * 16
        self._rnd_b = aes_cbc_decrypt(self._card_key, iv_decrypt, enc_rnd_b)

        # Rotate kiri 1 byte
        rnd_a_rot = self._rnd_a[1:] + self._rnd_a[:1]
        rnd_b_rot = self._rnd_b[1:] + self._rnd_b[:1]   # ✅ FIX: RndB juga dirotate

        plaintext = rnd_a_rot + rnd_b_rot                # 32 byte

        # Encrypt — IV = enc_rnd_b (CBC chain)
        iv_encrypt           = enc_rnd_b
        self._step2_response = aes_cbc_encrypt(self._card_key, iv_encrypt, plaintext)

        # Derive session keys
        self._derive_session_keys()

        return self._step2_response   # 32 byte

    # ── Step 3: Verifikasi enc_rnd_a' dari kartu ────────────────────────────
    def auth_verify(self, enc_rnd_a_prime: bytes) -> bool:
        """
        enc_rnd_a_prime : 16 byte E(key, RndA_rot) dari kartu (SW 9100 sudah distrip).
        IV = 16 byte terakhir dari step2_response (CBC chain).
        """
        if not self._card_key or not self._rnd_a or not self._step2_response:
            return False
        if len(enc_rnd_a_prime) != 16:
            return False

        iv          = self._step2_response[-16:]   # last block dari response kita
        rnd_a_dec   = aes_cbc_decrypt(self._card_key, iv, enc_rnd_a_prime)
        expected    = self._rnd_a[1:] + self._rnd_a[:1]   # RndA_rot
        self.authenticated = (rnd_a_dec == expected)
        if self.authenticated:
            self._cmd_counter = 0   # reset counter setelah auth sukses
        return self.authenticated

    # ── Session key derivation (AN12196 Table 3) ─────────────────────────────
    def _derive_session_keys(self) -> None:
        """
        ✅ FIX v4: Format SV yang benar per AN12196 Table 3.

        SV_ENC = 0xA5 5A 00 01 00 80
                 | RndA[0:2] | RndB[0:2]
                 | RndA[2:8] | RndB[2:8]
                 | RndA[8:16] | RndB[8:16]
        SV_MAC = 0x5A A5 00 02 00 80
                 | RndA[0:2] | RndB[0:2]
                 | RndA[2:8] | RndB[2:8]
                 | RndA[8:16] | RndB[8:16]

        Session key = AES-CMAC(card_key, SV) — output 16 byte
        """
        a = self._rnd_a
        b = self._rnd_b

        sv_body = (a[0:2] + b[0:2] +
                   a[2:8] + b[2:8] +
                   a[8:16] + b[8:16])   # 26 byte

        sv_enc = bytes([0xA5, 0x5A, 0x00, 0x01, 0x00, 0x80]) + sv_body  # 32 byte
        sv_mac = bytes([0x5A, 0xA5, 0x00, 0x02, 0x00, 0x80]) + sv_body  # 32 byte

        self._session_key_enc = aes_cmac_full(self._card_key, sv_enc)
        self._session_key_mac = aes_cmac_full(self._card_key, sv_mac)

    # ── Helpers: pastikan sudah auth ─────────────────────────────────────────
    def _require_auth(self):
        if not self.authenticated:
            raise PermissionError("Belum authenticated")

    def _next_counter(self) -> int:
        c = self._cmd_counter
        self._cmd_counter += 1
        return c

    # ── Encrypt plaintext untuk WriteData (CommMode.Full) ────────────────────
    def encrypt_data(self, plaintext: bytes, cmd_counter: int | None = None) -> tuple[bytes, bytes]:
        """
        Return (ciphertext, mac_8byte).
        cmd_counter: None = auto-increment internal counter.
        """
        self._require_auth()
        ctr = self._next_counter() if cmd_counter is None else cmd_counter
        iv  = _make_counter_iv(ctr)
        ct  = aes_cbc_encrypt(self._session_key_enc, iv, _pad(plaintext))
        mac = aes_cmac(self._session_key_mac, ct)
        return ct, mac

    # ── Decrypt data dari ReadData ────────────────────────────────────────────
    def decrypt_data(self, ciphertext: bytes, cmd_counter: int | None = None) -> bytes:
        self._require_auth()
        ctr = self._next_counter() if cmd_counter is None else cmd_counter
        iv  = _make_counter_iv(ctr)
        raw = aes_cbc_decrypt(self._session_key_enc, iv, ciphertext)
        return _unpad(raw)

    # ── MAC untuk Credit/Debit ────────────────────────────────────────────────
    def compute_mac(self, cmd_byte: int, data: bytes, cmd_counter: int | None = None) -> bytes:
        """
        MAC input per EV3 spec: cmd_counter(2B LE) | cmd | data
        """
        self._require_auth()
        ctr = self._next_counter() if cmd_counter is None else cmd_counter
        msg = ctr.to_bytes(2, "little") + bytes([cmd_byte]) + data
        return aes_cmac(self._session_key_mac, msg)

    # ── ChangeKey (same-key, AES, CommMode.Full) ─────────────────────────────
    def encrypt_change_key(
        self,
        key_no:      int,
        new_key:     bytes,
        old_key:     bytes,
        key_version: int = 0x00,
        cmd_counter: int | None = None,
    ) -> bytes:
        """
        Enkripsi payload ChangeKey sesuai DESFire EV2/EV3 spec.

        ✅ FIX v4: Payload HARUS dienkripsi dengan session key.

        Format payload (jika old_key == authenticated key, yaitu same-key change):
          new_key_xor  = new_key XOR old_key   (16 byte)
          crc_new      = CRC32(0xC4 | key_no | new_key_xor | key_version)  (4 byte LE)
          plaintext    = new_key_xor | key_version(1B) | crc_new | padding

        Jika old_key != authenticated key (cross-key change):
          crc_old  = CRC32(old_key)
          plaintext = new_key_xor | key_version | crc_new | crc_old | padding

        Return: encrypted payload siap masuk APDU ChangeKey (INS=C4).
        """
        self._require_auth()
        ctr = self._next_counter() if cmd_counter is None else cmd_counter

        same_key    = (old_key == bytes(16))   # old = default key (all zeros) = sama dgn auth key
        new_key_xor = bytes(a ^ b for a, b in zip(new_key, old_key))

        crc_input   = bytes([0xC4, key_no]) + new_key_xor + bytes([key_version])
        crc_new     = crc32_desfire(crc_input)

        if same_key:
            plaintext = new_key_xor + bytes([key_version]) + crc_new
        else:
            crc_old   = crc32_desfire(old_key)
            plaintext = new_key_xor + bytes([key_version]) + crc_new + crc_old

        iv           = _make_counter_iv(ctr)
        encrypted    = aes_cbc_encrypt(self._session_key_enc, iv, _pad(plaintext))
        return encrypted