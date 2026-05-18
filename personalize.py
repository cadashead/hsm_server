"""
personalize.py — DESFire Card Personalization via SPECTRA S1 Terminal
======================================================================
Ref: AN10922, AN12196 (NXP DESFire EV2/EV3 AES-128)

═══════════════════════════════════════════════════════════════
v5 — Berdasarkan TagInfo scan kartu nyata:
═══════════════════════════════════════════════════════════════

  IC       : MIFARE DESFire EV3 (MF3D23), produksi week 08/2025
  PICC Key : Default master key (factory fresh)
  KeySettings PICC:
    - directory list access : NO auth required
    - create/delete files   : NO auth required
  → CreateApplication TIDAK butuh auth PICC!

  DIHAPUS: Phase 1 (SelectApp+AuthPICC+AF+verify) — 4 step tidak perlu.

✅ FLOW v5 (10 step APDU):
  1. CreateApplication(AID)              — langsung, tanpa auth PICC
  2. SelectApp(AID)                      — masuk app baru
  3. AuthEV2First(key=0, default)        — auth dengan default key (AES)
  4. AdditionalFrame(RndA_rot||RndB_rot) — selesaikan auth
  5. ChangeKey(0 → derived)             — ganti key ke derived key dari UID
  6. SelectApp(AID)                      — re-select (ChangeKey reset sesi)
  7. AuthEV2First(key=0, derived)        — auth dengan derived key baru
  8. AdditionalFrame(...)                — selesaikan auth
  9. CreateValueFile(ID=01, Full)        — buat file saldo
  10. DONE
═══════════════════════════════════════════════════════════════
"""

import os
import uuid
import logging
from crypto_engine import (
    derive_card_key,
    aes_cbc_encrypt,
    aes_cbc_decrypt,
    aes_cmac_full,
    crc32_desfire,
    _make_counter_iv,
    _pad,
)

log = logging.getLogger("personalize")

# ─── Konstanta ────────────────────────────────────────────────────────────────
APP_DEFAULT_KEY     = bytes(16)                    # Factory default AES: all zeros
EMONEY_AID          = bytes([0x4D, 0x4F, 0x4E])   # "MON"

BALANCE_FILE_ID     = 0x01
BALANCE_LOWER_LIMIT = 0
BALANCE_UPPER_LIMIT = 10_000_000   # Rp 1.000.000 dalam sen
BALANCE_INITIAL     = 0


# ─── Utility ──────────────────────────────────────────────────────────────────
def _hex(b: bytes) -> str:
    return b.hex().upper()

def _b(h: str) -> bytes:
    return bytes.fromhex(h)

def _sw(rsp_hex: str) -> str:
    return rsp_hex.upper()[-4:]

def _data(rsp_hex: str) -> bytes:
    raw = _b(rsp_hex)
    return raw[:-2] if len(raw) >= 2 else b""

def _apdu(ins: int, data: bytes = b"") -> str:
    """
    DESFire native APDU.
    Tanpa data  : 90 INS 00 00 00
    Dengan data : 90 INS 00 00 Lc [data]  (tanpa Le)
    """
    if len(data) == 0:
        return f"90{ins:02X}000000"
    return f"90{ins:02X}0000{len(data):02X}{_hex(data)}"

def _check_sw(rsp_hex: str, expected: str, ctx: str):
    sw = _sw(rsp_hex)
    if sw != expected.upper():
        raise ValueError(f"{ctx}: SW={sw}, expected={expected}")


# ─── _FixedKeySAM ─────────────────────────────────────────────────────────────
class _FixedKeySAM:
    """
    SAM emulation untuk AuthEV2First dengan kunci AES-128 tetap.

    AuthEV2First flow:
      Terminal → Kartu : 90 71 00 00 01 key_no    (tidak ada data dari SAM)
      Kartu → Terminal : E(key, RndB) | SW=91AF   (16 byte)
      Terminal → Kartu : 90 AF 00 00 20 E(key, RndA_rot||RndB_rot)
      Kartu → Terminal : E(key, RndA_rot) | SW=9100   (16 byte)
    """

    def __init__(self, key: bytes):
        self._key              = key
        self._rnd_a:           bytes | None = None
        self._rnd_b:           bytes | None = None
        self._step2_response:  bytes | None = None
        self._session_key_enc: bytes | None = None
        self._session_key_mac: bytes | None = None
        self._cmd_counter:     int          = 0

    def auth_step2(self, enc_rnd_b: bytes) -> bytes:
        """enc_rnd_b: 16 byte dari kartu (SW distrip). Return 32 byte response."""
        if len(enc_rnd_b) != 16:
            raise ValueError(f"enc_rnd_b harus 16 byte, dapat {len(enc_rnd_b)}")

        self._rnd_a = os.urandom(16)

        # IV = 0x00*16 — awal sesi, belum ada ciphertext sebelumnya
        self._rnd_b = aes_cbc_decrypt(self._key, b'\x00' * 16, enc_rnd_b)

        rnd_a_rot = self._rnd_a[1:] + self._rnd_a[:1]
        rnd_b_rot = self._rnd_b[1:] + self._rnd_b[:1]
        plaintext = rnd_a_rot + rnd_b_rot   # 32 byte

        # IV untuk encrypt = enc_rnd_b (CBC chain)
        self._step2_response = aes_cbc_encrypt(self._key, enc_rnd_b, plaintext)
        self._cmd_counter    = 0

        # Session key derivation per AN12196 Table 3
        a, b    = self._rnd_a, self._rnd_b
        sv_body = a[0:2] + b[0:2] + a[2:8] + b[2:8] + a[8:16] + b[8:16]  # 26 byte
        sv_enc  = bytes([0xA5, 0x5A, 0x00, 0x01, 0x00, 0x80]) + sv_body   # 32 byte
        sv_mac  = bytes([0x5A, 0xA5, 0x00, 0x02, 0x00, 0x80]) + sv_body   # 32 byte
        self._session_key_enc = aes_cmac_full(self._key, sv_enc)
        self._session_key_mac = aes_cmac_full(self._key, sv_mac)

        return self._step2_response

    def auth_verify(self, enc_rnd_a_prime: bytes) -> bool:
        """enc_rnd_a_prime: 16 byte dari kartu (SW distrip)."""
        if not self._step2_response or not self._rnd_a:
            return False
        iv      = self._step2_response[-16:]
        decoded = aes_cbc_decrypt(self._key, iv, enc_rnd_a_prime)
        return decoded == (self._rnd_a[1:] + self._rnd_a[:1])

    def encrypt_change_key(
        self,
        key_no:      int,
        new_key:     bytes,
        old_key:     bytes,
        key_version: int = 0x01,
    ) -> bytes:
        """
        Enkripsi payload ChangeKey dengan session_key_enc.
        same-key : old_key == self._key (key yang dipakai untuk auth ini)
        """
        if not self._session_key_enc:
            raise RuntimeError("Belum auth")

        new_key_xor = bytes(a ^ b for a, b in zip(new_key, old_key))
        crc_input   = bytes([0xC4, key_no]) + new_key_xor + bytes([key_version])
        crc_new     = crc32_desfire(crc_input)

        if old_key == self._key:   # same-key change
            plaintext = new_key_xor + bytes([key_version]) + crc_new
        else:                      # cross-key change
            plaintext = new_key_xor + bytes([key_version]) + crc_new + crc32_desfire(old_key)

        ctr = self._cmd_counter
        self._cmd_counter += 1
        return aes_cbc_encrypt(self._session_key_enc, _make_counter_iv(ctr), _pad(plaintext))


# ─── PersonalizationSession ───────────────────────────────────────────────────
class PersonalizationSession:

    def __init__(self, uid: str):
        self.uid       = uid.upper()
        self.uid_bytes = _b(uid)
        self.step_idx  = 0
        self.done      = False
        self.error:    str | None = None
        self.desc:     str | None = None

        self._app_sam     = _FixedKeySAM(APP_DEFAULT_KEY)
        self._derived     = derive_card_key(self.uid_bytes, 0)
        self._derived_sam = _FixedKeySAM(self._derived)

        log.info(f"Perso uid={uid} derived={_hex(self._derived)}")
        self._queue: list[tuple[str, object]] = []
        self._build_queue()

    def _build_queue(self):
        q = self._queue

        # ── PHASE 1: CreateApplication (tanpa auth PICC) ──────────────────────

        def create_app(_):
            return _apdu(0xCA, EMONEY_AID + bytes([0x0F, 0x81]))
        q.append(("CreateApplication(MON)", create_app))

        def select_app(rsp):
            _check_sw(rsp, "9100", "CreateApplication")
            log.info("✅ CreateApplication OK")
            return _apdu(0x5A, EMONEY_AID)
        q.append(("SelectApp(MON)", select_app))

        # ── PHASE 2: Auth default key → ChangeKey ─────────────────────────────

        def app_auth1(rsp):
            _check_sw(rsp, "9100", "SelectApp(MON)")
            return _apdu(0x71, bytes([0x00]))   # AuthEV2First, key_no=0
        q.append(("AuthEV2First(default)", app_auth1))

        def app_auth2(rsp):
            _check_sw(rsp, "91AF", "AuthEV2First(default)")
            return _apdu(0xAF, self._app_sam.auth_step2(_data(rsp)))
        q.append(("AdditionalFrame(default)", app_auth2))

        def app_verify_changekey(rsp):
            _check_sw(rsp, "9100", "AdditionalFrame(default)")
            if not self._app_sam.auth_verify(_data(rsp)):
                raise ValueError("App default auth GAGAL")
            log.info("✅ App default key auth OK")
            encrypted = self._app_sam.encrypt_change_key(
                key_no=0x00, new_key=self._derived,
                old_key=APP_DEFAULT_KEY, key_version=0x01,
            )
            return _apdu(0xC4, bytes([0x00]) + encrypted)
        q.append(("ChangeKey(0→derived)", app_verify_changekey))

        # ── PHASE 3: Re-auth derived key → CreateValueFile ────────────────────

        def reselect(rsp):
            _check_sw(rsp, "9100", "ChangeKey")
            log.info("✅ ChangeKey OK")
            return _apdu(0x5A, EMONEY_AID)
        q.append(("SelectApp(MON) re-select", reselect))

        def derived_auth1(rsp):
            _check_sw(rsp, "9100", "SelectApp re-select")
            return _apdu(0x71, bytes([0x00]))
        q.append(("AuthEV2First(derived)", derived_auth1))

        def derived_auth2(rsp):
            _check_sw(rsp, "91AF", "AuthEV2First(derived)")
            return _apdu(0xAF, self._derived_sam.auth_step2(_data(rsp)))
        q.append(("AdditionalFrame(derived)", derived_auth2))

        def derived_verify_create(rsp):
            _check_sw(rsp, "9100", "AdditionalFrame(derived)")
            if not self._derived_sam.auth_verify(_data(rsp)):
                raise ValueError("Derived key auth GAGAL — key derivation error?")
            log.info("✅ Derived key auth OK")
            file_data = (
                bytes([BALANCE_FILE_ID, 0x03]) +   # FileNo, CommMode=Full
                bytes([0x00, 0x00]) +               # AccessRights: key 0 semua
                BALANCE_LOWER_LIMIT.to_bytes(4, "little") +
                BALANCE_UPPER_LIMIT.to_bytes(4, "little") +
                BALANCE_INITIAL.to_bytes(4, "little") +
                bytes([0x00])                       # LimitedCredit: disabled
            )
            return _apdu(0xCC, file_data)
        q.append(("CreateValueFile(ID=01)", derived_verify_create))

        def final_check(rsp):
            _check_sw(rsp, "9100", "CreateValueFile")
            log.info(f"✅ SELESAI uid={self.uid} AID={_hex(EMONEY_AID)}")
            self.done = True
            return None
        q.append(("DONE", final_check))

    def next_apdu(self, card_response: str | None = None) -> str | None:
        if self.done or self.step_idx >= len(self._queue):
            self.done = True
            return None
        try:
            desc, fn      = self._queue[self.step_idx]
            self.step_idx += 1
            self.desc     = desc
            log.info(f"  Step {self.step_idx}: {desc}")
            apdu = fn(card_response)
            if apdu is None:
                self.done = True
            return apdu
        except Exception as e:
            self.error = str(e)
            log.error(f"Error step {self.step_idx} [{self.desc}]: {e}")
            self.done  = True
            return None


# ─── Session store ────────────────────────────────────────────────────────────
_perso_sessions: dict[str, PersonalizationSession] = {}


def handle_perso_start(req: dict) -> dict:
    uid = req.get("uid", "").upper().replace(" ", "").replace(":", "")
    if len(uid) != 16:
        return {"status": "error", "msg": f"UID harus 16 hex char: '{uid}'"}

    sid  = str(uuid.uuid4())[:8]
    sess = PersonalizationSession(uid)
    _perso_sessions[sid] = sess

    apdu = sess.next_apdu(None)
    if apdu is None:
        return {"status": "error", "msg": sess.error or "Session init gagal"}

    log.info(f"perso_start uid={uid} sid={sid} apdu={apdu}")
    return {"status": "ok", "session_id": sid, "apdu": apdu,
            "step": sess.step_idx, "desc": sess.desc}


def handle_perso_step(req: dict) -> dict:
    sid      = req.get("session_id", "")
    card_rsp = req.get("card_response", "").upper().replace(" ", "")

    sess = _perso_sessions.get(sid)
    if sess is None:
        return {"status": "error", "msg": f"Session '{sid}' tidak ditemukan"}

    if sess.done:
        _perso_sessions.pop(sid, None)
        return {"status": "done", "msg": "Personalisasi sudah selesai"}

    apdu = sess.next_apdu(card_rsp)

    if sess.error:
        _perso_sessions.pop(sid, None)
        return {"status": "error", "msg": sess.error}

    if apdu is None or sess.done:
        _perso_sessions.pop(sid, None)
        return {"status": "done", "msg": f"✅ Kartu {sess.uid} berhasil dipersonalisasi"}

    return {"status": "ok", "apdu": apdu, "step": sess.step_idx, "desc": sess.desc}


# ─── Patch handler.py ─────────────────────────────────────────────────────────
#   from personalize import handle_perso_start, handle_perso_step
#   if cmd == "perso_start": return handle_perso_start(req)
#   if cmd == "perso_step":  return handle_perso_step(req)


# ─── Self-test ────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(name)s  %(message)s")
    uid  = "04A3A16A60209000"
    sess = PersonalizationSession(uid)

    print(f"\nUID         : {uid}")
    print(f"Derived key : {_hex(sess._derived)}")
    print(f"Total steps : {len(sess._queue)}\n")

    apdu = sess.next_apdu(None)
    print(f"  Step 1 [{sess.desc}]:\n    TX → {apdu}\n")

    apdu = sess.next_apdu("9100")   # CreateApp OK
    print(f"  Step 2 [{sess.desc}]:\n    TX → {apdu}\n")

    apdu = sess.next_apdu("9100")   # SelectApp OK
    print(f"  Step 3 [{sess.desc}]:\n    TX → {apdu}\n")

    print("  (Step 4+ butuh enc_rnd_b dari kartu nyata)")