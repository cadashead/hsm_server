"""
EMoneyHandler - dispatch semua command dari EDC SPECTRA S1
Command yang didukung:
  auth_step1  : mulai autentikasi DESFire EV3
  auth_step2  : balas challenge dari kartu
  auth_verify : verifikasi final, buat sesi
  topup       : isi saldo (encrypt + mac untuk WriteData)
  debit       : kurangi saldo
  balance     : baca saldo (decrypt)
  history     : rekam transaksi
  session_end : tutup sesi
"""

import uuid
import time
import json
import logging
import threading
import sqlite3
from crypto_engine import DESFireSAM
from personalize import handle_perso_start, handle_perso_step


log = logging.getLogger(__name__)

DB_PATH = "emoney.db"
_db_lock = threading.Lock()


# ─── Database ────────────────────────────────────────────────────────────────

def _get_db():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def _init_db():
    with _get_db() as conn:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS cards (
            uid         TEXT PRIMARY KEY,
            balance     INTEGER NOT NULL DEFAULT 0,  -- dalam satuan sen (Rp)
            status      TEXT NOT NULL DEFAULT 'active',
            created_at  INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS transactions (
            id          TEXT PRIMARY KEY,
            uid         TEXT NOT NULL,
            type        TEXT NOT NULL,   -- topup | debit | balance
            amount      INTEGER NOT NULL,
            balance_before INTEGER,
            balance_after  INTEGER,
            terminal_id TEXT,
            timestamp   INTEGER NOT NULL,
            status      TEXT NOT NULL DEFAULT 'success'
        );
        """)
    log.info("Database initialized")


_init_db()


def _get_card(uid: str) -> dict | None:
    with _db_lock:
        with _get_db() as conn:
            row = conn.execute("SELECT * FROM cards WHERE uid=?", (uid,)).fetchone()
            return dict(row) if row else None


def _upsert_card(uid: str):
    with _db_lock:
        with _get_db() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO cards(uid, balance, created_at) VALUES(?,?,?)",
                (uid, 0, int(time.time()))
            )


def _update_balance(uid: str, new_balance: int):
    with _db_lock:
        with _get_db() as conn:
            conn.execute("UPDATE cards SET balance=? WHERE uid=?", (new_balance, uid))


def _record_transaction(uid: str, tx_type: str, amount: int, bal_before: int,
                        bal_after: int, terminal_id: str):
    with _db_lock:
        with _get_db() as conn:
            conn.execute(
                """INSERT INTO transactions
                   (id,uid,type,amount,balance_before,balance_after,terminal_id,timestamp)
                   VALUES(?,?,?,?,?,?,?,?)""",
                (str(uuid.uuid4()), uid, tx_type, amount,
                 bal_before, bal_after, terminal_id, int(time.time()))
            )


# ─── Session store (in-memory) ──────────────────────────────────────────────

_sessions: dict[str, dict] = {}   # session_id -> {sam, uid, cmd_counter}
_session_lock = threading.Lock()


def _new_session(uid: str, sam: DESFireSAM) -> str:
    sid = str(uuid.uuid4())
    with _session_lock:
        _sessions[sid] = {"sam": sam, "uid": uid, "cmd_counter": 0}
    return sid


def _get_session(sid: str) -> dict | None:
    with _session_lock:
        return _sessions.get(sid)


def _end_session(sid: str):
    with _session_lock:
        _sessions.pop(sid, None)


# ─── Handler ─────────────────────────────────────────────────────────────────

class EMoneyHandler:
    """
    State-machine per koneksi TCP.
    Setiap klien (EDC) mendapat instance baru.
    """

    def __init__(self):
        self._pending_sam: DESFireSAM | None = None
        self._pending_uid: str | None = None

    def dispatch(self, req: dict) -> dict:
        cmd = req.get("cmd", "")
        try:
            if cmd == "auth_step1":   return self._auth_step1(req)
            if cmd == "auth_step2":   return self._auth_step2(req)
            if cmd == "auth_verify":  return self._auth_verify(req)
            if cmd == "topup":        return self._topup(req)
            if cmd == "debit":        return self._debit(req)
            if cmd == "balance":      return self._balance(req)
            if cmd == "history":      return self._history(req)
            if cmd == "session_end":  return self._session_end(req)
            if cmd == "perso_start": return handle_perso_start(req)
            if cmd == "perso_step":  return handle_perso_step(req)            
            return _err(f"Unknown command: {cmd}")
        except Exception as e:
            log.exception(f"Handler error [{cmd}]: {e}")
            return _err(str(e))

    # ── Auth Step 1 ──────────────────────────────────────────────────────────
    def _auth_step1(self, req: dict) -> dict:
        uid_hex = req.get("uid", "")
        key_index = req.get("key_index", 0)
        if not uid_hex:
            return _err("Missing uid")

        uid = bytes.fromhex(uid_hex)
        sam = DESFireSAM()
        enc_rnd_a = sam.auth_step1(uid, key_index)
        self._pending_sam = sam
        self._pending_uid = uid_hex

        _upsert_card(uid_hex)  # registrasi otomatis kartu baru
        return {"status": "ok", "enc_rnd_a": enc_rnd_a.hex()}

    # ── Auth Step 2 ──────────────────────────────────────────────────────────
    def _auth_step2(self, req: dict) -> dict:
        enc_rnd_b_hex = req.get("enc_rnd_b", "")
        if not self._pending_sam or not enc_rnd_b_hex:
            return _err("No pending auth or missing enc_rnd_b")

        enc_rnd_b = bytes.fromhex(enc_rnd_b_hex)
        response = self._pending_sam.auth_step2(enc_rnd_b)
        if response is None:
            return _err("auth_step2 failed")
        return {"status": "ok", "response": response.hex()}

    # ── Auth Verify ──────────────────────────────────────────────────────────
    def _auth_verify(self, req: dict) -> dict:
        enc_rnd_a_hex = req.get("enc_rnd_a_card", "")
        if not self._pending_sam or not enc_rnd_a_hex:
            return _err("No pending auth or missing enc_rnd_a_card")

        ok = self._pending_sam.auth_verify(bytes.fromhex(enc_rnd_a_hex))
        if not ok:
            self._pending_sam = None
            return _err("Authentication failed - RndA mismatch")

        sid = _new_session(self._pending_uid, self._pending_sam)
        self._pending_sam = None
        self._pending_uid = None
        return {"status": "ok", "session_id": sid}

    # ── Top Up ───────────────────────────────────────────────────────────────
    def _topup(self, req: dict) -> dict:
        sid = req.get("session_id", "")
        amount_sen = req.get("amount", 0)   # dalam sen Rupiah
        terminal_id = req.get("terminal_id", "UNKNOWN")
        sess = _get_session(sid)
        if not sess:
            return _err("Invalid session")
        if amount_sen <= 0 or amount_sen > 100_000_000:  # max Rp 1.000.000
            return _err("Invalid amount")

        card = _get_card(sess["uid"])
        if not card or card["status"] != "active":
            return _err("Card not found or inactive")

        bal_before = card["balance"]
        bal_after = bal_before + amount_sen
        if bal_after > 200_000_000:   # max saldo Rp 2.000.000
            return _err("Saldo melebihi batas maksimum Rp 2.000.000")

        # Enkripsi payload saldo baru untuk WriteData ke kartu
        counter = sess["cmd_counter"]
        payload = bal_after.to_bytes(4, "little")
        ct, mac = sess["sam"].encrypt_data(payload, counter)
        sess["cmd_counter"] += 1

        _update_balance(sess["uid"], bal_after)
        _record_transaction(sess["uid"], "topup", amount_sen, bal_before, bal_after, terminal_id)

        return {
            "status": "ok",
            "ciphertext": ct.hex(),
            "mac": mac.hex(),
            "balance_after": bal_after
        }

    # ── Debit ────────────────────────────────────────────────────────────────
    def _debit(self, req: dict) -> dict:
        sid = req.get("session_id", "")
        amount_sen = req.get("amount", 0)
        terminal_id = req.get("terminal_id", "UNKNOWN")
        sess = _get_session(sid)
        if not sess:
            return _err("Invalid session")
        if amount_sen <= 0:
            return _err("Invalid amount")

        card = _get_card(sess["uid"])
        if not card or card["status"] != "active":
            return _err("Card not found or inactive")

        bal_before = card["balance"]
        if bal_before < amount_sen:
            return _err("Saldo tidak cukup")

        bal_after = bal_before - amount_sen
        counter = sess["cmd_counter"]
        payload = bal_after.to_bytes(4, "little")
        ct, mac = sess["sam"].encrypt_data(payload, counter)
        sess["cmd_counter"] += 1

        _update_balance(sess["uid"], bal_after)
        _record_transaction(sess["uid"], "debit", amount_sen, bal_before, bal_after, terminal_id)

        return {
            "status": "ok",
            "ciphertext": ct.hex(),
            "mac": mac.hex(),
            "balance_after": bal_after
        }

    # ── Balance ──────────────────────────────────────────────────────────────
    def _balance(self, req: dict) -> dict:
        sid = req.get("session_id", "")
        sess = _get_session(sid)
        if not sess:
            return _err("Invalid session")

        card = _get_card(sess["uid"])
        if not card:
            return _err("Card not found")

        return {
            "status": "ok",
            "balance": card["balance"],
            "uid": sess["uid"]
        }

    # ── History ──────────────────────────────────────────────────────────────
    def _history(self, req: dict) -> dict:
        sid = req.get("session_id", "")
        limit = min(req.get("limit", 10), 50)
        sess = _get_session(sid)
        if not sess:
            return _err("Invalid session")

        with _db_lock:
            with _get_db() as conn:
                rows = conn.execute(
                    """SELECT type,amount,balance_before,balance_after,terminal_id,timestamp
                       FROM transactions WHERE uid=? ORDER BY timestamp DESC LIMIT ?""",
                    (sess["uid"], limit)
                ).fetchall()
        return {
            "status": "ok",
            "transactions": [dict(r) for r in rows]
        }

    # ── Session End ──────────────────────────────────────────────────────────
    def _session_end(self, req: dict) -> dict:
        sid = req.get("session_id", "")
        _end_session(sid)
        return {"status": "ok", "message": "Session closed"}


def _err(msg: str) -> dict:
    return {"status": "error", "message": msg}
