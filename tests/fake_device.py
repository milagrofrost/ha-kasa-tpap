"""A fake TPAP device: the device side of SPAKE2+ plus an encrypted SMART API.

Used to test the client end to end without hardware. It plays the verifier:
it knows w and h*G derived from the account password, never the password.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import struct
from typing import Any

from aiohttp import web

from custom_components.kasa_tpap import tpap as tp

OWNER_EMAIL = "owner@example.com"
PASSWORD = "correct horse"
MAC = "0c:ef:15:aa:bb:cc"


class FakeTpapDevice:
    """State and handlers for one simulated device."""

    def __init__(self, *, password: str = PASSWORD, iterations: int = 3000) -> None:
        creds = hashlib.sha1(password.encode()).hexdigest().encode()  # passwd_id 2
        self.salt = secrets.token_bytes(16)
        self.iterations = iterations
        self.w, h = tp.derive_w_h(creds, self.salt, iterations)
        self.hG = h * tp._G
        self.device_on = True
        self.failed_logins = 0
        self.max_attempts = 15
        self.logins = 0
        self.requests: list[dict[str, Any]] = []
        self.expire_next_request = False
        # Fault injection: "malformed_register", "chacha", "bad_dev_confirm",
        # "no_session", "register_error", "ds_plain_error", "ds_http_500",
        # "ds_garbage", "ds_session_lost_encrypted"
        self.fault: str | None = None
        self._pending: dict[str, Any] | None = None
        self._sessions: dict[str, tuple[tp.TpapSession, int]] = {}

    # -- app -------------------------------------------------------------

    def app(self) -> web.Application:
        app = web.Application()
        app.router.add_post("/", self._login)
        app.router.add_post("/{stok}/ds", self._ds)
        return app

    @staticmethod
    def _ok(result: dict[str, Any]) -> web.Response:
        return web.json_response({"error_code": 0, "result": result})

    def _locked(self) -> bool:
        return self.failed_logins >= self.max_attempts

    async def _login(self, request: web.Request) -> web.Response:
        body = await request.json()
        params = body["params"]
        if self._locked():
            return web.json_response(
                {"error_code": -1501, "error_info": {"lockedMinute": 30, "remainAttempts": 0}}
            )
        if params["sub_method"] == "pake_register":
            return self._register(params)
        if params["sub_method"] == "pake_share":
            return self._share(params)
        return web.json_response({"error_code": -1002})

    def _register(self, params: dict[str, Any]) -> web.Response:
        if self.fault == "register_error":
            return web.json_response({"error_code": -1002})
        if self.fault == "malformed_register":
            return self._ok({"sub_method": "pake_register", "cipher_suites": 1})
        if self.fault == "non_json":
            return web.Response(text="<html>200 OK</html>")
        assert params["username"] == hashlib.md5(b"admin").hexdigest()
        assert params["passcode_type"] == "userpw"
        y = secrets.randbelow(tp._ORDER - 1) + 1
        n_point = tp._point_from_sec1(tp._N_SEC1)
        r_point = y * tp._G + self.w * n_point
        dev_random = secrets.token_bytes(32)
        self._pending = {
            "y": y,
            "R": tp._sec1_uncompressed(r_point),
            "user_random": base64.b64decode(params["user_random"]),
            "dev_random": dev_random,
        }
        return self._ok(
            {
                "sub_method": "pake_register",
                "extra_crypt": {"type": "password_shadow", "params": {"passwd_id": 2}},
                "encryption": "chacha20_poly1305" if self.fault == "chacha" else "aes_128_ccm",
                "dev_random": base64.b64encode(dev_random).decode(),
                "dev_salt": base64.b64encode(self.salt).decode(),
                "dev_share": base64.b64encode(self._pending["R"]).decode(),
                "cipher_suites": 1,
                "iterations": self.iterations,
            }
        )

    def _share(self, params: dict[str, Any]) -> web.Response:
        p = self._pending
        assert p is not None, "pake_share before pake_register"
        self._pending = None
        l_enc = base64.b64decode(params["user_share"])
        l_point = tp._point_from_sec1(l_enc)
        m_point = tp._point_from_sec1(tp._M_SEC1)
        n_point = tp._point_from_sec1(tp._N_SEC1)
        z = p["y"] * (l_point + (-(self.w * m_point)))
        v = p["y"] * self.hG
        ctx = hashlib.sha256(b"PAKE V1" + p["user_random"] + p["dev_random"]).digest()
        transcript = b"".join(
            tp._lp(x)
            for x in (
                ctx,
                b"",
                b"",
                tp._sec1_uncompressed(m_point),
                tp._sec1_uncompressed(n_point),
                l_enc,
                p["R"],
                tp._sec1_uncompressed(z),
                tp._sec1_uncompressed(v),
                self.w.to_bytes(32, "big"),
            )
        )
        th = hashlib.sha256(transcript).digest()
        keys = tp._hkdf("sha256", th, salt=b"\0" * 32, info=b"ConfirmationKeys", length=64)
        shared = tp._hkdf("sha256", th, salt=b"\0" * 32, info=b"SharedKey", length=32)
        expected_user = hmac.new(keys[:32], p["R"], hashlib.sha256).digest()
        if not hmac.compare_digest(expected_user, base64.b64decode(params["user_confirm"])):
            self.failed_logins += 1
            return web.json_response(
                {
                    "error_code": -1501,
                    "error_info": {"remainAttempts": self.max_attempts - self.failed_logins},
                }
            )
        self.failed_logins = 0
        self.logins += 1
        stok = secrets.token_hex(8)
        start_seq = secrets.randbelow(1000)
        self._sessions[stok] = (tp.TpapSession(shared, start_seq), start_seq)
        dev_confirm = hmac.new(keys[32:], l_enc, hashlib.sha256).digest()
        if self.fault == "bad_dev_confirm":
            dev_confirm = bytes(32)
        result: dict[str, Any] = {
            "dev_confirm": base64.b64encode(dev_confirm).decode(),
            "stok": stok,
            "start_seq": start_seq,
        }
        if self.fault == "no_session":
            del result["stok"]
        return self._ok(result)

    async def _ds(self, request: web.Request) -> web.Response:
        stok = request.match_info["stok"].removeprefix("stok=")
        if stok not in self._sessions or self.expire_next_request:
            self.expire_next_request = False
            self._sessions.pop(stok, None)
            return web.json_response({"error_code": -40401})
        if self.fault == "ds_plain_error":
            return web.json_response({"error_code": -1}, status=200)
        if self.fault == "ds_http_500":
            return web.Response(status=500, body=b"\x00\x01binary")
        if self.fault == "ds_garbage":
            return web.Response(body=b"\x00\x00\x00\x01" + bytes(40))
        session, _ = self._sessions[stok]
        payload = await request.read()
        seq = struct.unpack(">I", payload[:4])[0]
        req = json.loads(session.decrypt(payload))
        self.requests.append(req)
        method = req["method"]
        if self.fault == "ds_session_lost_encrypted":
            self.fault = None
            self._sessions.pop(stok, None)
            reply_lost = json.dumps({"error_code": -40401}).encode()
            ct = session._aead.encrypt(session._nonce(seq), reply_lost, None)
            return web.Response(body=struct.pack(">I", seq) + ct)
        if method == "get_device_info":
            reply: dict[str, Any] = {
                "error_code": 0,
                "result": {
                    "device_on": self.device_on,
                    "model": "HS200",
                    "nickname": base64.b64encode(b"basement").decode(),
                    "fw_ver": "1.4.0 Build 260910 Rel.183540",
                    "hw_ver": "5.26",
                    "mac": MAC.replace(":", "-").upper(),
                },
            }
        elif method == "set_device_info":
            self.device_on = bool(req["params"]["device_on"])
            reply = {"error_code": 0}
        else:
            reply = {"error_code": -1002}
        body = json.dumps(reply).encode()
        ct = session._aead.encrypt(session._nonce(seq), body, None)
        return web.Response(body=struct.pack(">I", seq) + ct)
