"""Minimal TPAP client for TP-Link Kasa/Tapo devices over plain HTTP.

TPAP is the login newer TP-Link firmware uses instead of KLAP. It is a
SPAKE2+ exchange on P-256 followed by an AES-CCM encrypted session:

1. pake_register: send a random value; the device answers with its own
   random, a salt, an iteration count, its SPAKE2+ share and how the
   password must be encoded (``extra_crypt``). Nothing is proven yet.
2. pake_share: send our share and confirmation; the device answers with its
   confirmation, a session token (``stok``) and a start sequence number.
   A rejected pake_share counts toward the device's lockout, so this client
   never retries it on its own.
3. Requests are POSTed to ``/stok=<stok>/ds`` as a 4-byte big-endian
   sequence number followed by AES-CCM ciphertext.

Protocol details follow the python-kasa ``feature/tpap`` work (GPL-3.0) by
ZeliardM; this is an independent, reduced implementation that only covers
plain-HTTP devices (tls 0, no DAC attestation) using the account password
(pake 2) on P-256 cipher suites.
"""

from __future__ import annotations

import asyncio
import base64
from dataclasses import dataclass, field
import hashlib
import hmac
import json
import logging
import secrets
import struct
import time
from typing import Any
import uuid

import aiohttp
from cryptography.hazmat.primitives import cmac, hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import algorithms
from cryptography.hazmat.primitives.ciphers.aead import AESCCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from ecdsa import NIST256p, ellipticcurve

_LOGGER = logging.getLogger(__name__)

DISCOVERY_PORT = 20002
# Bare TP-Link discovery header; devices answer it without the RSA key body.
DISCOVERY_PACKET = bytes.fromhex("020000010000000000000000463cb5d3")

MAX_PAKE_ITERATIONS = 100_000
SESSION_LOST_CODES = frozenset({-2402, -2101, -40420, -40421, -40401})

# SPAKE2+ P-256 constants M and N (RFC 9383)
_M_SEC1 = bytes.fromhex("02886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f")
_N_SEC1 = bytes.fromhex("03d8bbd6c639c62937b04d997f38c3770719c629d7014d49a24b4f98baa1292b49")
_CURVE = NIST256p.curve
_G = NIST256p.generator
_ORDER = int(_G.order())
_P256_SUITES = {
    1: ("sha256", False),
    2: ("sha512", False),
    8: ("sha256", True),
    9: ("sha512", True),
}


class TpapError(Exception):
    """A TPAP request or login failed."""

    def __init__(self, msg: str, error_code: int | None = None) -> None:
        super().__init__(msg)
        self.error_code = error_code


class TpapAuthError(TpapError):
    """Credentials were rejected. Do not retry automatically (lockout)."""


class TpapLockedError(TpapAuthError):
    """The device is locked out after too many failed logins."""


class _SessionLost(TpapError):
    """The device dropped the session; log in again."""


# --------------------------------------------------------------------------
# Discovery
# --------------------------------------------------------------------------


@dataclass
class DiscoveryInfo:
    """What a device announces on UDP 20002 without logging in."""

    raw: dict[str, Any]
    mac: str = ""
    model: str = ""
    device_type: str = ""
    owner: str = ""
    encrypt_type: str = ""
    tpap: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_result(cls, result: dict[str, Any]) -> DiscoveryInfo:
        scheme = result.get("mgt_encrypt_schm") or {}
        return cls(
            raw=result,
            mac=str(result.get("mac") or "").replace("-", ":").lower(),
            model=str(result.get("device_model") or ""),
            device_type=str(result.get("device_type") or ""),
            owner=str(result.get("owner") or ""),
            encrypt_type=str(scheme.get("encrypt_type") or ""),
            tpap=result.get("tpap") or {},
        )

    def unsupported_reason(self) -> str | None:
        """Return why this client cannot log in, or None if it can."""
        if self.encrypt_type.upper() != "TPAP":
            return f"device uses {self.encrypt_type or 'unknown'} encryption, not TPAP"
        if int(self.tpap.get("tls") or 0) != 0:
            return "device requires TLS, which this client does not implement"
        if 2 not in (self.tpap.get("pake") or []):
            return f"device does not accept the account password (pake {self.tpap.get('pake')})"
        if self.tpap.get("dac"):
            return "device requires DAC attestation, which this client does not implement"
        return None


def _parse_discovery(data: bytes) -> DiscoveryInfo | None:
    """Parse a 20002 reply (16-byte header + JSON), or None if unreadable."""
    try:
        reply = json.loads(data[16:].decode())
        info = DiscoveryInfo.from_result(reply["result"])
    except (ValueError, KeyError, TypeError, UnicodeDecodeError):
        return None
    return info if info.mac else None


async def async_scan(
    targets: list[str], listen_seconds: float = 3.0
) -> dict[str, tuple[str, DiscoveryInfo]]:
    """Send the discovery packet to each target (broadcast or unicast).

    Returns {lowercase colon MAC: (ip, DiscoveryInfo)} for every reply.
    Only devices on the newer SMART/TPAP stack answer on UDP 20002; older
    Kasa devices answer the legacy port 9999 and are left to the core
    tplink integration.
    """
    loop = asyncio.get_running_loop()
    found: dict[str, tuple[str, DiscoveryInfo]] = {}

    class _Proto(asyncio.DatagramProtocol):
        def datagram_received(self, data: bytes, addr: Any) -> None:
            if (info := _parse_discovery(data)) is not None:
                found[info.mac] = (addr[0], info)

        def error_received(self, exc: Exception) -> None:
            # ICMP port-unreachable from hosts that are not TP-Link devices
            _LOGGER.debug("Discovery socket error: %s", exc)

    try:
        transport, _ = await loop.create_datagram_endpoint(
            _Proto, local_addr=("0.0.0.0", 0), allow_broadcast=True
        )
    except OSError as exc:
        raise TpapError(f"Could not open discovery socket: {exc}") from exc
    unicast = len(targets) == 1 and not targets[0].endswith(".255")
    try:
        rounds = 3
        for _ in range(rounds):
            for target in targets:
                try:
                    transport.sendto(DISCOVERY_PACKET, (target, DISCOVERY_PORT))
                except OSError as exc:
                    _LOGGER.debug("Discovery send to %s failed: %s", target, exc)
            await asyncio.sleep(listen_seconds / rounds)
            if unicast and any(ip == targets[0] for ip, _ in found.values()):
                break
    finally:
        transport.close()
    return found


async def async_discover(host: str, listen_seconds: float = 3.0) -> DiscoveryInfo:
    """Ask one device for its discovery info on UDP 20002."""
    found = await async_scan([host], listen_seconds)
    for ip, info in found.values():
        if ip == host:
            return info
    raise TpapError(f"No discovery reply from {host}")


# --------------------------------------------------------------------------
# Crypto
# --------------------------------------------------------------------------


def _md5_hex(value: str) -> str:
    return hashlib.md5(value.encode()).hexdigest()  # noqa: S324


def account_matches_owner(username: str, owner: str) -> bool:
    """Whether a TP-Link account is the one a device announces as its owner.

    Discovery gives the MD5 of the owning account name; accounts registered
    with a phone number log in locally as <number>@tplink.id.
    """
    if not owner or not username:
        return False
    name = username.strip()
    names = {name, name.lower()}
    if "@" not in name:
        names |= {f"{n}@tplink.id" for n in list(names)}
    return owner.lower() in {_md5_hex(n) for n in names}


def encode_password(
    extra_crypt: dict[str, Any] | None, username: str, password: str, mac: str
) -> str:
    """Encode the password the way the device's ``extra_crypt`` asks."""
    if not extra_crypt or not isinstance(extra_crypt.get("params"), dict):
        return f"{username}/{password}" if username else password

    crypt_type = str(extra_crypt.get("type") or "").lower()
    params = extra_crypt["params"]
    if crypt_type == "password_shadow":
        passwd_id = int(params.get("passwd_id", 0))
        if passwd_id == 2:
            return hashlib.sha1(password.encode()).hexdigest()  # noqa: S324
        if passwd_id == 3:
            mac12 = mac.replace(":", "").replace("-", "")
            if not username or len(mac12) != 12:
                return password
            mac_fmt = ":".join(mac12[i : i + 2] for i in range(0, 12, 2)).upper()
            return hashlib.sha1(  # noqa: S324
                (_md5_hex(username) + "_" + mac_fmt).encode()
            ).hexdigest()
        if passwd_id == 0:
            return password
        raise TpapError(f"Unsupported password_shadow passwd_id {passwd_id}")
    if crypt_type == "password_sha_with_salt":
        hint = "admin" if int(params.get("sha_name", -1)) == 0 else "user"
        salt = base64.b64decode(str(params.get("sha_salt") or "")).decode()
        return hashlib.sha256((hint + salt + password).encode()).hexdigest()
    raise TpapError(f"Unsupported extra_crypt type {crypt_type!r}")


def _point_from_sec1(data: bytes) -> ellipticcurve.Point:
    # cryptography validates the point is on the curve
    nums = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), data).public_numbers()
    return ellipticcurve.Point(_CURVE, nums.x, nums.y, _ORDER)


def _sec1_uncompressed(point: Any) -> bytes:
    if point == ellipticcurve.INFINITY:
        raise TpapError("SPAKE2+ produced the point at infinity")
    return b"\x04" + int(point.x()).to_bytes(32, "big") + int(point.y()).to_bytes(32, "big")


def _lp(value: bytes) -> bytes:
    return len(value).to_bytes(8, "little") + value


def _hkdf(algorithm: str, ikm: bytes, *, salt: bytes, info: bytes, length: int) -> bytes:
    algo = hashes.SHA512() if algorithm == "sha512" else hashes.SHA256()
    return HKDF(algorithm=algo, length=length, salt=salt, info=info).derive(ikm)


def derive_w_h(credentials: bytes, salt: bytes, iterations: int) -> tuple[int, int]:
    """PBKDF2 the encoded password into the SPAKE2+ scalars w and h."""
    half = 40  # 32-byte hash + 8, as for P-256
    derived = hashlib.pbkdf2_hmac("sha256", credentials, salt, iterations, 2 * half)
    return (
        int.from_bytes(derived[:half], "big") % _ORDER,
        int.from_bytes(derived[half:], "big") % _ORDER,
    )


def spake2p_client(
    credentials: bytes,
    *,
    suite: int,
    salt: bytes,
    iterations: int,
    user_random: bytes,
    dev_random: bytes,
    dev_share: bytes,
    x: int | None = None,
) -> tuple[bytes, bytes, bytes, bytes]:
    """Return (user_share, user_confirm, expected_dev_confirm, shared_key)."""
    if suite not in _P256_SUITES:
        raise TpapError(f"Unsupported TPAP cipher suite {suite}")
    hash_name, use_cmac = _P256_SUITES[suite]
    if not 0 < iterations <= MAX_PAKE_ITERATIONS:
        raise TpapError(f"Unreasonable PBKDF2 iteration count {iterations}")

    m_point, n_point = _point_from_sec1(_M_SEC1), _point_from_sec1(_N_SEC1)
    w, h = derive_w_h(credentials, salt, iterations)
    if x is None:
        x = secrets.randbelow(_ORDER - 1) + 1

    l_point = x * _G + w * m_point
    r_point = _point_from_sec1(dev_share)
    r_prime = r_point + (-(w * n_point))
    z_point = x * r_prime
    v_point = h * r_prime

    l_enc, r_enc = _sec1_uncompressed(l_point), _sec1_uncompressed(r_point)
    digest = hashlib.sha512 if hash_name == "sha512" else hashlib.sha256
    context = digest(b"PAKE V1" + user_random + dev_random).digest()
    transcript = b"".join(
        (
            _lp(context),
            _lp(b""),
            _lp(b""),
            _lp(_sec1_uncompressed(m_point)),
            _lp(_sec1_uncompressed(n_point)),
            _lp(l_enc),
            _lp(r_enc),
            _lp(_sec1_uncompressed(z_point)),
            _lp(_sec1_uncompressed(v_point)),
            _lp(w.to_bytes(32, "big")),
        )
    )
    t_hash = digest(transcript).digest()
    dlen = len(t_hash)
    mac_len = 16 if use_cmac else dlen
    zero_salt = b"\x00" * dlen
    keys = _hkdf(hash_name, t_hash, salt=zero_salt, info=b"ConfirmationKeys", length=2 * mac_len)
    shared_key = _hkdf(hash_name, t_hash, salt=zero_salt, info=b"SharedKey", length=dlen)
    kc_a, kc_b = keys[:mac_len], keys[mac_len:]

    def _mac(key: bytes, data: bytes) -> bytes:
        if use_cmac:
            c = cmac.CMAC(algorithms.AES(key))
            c.update(data)
            return c.finalize()
        return hmac.new(key, data, digest).digest()

    return l_enc, _mac(kc_a, r_enc), _mac(kc_b, l_enc), shared_key


class TpapSession:
    """An established AES-128-CCM session."""

    def __init__(self, shared_key: bytes, start_seq: int) -> None:
        self._key = _hkdf(
            "sha256",
            shared_key,
            salt=b"tp-kdf-salt-aes128-key",
            info=b"tp-kdf-info-aes128-key",
            length=16,
        )
        self._base_nonce = _hkdf(
            "sha256",
            shared_key,
            salt=b"tp-kdf-salt-aes128-iv",
            info=b"tp-kdf-info-aes128-iv",
            length=12,
        )
        self._aead = AESCCM(self._key, tag_length=16)
        self.seq = start_seq

    def _nonce(self, seq: int) -> bytes:
        return self._base_nonce[:-4] + struct.pack(">I", seq)

    def encrypt(self, plaintext: bytes) -> tuple[bytes, int]:
        seq = self.seq
        self.seq = (seq + 1) & 0xFFFFFFFF
        return struct.pack(">I", seq) + self._aead.encrypt(self._nonce(seq), plaintext, None), seq

    def decrypt(self, payload: bytes) -> bytes:
        if len(payload) < 4 + 16:
            raise TpapError("TPAP response too short")
        seq = struct.unpack(">I", payload[:4])[0]
        return self._aead.decrypt(self._nonce(seq), payload[4:], None)


# --------------------------------------------------------------------------
# Client
# --------------------------------------------------------------------------


class TpapClient:
    """Log in to a TPAP device and send it SMART protocol requests."""

    def __init__(
        self,
        session: aiohttp.ClientSession,
        host: str,
        username: str,
        password: str,
        *,
        port: int = 80,
        mac: str = "",
        owner: str = "",
        timeout: float = 10.0,
    ) -> None:
        self._http = session
        self.host = host
        self._username = username
        self._password = password
        self._base = f"http://{host}:{port}"
        self._mac = mac
        self._owner = owner.lower()
        self._timeout = aiohttp.ClientTimeout(total=timeout)
        self._session: TpapSession | None = None
        self._ds_url: str | None = None
        self._lock = asyncio.Lock()
        self._terminal_uuid = base64.b64encode(
            hashlib.md5(uuid.uuid4().bytes).digest()  # noqa: S324
        ).decode()

    # -- login -------------------------------------------------------------

    def _check_owner(self) -> None:
        """Refuse to spend a lockout attempt on a device another account owns."""
        if not self._owner or not self._username:
            return
        if not account_matches_owner(self._username, self._owner):
            raise TpapAuthError(
                f"{self.host} is bound to a different TP-Link account than {self._username.strip()}"
            )

    async def _login_step(self, params: dict[str, Any], step: str) -> dict[str, Any]:
        try:
            async with self._http.post(
                f"{self._base}/",
                json={"method": "login", "params": params},
                timeout=self._timeout,
            ) as resp:
                status = resp.status
                body = await resp.read()
        except (
            aiohttp.ClientError,
            TimeoutError,
            RuntimeError,
        ) as exc:  # RuntimeError: session closed at shutdown
            raise TpapError(f"{step} to {self.host} failed: {exc!r}") from exc
        try:
            data = json.loads(body)
        except ValueError as exc:
            raise TpapError(
                f"{step}: {self.host} answered HTTP {status} with non-JSON {body[:80]!r}"
            ) from exc

        code = data.get("error_code", 0)
        if code == 0:
            result = data.get("result")
            if not isinstance(result, dict):
                raise TpapError(f"{step}: reply has no result object")
            return result

        info = data.get("error_info") if isinstance(data.get("error_info"), dict) else {}
        locked = int(info.get("lockedMinute") or 0)
        remain = info.get("remainAttempts")
        if locked > 0 or remain == 0:
            raise TpapLockedError(
                f"{self.host} is locked after failed logins"
                + (f"; retry in {locked} minutes" if locked else ""),
                code,
            )
        if step == "pake_share":
            left = f" ({remain} attempts left before lockout)" if remain is not None else ""
            raise TpapAuthError(f"{self.host} rejected the credentials, error {code}{left}", code)
        raise TpapError(f"{step} on {self.host} failed with error {code}", code)

    async def login(self) -> None:
        """Run pake_register and pake_share and open a session."""
        self._session = None
        self._ds_url = None
        if not self._password:
            raise TpapAuthError("No password configured")
        self._check_owner()

        user_random = secrets.token_bytes(32)
        reg = await self._login_step(
            {
                "sub_method": "pake_register",
                "username": _md5_hex("admin"),
                "user_random": base64.b64encode(user_random).decode(),
                "cipher_suites": [1],
                "encryption": ["aes_128_ccm"],
                "passcode_type": "userpw",
            },
            "pake_register",
        )
        try:
            suite = int(reg["cipher_suites"])
            iterations = int(reg.get("iterations") or 10_000)
            dev_random = base64.b64decode(reg["dev_random"])
            dev_salt = base64.b64decode(reg["dev_salt"])
            dev_share = base64.b64decode(reg["dev_share"])
        except (KeyError, TypeError, ValueError) as exc:
            raise TpapError(f"Malformed pake_register reply: {exc!r}") from exc
        encryption = str(reg.get("encryption") or "").lower().replace("-", "_")
        if encryption != "aes_128_ccm":
            raise TpapError(f"Unsupported session cipher {encryption!r}")

        credentials = encode_password(
            reg.get("extra_crypt"), self._username, self._password, self._mac
        )
        loop = asyncio.get_running_loop()
        try:
            user_share, user_confirm, expected, shared_key = await loop.run_in_executor(
                None,
                lambda: spake2p_client(
                    credentials.encode(),
                    suite=suite,
                    salt=dev_salt,
                    iterations=iterations,
                    user_random=user_random,
                    dev_random=dev_random,
                    dev_share=dev_share,
                ),
            )
        except ValueError as exc:  # dev_share not a valid curve point
            raise TpapError(f"Invalid SPAKE2+ share from {self.host}") from exc

        share = await self._login_step(
            {
                "sub_method": "pake_share",
                "user_share": base64.b64encode(user_share).decode(),
                "user_confirm": base64.b64encode(user_confirm).decode(),
            },
            "pake_share",
        )
        dev_confirm = str(share.get("dev_confirm") or "")
        if not hmac.compare_digest(dev_confirm.encode(), base64.b64encode(expected)):
            # The device accepted us but could not prove it knows the password:
            # not the real device, or a protocol mismatch. Never trust it.
            raise TpapError(f"{self.host} failed to prove the shared key")
        stok = str(share.get("sessionId") or share.get("stok") or "")
        if not stok or share.get("start_seq") is None:
            raise TpapError("pake_share reply has no session")
        self._session = TpapSession(shared_key, int(share["start_seq"]))
        self._ds_url = f"{self._base}/stok={stok}/ds"
        _LOGGER.debug("TPAP session open with %s", self.host)

    # -- requests ----------------------------------------------------------

    async def _send(self, method: str, params: dict[str, Any] | None) -> Any:
        if self._session is None or self._ds_url is None:
            await self.login()
        assert self._session is not None and self._ds_url is not None
        request: dict[str, Any] = {
            "method": method,
            "request_time_milis": round(time.time() * 1000),
            "terminal_uuid": self._terminal_uuid,
        }
        if params:
            request["params"] = params
        payload, _seq = self._session.encrypt(json.dumps(request).encode())
        try:
            async with self._http.post(
                self._ds_url,
                data=payload,
                headers={"Content-Type": "application/octet-stream"},
                timeout=self._timeout,
            ) as resp:
                status = resp.status
                body = await resp.read()
        except (
            aiohttp.ClientError,
            TimeoutError,
            RuntimeError,
        ) as exc:  # RuntimeError: session closed at shutdown
            self._session = None
            raise TpapError(f"Request to {self.host} failed: {exc!r}") from exc

        plain_reply: dict[str, Any] | None
        try:
            plain_reply = json.loads(body)
            if not isinstance(plain_reply, dict):
                plain_reply = None
        except (ValueError, UnicodeDecodeError):
            plain_reply = None

        if plain_reply is not None:
            # Answers are always encrypted; a plain reply is only ever an error.
            code = plain_reply.get("error_code", plain_reply.get("err_code"))
            if code in SESSION_LOST_CODES:
                self._session = None
                raise _SessionLost(f"{self.host} dropped the session ({code})", code)
            self._session = None
            raise TpapError(
                f"{self.host} sent an unencrypted reply (HTTP {status}, code {code})", code
            )
        if status != 200:
            self._session = None
            raise TpapError(f"{self.host} answered HTTP {status}")

        try:
            reply = json.loads(self._session.decrypt(body))
        except Exception as exc:  # InvalidTag, bad JSON
            self._session = None
            raise TpapError(f"Could not decrypt reply from {self.host}") from exc
        code = reply.get("error_code", 0)
        if code in SESSION_LOST_CODES:
            self._session = None
            raise _SessionLost(f"{self.host} dropped the session ({code})", code)
        if code != 0:
            raise TpapError(f"{method} on {self.host} failed with error {code}", code)
        return reply.get("result")

    async def request(self, method: str, params: dict[str, Any] | None = None) -> Any:
        """Send one SMART request, logging in again once if the session expired."""
        async with self._lock:
            try:
                return await self._send(method, params)
            except _SessionLost:
                _LOGGER.debug("Session with %s lost, logging in again", self.host)
                return await self._send(method, params)

    async def get_device_info(self) -> dict[str, Any]:
        result = await self.request("get_device_info")
        if not isinstance(result, dict):
            raise TpapError("get_device_info returned no data")
        return result

    async def set_on(self, on: bool) -> None:
        await self.request("set_device_info", {"device_on": on})


def decode_nickname(value: str | None) -> str | None:
    """SMART devices base64-encode user-set names."""
    if not value:
        return None
    try:
        return base64.b64decode(value, validate=True).decode()
    except (ValueError, UnicodeDecodeError):
        return value
