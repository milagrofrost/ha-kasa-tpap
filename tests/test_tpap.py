"""Tests for the TPAP client library (no Home Assistant needed)."""

from __future__ import annotations

import base64
import hashlib
import json

import aiohttp
from aiohttp.test_utils import TestServer
import pytest

from custom_components.kasa_tpap import tpap as tp

from .fake_device import MAC, OWNER_EMAIL, PASSWORD, FakeTpapDevice

OWNER_HASH = hashlib.md5(OWNER_EMAIL.encode()).hexdigest().upper()


# ---------------------------------------------------------------------------
# pure functions
# ---------------------------------------------------------------------------


def test_encode_password_variants() -> None:
    assert tp.encode_password(None, "u@x", "pw", "") == "u@x/pw"
    assert tp.encode_password(None, "", "pw", "") == "pw"
    assert (
        tp.encode_password({"type": "password_shadow", "params": {"passwd_id": 2}}, "u", "pw", "")
        == hashlib.sha1(b"pw").hexdigest()
    )
    expected3 = hashlib.sha1(
        (hashlib.md5(b"u@x").hexdigest() + "_0C:EF:15:AA:BB:CC").encode()
    ).hexdigest()
    assert (
        tp.encode_password(
            {"type": "password_shadow", "params": {"passwd_id": 3}}, "u@x", "pw", "0CEF15AABBCC"
        )
        == expected3
    )
    salt = base64.b64encode(b"s4lt").decode()
    assert (
        tp.encode_password(
            {"type": "password_sha_with_salt", "params": {"sha_name": 0, "sha_salt": salt}},
            "u",
            "pw",
            "",
        )
        == hashlib.sha256(b"admins4ltpw").hexdigest()
    )
    with pytest.raises(tp.TpapError):
        tp.encode_password({"type": "password_shadow", "params": {"passwd_id": 9}}, "u", "pw", "")
    with pytest.raises(tp.TpapError):
        tp.encode_password({"type": "mystery", "params": {}}, "u", "pw", "")


def test_account_matches_owner() -> None:
    assert tp.account_matches_owner(OWNER_EMAIL.upper(), OWNER_HASH)
    assert not tp.account_matches_owner("someone@else.com", OWNER_HASH)
    assert tp.account_matches_owner("5551234", hashlib.md5(b"5551234@tplink.id").hexdigest())
    assert not tp.account_matches_owner("", OWNER_HASH)
    assert not tp.account_matches_owner(OWNER_EMAIL, "")


@pytest.mark.parametrize("suite", [1, 2, 8, 9])
def test_spake2p_suites_agree_with_each_other(suite: int) -> None:
    """Same inputs and x give the same outputs; wrong password differs."""
    salt, ur, dr = b"s" * 16, b"u" * 32, b"d" * 32
    share = tp._sec1_uncompressed(12345 * tp._G)
    a = tp.spake2p_client(
        b"pw",
        suite=suite,
        salt=salt,
        iterations=10,
        user_random=ur,
        dev_random=dr,
        dev_share=share,
        x=777,
    )
    b = tp.spake2p_client(
        b"pw",
        suite=suite,
        salt=salt,
        iterations=10,
        user_random=ur,
        dev_random=dr,
        dev_share=share,
        x=777,
    )
    c = tp.spake2p_client(
        b"nope",
        suite=suite,
        salt=salt,
        iterations=10,
        user_random=ur,
        dev_random=dr,
        dev_share=share,
        x=777,
    )
    assert a == b
    assert a[1] != c[1]
    assert len(a[0]) == 65


def test_spake2p_rejects_bad_parameters() -> None:
    share = tp._sec1_uncompressed(5 * tp._G)
    kwargs = dict(salt=b"s", user_random=b"u", dev_random=b"d", dev_share=share)
    with pytest.raises(tp.TpapError):
        tp.spake2p_client(b"pw", suite=3, iterations=10, **kwargs)
    with pytest.raises(tp.TpapError):
        tp.spake2p_client(b"pw", suite=1, iterations=10_000_000, **kwargs)
    with pytest.raises(ValueError):
        tp.spake2p_client(
            b"pw",
            suite=1,
            iterations=10,
            salt=b"s",
            user_random=b"u",
            dev_random=b"d",
            dev_share=b"\x04" + b"\x01" * 64,
        )


def test_session_round_trip_and_sequence() -> None:
    key = b"k" * 32
    sender, receiver = tp.TpapSession(key, 0xFFFFFFFF), tp.TpapSession(key, 0)
    payload, seq = sender.encrypt(b"hello")
    assert seq == 0xFFFFFFFF and sender.seq == 0  # wraps
    assert receiver.decrypt(payload) == b"hello"
    with pytest.raises(tp.TpapError):
        receiver.decrypt(b"short")


def test_discovery_info_parsing_and_support() -> None:
    raw = {
        "device_model": "HS200(US)",
        "device_type": "SMART.KASASWITCH",
        "mac": "0C-EF-15-AA-BB-CC",
        "owner": OWNER_HASH,
        "tpap": {"tls": 0, "dac": 0, "pake": [2], "port": 80},
        "mgt_encrypt_schm": {"encrypt_type": "TPAP"},
    }
    info = tp.DiscoveryInfo.from_result(raw)
    assert info.mac == MAC and info.model == "HS200(US)"
    assert info.unsupported_reason() is None
    assert (
        "TLS"
        in tp.DiscoveryInfo.from_result(
            {**raw, "tpap": {**raw["tpap"], "tls": 2}}
        ).unsupported_reason()
    )
    assert (
        "attestation"
        in tp.DiscoveryInfo.from_result(
            {**raw, "tpap": {**raw["tpap"], "dac": 1}}
        ).unsupported_reason()
    )
    assert (
        "pake"
        in tp.DiscoveryInfo.from_result(
            {**raw, "tpap": {**raw["tpap"], "pake": [0]}}
        ).unsupported_reason()
    )
    assert (
        "KLAP"
        in tp.DiscoveryInfo.from_result(
            {**raw, "mgt_encrypt_schm": {"encrypt_type": "KLAP"}}
        ).unsupported_reason()
    )

    packet = b"\x00" * 16 + json.dumps({"result": raw}).encode()
    assert tp._parse_discovery(packet).mac == MAC
    assert tp._parse_discovery(b"\x00" * 16 + b"not json") is None
    assert tp._parse_discovery(b"\x00" * 16 + b'{"result": {}}') is None


def test_decode_nickname() -> None:
    assert tp.decode_nickname(base64.b64encode(b"basement").decode()) == "basement"
    assert tp.decode_nickname("not base64!") == "not base64!"
    assert tp.decode_nickname(None) is None


# ---------------------------------------------------------------------------
# client against the fake device
# ---------------------------------------------------------------------------


@pytest.fixture
async def device(socket_enabled):
    dev = FakeTpapDevice()
    server = TestServer(dev.app())
    await server.start_server()
    dev.server = server
    yield dev
    await server.close()


def _client(session, dev, *, username=OWNER_EMAIL, password=PASSWORD, owner=OWNER_HASH):
    return tp.TpapClient(
        session, dev.server.host, username, password, port=dev.server.port, mac=MAC, owner=owner
    )


async def test_login_read_and_toggle(device) -> None:
    async with aiohttp.ClientSession() as session:
        client = _client(session, device)
        info = await client.get_device_info()
        assert info["device_on"] is True
        assert tp.decode_nickname(info["nickname"]) == "basement"
        await client.set_on(False)
        assert device.device_on is False
        for _ in range(3):
            await client.get_device_info()
    assert device.logins == 1  # one session reused for every request
    assert device.requests[-1]["terminal_uuid"]


async def test_session_expiry_logs_in_again(device) -> None:
    async with aiohttp.ClientSession() as session:
        client = _client(session, device)
        await client.get_device_info()
        device.expire_next_request = True
        assert (await client.get_device_info())["device_on"] is True
    assert device.logins == 2


async def test_wrong_password_is_not_retried(device) -> None:
    async with aiohttp.ClientSession() as session:
        client = _client(session, device, password="wrong")
        with pytest.raises(tp.TpapAuthError, match="14 attempts left"):
            await client.get_device_info()
    assert device.failed_logins == 1  # exactly one lockout attempt spent


async def test_wrong_owner_spends_no_attempt(device) -> None:
    async with aiohttp.ClientSession() as session:
        client = _client(session, device, username="stranger@example.com")
        with pytest.raises(tp.TpapAuthError, match="different TP-Link account"):
            await client.get_device_info()
    assert device.failed_logins == 0


async def test_locked_device(device) -> None:
    device.failed_logins = device.max_attempts
    async with aiohttp.ClientSession() as session:
        with pytest.raises(tp.TpapLockedError, match="30 minutes"):
            await _client(session, device).get_device_info()


async def test_empty_password_never_contacts_device(device) -> None:
    async with aiohttp.ClientSession() as session:
        with pytest.raises(tp.TpapAuthError):
            await _client(session, device, password="").get_device_info()
    assert device.logins == 0 and device.failed_logins == 0


async def test_device_error_code_is_reported(device) -> None:
    async with aiohttp.ClientSession() as session:
        client = _client(session, device)
        with pytest.raises(tp.TpapError, match="-1002"):
            await client.request("no_such_method")


@pytest.mark.parametrize(
    ("fault", "match"),
    [
        ("malformed_register", "Malformed pake_register"),
        ("register_error", "pake_register .* failed with error -1002"),
        ("non_json", "non-JSON"),
        ("chacha", "Unsupported session cipher"),
        ("bad_dev_confirm", "failed to prove the shared key"),
        ("no_session", "no session"),
        ("ds_plain_error", "unencrypted reply"),
        ("ds_http_500", "HTTP 500"),
        ("ds_garbage", "Could not decrypt"),
    ],
)
async def test_device_faults_raise_tpap_error(device, fault, match) -> None:
    device.fault = fault
    async with aiohttp.ClientSession() as session:
        with pytest.raises(tp.TpapError, match=match) as err:
            await _client(session, device).get_device_info()
    assert not isinstance(err.value, tp.TpapAuthError)  # never treated as a bad password
    assert device.failed_logins == 0


async def test_encrypted_session_lost_logs_in_again(device) -> None:
    async with aiohttp.ClientSession() as session:
        client = _client(session, device)
        await client.get_device_info()
        device.fault = "ds_session_lost_encrypted"
        assert (await client.get_device_info())["device_on"] is True
    assert device.logins == 2


class _Responder:
    """A UDP endpoint answering discovery packets like a TPAP device."""

    def __init__(self, raw: dict) -> None:
        self.reply = b"\x02\x00\x00\x01" + b"\x00" * 12 + json.dumps({"result": raw}).encode()

    def connection_made(self, transport) -> None:
        self.transport = transport

    def datagram_received(self, data: bytes, addr) -> None:
        if data == tp.DISCOVERY_PACKET:
            self.transport.sendto(self.reply, addr)

    def error_received(self, exc) -> None:  # pragma: no cover
        pass

    def connection_lost(self, exc) -> None:
        pass


async def test_udp_discovery_round_trip(socket_enabled, monkeypatch) -> None:
    import asyncio

    raw = {
        "device_model": "HS200(US)",
        "mac": "0C-EF-15-AA-BB-CC",
        "owner": OWNER_HASH,
        "tpap": {"tls": 0, "dac": 0, "pake": [2], "port": 80},
        "mgt_encrypt_schm": {"encrypt_type": "TPAP"},
    }
    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(
        lambda: _Responder(raw), local_addr=("127.0.0.1", 0)
    )
    monkeypatch.setattr(tp, "DISCOVERY_PORT", transport.get_extra_info("sockname")[1])
    try:
        info = await tp.async_discover("127.0.0.1", listen_seconds=1.5)
        assert info.mac == MAC and info.owner == OWNER_HASH
        found = await tp.async_scan(["127.0.0.1"], listen_seconds=0.6)
        assert found[MAC][0] == "127.0.0.1"
    finally:
        transport.close()


async def test_udp_discovery_no_reply(socket_enabled, monkeypatch) -> None:
    monkeypatch.setattr(tp, "DISCOVERY_PORT", 9)  # discard port: nothing answers
    with pytest.raises(tp.TpapError, match="No discovery reply"):
        await tp.async_discover("127.0.0.1", listen_seconds=0.3)


async def test_unreachable_device() -> None:
    async with aiohttp.ClientSession() as session:
        client = tp.TpapClient(session, "127.0.0.1", OWNER_EMAIL, PASSWORD, port=1, timeout=2)
        with pytest.raises(tp.TpapError):
            await client.get_device_info()
