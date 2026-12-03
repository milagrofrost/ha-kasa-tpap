"""Shared fixtures."""

from __future__ import annotations

import base64
from collections.abc import Generator
import hashlib
from ipaddress import IPv4Address
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.kasa_tpap.const import CONF_MAC, CONF_MODEL, CONF_OWNER, DOMAIN
from custom_components.kasa_tpap.tpap import DiscoveryInfo
from homeassistant.const import CONF_HOST, CONF_PASSWORD, CONF_USERNAME

HOST = "192.168.1.169"
MAC = "0c:ef:15:aa:bb:cc"
EMAIL = "owner@example.com"
PASSWORD = "correct horse"
OWNER_HASH = hashlib.md5(EMAIL.encode()).hexdigest().upper()

DEVICE_INFO: dict[str, Any] = {
    "device_on": True,
    "model": "HS200",
    "nickname": base64.b64encode(b"basement").decode(),
    "fw_ver": "1.4.0 Build 260910 Rel.183540",
    "hw_ver": "5.26",
}


def discovery_raw(**overrides: Any) -> dict[str, Any]:
    raw = {
        "device_model": "HS200(US)",
        "device_type": "SMART.KASASWITCH",
        "mac": MAC.replace(":", "-").upper(),
        "owner": OWNER_HASH,
        "tpap": {"tls": 0, "dac": 0, "noc": 0, "pake": [2], "port": 80},
        "mgt_encrypt_schm": {"encrypt_type": "TPAP", "http_port": 80, "lv": 2},
    }
    raw.update(overrides)
    return raw


def discovery(**overrides: Any) -> DiscoveryInfo:
    return DiscoveryInfo.from_result(discovery_raw(**overrides))


ENTRY_DATA = {
    CONF_HOST: HOST,
    CONF_USERNAME: EMAIL,
    CONF_PASSWORD: PASSWORD,
    CONF_MAC: MAC,
    CONF_MODEL: "HS200(US)",
    CONF_OWNER: OWNER_HASH,
}


@pytest.fixture(autouse=True)
def auto_enable_custom_integrations(enable_custom_integrations: None) -> None:
    """Load custom_components in every test."""


@pytest.fixture(autouse=True)
def mock_network_scan() -> Generator[AsyncMock]:
    """No real broadcasts: the background scan finds nothing unless a test says so."""
    with (
        patch("custom_components.kasa_tpap.async_scan", AsyncMock(return_value={})) as scan,
        patch(
            "custom_components.kasa_tpap.network.async_get_ipv4_broadcast_addresses",
            AsyncMock(return_value={IPv4Address("192.168.1.255")}),
        ),
    ):
        yield scan


@pytest.fixture
def mock_discover() -> Generator[AsyncMock]:
    """Unicast discovery of one device."""
    with patch(
        "custom_components.kasa_tpap.config_flow.async_discover",
        AsyncMock(return_value=discovery()),
    ) as mock:
        yield mock


@pytest.fixture
def mock_client() -> Generator[MagicMock]:
    """A TpapClient whose device is on and reachable."""
    client = MagicMock()
    client.host = HOST
    client.get_device_info = AsyncMock(return_value=dict(DEVICE_INFO))
    client.set_on = AsyncMock()
    with (
        patch("custom_components.kasa_tpap.config_flow.TpapClient", return_value=client),
        patch("custom_components.kasa_tpap.TpapClient", return_value=client),
    ):
        yield client


@pytest.fixture
def mock_setup_entry() -> Generator[AsyncMock]:
    with patch("custom_components.kasa_tpap.async_setup_entry", return_value=True) as mock:
        yield mock


@pytest.fixture
def config_entry() -> MockConfigEntry:
    return MockConfigEntry(domain=DOMAIN, title="basement", unique_id=MAC, data=dict(ENTRY_DATA))
