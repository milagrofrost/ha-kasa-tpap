"""Config flow tests: every path, every error, and recovery from each error."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.kasa_tpap.const import DOMAIN
from custom_components.kasa_tpap.tpap import (
    TpapAuthError,
    TpapError,
    TpapLockedError,
)
from homeassistant.config_entries import (
    SOURCE_DHCP,
    SOURCE_INTEGRATION_DISCOVERY,
    SOURCE_USER,
)
from homeassistant.const import CONF_HOST, CONF_PASSWORD, CONF_USERNAME
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.helpers.service_info.dhcp import DhcpServiceInfo

from .conftest import EMAIL, ENTRY_DATA, HOST, MAC, PASSWORD, discovery, discovery_raw

CREDS = {CONF_USERNAME: EMAIL, CONF_PASSWORD: PASSWORD}

pytestmark = pytest.mark.usefixtures("mock_setup_entry")


async def _start_user(hass: HomeAssistant, host: str = HOST):
    result = await hass.config_entries.flow.async_init(DOMAIN, context={"source": SOURCE_USER})
    assert result["type"] is FlowResultType.FORM and result["step_id"] == "user"
    return await hass.config_entries.flow.async_configure(result["flow_id"], {CONF_HOST: host})


# ---------------------------------------------------------------------------
# manual
# ---------------------------------------------------------------------------


async def test_user_flow_success(hass: HomeAssistant, mock_discover, mock_client) -> None:
    result = await _start_user(hass)
    assert result["type"] is FlowResultType.FORM and result["step_id"] == "credentials"
    result = await hass.config_entries.flow.async_configure(result["flow_id"], CREDS)
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["title"] == "basement"
    assert result["data"] == ENTRY_DATA
    assert result["result"].unique_id == MAC


async def test_user_flow_cannot_connect_then_recovers(
    hass: HomeAssistant, mock_discover, mock_client
) -> None:
    mock_discover.side_effect = TpapError("no reply")
    result = await _start_user(hass)
    assert result["errors"] == {"base": "cannot_connect"}
    mock_discover.side_effect = None
    result = await hass.config_entries.flow.async_configure(result["flow_id"], {CONF_HOST: HOST})
    assert result["step_id"] == "credentials"


@pytest.mark.parametrize(
    ("disc", "error"),
    [
        (discovery(mgt_encrypt_schm={"encrypt_type": "KLAP"}), "not_tpap"),
        (discovery(tpap={"tls": 2, "pake": [2]}), "unsupported"),
    ],
)
async def test_user_flow_device_not_usable(hass: HomeAssistant, mock_discover, disc, error) -> None:
    mock_discover.return_value = disc
    result = await _start_user(hass)
    assert result["type"] is FlowResultType.FORM
    assert result["errors"] == {"base": error}


@pytest.mark.parametrize(
    ("exc", "error"),
    [
        (TpapAuthError("rejected"), "invalid_auth"),
        (TpapAuthError("bound to a different TP-Link account"), "wrong_owner"),
        (TpapLockedError("locked"), "locked"),
        (TpapError("timeout"), "cannot_connect"),
    ],
)
async def test_credentials_errors_then_recover(
    hass: HomeAssistant, mock_discover, mock_client, exc, error
) -> None:
    result = await _start_user(hass)
    mock_client.get_device_info.side_effect = exc
    result = await hass.config_entries.flow.async_configure(result["flow_id"], CREDS)
    assert result["type"] is FlowResultType.FORM and result["errors"] == {"base": error}
    mock_client.get_device_info.side_effect = None
    result = await hass.config_entries.flow.async_configure(result["flow_id"], CREDS)
    assert result["type"] is FlowResultType.CREATE_ENTRY


async def test_user_flow_already_configured_updates_host(
    hass: HomeAssistant, mock_discover, config_entry: MockConfigEntry
) -> None:
    config_entry.add_to_hass(hass)
    result = await _start_user(hass, "192.168.1.200")
    assert result["type"] is FlowResultType.ABORT and result["reason"] == "already_configured"
    assert config_entry.data[CONF_HOST] == "192.168.1.200"


# ---------------------------------------------------------------------------
# network scan from the user step
# ---------------------------------------------------------------------------


async def test_scan_pick_device(hass: HomeAssistant, mock_network_scan, mock_client) -> None:
    mock_network_scan.return_value = {MAC: (HOST, discovery())}
    result = await _start_user(hass, "")
    assert result["type"] is FlowResultType.FORM and result["step_id"] == "pick_device"
    result = await hass.config_entries.flow.async_configure(result["flow_id"], {"device": MAC})
    assert result["step_id"] == "credentials"
    result = await hass.config_entries.flow.async_configure(result["flow_id"], CREDS)
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["data"][CONF_HOST] == HOST


async def test_scan_ignores_configured_and_non_tpap(
    hass: HomeAssistant, mock_network_scan, config_entry: MockConfigEntry
) -> None:
    config_entry.add_to_hass(hass)
    mock_network_scan.return_value = {
        MAC: (HOST, discovery()),
        "aa:bb:cc:dd:ee:ff": (
            "10.0.0.9",
            discovery(mac="AA-BB-CC-DD-EE-FF", mgt_encrypt_schm={"encrypt_type": "KLAP"}),
        ),
    }
    result = await _start_user(hass, "")
    assert result["type"] is FlowResultType.ABORT and result["reason"] == "no_devices_found"


async def test_scan_pick_unsupported_device_aborts(hass: HomeAssistant, mock_network_scan) -> None:
    mock_network_scan.return_value = {MAC: (HOST, discovery(tpap={"tls": 1, "pake": [2]}))}
    result = await _start_user(hass, "")
    assert result["step_id"] == "pick_device"
    result = await hass.config_entries.flow.async_configure(result["flow_id"], {"device": MAC})
    assert result["type"] is FlowResultType.ABORT and result["reason"] == "unsupported"


# ---------------------------------------------------------------------------
# DHCP
# ---------------------------------------------------------------------------

DHCP = DhcpServiceInfo(ip=HOST, hostname="hs200", macaddress=MAC.replace(":", ""))


async def test_dhcp_new_device(hass: HomeAssistant, mock_discover, mock_client) -> None:
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_DHCP}, data=DHCP
    )
    assert result["type"] is FlowResultType.FORM and result["step_id"] == "credentials"
    result = await hass.config_entries.flow.async_configure(result["flow_id"], CREDS)
    assert result["type"] is FlowResultType.CREATE_ENTRY


async def test_dhcp_non_tpap_device_aborts(hass: HomeAssistant, mock_discover) -> None:
    mock_discover.side_effect = TpapError("no reply on 20002")
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_DHCP}, data=DHCP
    )
    assert result["type"] is FlowResultType.ABORT and result["reason"] == "not_tpap"


async def test_dhcp_known_device_updates_ip(
    hass: HomeAssistant, mock_discover, config_entry: MockConfigEntry
) -> None:
    config_entry.add_to_hass(hass)
    moved = DhcpServiceInfo(ip="192.168.1.77", hostname="hs200", macaddress=MAC.replace(":", ""))
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_DHCP}, data=moved
    )
    assert result["type"] is FlowResultType.ABORT and result["reason"] == "already_configured"
    assert config_entry.data[CONF_HOST] == "192.168.1.77"
    mock_discover.assert_not_called()


# ---------------------------------------------------------------------------
# integration discovery and account reuse
# ---------------------------------------------------------------------------

OTHER_MAC = "0c:ef:15:00:00:01"


def _scan_data(mac: str = OTHER_MAC, host: str = "192.168.1.170") -> dict:
    return {
        CONF_HOST: host,
        "mac": mac,
        "discovery": discovery_raw(mac=mac.replace(":", "-").upper()),
    }


async def test_discovery_reuses_saved_account(
    hass: HomeAssistant, mock_client, config_entry: MockConfigEntry
) -> None:
    config_entry.add_to_hass(hass)  # same owner, has credentials
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_INTEGRATION_DISCOVERY}, data=_scan_data()
    )
    assert result["type"] is FlowResultType.FORM and result["step_id"] == "discovery_confirm"
    assert result["description_placeholders"]["account"] == EMAIL
    result = await hass.config_entries.flow.async_configure(result["flow_id"], {})
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["data"][CONF_USERNAME] == EMAIL
    assert result["data"][CONF_PASSWORD] == PASSWORD


async def test_discovery_saved_account_rejected_asks_for_credentials(
    hass: HomeAssistant, mock_client, config_entry: MockConfigEntry
) -> None:
    config_entry.add_to_hass(hass)
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_INTEGRATION_DISCOVERY}, data=_scan_data()
    )
    mock_client.get_device_info.side_effect = TpapAuthError("rejected")
    result = await hass.config_entries.flow.async_configure(result["flow_id"], {})
    assert result["step_id"] == "credentials"
    assert result["errors"] == {}


async def test_discovery_confirm_connection_error_then_recover(
    hass: HomeAssistant, mock_client, config_entry: MockConfigEntry
) -> None:
    config_entry.add_to_hass(hass)
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_INTEGRATION_DISCOVERY}, data=_scan_data()
    )
    mock_client.get_device_info.side_effect = TpapError("timeout")
    result = await hass.config_entries.flow.async_configure(result["flow_id"], {})
    assert result["step_id"] == "discovery_confirm"
    assert result["errors"] == {"base": "cannot_connect"}
    mock_client.get_device_info.side_effect = None
    result = await hass.config_entries.flow.async_configure(result["flow_id"], {})
    assert result["type"] is FlowResultType.CREATE_ENTRY


async def test_discovery_without_saved_account(hass: HomeAssistant, mock_client) -> None:
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_INTEGRATION_DISCOVERY}, data=_scan_data()
    )
    assert result["step_id"] == "credentials"


async def test_discovery_other_owner_prefills_known_email(
    hass: HomeAssistant, mock_client, config_entry: MockConfigEntry
) -> None:
    """A device owned by another account: no one-click, but the known email is suggested."""
    config_entry.add_to_hass(hass)
    data = _scan_data()
    data["discovery"]["owner"] = "0" * 32
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_INTEGRATION_DISCOVERY}, data=data
    )
    assert result["step_id"] == "credentials"
    schema_keys = {str(k): k for k in result["data_schema"].schema}
    assert schema_keys[CONF_USERNAME].description == {"suggested_value": EMAIL}


async def test_discovery_of_unsupported_device_aborts(hass: HomeAssistant) -> None:
    data = _scan_data()
    data["discovery"]["tpap"] = {"tls": 0, "dac": 1, "pake": [2]}
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_INTEGRATION_DISCOVERY}, data=data
    )
    assert result["type"] is FlowResultType.ABORT and result["reason"] == "unsupported"


# ---------------------------------------------------------------------------
# reauth
# ---------------------------------------------------------------------------


async def test_reauth_success(
    hass: HomeAssistant, mock_discover, mock_client, config_entry: MockConfigEntry
) -> None:
    config_entry.add_to_hass(hass)
    result = await config_entry.start_reauth_flow(hass)
    assert result["step_id"] == "reauth_confirm"
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {CONF_USERNAME: EMAIL, CONF_PASSWORD: "new password"}
    )
    assert result["type"] is FlowResultType.ABORT and result["reason"] == "reauth_successful"
    assert config_entry.data[CONF_PASSWORD] == "new password"


@pytest.mark.parametrize(
    ("discover_exc", "client_exc", "error"),
    [
        (TpapError("gone"), None, "cannot_connect"),
        (None, TpapAuthError("rejected"), "invalid_auth"),
    ],
)
async def test_reauth_errors_then_recover(
    hass: HomeAssistant,
    mock_discover: AsyncMock,
    mock_client: MagicMock,
    config_entry: MockConfigEntry,
    discover_exc,
    client_exc,
    error,
) -> None:
    config_entry.add_to_hass(hass)
    result = await config_entry.start_reauth_flow(hass)
    mock_discover.side_effect = discover_exc
    mock_client.get_device_info.side_effect = client_exc
    result = await hass.config_entries.flow.async_configure(result["flow_id"], CREDS)
    assert result["errors"] == {"base": error}
    mock_discover.side_effect = None
    mock_client.get_device_info.side_effect = None
    result = await hass.config_entries.flow.async_configure(result["flow_id"], CREDS)
    assert result["reason"] == "reauth_successful"
