"""Setup, unload, background discovery and the switch entity."""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.kasa_tpap.const import DOMAIN
from custom_components.kasa_tpap.tpap import TpapAuthError, TpapError
from homeassistant.components.switch import DOMAIN as SWITCH_DOMAIN
from homeassistant.config_entries import SOURCE_INTEGRATION_DISCOVERY, ConfigEntryState
from homeassistant.const import (
    ATTR_ENTITY_ID,
    SERVICE_TURN_OFF,
    SERVICE_TURN_ON,
    STATE_OFF,
    STATE_ON,
)
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers import device_registry as dr, entity_registry as er
from homeassistant.setup import async_setup_component

from .conftest import HOST, MAC, discovery

ENTITY = "switch.basement"


async def _setup(hass: HomeAssistant, entry: MockConfigEntry) -> None:
    entry.add_to_hass(hass)
    await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()


async def test_setup_and_unload(
    hass: HomeAssistant, mock_client: MagicMock, config_entry: MockConfigEntry
) -> None:
    await _setup(hass, config_entry)
    assert config_entry.state is ConfigEntryState.LOADED
    assert hass.states.get(ENTITY).state == STATE_ON

    entity = er.async_get(hass).async_get(ENTITY)
    assert entity.unique_id == MAC
    device = dr.async_get(hass).async_get(entity.device_id)
    assert device.name == "basement"
    assert device.sw_version == "1.4.0 Build 260910 Rel.183540"
    assert (dr.CONNECTION_NETWORK_MAC, MAC) in device.connections

    assert await hass.config_entries.async_unload(config_entry.entry_id)
    assert config_entry.state is ConfigEntryState.NOT_LOADED


async def test_setup_retry_when_unreachable(
    hass: HomeAssistant, mock_client: MagicMock, config_entry: MockConfigEntry
) -> None:
    mock_client.get_device_info.side_effect = TpapError("timeout")
    await _setup(hass, config_entry)
    assert config_entry.state is ConfigEntryState.SETUP_RETRY


async def test_setup_auth_failure_starts_reauth(
    hass: HomeAssistant, mock_client: MagicMock, config_entry: MockConfigEntry
) -> None:
    mock_client.get_device_info.side_effect = TpapAuthError("rejected")
    await _setup(hass, config_entry)
    assert config_entry.state is ConfigEntryState.SETUP_ERROR
    flows = hass.config_entries.flow.async_progress_by_handler(DOMAIN)
    assert [f["context"]["source"] for f in flows] == ["reauth"]


async def test_turn_off_and_on(
    hass: HomeAssistant, mock_client: MagicMock, config_entry: MockConfigEntry
) -> None:
    await _setup(hass, config_entry)
    mock_client.get_device_info.return_value = {
        **mock_client.get_device_info.return_value,
        "device_on": False,
    }
    await hass.services.async_call(
        SWITCH_DOMAIN, SERVICE_TURN_OFF, {ATTR_ENTITY_ID: ENTITY}, blocking=True
    )
    mock_client.set_on.assert_awaited_with(False)
    assert hass.states.get(ENTITY).state == STATE_OFF

    mock_client.get_device_info.return_value = {
        **mock_client.get_device_info.return_value,
        "device_on": True,
    }
    await hass.services.async_call(
        SWITCH_DOMAIN, SERVICE_TURN_ON, {ATTR_ENTITY_ID: ENTITY}, blocking=True
    )
    mock_client.set_on.assert_awaited_with(True)
    assert hass.states.get(ENTITY).state == STATE_ON


async def test_command_error_raises(
    hass: HomeAssistant, mock_client: MagicMock, config_entry: MockConfigEntry
) -> None:
    await _setup(hass, config_entry)
    mock_client.set_on.side_effect = TpapError("boom")
    with pytest.raises(HomeAssistantError, match="boom"):
        await hass.services.async_call(
            SWITCH_DOMAIN, SERVICE_TURN_OFF, {ATTR_ENTITY_ID: ENTITY}, blocking=True
        )


async def test_command_auth_error_starts_reauth(
    hass: HomeAssistant, mock_client: MagicMock, config_entry: MockConfigEntry
) -> None:
    await _setup(hass, config_entry)
    mock_client.set_on.side_effect = TpapAuthError("rejected")
    with pytest.raises(HomeAssistantError):
        await hass.services.async_call(
            SWITCH_DOMAIN, SERVICE_TURN_OFF, {ATTR_ENTITY_ID: ENTITY}, blocking=True
        )
    await hass.async_block_till_done()
    flows = hass.config_entries.flow.async_progress_by_handler(DOMAIN)
    assert [f["context"]["source"] for f in flows] == ["reauth"]


async def test_poll_failure_marks_unavailable(
    hass: HomeAssistant, mock_client: MagicMock, config_entry: MockConfigEntry
) -> None:
    await _setup(hass, config_entry)
    mock_client.get_device_info.side_effect = TpapError("gone")
    await config_entry.runtime_data.async_refresh()
    await hass.async_block_till_done()
    assert hass.states.get(ENTITY).state == "unavailable"


async def test_background_scan_failure_is_quiet(hass: HomeAssistant, mock_network_scan) -> None:
    mock_network_scan.side_effect = TpapError("no socket")
    assert await async_setup_component(hass, DOMAIN, {})
    await hass.async_block_till_done()
    assert hass.config_entries.flow.async_progress_by_handler(DOMAIN) == []


async def test_background_scan_starts_discovery_flow(
    hass: HomeAssistant, mock_network_scan
) -> None:
    mock_network_scan.return_value = {MAC: (HOST, discovery())}
    assert await async_setup_component(hass, DOMAIN, {})
    await hass.async_block_till_done()
    flows = hass.config_entries.flow.async_progress_by_handler(DOMAIN)
    assert len(flows) == 1
    assert flows[0]["context"]["source"] == SOURCE_INTEGRATION_DISCOVERY
    assert flows[0]["step_id"] == "credentials"
    mock_network_scan.assert_awaited_with(["192.168.1.255"])
