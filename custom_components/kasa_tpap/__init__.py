"""Kasa TPAP: local control of TP-Link devices that moved to the TPAP login."""

from __future__ import annotations

import logging
from typing import Any

from homeassistant.components import network
from homeassistant.config_entries import SOURCE_INTEGRATION_DISCOVERY, ConfigEntry
from homeassistant.const import CONF_HOST, CONF_PASSWORD, CONF_USERNAME, Platform
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers import config_validation as cv, discovery_flow
from homeassistant.helpers.aiohttp_client import async_create_clientsession
from homeassistant.helpers.device_registry import format_mac
from homeassistant.helpers.event import async_track_time_interval
from homeassistant.helpers.typing import ConfigType

from .const import CONF_MAC, CONF_OWNER, DISCOVERY_INTERVAL, DOMAIN
from .coordinator import KasaTpapCoordinator
from .tpap import DiscoveryInfo, TpapClient, TpapError, async_scan

_LOGGER = logging.getLogger(__name__)

PLATFORMS = [Platform.SWITCH]
CONFIG_SCHEMA = cv.config_entry_only_config_schema(DOMAIN)

type KasaTpapConfigEntry = ConfigEntry[KasaTpapCoordinator]


async def async_discover_devices(hass: HomeAssistant) -> dict[str, tuple[str, DiscoveryInfo]]:
    """Broadcast on every enabled IPv4 network and return TPAP devices by MAC."""
    targets = [str(a) for a in await network.async_get_ipv4_broadcast_addresses(hass)]
    try:
        found = await async_scan(targets)
    except TpapError as err:
        _LOGGER.debug("TPAP discovery failed: %s", err)
        return {}
    return {
        format_mac(mac): (ip, info)
        for mac, (ip, info) in found.items()
        if info.encrypt_type.upper() == "TPAP"
    }


@callback
def async_trigger_discovery(
    hass: HomeAssistant, devices: dict[str, tuple[str, DiscoveryInfo]]
) -> None:
    """Start (or update) a discovery flow per device.

    Devices that are already set up abort inside the flow after their
    stored IP address is updated, so DHCP lease changes heal on their own.
    """
    for mac, (ip, info) in devices.items():
        discovery_flow.async_create_flow(
            hass,
            DOMAIN,
            context={"source": SOURCE_INTEGRATION_DISCOVERY},
            data={CONF_HOST: ip, CONF_MAC: mac, "discovery": info.raw},
        )


async def async_setup(hass: HomeAssistant, config: ConfigType) -> bool:
    """Scan the network for TPAP devices at startup and every 15 minutes."""

    async def _async_discovery(*_: Any) -> None:
        if devices := await async_discover_devices(hass):
            async_trigger_discovery(hass, devices)

    hass.async_create_background_task(_async_discovery(), "kasa_tpap discovery", eager_start=True)
    async_track_time_interval(hass, _async_discovery, DISCOVERY_INTERVAL, cancel_on_shutdown=True)
    return True


async def async_setup_entry(hass: HomeAssistant, entry: KasaTpapConfigEntry) -> bool:
    """Set up a TPAP device."""
    client = TpapClient(
        async_create_clientsession(hass),
        entry.data[CONF_HOST],
        entry.data[CONF_USERNAME],
        entry.data[CONF_PASSWORD],
        mac=entry.data.get(CONF_MAC, ""),
        owner=entry.data.get(CONF_OWNER, ""),
    )
    coordinator = KasaTpapCoordinator(hass, entry, client)
    await coordinator.async_config_entry_first_refresh()
    entry.runtime_data = coordinator
    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    return True


async def async_unload_entry(hass: HomeAssistant, entry: KasaTpapConfigEntry) -> bool:
    """Unload a TPAP device."""
    return await hass.config_entries.async_unload_platforms(entry, PLATFORMS)
