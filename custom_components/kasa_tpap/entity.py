"""Base entity for Kasa TPAP."""

from __future__ import annotations

from homeassistant.helpers.device_registry import CONNECTION_NETWORK_MAC, DeviceInfo
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .const import CONF_MAC, CONF_MODEL, DOMAIN
from .coordinator import KasaTpapCoordinator
from .tpap import decode_nickname


class KasaTpapEntity(CoordinatorEntity[KasaTpapCoordinator]):
    """Common device info and naming for every entity of one device."""

    _attr_has_entity_name = True

    def __init__(self, coordinator: KasaTpapCoordinator) -> None:
        super().__init__(coordinator)
        entry = coordinator.config_entry
        data = coordinator.data or {}
        self._mac: str = entry.data[CONF_MAC]
        self._attr_device_info = DeviceInfo(
            identifiers={(DOMAIN, self._mac)},
            connections={(CONNECTION_NETWORK_MAC, self._mac)},
            manufacturer="TP-Link",
            model=data.get("model") or entry.data.get(CONF_MODEL),
            name=decode_nickname(data.get("nickname")) or entry.title,
            sw_version=data.get("fw_ver"),
            hw_version=data.get("hw_ver"),
        )
