"""Switch entity for Kasa TPAP."""

from __future__ import annotations

from typing import Any

from homeassistant.components.switch import SwitchEntity
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback

from . import KasaTpapConfigEntry
from .const import DOMAIN
from .coordinator import KasaTpapCoordinator
from .entity import KasaTpapEntity
from .tpap import TpapAuthError, TpapError

# The coordinator serializes device access; no parallel-update limit needed.
PARALLEL_UPDATES = 0


async def async_setup_entry(
    hass: HomeAssistant,
    entry: KasaTpapConfigEntry,
    async_add_entities: AddConfigEntryEntitiesCallback,
) -> None:
    """Add the switch."""
    async_add_entities([KasaTpapSwitch(entry.runtime_data)])


class KasaTpapSwitch(KasaTpapEntity, SwitchEntity):
    """The device's relay. Named after the device itself."""

    _attr_name = None

    def __init__(self, coordinator: KasaTpapCoordinator) -> None:
        super().__init__(coordinator)
        self._attr_unique_id = self._mac

    @property
    def is_on(self) -> bool | None:
        value = (self.coordinator.data or {}).get("device_on")
        return None if value is None else bool(value)

    async def async_turn_on(self, **kwargs: Any) -> None:
        await self._async_set(True)

    async def async_turn_off(self, **kwargs: Any) -> None:
        await self._async_set(False)

    async def _async_set(self, on: bool) -> None:
        try:
            await self.coordinator.client.set_on(on)
        except TpapAuthError as err:
            self.coordinator.config_entry.async_start_reauth(self.hass)
            raise HomeAssistantError(
                translation_domain=DOMAIN, translation_key="auth_failed"
            ) from err
        except TpapError as err:
            raise HomeAssistantError(
                translation_domain=DOMAIN,
                translation_key="command_failed",
                translation_placeholders={"error": str(err)},
            ) from err
        if self.coordinator.data is not None:
            self.coordinator.data["device_on"] = on
        self.async_write_ha_state()
        await self.coordinator.async_request_refresh()
