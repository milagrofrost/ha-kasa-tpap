"""Polling coordinator for Kasa TPAP."""

from __future__ import annotations

import logging
from typing import Any

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryAuthFailed
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed

from .const import DOMAIN, UPDATE_INTERVAL
from .tpap import TpapAuthError, TpapClient, TpapError

_LOGGER = logging.getLogger(__name__)


class KasaTpapCoordinator(DataUpdateCoordinator[dict[str, Any]]):
    """Polls get_device_info."""

    def __init__(self, hass: HomeAssistant, entry: ConfigEntry, client: TpapClient) -> None:
        super().__init__(
            hass,
            _LOGGER,
            config_entry=entry,
            name=f"{DOMAIN} {client.host}",
            update_interval=UPDATE_INTERVAL,
        )
        self.client = client

    async def _async_update_data(self) -> dict[str, Any]:
        try:
            return await self.client.get_device_info()
        except TpapAuthError as err:
            # Stops polling and asks for new credentials, so a wrong password
            # never burns through the device's lockout attempts.
            raise ConfigEntryAuthFailed(str(err)) from err
        except TpapError as err:
            raise UpdateFailed(str(err)) from err
