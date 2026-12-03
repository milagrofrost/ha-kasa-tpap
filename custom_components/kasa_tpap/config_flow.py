"""Config flow for Kasa TPAP: manual, network scan, DHCP and integration discovery."""

from __future__ import annotations

from collections.abc import Mapping
import logging
from typing import Any

import voluptuous as vol

from homeassistant.config_entries import ConfigFlow, ConfigFlowResult
from homeassistant.const import CONF_HOST, CONF_PASSWORD, CONF_USERNAME
from homeassistant.helpers.aiohttp_client import async_create_clientsession
from homeassistant.helpers.device_registry import format_mac
from homeassistant.helpers.selector import (
    SelectOptionDict,
    SelectSelector,
    SelectSelectorConfig,
)
from homeassistant.helpers.service_info.dhcp import DhcpServiceInfo
from homeassistant.helpers.typing import DiscoveryInfoType

from .const import CONF_MAC, CONF_MODEL, CONF_OWNER, DOMAIN
from .tpap import (
    DiscoveryInfo,
    TpapAuthError,
    TpapClient,
    TpapError,
    TpapLockedError,
    account_matches_owner,
    async_discover,
    decode_nickname,
)

_LOGGER = logging.getLogger(__name__)

CONF_DEVICE = "device"
CREDENTIALS_SCHEMA = vol.Schema(
    {vol.Required(CONF_USERNAME): str, vol.Required(CONF_PASSWORD): str}
)


class KasaTpapConfigFlow(ConfigFlow, domain=DOMAIN):
    """Add a TPAP device."""

    VERSION = 1

    def __init__(self) -> None:
        self._host: str = ""
        self._disc: DiscoveryInfo | None = None
        self._scanned: dict[str, tuple[str, DiscoveryInfo]] = {}

    # ------------------------------------------------------------------
    # helpers
    # ------------------------------------------------------------------

    def _stored_account(self, owner: str) -> tuple[str, str] | None:
        """An account already saved in another entry that owns this device."""
        for entry in self._async_current_entries(include_ignore=False):
            username = entry.data.get(CONF_USERNAME, "")
            password = entry.data.get(CONF_PASSWORD, "")
            if password and account_matches_owner(username, owner):
                return username, password
        return None

    def _guess_username(self, owner: str) -> str:
        """Prefill the email if a saved account matches (never the password)."""
        if account := self._stored_account(owner):
            return account[0]
        for entry in self._async_current_entries(include_ignore=False):
            if username := entry.data.get(CONF_USERNAME):
                return username
        return ""

    async def _async_try(
        self, username: str, password: str
    ) -> tuple[dict[str, Any] | None, str | None]:
        """Log in once and read device info. Returns (info, error_key)."""
        assert self._disc is not None
        client = TpapClient(
            async_create_clientsession(self.hass),
            self._host,
            username,
            password,
            mac=self._disc.mac,
            owner=self._disc.owner,
        )
        try:
            return await client.get_device_info(), None
        except TpapLockedError:
            return None, "locked"
        except TpapAuthError as err:
            _LOGGER.warning("Login to %s rejected: %s", self._host, err)
            if "different TP-Link account" in str(err):
                return None, "wrong_owner"
            return None, "invalid_auth"
        except TpapError as err:
            _LOGGER.warning("Could not talk to %s: %s", self._host, err)
            return None, "cannot_connect"

    def _create(self, info: dict[str, Any], username: str, password: str) -> ConfigFlowResult:
        assert self._disc is not None
        return self.async_create_entry(
            title=decode_nickname(info.get("nickname")) or self._disc.model,
            data={
                CONF_HOST: self._host,
                CONF_USERNAME: username,
                CONF_PASSWORD: password,
                CONF_MAC: format_mac(self._disc.mac),
                CONF_MODEL: self._disc.model,
                CONF_OWNER: self._disc.owner,
            },
        )

    async def _async_select_device(self, host: str, disc: DiscoveryInfo) -> str | None:
        """Lock the flow to one device. Returns an error key, or None."""
        if disc.encrypt_type.upper() != "TPAP":
            return "not_tpap"
        if disc.unsupported_reason():
            return "unsupported"
        await self.async_set_unique_id(format_mac(disc.mac))
        self._abort_if_unique_id_configured(updates={CONF_HOST: host})
        self._host, self._disc = host, disc
        return None

    # ------------------------------------------------------------------
    # user-initiated
    # ------------------------------------------------------------------

    async def async_step_user(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        """Ask for an IP address; leave it blank to scan the network."""
        errors: dict[str, str] = {}
        placeholders = {"reason": ""}
        if user_input is not None:
            host = (user_input.get(CONF_HOST) or "").strip()
            if not host:
                return await self.async_step_pick_device()
            try:
                disc = await async_discover(host)
            except TpapError as err:
                _LOGGER.warning("Discovery of %s failed: %s", host, err)
                errors["base"] = "cannot_connect"
            else:
                if error := await self._async_select_device(host, disc):
                    errors["base"] = error
                    placeholders["reason"] = disc.unsupported_reason() or ""
                else:
                    return await self.async_step_credentials()
        return self.async_show_form(
            step_id="user",
            data_schema=vol.Schema({vol.Optional(CONF_HOST, default=""): str}),
            errors=errors,
            description_placeholders=placeholders,
        )

    async def async_step_pick_device(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Pick one of the TPAP devices found on the network."""
        if user_input is not None:
            host, disc = self._scanned[user_input[CONF_DEVICE]]
            if error := await self._async_select_device(host, disc):
                return self.async_abort(reason=error)
            return await self.async_step_credentials()

        from . import async_discover_devices  # avoid import cycle at load

        configured = self._async_current_ids(include_ignore=False)
        self._scanned = {
            mac: (ip, info)
            for mac, (ip, info) in (await async_discover_devices(self.hass)).items()
            if mac not in configured
        }
        if not self._scanned:
            return self.async_abort(reason="no_devices_found")
        options = [
            SelectOptionDict(
                value=mac,
                label=f"{info.model} ({ip}, {mac})"
                + (f" - {reason}" if (reason := info.unsupported_reason()) else ""),
            )
            for mac, (ip, info) in sorted(self._scanned.items(), key=lambda kv: kv[1][0])
        ]
        return self.async_show_form(
            step_id="pick_device",
            data_schema=vol.Schema(
                {vol.Required(CONF_DEVICE): SelectSelector(SelectSelectorConfig(options=options))}
            ),
        )

    # ------------------------------------------------------------------
    # discovery
    # ------------------------------------------------------------------

    async def async_step_dhcp(self, discovery_info: DhcpServiceInfo) -> ConfigFlowResult:
        """A TP-Link MAC showed up on DHCP; check whether it speaks TPAP."""
        return await self._async_handle_discovery(
            discovery_info.ip, format_mac(discovery_info.macaddress), None
        )

    async def async_step_integration_discovery(
        self, discovery_info: DiscoveryInfoType
    ) -> ConfigFlowResult:
        """Found by this integration's own network scan."""
        return await self._async_handle_discovery(
            discovery_info[CONF_HOST],
            discovery_info[CONF_MAC],
            DiscoveryInfo.from_result(discovery_info["discovery"]),
        )

    async def _async_handle_discovery(
        self, host: str, mac: str, disc: DiscoveryInfo | None
    ) -> ConfigFlowResult:
        # Known device: just keep its IP address current.
        await self.async_set_unique_id(mac)
        self._abort_if_unique_id_configured(updates={CONF_HOST: host})
        if disc is None:
            try:
                disc = await async_discover(host)
            except TpapError:
                # Not answering on 20002: an older Kasa device or another
                # TP-Link product. Leave it to the core tplink integration.
                return self.async_abort(reason="not_tpap")
        if error := await self._async_select_device(host, disc):
            return self.async_abort(reason=error)
        self.context["title_placeholders"] = {"name": f"{disc.model} ({host})"}
        return await self.async_step_discovery_confirm()

    async def async_step_discovery_confirm(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Confirm a discovered device; reuse a saved account if it owns it."""
        assert self._disc is not None
        account = self._stored_account(self._disc.owner)
        placeholders = {
            "model": self._disc.model,
            "host": self._host,
            "account": account[0] if account else "",
        }
        if account is None:
            return await self.async_step_credentials()
        errors: dict[str, str] = {}
        if user_input is not None:
            info, error = await self._async_try(*account)
            if error is None:
                assert info is not None
                return self._create(info, *account)
            if error in ("invalid_auth", "wrong_owner"):
                return await self.async_step_credentials()
            errors["base"] = error
        self._set_confirm_only()
        return self.async_show_form(
            step_id="discovery_confirm",
            description_placeholders=placeholders,
            errors=errors,
        )

    # ------------------------------------------------------------------
    # credentials, reauth, reconfigure
    # ------------------------------------------------------------------

    async def async_step_credentials(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Ask for the TP-Link account."""
        assert self._disc is not None
        errors: dict[str, str] = {}
        if user_input is not None:
            username, password = user_input[CONF_USERNAME], user_input[CONF_PASSWORD]
            info, error = await self._async_try(username, password)
            if error is None:
                assert info is not None
                return self._create(info, username, password)
            errors["base"] = error
        suggested = {
            CONF_USERNAME: (user_input or {}).get(CONF_USERNAME)
            or self._guess_username(self._disc.owner)
        }
        return self.async_show_form(
            step_id="credentials",
            data_schema=self.add_suggested_values_to_schema(CREDENTIALS_SCHEMA, suggested),
            errors=errors,
            description_placeholders={"model": self._disc.model, "host": self._host},
        )

    async def async_step_reauth(self, entry_data: Mapping[str, Any]) -> ConfigFlowResult:
        return await self.async_step_reauth_confirm()

    async def async_step_reauth_confirm(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        entry = self._get_reauth_entry()
        errors: dict[str, str] = {}
        if user_input is not None:
            self._host = entry.data[CONF_HOST]
            try:
                self._disc = await async_discover(self._host)
            except TpapError:
                errors["base"] = "cannot_connect"
            else:
                _info, error = await self._async_try(
                    user_input[CONF_USERNAME], user_input[CONF_PASSWORD]
                )
                if error:
                    errors["base"] = error
                else:
                    return self.async_update_reload_and_abort(
                        entry,
                        data_updates={
                            CONF_USERNAME: user_input[CONF_USERNAME],
                            CONF_PASSWORD: user_input[CONF_PASSWORD],
                            CONF_OWNER: self._disc.owner,
                        },
                    )
        return self.async_show_form(
            step_id="reauth_confirm",
            data_schema=self.add_suggested_values_to_schema(
                CREDENTIALS_SCHEMA, {CONF_USERNAME: entry.data.get(CONF_USERNAME, "")}
            ),
            errors=errors,
        )
