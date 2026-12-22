# Kasa TPAP (local) for Home Assistant

> [!IMPORTANT]
> ## Archived: TP-Link has fixed this in firmware
>
> **Update your switch and use Home Assistant's built-in TP-Link integration.** You no
> longer need this one, and it is no longer maintained.
>
> Firmware **1.4.1 Build 261204** puts the HS200 back on the KLAP login. Tested on an
> HS200(US) hw 5.26 with Home Assistant 2026.12.2 (December 22, 2026).
>
> 1. In the Kasa or Tapo app, open the switch and install the firmware update. If it
>    still doesn't connect, turn on **Third-party Compatibility** in the app.
> 2. In Home Assistant, delete the switch's **Kasa TPAP (local)** entry. Do this first
>    so the new entity can keep the same entity ID.
> 3. Add the switch to **TP-Link Smart Home** by its IP address.
> 4. Set the device's area again, then uninstall this integration.
>
> This integration does not speak KLAP, so expect it to stop working on a switch once
> the switch is updated. Updates have been rolling out in stages; if yours isn't
> offered yet, see
> [home-assistant/core#194200](https://github.com/home-assistant/core/issues/194200).
>
> The rest of this page is kept for reference.

Local control of TP-Link Kasa devices whose firmware switched to the **TPAP** login.

Newer firmware on some Kasa devices (for example the HS200 wall switch on firmware
1.4.x) replaced the KLAP login with TPAP, a SPAKE2+-based protocol. Home Assistant's
built-in TP-Link integration cannot log in to these devices yet; they show as
unavailable with errors such as:

```
Device ... responded with unexpected klap response b'<html><body><center>200 OK</center></body></html>' to handshake1
```

or `UnsupportedEncryptionError ... TPAP`. This integration talks TPAP directly, on your
local network, with no cloud round-trip.

Not affiliated with or endorsed by TP-Link. Kasa and TP-Link are trademarks of their
respective owners.

## Supported devices

| Device | Firmware | Status |
|---|---|---|
| HS200(US) hw 5.26 wall switch | 1.4.0 Build 260910 | Tested: on/off, state polling |

Other single-relay devices that announce `encrypt_type: TPAP` with `tls: 0`, `pake: [2]`
and no DAC attestation should work. Devices that require TLS or DAC attestation are
detected and refused with a clear message. Please open an issue with your model and
firmware either way.

## What it provides

- One **switch** entity per device (relay on/off), polled every 15 seconds.
- **Discovery**: a network scan at startup and every 15 minutes, plus DHCP matching, so
  new TPAP devices appear under *Settings → Devices & services → Discovered*. A
  device's stored IP address is updated automatically when it changes.
- **Account reuse**: a discovered device bound to a TP-Link account you already set up
  can be added with one click.
- **Lockout protection**: TPAP devices lock out after repeated failed logins. The
  integration checks that the account matches the device's owner before logging in,
  never retries a rejected password, and pauses polling until you re-enter credentials.

## Installation

### Marketplace (Home Assistant 2026.11 and newer)

Home Assistant 2026.11 replaced HACS with the built-in Marketplace.

1. Go to *Settings → Marketplace* → **Add from link**.
2. Enter `https://github.com/milagrofrost/ha-kasa-tpap`. Custom repositories need a
   one-time, read-only GitHub connection.
3. Install **Kasa TPAP (local)** and restart Home Assistant.

If you had already installed this with HACS, the 2026.11 upgrade moves it to the
Marketplace automatically.

### HACS (Home Assistant 2026.10 and older)

1. In HACS, open the menu (⋮) → **Custom repositories**.
2. Add `https://github.com/milagrofrost/ha-kasa-tpap` with type **Integration**.
3. Install **Kasa TPAP (local)** and restart Home Assistant.

### Manual

Copy `custom_components/kasa_tpap` into your Home Assistant `config/custom_components/`
folder and restart Home Assistant.

## Configuration

*Settings → Devices & services → Add integration → **Kasa TPAP (local)***

| Field | Description |
|---|---|
| IP address | The device's IP address. Leave blank to scan the network and pick from a list. |
| TP-Link account email | The account the device is bound to in the Kasa or Tapo app. |
| TP-Link account password | That account's password. Sent only to the device, as a SPAKE2+ proof. |

If you are moving a device from the built-in TP-Link integration, delete its old
(unavailable) entry first so the new entity can take over the same entity ID.
Automations that used *device* actions reference the old device; switch them to
target the entity (for example `switch.basement`) instead.

## Actions

This integration provides no actions of its own. Use the standard `switch.turn_on`,
`switch.turn_off` and `switch.toggle` actions.

## Data updates

The device is polled locally every 15 seconds for its relay state. One login session
is reused until the device drops it, then the integration logs in again.

## Known limitations

- Only the relay (on/off) is exposed. LED, auto-off and energy features are not yet.
- Only plain-HTTP TPAP (`tls: 0`) with the account password (`pake 2`) is implemented.
- Works only on the local network; the device must be reachable from Home Assistant on
  TCP 80 and UDP 20002.

## Troubleshooting

- **"The device is bound to a different TP-Link account"**: use the account the device
  was set up with in the Kasa/Tapo app. Discovery reports a hash of the owner's account
  name, and the integration checks it before spending a login attempt.
- **"Locked after too many failed logins"**: wait for the lockout to expire (the
  message shows how long) and re-enter the correct password.
- **Device not discovered**: the scan uses UDP broadcast on port 20002. Container or
  VLAN setups must allow broadcasts between Home Assistant and the device; otherwise
  add it by IP address.
- Enable debug logging:

  ```yaml
  logger:
    logs:
      custom_components.kasa_tpap: debug
  ```

## Removal

1. *Settings → Devices & services → Kasa TPAP (local)* → ⋮ on each entry → **Delete**.
2. Uninstall it in the Marketplace or HACS (or delete `custom_components/kasa_tpap`) and restart.

## Credits and license

The TPAP protocol details follow the reverse-engineering work in the python-kasa
`feature/tpap` branch by ZeliardM and the python-kasa contributors. This is an
independent, reduced implementation. Licensed under the
[GNU General Public License v3.0](LICENSE), the same license as python-kasa.
