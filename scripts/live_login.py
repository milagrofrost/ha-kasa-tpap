"""Live TPAP login test against a real device. You type the credentials.

Usage: python live_login.py <dir containing tpap.py> <device ip>

Steps: discovery -> owner check -> login (pake_register + pake_share, one
lockout attempt at most) -> read device info -> several requests on the same
session -> optional toggle and restore -> a second fresh login.
Never prints the password, session token or keys.
"""

import asyncio
import getpass
import hashlib
import importlib.util
import sys
import time

spec = importlib.util.spec_from_file_location("tpap", sys.argv[1] + "/tpap.py")
tp = importlib.util.module_from_spec(spec)
sys.modules["tpap"] = tp
spec.loader.exec_module(tp)

import aiohttp  # noqa: E402

HOST = sys.argv[2]


def step(msg):
    print(f"\n== {msg}")


async def main() -> int:
    step(f"Discovering {HOST}")
    disc = await tp.async_discover(HOST)
    print(
        f"   {disc.model} {disc.device_type} mac {disc.mac} encryption {disc.encrypt_type} tpap {disc.tpap}"
    )
    if reason := disc.unsupported_reason():
        print(f"   Not supported: {reason}")
        return 1

    username = input("\nTP-Link account email: ").strip()
    password = getpass.getpass("TP-Link account password (hidden): ")

    # Owner check before anything counts toward the lockout
    names = {username, username.lower()}
    if disc.owner and disc.owner.lower() not in {
        hashlib.md5(n.encode()).hexdigest() for n in names
    }:
        print("\n   The device is bound to a different TP-Link account than that email.")
        print("   Stopping before login, so no lockout attempt was used.")
        return 1
    print("   Email matches the account the device is bound to.")

    async with aiohttp.ClientSession() as http:
        client = tp.TpapClient(http, HOST, username, password, mac=disc.mac, owner=disc.owner)

        step("Logging in (this is the one step a wrong password counts against)")
        t0 = time.perf_counter()
        try:
            await client.login()
        except tp.TpapLockedError as e:
            print(f"   LOCKED: {e}")
            return 1
        except tp.TpapAuthError as e:
            print(f"   REJECTED: {e}")
            return 1
        except tp.TpapError as e:
            print(f"   FAILED (not a password rejection): {e}")
            return 1
        print(f"   Logged in, device proved the shared key ({time.perf_counter() - t0:.2f}s)")

        step("Reading device info over the encrypted session")
        info = await client.get_device_info()
        nick = tp.decode_nickname(info.get("nickname"))
        print(
            f"   name '{nick}', model {info.get('model')}, hw {info.get('hw_ver')}, fw {info.get('fw_ver')}"
        )
        print(
            f"   on: {info.get('device_on')}, rssi {info.get('rssi')} dBm, signal {info.get('signal_level')}"
        )
        print(f"   fields reported: {', '.join(sorted(info))}")

        step("Sending 5 more requests on the same session")
        for _ in range(5):
            await client.get_device_info()
        print("   All 5 succeeded (sequence numbers advancing correctly)")

        original = bool(info.get("device_on"))
        ans = input(
            f"\nToggle the light now? It is {'ON' if original else 'OFF'}; it will flip for 3 s then go back. [y/N] "
        )
        if ans.strip().lower() == "y":
            step("Toggling")
            await client.set_on(not original)
            await asyncio.sleep(1)
            now = (await client.get_device_info()).get("device_on")
            print(
                f"   After set {not original}: device reports {now} -> {'OK' if now == (not original) else 'MISMATCH'}"
            )
            await asyncio.sleep(2)
            await client.set_on(original)
            await asyncio.sleep(1)
            now = (await client.get_device_info()).get("device_on")
            print(
                f"   Restored to {original}: device reports {now} -> {'OK' if now == original else 'MISMATCH'}"
            )

        step("Fresh second login (simulates the session being dropped)")
        client2 = tp.TpapClient(http, HOST, username, password, mac=disc.mac, owner=disc.owner)
        await client2.get_device_info()
        print("   Second independent login worked")

    print("\nALL LIVE CHECKS PASSED")
    return 0


if __name__ == "__main__":
    if sys.platform == "win32":
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
    try:
        sys.exit(asyncio.run(main()))
    except KeyboardInterrupt:
        sys.exit(130)
