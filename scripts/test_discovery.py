"""Discovery checks (no login). Usage: python test_discovery.py <dir with tpap.py> <device ip> <broadcast addr>"""

import asyncio
import hashlib
import importlib.util
import sys
import time

spec = importlib.util.spec_from_file_location("tpap", sys.argv[1] + "/tpap.py")
tp = importlib.util.module_from_spec(spec)
sys.modules["tpap"] = tp
spec.loader.exec_module(tp)
ip, bcast = sys.argv[2], sys.argv[3]
ok = True


def check(name, cond):
    global ok
    ok &= bool(cond)
    print(("PASS " if cond else "FAIL ") + name)


async def main():
    t = time.perf_counter()
    d = await tp.async_discover(ip)
    dt = time.perf_counter() - t
    check(f"unicast discover {ip} -> {d.model} in {dt:.2f}s (early exit < 2s)", d.model and dt < 2)
    t = time.perf_counter()
    found = await tp.async_scan([bcast])
    dt = time.perf_counter() - t
    for mac, (fip, info) in found.items():
        print(
            f"   found {fip} {info.model} {info.encrypt_type} {mac} supported={info.unsupported_reason() is None}"
        )
    check(f"broadcast scan finds {ip} ({dt:.1f}s)", any(fip == ip for fip, _ in found.values()))
    try:
        await tp.async_discover("192.168.1.1")
        check("non-TP-Link host raises", False)
    except tp.TpapError:
        check("non-TP-Link host raises TpapError (not a crash)", True)
    check(
        "owner match: right account",
        tp.account_matches_owner(
            "Me@Example.com", hashlib.md5(b"me@example.com").hexdigest().upper()
        ),
    )
    check(
        "owner match: wrong account",
        not tp.account_matches_owner(
            "other@example.com", hashlib.md5(b"me@example.com").hexdigest()
        ),
    )
    check(
        "owner match: phone account",
        tp.account_matches_owner("5551234", hashlib.md5(b"5551234@tplink.id").hexdigest()),
    )


if sys.platform == "win32":
    asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
asyncio.run(main())
print("ALL PASS" if ok else "SOME FAILED")
sys.exit(0 if ok else 1)
