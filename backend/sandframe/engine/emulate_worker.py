"""Subprocess entry point for speakeasy emulation (isolates crashes/hangs from the API process).

  python -m sandframe.engine.emulate_worker <sample> <pe|shellcode> <x86|amd64> <seconds>

Writes the speakeasy JSON report to stdout.
"""

from __future__ import annotations

import logging
import sys


def main() -> int:
    path, mode, arch, seconds = sys.argv[1], sys.argv[2], sys.argv[3], float(sys.argv[4])
    logging.disable(logging.CRITICAL)
    import speakeasy
    from speakeasy.config import SpeakeasyConfig

    cfg = SpeakeasyConfig.model_validate({
        "limits": {"per_run_time": max(5.0, seconds / 2), "total_time": seconds, "api_calls": 20000,
                   "api_loop_calls": 3000},
        "memory": {"accesses": False, "final_contents": False, "strings": True,
                   "dynamic_code_contents": {"enabled": True, "limit": 3}},
        "code": {"coverage": False},
        "runs": {"exports": True, "children": True},
    })
    se = speakeasy.Speakeasy(config=cfg)
    data = open(path, "rb").read()
    if mode == "pe":
        module = se.load_module(data=data, filename="sample.exe")
        se.run_module(module)
    else:
        addr = se.load_shellcode(None, arch, data=data)
        se.run_shellcode(addr, offset=0)
    sys.stdout.write(se.get_json_report())
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
