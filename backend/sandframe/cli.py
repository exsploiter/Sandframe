"""Command-line analysis: python -m sandframe.cli <file> [--json out.json] [--no-intel] [--core-only]"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from sandframe.engine import pipeline
from sandframe.engine.context import Options


def main() -> int:
    ap = argparse.ArgumentParser(description="Sandframe static + emulation analysis")
    ap.add_argument("file")
    ap.add_argument("--json", help="write the full report here")
    ap.add_argument("--no-intel", action="store_true")
    ap.add_argument("--no-emulation", action="store_true")
    ap.add_argument("--no-capa", action="store_true")
    ap.add_argument("--password", help="archive password")
    args = ap.parse_args()

    data = Path(args.file).read_bytes()
    opts = Options(intel=not args.no_intel, emulate=not args.no_emulation, capa=not args.no_capa,
                   archive_password=args.password)

    def progress(stage: str, pct: int, msg: str) -> None:
        print(f"  [{pct:3d}%] {stage:10s} {msg}", file=sys.stderr)

    report = asyncio.run(pipeline.analyze_all(data, Path(args.file).name, opts, progress))
    v = report["verdict"]
    print(f"\n{Path(args.file).name}: {v['label'].upper()} {v['score']}/100 (confidence {v['confidence']})"
          f"{' family=' + v['family'] if v.get('family') else ''}")
    print(f"  {report['subject']['file_type']['label']}")
    print(f"  {v['summary']}")
    for f in v["factors"][:12]:
        print(f"   +{f['contribution']:5.1f}  [{f['source']}] {f['title']} — {f['detail'][:90]}")
    for a in v["adjustments"]:
        print(f"   {a['effect']:+6.1f}  {a['title']}")
    print("  ATT&CK:", ", ".join(f"{t['id']}({t['confidence'][0]})" for t in report["attck"][:20]))
    print("  coverage:", report["coverage"], " timings(ms):", report["timings"])
    if report["errors"]:
        print("  errors:", report["errors"][:5])
    if args.json:
        Path(args.json).write_text(json.dumps(pipeline.public_view(report), indent=1, default=str), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
