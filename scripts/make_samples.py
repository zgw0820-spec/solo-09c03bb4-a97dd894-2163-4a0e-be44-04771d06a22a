#!/usr/bin/env python3
"""Regenerate the shipped sample .mmdb files and samples/manifest.json.

Run from the repository root:  python3 scripts/make_samples.py
"""

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from policy.samples import build_samples, manifest  # noqa: E402


def main() -> None:
    root = os.path.normpath(os.path.join(os.path.dirname(__file__), ".."))
    out_dir = os.path.join(root, "samples")
    os.makedirs(out_dir, exist_ok=True)
    recovery_dir = os.path.join(out_dir, "recovery")
    os.makedirs(recovery_dir, exist_ok=True)
    for name, info in sorted(build_samples().items()):
        if info["expect"] == "recovery":
            # crash-recovery fixtures are raw journal/import/compaction
            # artifacts, kept under samples/recovery/ with their real names
            if "files" in info:
                for rel, payload in info["files"].items():
                    path = os.path.join(out_dir, rel)
                    with open(path, "wb") as fh:
                        fh.write(payload)
                    print(f"wrote {path} ({len(payload)} bytes)")
                continue
            if info["artifact"].startswith("imports/"):
                rel = info["artifact"].split("/", 1)[1] + ".orphan"
            else:
                rel = info["artifact"]
            path = os.path.join(recovery_dir, rel)
        else:
            path = os.path.join(out_dir, f"{name}.mmdb")
        with open(path, "wb") as fh:
            fh.write(info["data"])
        print(f"wrote {path} ({len(info['data'])} bytes)")
    with open(os.path.join(out_dir, "manifest.json"), "w") as fh:
        json.dump({"samples": manifest()}, fh, indent=2, sort_keys=True)
        fh.write("\n")
    print(f"wrote {os.path.join(out_dir, 'manifest.json')}")


if __name__ == "__main__":
    main()
