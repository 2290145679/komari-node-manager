#!/usr/bin/env python3
"""Sync the canonical Admin SPA HTML to the Komari plugin panel HTML."""

import argparse
import os
import sys

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
CANONICAL_HTML = os.path.join(REPO_ROOT, "admin-spa", "index.html")
PLUGIN_PANEL_HTML = os.path.join(REPO_ROOT, "plugin", "node-manager", "panel", "index.html")


def sync_frontend(check_only=False):
    """Copy admin-spa/index.html to plugin/node-manager/panel/index.html or verify parity."""
    with open(CANONICAL_HTML, "rb") as f:
        src_bytes = f.read()

    dst_bytes = b""
    if os.path.exists(PLUGIN_PANEL_HTML):
        with open(PLUGIN_PANEL_HTML, "rb") as f:
            dst_bytes = f.read()

    if check_only:
        return src_bytes == dst_bytes

    if src_bytes != dst_bytes:
        os.makedirs(os.path.dirname(PLUGIN_PANEL_HTML), exist_ok=True)
        with open(PLUGIN_PANEL_HTML, "wb") as f:
            f.write(src_bytes)
    return True


def main():
    parser = argparse.ArgumentParser(description="Sync or check unified panel HTML.")
    parser.add_argument("--check", action="store_true", help="Exit non-zero if frontends differ.")
    args = parser.parse_args()

    ok = sync_frontend(check_only=args.check)
    if args.check:
        if ok:
            print("OK: admin-spa/index.html and plugin/node-manager/panel/index.html are in sync.")
            sys.exit(0)
        print("DRIFT DETECTED: run scripts/sync_frontend.py to sync plugin panel.", file=sys.stderr)
        sys.exit(1)
    print(f"Synced {CANONICAL_HTML} -> {PLUGIN_PANEL_HTML}")


if __name__ == "__main__":
    main()
