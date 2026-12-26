"""Offline checker command line.

  python -m sri_toolguard verify <bundle_folder>

Prints PASS or FAIL plus a reason code. Exit code 0 on pass, 1 on fail.
Uses public data only; makes no network connections.
"""
from __future__ import annotations

import argparse
import sys

from .verify import verify_bundle


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = argparse.ArgumentParser(prog="sri-toolguard")
    sub = parser.add_subparsers(dest="cmd")
    v = sub.add_parser("verify", help="verify a proof bundle offline")
    v.add_argument("bundle")
    try:
        args = parser.parse_args(argv)
    except SystemExit:
        print("FAIL BAD_ARGUMENTS")
        return 1
    if args.cmd != "verify":
        print("FAIL BAD_ARGUMENTS")
        return 1
    ok, reason, checks = verify_bundle(args.bundle)
    for c in checks:
        print(f"  ok: {c}")
    if ok:
        print("PASS")
        return 0
    print(f"FAIL {reason}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
