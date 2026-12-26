"""Stable hashing helpers (same rules as the public SRI integrity verifier).

canonical_json() gives a byte-for-byte repeatable serialization: keys sorted
recursively, compact separators, ASCII escapes. sha256_hex() binds content to
a digest.
"""
from __future__ import annotations

import hashlib
import json


def _canonicalize(obj):
    if isinstance(obj, dict):
        return {k: _canonicalize(v) for k, v in sorted(obj.items(), key=lambda kv: kv[0])}
    if isinstance(obj, (list, tuple)):
        return [_canonicalize(v) for v in obj]
    return obj


def canonical_json(obj) -> str:
    return json.dumps(_canonicalize(obj), separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def canonical_bytes(obj) -> bytes:
    return canonical_json(obj).encode("utf-8")


def sha256_hex(data) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(bytes(data)).hexdigest()


def is_hex(value, length: int | None = None) -> bool:
    if not isinstance(value, str):
        return False
    if length is not None and len(value) != length:
        return False
    if len(value) % 2:
        return False
    try:
        bytes.fromhex(value)
    except ValueError:
        return False
    return True
