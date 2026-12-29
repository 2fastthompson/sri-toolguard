"""Drop-in wrapper that checks every tool call against a policy before it runs.

    guard = ToolGuard(policy, bundle_dir="proof_bundle")
    safe_transfer = guard.protect(transfer_funds)

Calling safe_transfer(...) either runs transfer_funds and returns its result,
or raises PolicyDeniedError without ever calling transfer_funds. Either way a
signed proof record is appended to the bundle, which can be checked offline:

    python -m sri_toolguard verify proof_bundle
"""
from __future__ import annotations

import functools
import inspect
import json
import os
import threading
import time
import uuid
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .hashutil import canonical_bytes, sha256_hex
from .merkle import MerkleTree, signed_root_payload
from .policy import Policy, check_prerequisites, evaluate, is_single_use

BUNDLE_FORMAT = "sri-toolguard-bundle/1"
GENESIS_HASH = "0" * 64
APPROVALS_KWARG = "approvals"

EVENT_FIELDS = (
    "record_id",
    "seq",
    "tool",
    "arguments",
    "approvals",
    "decision",
    "reason",
    "tool_called",
    "policy_hash",
    "issuer_public_key",
    "recorded_at",
)


class PolicyDeniedError(PermissionError):
    """Raised when a tool call is refused. The wrapped function was not called.

    .reason  short reason code, e.g. "AMOUNT_OVER_LIMIT"
    .record  the signed proof record of the blocked attempt
    """

    def __init__(self, tool: str, reason: str, record: dict | None = None):
        super().__init__(f"{tool}: blocked before running ({reason})")
        self.tool = tool
        self.reason = reason
        self.record = record


def event_payload(event: dict) -> bytes:
    return canonical_bytes({k: event.get(k) for k in EVENT_FIELDS})


def entry_hash_of(entry: dict) -> str:
    return sha256_hex(canonical_bytes({k: v for k, v in entry.items() if k != "entry_hash"}))


def _public_hex(pub) -> str:
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


def _json_safe(obj):
    """Return a JSON-safe copy, or raise ValueError."""
    return json.loads(json.dumps(obj, allow_nan=False))


def _atomic_write_json(path: Path, obj) -> None:
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2, sort_keys=True)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


class ToolGuard:
    """Holds the policy, the signing key, and the proof ledger.

    signing_key: optional Ed25519PrivateKey. If omitted, a fresh key is made in
    memory for this run. The private key is never written to disk.
    hybrid_pqc: False (default) signs with Ed25519 only. True signs every record
    and the Merkle root with BOTH Ed25519 and NIST FIPS 204 ML-DSA-87, and needs
    the optional extra: pip install "sri-toolguard[pqc]". If that extra is
    missing, creating a hybrid ToolGuard raises an error (never a silent
    Ed25519-only fallback).
    """

    def __init__(self, policy: Policy, bundle_dir="proof_bundle", signing_key=None,
                 clock=time.time, hybrid_pqc: bool = False) -> None:
        if not isinstance(policy, Policy):
            raise TypeError("policy must be a Policy")
        self.policy = policy
        self.bundle_dir = Path(bundle_dir)
        self._priv = signing_key if signing_key is not None else Ed25519PrivateKey.generate()
        self.public_key_hex = _public_hex(self._priv.public_key())
        self.hybrid_pqc = bool(hybrid_pqc)
        self._pqc_sk = None
        self.ml_dsa_public_key_hex = None
        if self.hybrid_pqc:
            from .pqc import ml_dsa_keygen
            pk, sk = ml_dsa_keygen()  # raises PQCBackendMissing if extra not installed
            self._pqc_sk = sk
            self.ml_dsa_public_key_hex = pk.hex()
        self._clock = clock
        self._lock = threading.RLock()
        self._entries: list[dict] = []
        self.bundle_dir.mkdir(parents=True, exist_ok=True)
        self.save()

    # ------------------------------------------------------------------ API
    def protect(self, fn=None, *, name: str | None = None):
        """Wrap a tool function. Usable as @guard.protect or guard.protect(fn)."""
        if fn is None:
            return lambda f: self.protect(f, name=name)
        tool = name or getattr(fn, "__name__", None) or "tool"
        sig = inspect.signature(fn)

        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            approvals = kwargs.pop(APPROVALS_KWARG, None)
            try:
                bound = sig.bind(*args, **kwargs)
                bound.apply_defaults()
                arguments = dict(bound.arguments)
            except TypeError:
                arguments = {"_args": list(args), "_kwargs": dict(kwargs)}
                return self._refuse(tool, arguments, approvals, "BAD_ARGUMENTS")
            allowed, record = self.check(tool, arguments, approvals)
            if not allowed:
                raise PolicyDeniedError(tool, record["event"]["reason"], record)
            return fn(*args, **kwargs)

        wrapper.tool_name = tool
        wrapper.unwrapped = fn
        return wrapper

    def protect_handler(self, handler=None, *, name: str | None = None):
        """Wrap an MCP-style handler that receives one dict of arguments.

        The wrapped handler is called as handler(arguments) or handler(arguments, approvals=...).
        """
        if handler is None:
            return lambda h: self.protect_handler(h, name=name)
        tool = name or getattr(handler, "__name__", None) or "tool"

        @functools.wraps(handler)
        def wrapper(arguments, approvals=None):
            allowed, record = self.check(tool, arguments, approvals)
            if not allowed:
                raise PolicyDeniedError(tool, record["event"]["reason"], record)
            return handler(arguments)

        wrapper.tool_name = tool
        wrapper.unwrapped = handler
        return wrapper

    def protect_tools(self, tools: dict) -> dict:
        """Wrap every function in a {tool_name: function} dispatch table."""
        return {n: self.protect(f, name=n) for n, f in tools.items()}

    def dispatch(self, tool_call: dict):
        """Run one JSON tool call, e.g. {"name": "send_payment", "arguments": {...}}.

        Also accepts the OpenAI shape {"function": {"name": ..., "arguments": "<json>"}}.
        """
        call = tool_call.get("function", tool_call) if isinstance(tool_call, dict) else {}
        name = call.get("name")
        arguments = call.get("arguments", {})
        if isinstance(arguments, str):
            try:
                arguments = json.loads(arguments)
            except ValueError:
                arguments = None
        approvals = call.get(APPROVALS_KWARG)
        fn = self._dispatch_table.get(name) if hasattr(self, "_dispatch_table") else None
        if fn is None:
            _, record = self._refuse_raw(name, arguments, approvals, "TOOL_NOT_ALLOWED")
            raise PolicyDeniedError(str(name), "TOOL_NOT_ALLOWED", record)
        if not isinstance(arguments, dict):
            _, record = self._refuse_raw(name, {"_raw": arguments}, approvals, "BAD_ARGUMENTS")
            raise PolicyDeniedError(str(name), "BAD_ARGUMENTS", record)
        return fn(**arguments, **({APPROVALS_KWARG: approvals} if approvals is not None else {}))

    def bind_tools(self, tools: dict) -> dict:
        """Wrap a dispatch table and remember it for dispatch()."""
        self._dispatch_table = self.protect_tools(tools)
        return self._dispatch_table

    # ------------------------------------------------------------- checking
    def check(self, tool, arguments, approvals=None) -> tuple[bool, dict]:
        """Check one call, record the signed decision, return (allowed, record)."""
        try:
            safe_args = _json_safe(arguments)
            safe_appr = _json_safe(approvals) if approvals is not None else None
        except (TypeError, ValueError):
            return self._refuse_raw(tool, {"_unserializable": True}, None, "BAD_ARGUMENTS")
        allowed, reason = evaluate(self.policy, tool, safe_args, safe_appr)
        record = self._append(tool, safe_args, safe_appr, allowed, reason)
        if record is None:
            # Could not write the proof record: fail closed, do not run the tool.
            return False, {"event": {"reason": "PROOF_WRITE_FAILED", "decision": "DENIED"}}
        # The recorded decision is authoritative (single-use may turn an allow into a refusal).
        return record["event"]["decision"] == "ALLOWED", record

    def _refuse(self, tool, arguments, approvals, reason):
        _, record = self._refuse_raw(tool, arguments, approvals, reason)
        raise PolicyDeniedError(tool, reason, record)

    def _refuse_raw(self, tool, arguments, approvals, reason):
        try:
            safe_args = _json_safe(arguments)
        except (TypeError, ValueError):
            safe_args = {"_unserializable": True}
        try:
            safe_appr = _json_safe(approvals) if approvals is not None else None
        except (TypeError, ValueError):
            safe_appr = None
        record = self._append(str(tool), safe_args, safe_appr, False, reason)
        return False, record

    # -------------------------------------------------------------- ledger
    def _append(self, tool, arguments, approvals, allowed: bool, reason: str):
        with self._lock:
            # Session prerequisites: require earlier ALLOWED call(s) when configured.
            if allowed and self.policy.prerequisite_rules:
                ok_pre, pre_reason = check_prerequisites(
                    self.policy, tool, arguments, self._completed_allowed_calls()
                )
                if not ok_pre:
                    allowed, reason = False, pre_reason
            # Single-use: once a single-use tool has one ALLOWED record, every later
            # call that would otherwise be allowed is refused here, before it runs.
            if allowed and is_single_use(self.policy, tool) and self._single_use_spent(tool):
                allowed, reason = False, "SINGLE_USE_EXHAUSTED"
            seq = len(self._entries) + 1
            event = {
                "record_id": f"rec-{seq:04d}-{uuid.uuid4().hex[:12]}",
                "seq": seq,
                "tool": tool,
                "arguments": arguments,
                "approvals": approvals,
                "decision": "ALLOWED" if allowed else "DENIED",
                "reason": reason,
                "tool_called": bool(allowed),
                "policy_hash": self.policy.policy_hash(),
                "issuer_public_key": self.public_key_hex,
                "recorded_at": float(self._clock()),
            }
            event["event_hash"] = sha256_hex(event_payload(event))
            if self.hybrid_pqc:
                from .pqc import hybrid_message, ml_dsa_sign
                msg = hybrid_message(event_payload(event), self.public_key_hex,
                                     self.ml_dsa_public_key_hex)
                event["signature"] = self._priv.sign(msg).hex()
                event["ml_dsa_signature"] = ml_dsa_sign(self._pqc_sk, msg).hex()
            else:
                event["signature"] = self._priv.sign(event_payload(event)).hex()
            prev = self._entries[-1]["entry_hash"] if self._entries else GENESIS_HASH
            entry = {"seq": seq, "prev_entry_hash": prev, "event": event}
            entry["entry_hash"] = entry_hash_of(entry)
            self._entries.append(entry)
            try:
                self.save()
            except Exception:
                self._entries.pop()
                return None
            return json.loads(json.dumps(entry))

    def _completed_allowed_calls(self) -> list[dict]:
        return [
            {"tool": e["event"].get("tool"), "arguments": e["event"].get("arguments", {})}
            for e in self._entries
            if e["event"].get("decision") == "ALLOWED"
        ]

    def _single_use_spent(self, tool) -> bool:
        return any(e["event"].get("tool") == tool and e["event"].get("decision") == "ALLOWED"
                   for e in self._entries)

    def records(self) -> list[dict]:
        with self._lock:
            return json.loads(json.dumps(self._entries))

    def save(self) -> None:
        """Write the proof bundle: manifest, hash-linked records, Merkle batch."""
        with self._lock:
            d = self.bundle_dir
            d.mkdir(parents=True, exist_ok=True)
            manifest = {
                "format": BUNDLE_FORMAT,
                "issuer_public_key": self.public_key_hex,
                "policy": self.policy.to_dict(),
                "policy_hash": self.policy.policy_hash(),
            }
            if self.hybrid_pqc:
                from .pqc import HYBRID_SCHEME
                manifest["signature_scheme"] = HYBRID_SCHEME
                manifest["ml_dsa_public_key"] = self.ml_dsa_public_key_hex
            ids = [e["event"]["record_id"] for e in self._entries]
            tree = MerkleTree(ids)
            root = tree.root()
            merkle = {
                "leaf_ids": ids,
                "root": root,
                "root_signature": self._priv.sign(signed_root_payload(root, len(ids))).hex(),
            }
            if self.hybrid_pqc:
                from .pqc import hybrid_message, ml_dsa_sign
                rmsg = hybrid_message(signed_root_payload(root, len(ids)), self.public_key_hex,
                                      self.ml_dsa_public_key_hex)
                merkle["root_signature"] = self._priv.sign(rmsg).hex()
                merkle["root_ml_dsa_signature"] = ml_dsa_sign(self._pqc_sk, rmsg).hex()
            merkle["proofs"] = tree.proofs()
            _atomic_write_json(d / "manifest.json", manifest)
            _atomic_write_json(d / "records.json", {"entries": self._entries})
            _atomic_write_json(d / "merkle.json", merkle)
