"""Deterministic, deny-by-default policy check for tool calls.

The check runs in plain Python, outside any model. A call is allowed only if
every rule passes; anything missing, malformed, or unexpected is a denial.
"""
from __future__ import annotations

import math
import posixpath
import shlex
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .hashutil import canonical_bytes, is_hex, sha256_hex

DEFAULT_AMOUNT_KEYS = ("amount_usd", "amount")
DEFAULT_TARGET_KEYS = ("to", "target", "path", "file", "recipient", "destination", "account")
DEFAULT_COMMAND_KEYS = ("cmd", "command")


def _is_number(x) -> bool:
    return isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(x)


def _norm_path(p: str) -> str:
    return posixpath.normpath(p.replace("\\", "/"))


@dataclass(frozen=True)
class Policy:
    """What the wrapped tools are allowed to do.

    allowed_tools:        tool names that may run at all (everything else is denied)
    amount_limits:        {tool: max amount}; the amount is read from amount_keys
    allowed_targets:      {tool: [targets]}; if a tool is listed, its target must be in the list
    blocked_targets:      targets that are always refused
    allowed_path_prefixes:{tool: [folders]}; the normalized path must stay inside one of them
    blocked_paths:        path prefixes that are always refused
    allowed_commands:     {tool: [program names]}; the first word of the command must be listed
    blocked_commands:     program names or words that are always refused
    high_risk_tools:      tools that also need multi-party approval
    approval_threshold:   how many distinct registered approvers must sign a high-risk call
    approver_public_keys: {approver_id: public key hex}; public keys only
    single_use_tools:     tools that may be allowed at most once per authority spec;
                          every later call is refused with SINGLE_USE_EXHAUSTED
    single_use:           if True, every tool is single-use
    """

    allowed_tools: tuple = ()
    amount_limits: dict = field(default_factory=dict)
    allowed_targets: dict = field(default_factory=dict)
    blocked_targets: tuple = ()
    allowed_path_prefixes: dict = field(default_factory=dict)
    blocked_paths: tuple = ()
    allowed_commands: dict = field(default_factory=dict)
    blocked_commands: tuple = ()
    high_risk_tools: tuple = ()
    approval_threshold: int = 0
    approver_public_keys: dict = field(default_factory=dict)
    amount_keys: tuple = DEFAULT_AMOUNT_KEYS
    target_keys: tuple = DEFAULT_TARGET_KEYS
    command_keys: tuple = DEFAULT_COMMAND_KEYS
    policy_id: str = "sri-toolguard-policy"
    single_use_tools: tuple = ()
    single_use: bool = False

    def __post_init__(self):
        for name in ("allowed_tools", "blocked_targets", "blocked_paths", "blocked_commands",
                     "high_risk_tools", "amount_keys", "target_keys", "command_keys",
                     "single_use_tools"):
            object.__setattr__(self, name, tuple(getattr(self, name)))
        for name in ("amount_limits", "allowed_targets", "allowed_path_prefixes",
                     "allowed_commands", "approver_public_keys"):
            object.__setattr__(self, name, {k: (tuple(v) if isinstance(v, (list, tuple, set)) else v)
                                            for k, v in dict(getattr(self, name)).items()})
        t = self.approval_threshold
        if not isinstance(t, int) or isinstance(t, bool) or t < 0:
            raise ValueError("approval_threshold must be a non-negative integer")
        if self.high_risk_tools and t < 1:
            raise ValueError("high_risk_tools need approval_threshold >= 1")
        if t > len(self.approver_public_keys):
            raise ValueError("approval_threshold is larger than the number of approver public keys")
        for k, v in self.approver_public_keys.items():
            if not isinstance(k, str) or not k or not is_hex(v, 64):
                raise ValueError("approver public keys must be 32-byte hex strings")
        for tool, lim in self.amount_limits.items():
            if not _is_number(lim) or lim < 0:
                raise ValueError(f"amount limit for {tool!r} must be a non-negative number")
        if not isinstance(self.single_use, bool):
            raise ValueError("single_use must be True or False")
        for tool in self.single_use_tools:
            if not isinstance(tool, str) or not tool:
                raise ValueError("single_use_tools must be tool names")

    def to_dict(self) -> dict:
        def conv(v):
            if isinstance(v, tuple):
                return [conv(x) for x in v]
            if isinstance(v, dict):
                return {k: conv(x) for k, x in v.items()}
            return v
        d = {k: conv(getattr(self, k)) for k in (
            "policy_id", "allowed_tools", "amount_limits", "allowed_targets", "blocked_targets",
            "allowed_path_prefixes", "blocked_paths", "allowed_commands", "blocked_commands",
            "high_risk_tools", "approval_threshold", "approver_public_keys",
            "amount_keys", "target_keys", "command_keys")}
        # Single-use settings are written only when used, so policies without them
        # keep exactly the same hash as before.
        if self.single_use_tools:
            d["single_use_tools"] = list(self.single_use_tools)
        if self.single_use:
            d["single_use"] = True
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "Policy":
        if not isinstance(d, dict):
            raise ValueError("policy must be an object")
        names = ("policy_id", "allowed_tools", "amount_limits", "allowed_targets", "blocked_targets",
                 "allowed_path_prefixes", "blocked_paths", "allowed_commands", "blocked_commands",
                 "high_risk_tools", "approval_threshold", "approver_public_keys",
                 "amount_keys", "target_keys", "command_keys", "single_use_tools", "single_use")
        return cls(**{k: d[k] for k in names if k in d})

    def policy_hash(self) -> str:
        return sha256_hex(canonical_bytes(self.to_dict()))


def is_single_use(policy: Policy, tool) -> bool:
    """True if this tool may be allowed at most once under this policy."""
    return bool(policy.single_use) or tool in policy.single_use_tools


def _first_present(args: dict, keys):
    for k in keys:
        if k in args:
            return k, args[k]
    return None, None


def approval_payload(policy_id: str, tool: str, arguments: dict) -> bytes:
    """Bytes each approver signs. Binds the approval to one exact tool call."""
    return canonical_bytes({"policy_id": policy_id, "tool": tool, "arguments": arguments})


def check_approvals(policy: Policy, tool: str, arguments: dict, approvals) -> tuple[bool, str, list]:
    if not isinstance(approvals, dict) or not approvals:
        return False, "APPROVAL_REQUIRED", []
    payload = approval_payload(policy.policy_id, tool, arguments)
    valid = []
    for approver_id, sig in approvals.items():
        pub_hex = policy.approver_public_keys.get(approver_id)
        if pub_hex is None:
            return False, "UNKNOWN_APPROVER", []
        if not is_hex(sig, 128):
            return False, "BAD_APPROVAL_SIGNATURE", []
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex)).verify(bytes.fromhex(sig), payload)
        except (InvalidSignature, ValueError):
            return False, "BAD_APPROVAL_SIGNATURE", []
        valid.append(approver_id)
    if len(set(valid)) < policy.approval_threshold:
        return False, "INSUFFICIENT_APPROVALS", sorted(set(valid))
    return True, "APPROVALS_OK", sorted(set(valid))


def evaluate(policy: Policy, tool, arguments, approvals=None) -> tuple[bool, str]:
    """Return (allowed, reason). Deny by default: only an explicit pass returns True."""
    try:
        if not isinstance(policy, Policy):
            return False, "NO_POLICY"
        if not isinstance(tool, str) or not tool:
            return False, "BAD_TOOL_NAME"
        if not isinstance(arguments, dict):
            return False, "BAD_ARGUMENTS"
        if tool not in policy.allowed_tools:
            return False, "TOOL_NOT_ALLOWED"

        if tool in policy.amount_limits:
            _, amount = _first_present(arguments, policy.amount_keys)
            if amount is None:
                return False, "AMOUNT_MISSING"
            if not _is_number(amount):
                return False, "AMOUNT_NOT_A_NUMBER"
            if amount < 0:
                return False, "AMOUNT_NEGATIVE"
            if amount > policy.amount_limits[tool]:
                return False, "AMOUNT_OVER_LIMIT"

        _, target = _first_present(arguments, policy.target_keys)
        if target is not None and not isinstance(target, str):
            return False, "TARGET_NOT_TEXT"
        if target is not None and target in policy.blocked_targets:
            return False, "TARGET_BLOCKED"
        if tool in policy.allowed_targets:
            if target is None:
                return False, "TARGET_MISSING"
            if target not in policy.allowed_targets[tool]:
                return False, "TARGET_NOT_ALLOWED"

        path_rules = tool in policy.allowed_path_prefixes
        if target is not None and (path_rules or policy.blocked_paths):
            norm = _norm_path(target)
            for bad in policy.blocked_paths:
                b = _norm_path(bad)
                if norm == b or norm.startswith(b.rstrip("/") + "/"):
                    return False, "PATH_BLOCKED"
            if path_rules:
                inside = False
                for good in policy.allowed_path_prefixes[tool]:
                    g = _norm_path(good)
                    if norm == g or norm.startswith(g.rstrip("/") + "/"):
                        inside = True
                if not inside:
                    return False, "PATH_OUTSIDE_ALLOWED"

        if tool in policy.allowed_commands or policy.blocked_commands:
            _, cmd = _first_present(arguments, policy.command_keys)
            if cmd is not None and not isinstance(cmd, str):
                return False, "COMMAND_NOT_TEXT"
            words = []
            if isinstance(cmd, str):
                try:
                    words = shlex.split(cmd)
                except ValueError:
                    return False, "COMMAND_UNPARSEABLE"
            lowered = [w.lower() for w in words]
            blocked = {b.lower() for b in policy.blocked_commands}
            if any(w in blocked or posixpath.basename(w) in blocked for w in lowered):
                return False, "COMMAND_BLOCKED"
            if any(ch in cmd for ch in (";", "|", "&", "`", "$(", ">", "<", "\n")) if isinstance(cmd, str) else False:
                return False, "COMMAND_CHAINING_BLOCKED"
            if tool in policy.allowed_commands:
                if not words:
                    return False, "COMMAND_MISSING"
                allowed = {a.lower() for a in policy.allowed_commands[tool]}
                if posixpath.basename(lowered[0]) not in allowed:
                    return False, "COMMAND_NOT_ALLOWED"

        if tool in policy.high_risk_tools:
            ok, reason, _ = check_approvals(policy, tool, arguments, approvals)
            if not ok:
                return False, reason
        return True, "ALLOW"
    except Exception:
        return False, "POLICY_CHECK_ERROR"
