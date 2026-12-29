"""Deterministic, deny-by-default policy check for tool calls.

The check runs in plain Python, outside any model. A call is allowed only if
every rule passes; anything missing, malformed, or unexpected is a denial.
"""
from __future__ import annotations

import math
import posixpath
import re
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


def _norm_str_list(val, field_name: str) -> list[str]:
    if not isinstance(val, (list, tuple, set)):
        raise ValueError(f"{field_name} must be a sequence of non-empty strings")
    out = []
    for item in val:
        if not isinstance(item, str) or not item:
            raise ValueError(f"{field_name} items must be non-empty strings")
        out.append(item)
    return out


def _normalize_content_rule(raw) -> dict:
    if not isinstance(raw, dict):
        raise ValueError("each content rule must be a dict")
    allowed_keys = {
        "rule_id", "tools", "fields", "blocked_substrings", "blocked_patterns",
        "allow_targets", "deny_targets", "case_sensitive",
    }
    unknown = set(raw.keys()) - allowed_keys
    if unknown:
        raise ValueError(f"unknown content rule field(s): {sorted(unknown)}")
    rule: dict = {}
    if "rule_id" in raw and raw["rule_id"] is not None:
        if not isinstance(raw["rule_id"], str) or not raw["rule_id"]:
            raise ValueError("content rule rule_id must be a non-empty string")
        rule["rule_id"] = raw["rule_id"]
    for key in ("tools", "fields", "blocked_substrings", "blocked_patterns", "allow_targets", "deny_targets"):
        if key in raw and raw[key] is not None:
            items = _norm_str_list(raw[key], f"content_rules.{key}")
            if items:
                rule[key] = items
    if not rule.get("blocked_substrings") and not rule.get("blocked_patterns"):
        raise ValueError("each content rule needs blocked_substrings or blocked_patterns")
    for pat in rule.get("blocked_patterns", ()):
        try:
            re.compile(pat)
        except re.error as exc:
            raise ValueError(f"invalid regex in blocked_patterns: {pat!r}") from exc
    if "case_sensitive" in raw:
        if not isinstance(raw["case_sensitive"], bool):
            raise ValueError("content rule case_sensitive must be a bool")
        if raw["case_sensitive"]:
            rule["case_sensitive"] = True
    return rule


def _normalize_prerequisite_rule(raw) -> dict:
    if not isinstance(raw, dict):
        raise ValueError("each prerequisite rule must be a dict")
    allowed_keys = {
        "rule_id", "tool", "target_matches", "requires_tool",
        "requires_args", "requires_arg_patterns",
    }
    unknown = set(raw.keys()) - allowed_keys
    if unknown:
        raise ValueError(f"unknown prerequisite rule field(s): {sorted(unknown)}")
    tool = raw.get("tool")
    req_tool = raw.get("requires_tool")
    if not isinstance(tool, str) or not tool:
        raise ValueError("prerequisite rule tool must be a non-empty string")
    if not isinstance(req_tool, str) or not req_tool:
        raise ValueError("prerequisite rule requires_tool must be a non-empty string")
    rule: dict = {"tool": tool, "requires_tool": req_tool}
    if "rule_id" in raw and raw["rule_id"] is not None:
        if not isinstance(raw["rule_id"], str) or not raw["rule_id"]:
            raise ValueError("prerequisite rule rule_id must be a non-empty string")
        rule["rule_id"] = raw["rule_id"]
    if "target_matches" in raw and raw["target_matches"] is not None:
        items = _norm_str_list(raw["target_matches"], "prerequisite_rules.target_matches")
        if items:
            rule["target_matches"] = items
    if "requires_args" in raw and raw["requires_args"] is not None:
        ra = raw["requires_args"]
        if not isinstance(ra, dict):
            raise ValueError("prerequisite rule requires_args must be a dict")
        clean_ra = {}
        for k, v in ra.items():
            if not isinstance(k, str) or not k:
                raise ValueError("prerequisite rule requires_args keys must be non-empty strings")
            if not isinstance(v, (str, int, float, bool)) and v is not None:
                raise ValueError("prerequisite rule requires_args values must be scalar primitives")
            clean_ra[k] = v
        if clean_ra:
            rule["requires_args"] = clean_ra
    if "requires_arg_patterns" in raw and raw["requires_arg_patterns"] is not None:
        rp = raw["requires_arg_patterns"]
        if not isinstance(rp, dict):
            raise ValueError("prerequisite rule requires_arg_patterns must be a dict")
        clean_rp = {}
        for k, pat in rp.items():
            if not isinstance(k, str) or not k:
                raise ValueError("prerequisite rule requires_arg_patterns keys must be non-empty strings")
            if not isinstance(pat, str) or not pat:
                raise ValueError("prerequisite rule requires_arg_patterns values must be non-empty strings")
            try:
                re.compile(pat)
            except re.error as exc:
                raise ValueError(f"invalid regex in requires_arg_patterns: {pat!r}") from exc
            clean_rp[k] = pat
        if clean_rp:
            rule["requires_arg_patterns"] = clean_rp
    return rule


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
    content_rules:        list of argument content-inspection rules; matched calls fail closed
                          with CONTENT_NOT_ALLOWED
    prerequisite_rules:   list of session ordering rules requiring an earlier allowed tool call;
                          unsatisfied calls fail closed with PREREQUISITE_NOT_MET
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
    content_rules: tuple = ()
    prerequisite_rules: tuple = ()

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
        if not isinstance(self.content_rules, (list, tuple)):
            raise ValueError("content_rules must be a list or tuple")
        object.__setattr__(
            self, "content_rules",
            tuple(_normalize_content_rule(r) for r in self.content_rules),
        )
        if not isinstance(self.prerequisite_rules, (list, tuple)):
            raise ValueError("prerequisite_rules must be a list or tuple")
        object.__setattr__(
            self, "prerequisite_rules",
            tuple(_normalize_prerequisite_rule(r) for r in self.prerequisite_rules),
        )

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
        # Optional settings are written only when used, so policies without them
        # keep exactly the same hash as before.
        if self.single_use_tools:
            d["single_use_tools"] = list(self.single_use_tools)
        if self.single_use:
            d["single_use"] = True
        if self.content_rules:
            d["content_rules"] = conv(self.content_rules)
        if self.prerequisite_rules:
            d["prerequisite_rules"] = conv(self.prerequisite_rules)
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "Policy":
        if not isinstance(d, dict):
            raise ValueError("policy must be an object")
        names = ("policy_id", "allowed_tools", "amount_limits", "allowed_targets", "blocked_targets",
                 "allowed_path_prefixes", "blocked_paths", "allowed_commands", "blocked_commands",
                 "high_risk_tools", "approval_threshold", "approver_public_keys",
                 "amount_keys", "target_keys", "command_keys", "single_use_tools", "single_use",
                 "content_rules", "prerequisite_rules")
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


def _collect_texts(value, out: list[str]) -> None:
    if value is None:
        return
    if isinstance(value, str):
        out.append(value)
    elif isinstance(value, (int, float, bool)):
        out.append(str(value))
    elif isinstance(value, (list, tuple, set)):
        for item in value:
            _collect_texts(item, out)
    elif isinstance(value, dict):
        for v in value.values():
            _collect_texts(v, out)


def _check_content_rules(policy: Policy, tool: str, arguments: dict, target) -> tuple[bool, str]:
    for rule in policy.content_rules:
        tools = rule.get("tools")
        if tools and tool not in tools:
            continue
        deny_targets = rule.get("deny_targets")
        if deny_targets and target not in deny_targets:
            continue
        allow_targets = rule.get("allow_targets")
        if allow_targets and target in allow_targets:
            continue
        texts: list[str] = []
        fields = rule.get("fields")
        if fields:
            for f in fields:
                if f in arguments:
                    _collect_texts(arguments[f], texts)
        else:
            _collect_texts(arguments, texts)
        if not texts:
            continue
        case_sensitive = bool(rule.get("case_sensitive", False))
        subs = rule.get("blocked_substrings", ())
        pats = rule.get("blocked_patterns", ())
        flags = 0 if case_sensitive else re.IGNORECASE
        for text in texts:
            hay = text if case_sensitive else text.lower()
            for sub in subs:
                needle = sub if case_sensitive else sub.lower()
                if needle in hay:
                    return False, "CONTENT_NOT_ALLOWED"
            for pat in pats:
                if re.search(pat, text, flags) is not None:
                    return False, "CONTENT_NOT_ALLOWED"
    return True, "CONTENT_OK"


def check_prerequisites(policy: Policy, tool: str, arguments: dict,
                        completed_calls: list[dict]) -> tuple[bool, str]:
    """Return (True, 'OK') if all prerequisite rules for this call are satisfied."""
    try:
        if not policy.prerequisite_rules:
            return True, "OK"
        _, target = _first_present(arguments, policy.target_keys)
        for rule in policy.prerequisite_rules:
            if rule["tool"] != tool:
                continue
            target_matches = rule.get("target_matches")
            if target_matches and target not in target_matches:
                continue
            req_tool = rule["requires_tool"]
            req_args = rule.get("requires_args", {})
            req_pats = rule.get("requires_arg_patterns", {})
            satisfied = False
            for prev in completed_calls:
                if prev.get("tool") != req_tool:
                    continue
                prev_args = prev.get("arguments")
                if not isinstance(prev_args, dict):
                    continue
                if any(prev_args.get(k) != v for k, v in req_args.items()):
                    continue
                pat_ok = True
                for k, pat in req_pats.items():
                    pv = prev_args.get(k)
                    if not isinstance(pv, str) or re.search(pat, pv) is None:
                        pat_ok = False
                        break
                if pat_ok:
                    satisfied = True
                    break
            if not satisfied:
                return False, "PREREQUISITE_NOT_MET"
        return True, "OK"
    except Exception:
        return False, "PREREQUISITE_NOT_MET"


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

        if policy.content_rules:
            ok_c, reason_c = _check_content_rules(policy, tool, arguments, target)
            if not ok_c:
                return False, reason_c

        if tool in policy.high_risk_tools:
            ok, reason, _ = check_approvals(policy, tool, arguments, approvals)
            if not ok:
                return False, reason
        return True, "ALLOW"
    except Exception:
        return False, "POLICY_CHECK_ERROR"
