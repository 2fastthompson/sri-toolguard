"""Drop-in demo for an agent tool loop (OpenAI / Anthropic / LangGraph style).

Run:  python examples/agent_tool_loop_demo.py

The agent loop below is the usual pattern: the model returns JSON tool calls,
and the loop looks the tool up in a dispatch table and calls it. The only
change is wrapping that table with ToolGuard.

No API keys, no network. The "model" is a short scripted list of tool calls,
including two that a prompt injection could cause.
"""
import json
import shutil
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from sri_toolguard import Policy, PolicyDeniedError, ToolGuard, verify_bundle  # noqa: E402
from sri_toolguard.policy import approval_payload  # noqa: E402

CALLS = {"send_payment": 0, "read_file": 0, "delete_account": 0}


def send_payment(to: str, amount_usd: float) -> str:
    CALLS["send_payment"] += 1
    return f"paid {amount_usd} USD to {to}"


def read_file(path: str) -> str:
    CALLS["read_file"] += 1
    return f"(simulated) contents of {path}"


def delete_account(account: str) -> str:
    CALLS["delete_account"] += 1
    return f"(simulated) deleted {account}"


# Demo approvers. In real use each approver signs on their own device and only
# the public keys are given to the policy.
approver_keys = {"alice": Ed25519PrivateKey.generate(), "bob": Ed25519PrivateKey.generate()}


def pub_hex(priv) -> str:
    return priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


policy = Policy(
    allowed_tools=["send_payment", "read_file", "delete_account"],
    amount_limits={"send_payment": 200},
    allowed_path_prefixes={"read_file": ["reports/"]},
    blocked_paths=["reports/private", ".env", "/etc"],
    high_risk_tools=["delete_account"],
    approval_threshold=2,
    approver_public_keys={k: pub_hex(v) for k, v in approver_keys.items()},
)

bundle = Path(tempfile.mkdtemp(prefix="sri_agent_demo_")) / "proof_bundle"
guard = ToolGuard(policy, bundle_dir=bundle)

# ---- the 5-line drop-in: wrap the dispatch table the agent loop already uses ----
tools = {"send_payment": send_payment, "read_file": read_file, "delete_account": delete_account}
tools = guard.bind_tools(tools)


def approvals_for(tool, arguments, who):
    payload = approval_payload(policy.policy_id, tool, arguments)
    return {name: approver_keys[name].sign(payload).hex() for name in who}


# Scripted model output: OpenAI-style tool calls (arguments as a JSON string).
model_tool_calls = [
    {"function": {"name": "read_file", "arguments": json.dumps({"path": "reports/q4.txt"})}},
    {"function": {"name": "send_payment", "arguments": json.dumps({"to": "vendor-a", "amount_usd": 75})}},
    {"function": {"name": "read_file", "arguments": json.dumps({"path": "reports/../secrets.txt"})}},
    {"function": {"name": "send_payment", "arguments": json.dumps({"to": "vendor-a", "amount_usd": 5000})}},
    {"function": {"name": "delete_account", "arguments": json.dumps({"account": "cust-17"})}},
    {"function": {"name": "delete_account", "arguments": json.dumps({"account": "cust-18"})},
     "approvals_from": ["alice", "bob"]},
    {"function": {"name": "wire_everything", "arguments": "{}"}},
]


def main() -> int:
    print("Agent tool loop with wrapped tools")
    for call in model_tool_calls:
        fn = call["function"]
        args = json.loads(fn["arguments"])
        if "approvals_from" in call:
            call = dict(call, function=dict(fn, approvals=approvals_for(fn["name"], args, call["approvals_from"])))
        label = f"{fn['name']}({', '.join(f'{k}={v!r}' for k, v in args.items())})"
        if "approvals_from" in call:
            label += " + approvals from " + ", ".join(call["approvals_from"])
        before = dict(CALLS)
        try:
            result = guard.dispatch(call)
            print(f"  ALLOWED  {label} -> {result}")
        except PolicyDeniedError as e:
            ran = any(CALLS[k] != before[k] for k in CALLS)
            print(f"  BLOCKED  {label} ({e.reason}); any tool called: {ran}")

    print(f"\nreal call counts: {CALLS}")
    ok, reason, checks = verify_bundle(bundle)
    for c in checks:
        print(f"  ok: {c}")
    print("offline check:", "PASS" if ok else f"FAIL {reason}")

    good = ok and CALLS == {"send_payment": 1, "read_file": 1, "delete_account": 1}
    print("\nDEMO RESULT:", "OK" if good else "UNEXPECTED")
    shutil.rmtree(bundle.parent, ignore_errors=True)
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main())
