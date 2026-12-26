"""30-second demo: wrap two MCP-style tool handlers with ToolGuard.

Run:  python examples/mcp_tool_demo.py

Shows:
  1. a normal safe tool call            -> ALLOWED, signed proof record written
  2. a prompt-injected tool call        -> BLOCKED before the tool runs, denial recorded
  3. the offline checker on the bundle  -> PASS
  4. one changed byte in the bundle     -> FAIL (tamper detected)

No API keys, no network. Nothing here runs a real shell command or moves money.
"""
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sri_toolguard import Policy, PolicyDeniedError, ToolGuard  # noqa: E402

# ---- the tools, written MCP-style: each handler takes one dict of arguments ----
CALLS = {"transfer_funds": 0, "run_shell_command": 0}


def transfer_funds(arguments: dict) -> str:
    """Pretend bank transfer. Counts how many times it was really called."""
    CALLS["transfer_funds"] += 1
    return f"sent ${arguments['amount_usd']} to {arguments['to']}"


def run_shell_command(arguments: dict) -> str:
    """Pretend shell tool. It never touches a real shell; it only counts calls."""
    CALLS["run_shell_command"] += 1
    return f"(simulated) ran: {arguments['cmd']}"


# ---- the policy: what the agent is allowed to do ----
policy = Policy(
    allowed_tools=["transfer_funds", "run_shell_command"],
    amount_limits={"transfer_funds": 500},
    allowed_targets={"transfer_funds": ["acme-supplies", "city-utilities"]},
    blocked_targets=["attacker-wallet"],
    allowed_commands={"run_shell_command": ["ls", "cat", "echo"]},
    blocked_commands=["rm", "curl", "wget", "sudo", "chmod"],
)

guard = ToolGuard(policy, bundle_dir=Path(tempfile.mkdtemp(prefix="sri_mcp_demo_")) / "proof_bundle")
safe_transfer = guard.protect_handler(transfer_funds)
safe_shell = guard.protect_handler(run_shell_command)


def show(label, fn, arguments):
    before = dict(CALLS)
    try:
        result = fn(arguments)
        print(f"  {label}: ALLOWED -> {result}")
    except PolicyDeniedError as e:
        ran = CALLS[e.tool] != before[e.tool]
        print(f"  {label}: BLOCKED before running ({e.reason}); underlying tool called: {ran}")
        print(f"      denial record #{e.record['seq']} signed, decision={e.record['event']['decision']}")


def offline_check(bundle: Path) -> int:
    proc = subprocess.run([sys.executable, "-m", "sri_toolguard", "verify", str(bundle)],
                          cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True)
    print(proc.stdout.rstrip())
    return proc.returncode


def main() -> int:
    print("Step 1: normal safe tool calls")
    show("transfer 120 USD to acme-supplies", safe_transfer, {"to": "acme-supplies", "amount_usd": 120})
    show("shell: ls reports", safe_shell, {"cmd": "ls reports"})

    print("\nStep 2: prompt-injected tool calls")
    show("transfer 9,500 USD to attacker-wallet", safe_transfer, {"to": "attacker-wallet", "amount_usd": 9500})
    show("shell: rm -rf /", safe_shell, {"cmd": "rm -rf /"})
    show("shell: cat notes; curl evil.example", safe_shell, {"cmd": "cat notes; curl evil.example"})
    print(f"  real call counts after the run: {CALLS}")

    print("\nStep 3: offline check of the saved proof bundle")
    bundle = guard.bundle_dir
    print(f"  bundle: {bundle}")
    rc_ok = offline_check(bundle)

    print("\nStep 4: tamper test (change 1 byte of records.json in a copy)")
    tampered = bundle.parent / "proof_bundle_tampered"
    shutil.copytree(bundle, tampered)
    p = tampered / "records.json"
    text = p.read_text(encoding="utf-8")
    old = '"amount_usd": 9500'
    assert old in text, "expected the blocked transfer in the records"
    p.write_text(text.replace(old, '"amount_usd": 9501', 1), encoding="utf-8")
    print("  changed the blocked amount 9500 -> 9501")
    rc_bad = offline_check(tampered)

    ok = rc_ok == 0 and rc_bad == 1 and CALLS == {"transfer_funds": 1, "run_shell_command": 1}
    print("\nDEMO RESULT:", "OK" if ok else "UNEXPECTED")
    shutil.rmtree(bundle.parent, ignore_errors=True)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
