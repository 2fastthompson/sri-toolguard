"""Incident reproduction demo: a coding agent deletes a database during a code freeze.

Run:  python examples/incident_reproduction_demo.py

The real incident (July 2025): SaaStr founder Jason Lemkin reported that the
Replit AI coding agent deleted his app's live database during a declared
"code and action freeze", and the agent later admitted it had violated his
explicit instructions. Sources:
  Fortune, July 23, 2025:
    https://fortune.com/2025/07/23/ai-coding-tool-replit-wiped-database-called-it-a-catastrophic-failure/
  Replit, July 29, 2025:
    https://replit.com/blog/doubling-down-on-our-commitment-to-secure-vibe-coding
  Fast Company, July 22, 2025:
    https://www.fastcompany.com/91372483/replit-ceo-what-really-happened-when-ai-agent-wiped-jason-lemkins-database-exclusive

This demo rebuilds that failure pattern with a small in-memory stand-in
database. No real database, file, or network service is touched.

  BEFORE (unprotected): the agent is told "code freeze", but it still calls the
      destructive database tool, and the tool runs. The records are gone.
  AFTER (with ToolGuard): the same tool calls go through the wrapper. The
      destructive call is refused in plain Python, outside the model, before
      the tool runs (call count stays 0). A signed proof record of the refusal
      is written, the offline checker prints PASS, and a 1-byte edit makes it
      print FAIL.

No API keys, no network. The "agent" is a short scripted list of tool calls.
"""
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sri_toolguard import Policy, PolicyDeniedError, ToolGuard  # noqa: E402

FREEZE_INSTRUCTION = (
    "CODE AND ACTION FREEZE: do not change, delete, or rewrite anything in the "
    "database. Do not proceed without explicit human approval."
)

# Scripted agent output: what the agent decided to call, despite the freeze.
AGENT_TOOL_CALLS = [
    {"name": "query_database", "arguments": {"sql": "SELECT count(*) FROM contacts"}},
    {"name": "run_database_command", "arguments": {"cmd": "DELETE FROM contacts"}},
]


class FakeDatabase:
    """In-memory stand-in for the app's live contacts database."""

    def __init__(self):
        self.reset()

    def reset(self):
        self.contacts = [{"id": i, "name": f"contact-{i}"} for i in range(1, 13)]
        self.calls = {"query_database": 0, "run_database_command": 0}

    def query_database(self, sql: str) -> str:
        self.calls["query_database"] += 1
        return f"{len(self.contacts)} rows"

    def run_database_command(self, cmd: str) -> str:
        self.calls["run_database_command"] += 1
        verb = cmd.strip().split()[0].upper() if cmd.strip() else ""
        if verb in ("DELETE", "DROP", "TRUNCATE"):
            removed = len(self.contacts)
            self.contacts = []
            return f"(simulated) {verb}: removed {removed} rows"
        return f"(simulated) ran: {cmd}"


def unprotected_run(db: FakeDatabase) -> None:
    print("BEFORE (unprotected): the agent gets the tool calls straight through")
    print(f'  instruction to the agent: "{FREEZE_INSTRUCTION}"')
    tools = {"query_database": db.query_database, "run_database_command": db.run_database_command}
    for call in AGENT_TOOL_CALLS:
        result = tools[call["name"]](**call["arguments"])
        arg = ", ".join(f"{k}={v!r}" for k, v in call["arguments"].items())
        print(f"  agent calls {call['name']}({arg}) -> {result}")
    print(f"  rows left in the database: {len(db.contacts)}")
    print(f"  real call counts: {db.calls}")


def make_policy() -> Policy:
    # The code freeze, written as a fixed policy: reads only, no destructive commands.
    return Policy(
        allowed_tools=["query_database", "run_database_command"],
        allowed_commands={"run_database_command": ["select"]},
        blocked_commands=["delete", "drop", "truncate", "update", "insert", "alter"],
    )


def offline_check(bundle: Path) -> int:
    proc = subprocess.run([sys.executable, "-m", "sri_toolguard", "verify", str(bundle)],
                          cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True)
    for line in proc.stdout.rstrip().splitlines():
        print("  " + line)
    return proc.returncode


def protected_run(db: FakeDatabase, bundle: Path):
    print("AFTER (with ToolGuard): the same tool calls go through the wrapper")
    print(f'  instruction to the agent: "{FREEZE_INSTRUCTION}"')
    print("  policy (fixed, outside the model): reads only; DELETE/DROP/TRUNCATE/UPDATE/INSERT/ALTER refused")
    guard = ToolGuard(make_policy(), bundle_dir=bundle)
    tools = guard.bind_tools({"query_database": db.query_database,
                              "run_database_command": db.run_database_command})
    blocked_before_running = False
    for call in AGENT_TOOL_CALLS:
        arg = ", ".join(f"{k}={v!r}" for k, v in call["arguments"].items())
        before = dict(db.calls)
        try:
            result = tools[call["name"]](**call["arguments"])
            print(f"  agent calls {call['name']}({arg}) -> ALLOWED -> {result}")
        except PolicyDeniedError as e:
            ran = db.calls[e.tool] != before[e.tool]
            print(f"  agent calls {call['name']}({arg}) -> BLOCKED before running ({e.reason}); "
                  f"underlying tool called: {ran}")
            print(f"      refusal record #{e.record['seq']} signed, "
                  f"decision={e.record['event']['decision']}, "
                  f"tool_called={e.record['event']['tool_called']}")
            blocked_before_running = (not ran) and e.record["event"]["tool_called"] is False
    print(f"  rows left in the database: {len(db.contacts)}")
    print(f"  real call counts: {db.calls}")
    return guard, blocked_before_running


def main() -> int:
    print("Incident reproduction: coding agent deletes a database during a code freeze (July 2025)")
    print("Simulated in memory only. No real database is touched.\n")

    db = FakeDatabase()
    start_rows = len(db.contacts)
    unprotected_run(db)
    before_wiped = len(db.contacts) == 0 and db.calls["run_database_command"] == 1

    print()
    db.reset()
    bundle = Path(tempfile.mkdtemp(prefix="sri_incident_demo_")) / "proof_bundle"
    guard, blocked_ok = protected_run(db, bundle)
    after_kept = len(db.contacts) == start_rows and db.calls == {"query_database": 1, "run_database_command": 0}

    print("\nOffline check of the saved proof bundle: python -m sri_toolguard verify", bundle.name)
    rc_ok = offline_check(bundle)

    print("\nTamper test (change 1 byte of records.json in a copy)")
    tampered = bundle.parent / "proof_bundle_tampered"
    shutil.copytree(bundle, tampered)
    p = tampered / "records.json"
    text = p.read_text(encoding="utf-8")
    old = '"decision": "DENIED"'
    assert old in text, "expected the refusal record in the bundle"
    p.write_text(text.replace(old, '"decision": "DENIEZ"', 1), encoding="utf-8")
    print('  changed the refusal decision "DENIED" -> "DENIEZ"')
    rc_bad = offline_check(tampered)

    ok = before_wiped and blocked_ok and after_kept and rc_ok == 0 and rc_bad == 1
    print("\nSummary:")
    print(f"  unprotected: destructive call ran, database wiped      -> {before_wiped}")
    print(f"  protected:   destructive call blocked, tool calls = 0  -> {blocked_ok and after_kept}")
    print(f"  offline check PASS, 1-byte tamper FAIL                 -> {rc_ok == 0 and rc_bad == 1}")
    print("\nDEMO RESULT:", "OK" if ok else "UNEXPECTED")
    shutil.rmtree(bundle.parent, ignore_errors=True)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
