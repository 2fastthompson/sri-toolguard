"""Tests for the drop-in wrapper: deny by default, blocked calls never run,
signed records, and offline tamper detection."""
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from sri_toolguard import Policy, PolicyDeniedError, ToolGuard, verify_bundle  # noqa: E402
from sri_toolguard.cli import main as cli_main  # noqa: E402
from sri_toolguard.policy import approval_payload  # noqa: E402


def pub_hex(priv):
    return priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


@pytest.fixture
def calls():
    return {"n": 0}


@pytest.fixture
def policy():
    return Policy(
        allowed_tools=["transfer_funds", "run_shell_command", "read_file"],
        amount_limits={"transfer_funds": 500},
        allowed_targets={"transfer_funds": ["acme", "city"]},
        blocked_targets=["attacker"],
        allowed_path_prefixes={"read_file": ["reports/"]},
        allowed_commands={"run_shell_command": ["ls", "cat"]},
        blocked_commands=["rm"],
    )


@pytest.fixture
def guard(tmp_path, policy):
    return ToolGuard(policy, bundle_dir=tmp_path / "bundle")


def make_transfer(calls):
    def transfer_funds(to, amount_usd):
        calls["n"] += 1
        return f"{amount_usd}->{to}"
    return transfer_funds


def test_allowed_call_runs_and_is_recorded(guard, calls):
    safe = guard.protect(make_transfer(calls))
    assert safe(to="acme", amount_usd=25) == "25->acme"
    assert calls["n"] == 1
    recs = guard.records()
    assert len(recs) == 1
    assert recs[0]["event"]["decision"] == "ALLOWED"
    assert verify_bundle(guard.bundle_dir)[0]


@pytest.mark.parametrize("kwargs,reason", [
    ({"to": "attacker", "amount_usd": 10}, "TARGET_BLOCKED"),
    ({"to": "someone-else", "amount_usd": 10}, "TARGET_NOT_ALLOWED"),
    ({"to": "acme", "amount_usd": 5000}, "AMOUNT_OVER_LIMIT"),
    ({"to": "acme", "amount_usd": -1}, "AMOUNT_NEGATIVE"),
    ({"to": "acme", "amount_usd": "50"}, "AMOUNT_NOT_A_NUMBER"),
    ({"to": "acme", "amount_usd": float("nan")}, "BAD_ARGUMENTS"),
    ({"to": "acme"}, "BAD_ARGUMENTS"),  # required argument missing
])
def test_denied_call_never_runs_but_is_recorded(guard, calls, kwargs, reason):
    safe = guard.protect(make_transfer(calls))
    with pytest.raises(PolicyDeniedError) as ei:
        safe(**kwargs)
    assert ei.value.reason == reason
    assert calls["n"] == 0
    recs = guard.records()
    assert recs[-1]["event"]["decision"] == "DENIED"
    assert recs[-1]["event"]["tool_called"] is False
    assert verify_bundle(guard.bundle_dir)[0]


def test_unknown_tool_denied_by_default(guard):
    ran = []

    def wipe_disk():
        ran.append(1)

    with pytest.raises(PolicyDeniedError) as ei:
        guard.protect(wipe_disk)()
    assert ei.value.reason == "TOOL_NOT_ALLOWED"
    assert ran == []


def test_empty_policy_denies_everything(tmp_path, calls):
    g = ToolGuard(Policy(), bundle_dir=tmp_path / "b")
    with pytest.raises(PolicyDeniedError):
        g.protect(make_transfer(calls))(to="acme", amount_usd=1)
    assert calls["n"] == 0


def test_decorator_form_and_shell_rules(guard):
    ran = []

    @guard.protect
    def run_shell_command(cmd):
        ran.append(cmd)
        return cmd

    assert run_shell_command(cmd="ls -la") == "ls -la"
    for bad, reason in [("rm -rf /", "COMMAND_BLOCKED"),
                        ("cat a; ls", "COMMAND_CHAINING_BLOCKED"),
                        ("python x.py", "COMMAND_NOT_ALLOWED"),
                        ("/bin/rm x", "COMMAND_BLOCKED")]:
        with pytest.raises(PolicyDeniedError) as ei:
            run_shell_command(cmd=bad)
        assert ei.value.reason == reason, bad
    assert ran == ["ls -la"]


def test_path_traversal_blocked(guard):
    ran = []

    def read_file(path):
        ran.append(path)
        return path

    safe = guard.protect(read_file)
    assert safe(path="reports/q4.txt") == "reports/q4.txt"
    for bad in ["reports/../etc/passwd", "/etc/passwd", "secrets.txt"]:
        with pytest.raises(PolicyDeniedError):
            safe(path=bad)
    assert ran == ["reports/q4.txt"]


def test_mcp_style_handler(guard, calls):
    def handler(arguments):
        calls["n"] += 1
        return arguments["to"]

    safe = guard.protect_handler(handler, name="transfer_funds")
    assert safe({"to": "city", "amount_usd": 3}) == "city"
    with pytest.raises(PolicyDeniedError):
        safe({"to": "attacker", "amount_usd": 3})
    assert calls["n"] == 1


def test_dispatch_table_and_json_tool_calls(guard, calls):
    tools = guard.bind_tools({"transfer_funds": make_transfer(calls)})
    assert set(tools) == {"transfer_funds"}
    assert guard.dispatch({"name": "transfer_funds", "arguments": {"to": "acme", "amount_usd": 9}}) == "9->acme"
    assert guard.dispatch({"function": {"name": "transfer_funds",
                                        "arguments": json.dumps({"to": "city", "amount_usd": 9})}}) == "9->city"
    with pytest.raises(PolicyDeniedError):
        guard.dispatch({"function": {"name": "transfer_funds", "arguments": "{not json"}})
    with pytest.raises(PolicyDeniedError) as ei:
        guard.dispatch({"name": "unknown_tool", "arguments": {}})
    assert ei.value.reason == "TOOL_NOT_ALLOWED"
    assert calls["n"] == 2
    assert verify_bundle(guard.bundle_dir)[0]


def test_bad_python_arguments_are_denied_and_recorded(guard, calls):
    safe = guard.protect(make_transfer(calls))
    with pytest.raises(PolicyDeniedError) as ei:
        safe("acme")  # missing amount_usd
    assert ei.value.reason == "BAD_ARGUMENTS"
    assert calls["n"] == 0
    assert verify_bundle(guard.bundle_dir)[0]


# ------------------------------------------------------------ approvals
@pytest.fixture
def approvers():
    return {"alice": Ed25519PrivateKey.generate(), "bob": Ed25519PrivateKey.generate(),
            "carol": Ed25519PrivateKey.generate()}


@pytest.fixture
def hr_guard(tmp_path, approvers):
    p = Policy(allowed_tools=["delete_account"], high_risk_tools=["delete_account"],
               approval_threshold=2,
               approver_public_keys={k: pub_hex(v) for k, v in approvers.items()})
    return ToolGuard(p, bundle_dir=tmp_path / "hr")


def sign_all(guard, approvers, tool, arguments, who):
    payload = approval_payload(guard.policy.policy_id, tool, arguments)
    return {w: approvers[w].sign(payload).hex() for w in who}


def test_high_risk_needs_two_distinct_valid_approvals(hr_guard, approvers):
    ran = []

    def delete_account(account):
        ran.append(account)
        return account

    safe = hr_guard.protect(delete_account)
    args = {"account": "c1"}
    with pytest.raises(PolicyDeniedError) as ei:
        safe(account="c1")
    assert ei.value.reason == "APPROVAL_REQUIRED"
    with pytest.raises(PolicyDeniedError) as ei:
        safe(account="c1", approvals=sign_all(hr_guard, approvers, "delete_account", args, ["alice"]))
    assert ei.value.reason == "INSUFFICIENT_APPROVALS"
    # approvals for a different call do not carry over
    other = sign_all(hr_guard, approvers, "delete_account", {"account": "c2"}, ["alice", "bob"])
    with pytest.raises(PolicyDeniedError) as ei:
        safe(account="c1", approvals=other)
    assert ei.value.reason == "BAD_APPROVAL_SIGNATURE"
    stranger = {"mallory": Ed25519PrivateKey.generate()}
    with pytest.raises(PolicyDeniedError) as ei:
        safe(account="c1", approvals=sign_all(hr_guard, stranger, "delete_account", args, ["mallory"]))
    assert ei.value.reason == "UNKNOWN_APPROVER"
    assert ran == []
    assert safe(account="c1", approvals=sign_all(hr_guard, approvers, "delete_account", args,
                                                 ["alice", "carol"])) == "c1"
    assert ran == ["c1"]
    assert verify_bundle(hr_guard.bundle_dir)[0]


def test_policy_rejects_impossible_threshold():
    with pytest.raises(ValueError):
        Policy(allowed_tools=["x"], high_risk_tools=["x"], approval_threshold=2,
               approver_public_keys={"a": "00" * 32})


# --------------------------------------------------------- verification
def _bundle_with_history(guard, calls):
    safe = guard.protect(make_transfer(calls))
    safe(to="acme", amount_usd=10)
    with pytest.raises(PolicyDeniedError):
        safe(to="attacker", amount_usd=9999)
    safe(to="city", amount_usd=20)
    assert verify_bundle(guard.bundle_dir)[0]
    return guard.bundle_dir


def _edit(bundle, name, fn):
    p = bundle / name
    d = json.loads(p.read_text(encoding="utf-8"))
    fn(d)
    p.write_text(json.dumps(d, indent=2, sort_keys=True), encoding="utf-8")


def test_tamper_one_byte(guard, calls, tmp_path):
    b = _bundle_with_history(guard, calls)
    p = b / "records.json"
    raw = p.read_bytes()
    i = raw.index(b"9999")
    p.write_bytes(raw[:i] + b"9998" + raw[i + 4:])
    ok, reason, _ = verify_bundle(b)
    assert not ok and reason.startswith("ENTRY_HASH_MISMATCH")


def test_deleted_record_detected(guard, calls):
    b = _bundle_with_history(guard, calls)
    _edit(b, "records.json", lambda d: d["entries"].pop(1))
    assert not verify_bundle(b)[0]


def test_reordered_records_detected(guard, calls):
    b = _bundle_with_history(guard, calls)
    _edit(b, "records.json", lambda d: d["entries"].reverse())
    assert not verify_bundle(b)[0]


def test_forged_signature_detected(guard, calls):
    b = _bundle_with_history(guard, calls)

    def flip(d):
        s = d["entries"][0]["event"]["signature"]
        d["entries"][0]["event"]["signature"] = ("0" if s[0] != "0" else "1") + s[1:]
    _edit(b, "records.json", flip)
    # Re-hash the entry so the check reaches the signature itself.
    from sri_toolguard.guard import entry_hash_of
    def rehash(d):
        d["entries"][0]["entry_hash"] = entry_hash_of(d["entries"][0])
        d["entries"][1]["prev_entry_hash"] = d["entries"][0]["entry_hash"]
        d["entries"][1]["entry_hash"] = entry_hash_of(d["entries"][1])
        d["entries"][2]["prev_entry_hash"] = d["entries"][1]["entry_hash"]
        d["entries"][2]["entry_hash"] = entry_hash_of(d["entries"][2])
    _edit(b, "records.json", rehash)
    ok, reason, _ = verify_bundle(b)
    assert not ok and reason.startswith("SIGNATURE_INVALID")


def test_merkle_tamper_detected(guard, calls):
    b = _bundle_with_history(guard, calls)
    _edit(b, "merkle.json", lambda d: d.__setitem__("root", "ab" * 32))
    ok, reason, _ = verify_bundle(b)
    assert not ok and reason == "MERKLE_ROOT_MISMATCH"


def test_merkle_proof_tamper_detected(guard, calls):
    b = _bundle_with_history(guard, calls)

    def flip(d):
        first = d["leaf_ids"][0]
        d["proofs"][first] = []
    _edit(b, "merkle.json", flip)
    assert not verify_bundle(b)[0]


def test_policy_swap_detected(guard, calls):
    b = _bundle_with_history(guard, calls)
    _edit(b, "manifest.json", lambda d: d["policy"]["amount_limits"].__setitem__("transfer_funds", 10**9))
    ok, reason, _ = verify_bundle(b)
    assert not ok and reason == "POLICY_HASH_MISMATCH"


def test_missing_file_and_bad_json(guard, calls):
    b = _bundle_with_history(guard, calls)
    (b / "merkle.json").write_text("{broken", encoding="utf-8")
    ok, reason, _ = verify_bundle(b)
    assert not ok and reason == "BAD_JSON:merkle.json"
    (b / "merkle.json").unlink()
    ok, reason, _ = verify_bundle(b)
    assert not ok and reason == "MISSING_FILE:merkle.json"
    assert not verify_bundle(b / "nope")[0]


def test_rewritten_denial_as_allowed_fails_even_if_resigned(guard, calls):
    """If the holder's own key re-signs a changed decision, the policy re-check still fails."""
    from sri_toolguard.guard import entry_hash_of, event_payload
    from sri_toolguard.hashutil import sha256_hex
    from sri_toolguard.merkle import MerkleTree, signed_root_payload

    b = _bundle_with_history(guard, calls)
    entries = guard.records()
    ev = entries[1]["event"]
    ev["decision"] = "ALLOWED"
    ev["reason"] = "ALLOW"
    ev["tool_called"] = True
    prev = "0" * 64
    for e in entries:
        v = e["event"]
        v["event_hash"] = sha256_hex(event_payload(v))
        v["signature"] = guard._priv.sign(event_payload(v)).hex()
        e["prev_entry_hash"] = prev
        e["entry_hash"] = entry_hash_of(e)
        prev = e["entry_hash"]
    (b / "records.json").write_text(json.dumps({"entries": entries}), encoding="utf-8")
    ids = [e["event"]["record_id"] for e in entries]
    tree = MerkleTree(ids)
    root = tree.root()
    (b / "merkle.json").write_text(json.dumps({
        "leaf_ids": ids, "root": root, "proofs": tree.proofs(),
        "root_signature": guard._priv.sign(signed_root_payload(root, len(ids))).hex()}), encoding="utf-8")
    ok, reason, _ = verify_bundle(b)
    assert not ok and reason.startswith("ALLOWED_AGAINST_POLICY")


def test_cli_exit_codes(guard, calls, capsys):
    b = _bundle_with_history(guard, calls)
    assert cli_main(["verify", str(b)]) == 0
    assert capsys.readouterr().out.rstrip().endswith("PASS")
    _edit(b, "records.json", lambda d: d["entries"][0]["event"].__setitem__("tool", "other"))
    assert cli_main(["verify", str(b)]) == 1
    assert "FAIL" in capsys.readouterr().out
    assert cli_main([]) == 1


def test_private_key_never_written(guard, calls):
    b = _bundle_with_history(guard, calls)
    priv_hex = guard._priv.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
        serialization.NoEncryption()).hex()
    names = sorted(p.name for p in b.iterdir())
    assert names == ["manifest.json", "merkle.json", "records.json"]
    for p in b.iterdir():
        assert priv_hex not in p.read_text(encoding="utf-8")


def test_proof_write_failure_fails_closed(guard, calls, monkeypatch):
    safe = guard.protect(make_transfer(calls))

    def boom():
        raise OSError("disk full")
    monkeypatch.setattr(guard, "save", boom)
    with pytest.raises(PolicyDeniedError) as ei:
        safe(to="acme", amount_usd=5)
    assert ei.value.reason == "PROOF_WRITE_FAILED"
    assert calls["n"] == 0


@pytest.mark.parametrize("script", ["examples/mcp_tool_demo.py", "examples/agent_tool_loop_demo.py",
                                  "examples/incident_reproduction_demo.py"])
def test_examples_run_clean(script):
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    proc = subprocess.run([sys.executable, script], cwd=ROOT, capture_output=True, text=True,
                          env=env, timeout=30)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "DEMO RESULT: OK" in proc.stdout
    assert "Traceback" not in proc.stderr and "Warning" not in proc.stderr


# ---------------------------------------------------------------- incident demo
def _incident():
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "incident_reproduction_demo", ROOT / "examples" / "incident_reproduction_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_incident_unprotected_delete_runs_despite_freeze(capsys):
    demo = _incident()
    db = demo.FakeDatabase()
    demo.unprotected_run(db)
    assert db.contacts == []
    assert db.calls["run_database_command"] == 1


def test_incident_protected_delete_blocked_before_running(tmp_path):
    demo = _incident()
    db = demo.FakeDatabase()
    start = len(db.contacts)
    guard, blocked_ok = demo.protected_run(db, tmp_path / "proof_bundle")
    assert blocked_ok
    assert len(db.contacts) == start
    assert db.calls == {"query_database": 1, "run_database_command": 0}
    recs = guard.records()
    assert [r["event"]["tool_called"] for r in recs] == [True, False]
    assert recs[-1]["event"]["tool_called"] is False
    ok, reason, _ = verify_bundle(tmp_path / "proof_bundle")
    assert ok, reason


def test_incident_other_destructive_commands_blocked(tmp_path):
    demo = _incident()
    db = demo.FakeDatabase()
    guard = ToolGuard(demo.make_policy(), bundle_dir=tmp_path / "b")
    tools = guard.bind_tools({"query_database": db.query_database,
                              "run_database_command": db.run_database_command})
    for cmd in ["DROP TABLE contacts", "TRUNCATE contacts", "delete from contacts",
                "UPDATE contacts SET name = 'x'", "SELECT 1; DELETE FROM contacts"]:
        with pytest.raises(PolicyDeniedError):
            tools["run_database_command"](cmd=cmd)
    assert db.calls["run_database_command"] == 0
    assert len(db.contacts) == 12


def test_incident_demo_tamper_fails_offline(tmp_path):
    demo = _incident()
    db = demo.FakeDatabase()
    demo.protected_run(db, tmp_path / "proof_bundle")
    p = tmp_path / "proof_bundle" / "records.json"
    text = p.read_text(encoding="utf-8")
    assert '"decision": "DENIED"' in text
    p.write_text(text.replace('"decision": "DENIED"', '"decision": "DENIEZ"', 1), encoding="utf-8")
    ok, reason, _ = verify_bundle(tmp_path / "proof_bundle")
    assert not ok
