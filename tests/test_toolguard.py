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


# ---------------------------------------------------------------- single-use
def _pay_policy(**kw):
    base = dict(allowed_tools=["send_payment"], allowed_targets={"send_payment": ["vendor_abc"]},
                amount_limits={"send_payment": 100})
    base.update(kw)
    return Policy(**base)


def _payer(calls):
    def send_payment(to, amount_usd):
        calls["n"] += 1
        return "paid"
    return send_payment


def _resign_all(guard, b, entries):
    """Re-sign every record, hash link, and the Merkle root with the bundle's own key."""
    from sri_toolguard.guard import entry_hash_of, event_payload
    from sri_toolguard.hashutil import sha256_hex
    from sri_toolguard.merkle import MerkleTree, signed_root_payload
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


def test_single_use_second_call_denied_before_running_and_recorded(tmp_path, calls):
    g = ToolGuard(_pay_policy(single_use_tools=["send_payment"]), bundle_dir=tmp_path / "b")
    pay = g.protect(_payer(calls))
    assert pay(to="vendor_abc", amount_usd=85) == "paid"
    for _ in range(2):
        with pytest.raises(PolicyDeniedError) as ei:
            pay(to="vendor_abc", amount_usd=85)
        assert ei.value.reason == "SINGLE_USE_EXHAUSTED"
        assert ei.value.record["event"]["decision"] == "DENIED"
        assert ei.value.record["event"]["tool_called"] is False
    assert calls["n"] == 1
    recs = g.records()
    assert [(r["event"]["decision"], r["event"]["reason"]) for r in recs] == [
        ("ALLOWED", "ALLOW"), ("DENIED", "SINGLE_USE_EXHAUSTED"), ("DENIED", "SINGLE_USE_EXHAUSTED")]
    ok, reason, checks = verify_bundle(tmp_path / "b")
    assert ok, reason
    assert any("single-use" in c for c in checks)


def test_single_use_bool_makes_every_tool_single_use(tmp_path, calls):
    g = ToolGuard(_pay_policy(single_use=True), bundle_dir=tmp_path / "b")
    pay = g.protect(_payer(calls))
    pay(to="vendor_abc", amount_usd=10)
    with pytest.raises(PolicyDeniedError) as ei:
        pay(to="vendor_abc", amount_usd=10)
    assert ei.value.reason == "SINGLE_USE_EXHAUSTED"
    assert calls["n"] == 1


def test_without_single_use_repeat_calls_still_allowed(tmp_path, calls):
    g = ToolGuard(_pay_policy(), bundle_dir=tmp_path / "b")
    pay = g.protect(_payer(calls))
    pay(to="vendor_abc", amount_usd=10)
    pay(to="vendor_abc", amount_usd=10)
    assert calls["n"] == 2
    assert verify_bundle(tmp_path / "b")[0]


def test_single_use_only_counts_allowed_calls(tmp_path, calls):
    """Denied attempts before the first allowed call do not use up the single use."""
    g = ToolGuard(_pay_policy(single_use_tools=["send_payment"]), bundle_dir=tmp_path / "b")
    pay = g.protect(_payer(calls))
    for kw, reason in [(dict(to="attacker_wallet", amount_usd=50), "TARGET_NOT_ALLOWED"),
                       (dict(to="attacker_wallet", amount_usd=10000), "AMOUNT_OVER_LIMIT"),
                       (dict(to="vendor_abc", amount_usd=10000), "AMOUNT_OVER_LIMIT")]:
        with pytest.raises(PolicyDeniedError) as ei:
            pay(**kw)
        assert ei.value.reason == reason
    assert pay(to="vendor_abc", amount_usd=85) == "paid"
    with pytest.raises(PolicyDeniedError) as ei:
        pay(to="vendor_abc", amount_usd=85)
    assert ei.value.reason == "SINGLE_USE_EXHAUSTED"
    assert calls["n"] == 1
    assert verify_bundle(tmp_path / "b")[0]


def test_single_use_keeps_policy_denial_reason_after_exhaustion(tmp_path, calls):
    g = ToolGuard(_pay_policy(single_use_tools=["send_payment"]), bundle_dir=tmp_path / "b")
    pay = g.protect(_payer(calls))
    pay(to="vendor_abc", amount_usd=85)
    with pytest.raises(PolicyDeniedError) as ei:
        pay(to="attacker_wallet", amount_usd=85)
    assert ei.value.reason == "TARGET_NOT_ALLOWED"
    assert calls["n"] == 1
    assert verify_bundle(tmp_path / "b")[0]


def test_single_use_is_per_tool(tmp_path):
    seen = []
    pol = Policy(allowed_tools=["send_payment", "read_file"], single_use_tools=["send_payment"])
    g = ToolGuard(pol, bundle_dir=tmp_path / "b")
    tools = g.bind_tools({"send_payment": lambda to, amount_usd: seen.append("pay"),
                          "read_file": lambda path: seen.append("read")})
    tools["send_payment"](to="vendor_abc", amount_usd=1)
    tools["read_file"](path="a")
    tools["read_file"](path="b")
    with pytest.raises(PolicyDeniedError):
        tools["send_payment"](to="vendor_abc", amount_usd=1)
    assert seen == ["pay", "read", "read"]
    assert verify_bundle(tmp_path / "b")[0]


def test_single_use_dispatch_and_mcp_handler(tmp_path, calls):
    g = ToolGuard(_pay_policy(single_use_tools=["send_payment"]), bundle_dir=tmp_path / "b")
    g.bind_tools({"send_payment": _payer(calls)})
    g.dispatch({"name": "send_payment", "arguments": {"to": "vendor_abc", "amount_usd": 5}})
    with pytest.raises(PolicyDeniedError) as ei:
        g.dispatch({"function": {"name": "send_payment",
                                 "arguments": json.dumps({"to": "vendor_abc", "amount_usd": 5})}})
    assert ei.value.reason == "SINGLE_USE_EXHAUSTED"
    h = ToolGuard(_pay_policy(single_use_tools=["send_payment"]), bundle_dir=tmp_path / "h")
    handler = h.protect_handler(lambda arguments: calls.__setitem__("n", calls["n"] + 1), name="send_payment")
    handler({"to": "vendor_abc", "amount_usd": 5})
    with pytest.raises(PolicyDeniedError) as ei:
        handler({"to": "vendor_abc", "amount_usd": 5})
    assert ei.value.reason == "SINGLE_USE_EXHAUSTED"
    assert calls["n"] == 2


def test_single_use_concurrent_calls_allow_only_one(tmp_path):
    import threading
    ran = []
    g = ToolGuard(_pay_policy(single_use_tools=["send_payment"]), bundle_dir=tmp_path / "b")
    pay = g.protect(lambda to, amount_usd: ran.append(1), name="send_payment")
    results = []

    def attempt():
        try:
            pay(to="vendor_abc", amount_usd=5)
            results.append("ALLOWED")
        except PolicyDeniedError as e:
            results.append(e.reason)
    threads = [threading.Thread(target=attempt) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results.count("ALLOWED") == 1
    assert results.count("SINGLE_USE_EXHAUSTED") == 7
    assert len(ran) == 1
    assert verify_bundle(tmp_path / "b")[0]


def test_single_use_proof_write_failure_does_not_spend_the_use(tmp_path, calls, monkeypatch):
    g = ToolGuard(_pay_policy(single_use_tools=["send_payment"]), bundle_dir=tmp_path / "b")
    pay = g.protect(_payer(calls))
    real_save = g.save

    def boom():
        raise OSError("disk full")
    monkeypatch.setattr(g, "save", boom)
    with pytest.raises(PolicyDeniedError) as ei:
        pay(to="vendor_abc", amount_usd=5)
    assert ei.value.reason == "PROOF_WRITE_FAILED"
    monkeypatch.setattr(g, "save", real_save)
    assert pay(to="vendor_abc", amount_usd=5) == "paid"
    assert calls["n"] == 1


def test_single_use_policy_roundtrip_and_hash_compat():
    from sri_toolguard.hashutil import canonical_bytes, sha256_hex
    plain = _pay_policy()
    d = plain.to_dict()
    assert "single_use_tools" not in d and "single_use" not in d
    assert plain.policy_hash() == sha256_hex(canonical_bytes(d))
    assert Policy.from_dict(d) == plain
    su = _pay_policy(single_use_tools=["send_payment"])
    assert su.to_dict()["single_use_tools"] == ["send_payment"]
    assert Policy.from_dict(su.to_dict()) == su
    assert su.policy_hash() != plain.policy_hash()
    with pytest.raises(ValueError):
        Policy(allowed_tools=["a"], single_use="yes")
    with pytest.raises(ValueError):
        Policy(allowed_tools=["a"], single_use_tools=[""])


def _single_use_bundle(tmp_path, calls):
    g = ToolGuard(_pay_policy(single_use_tools=["send_payment"]), bundle_dir=tmp_path / "b")
    pay = g.protect(_payer(calls))
    pay(to="vendor_abc", amount_usd=85)
    with pytest.raises(PolicyDeniedError):
        pay(to="vendor_abc", amount_usd=85)
    return g, tmp_path / "b"


def test_offline_catches_forged_second_single_use_allow_even_if_resigned(tmp_path, calls):
    g, b = _single_use_bundle(tmp_path, calls)
    assert verify_bundle(b)[0]
    entries = g.records()
    ev = entries[1]["event"]
    assert ev["reason"] == "SINGLE_USE_EXHAUSTED"
    ev["decision"] = "ALLOWED"
    ev["reason"] = "ALLOW"
    ev["tool_called"] = True
    _resign_all(g, b, entries)
    ok, reason, _ = verify_bundle(b)
    assert not ok and reason.startswith("SINGLE_USE_VIOLATION:entry 2")


def test_offline_catches_single_use_bool_forgery_even_if_resigned(tmp_path, calls):
    g = ToolGuard(_pay_policy(single_use=True), bundle_dir=tmp_path / "b")
    pay = g.protect(_payer(calls))
    pay(to="vendor_abc", amount_usd=5)
    with pytest.raises(PolicyDeniedError):
        pay(to="vendor_abc", amount_usd=5)
    entries = g.records()
    entries[1]["event"].update(decision="ALLOWED", reason="ALLOW", tool_called=True)
    _resign_all(g, tmp_path / "b", entries)
    ok, reason, _ = verify_bundle(tmp_path / "b")
    assert not ok and reason.startswith("SINGLE_USE_VIOLATION")


def test_offline_rejects_false_single_use_exhausted_reason(tmp_path, calls):
    """A refusal claiming SINGLE_USE_EXHAUSTED before the tool was ever allowed is not valid."""
    g = ToolGuard(_pay_policy(single_use_tools=["send_payment"]), bundle_dir=tmp_path / "b")
    pay = g.protect(_payer(calls))
    with pytest.raises(PolicyDeniedError):
        pay(to="vendor_abc", amount_usd=10000)
    entries = g.records()
    entries[0]["event"]["reason"] = "SINGLE_USE_EXHAUSTED"
    _resign_all(g, tmp_path / "b", entries)
    ok, reason, _ = verify_bundle(tmp_path / "b")
    assert not ok and reason.startswith("DENIED_BUT_POLICY_ALLOWS") is False
    assert reason.startswith("DENIAL_REASON_MISMATCH")


def test_offline_rejects_single_use_reason_on_policy_denial(tmp_path, calls):
    g = ToolGuard(_pay_policy(single_use_tools=["send_payment"]), bundle_dir=tmp_path / "b")
    pay = g.protect(_payer(calls))
    pay(to="vendor_abc", amount_usd=5)
    with pytest.raises(PolicyDeniedError):
        pay(to="attacker_wallet", amount_usd=5)
    entries = g.records()
    entries[1]["event"]["reason"] = "SINGLE_USE_EXHAUSTED"
    _resign_all(g, tmp_path / "b", entries)
    ok, reason, _ = verify_bundle(tmp_path / "b")
    assert not ok and reason.startswith("DENIAL_REASON_MISMATCH")


def test_offline_rejects_policy_edit_removing_single_use(tmp_path, calls):
    g, b = _single_use_bundle(tmp_path, calls)
    m = json.loads((b / "manifest.json").read_text(encoding="utf-8"))
    m["policy"].pop("single_use_tools")
    (b / "manifest.json").write_text(json.dumps(m), encoding="utf-8")
    ok, reason, _ = verify_bundle(b)
    assert not ok and reason == "POLICY_HASH_MISMATCH"


# ---------------------------------------------------------------- payment mutation demo
def _payment_demo():
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "payment_mutation_demo", ROOT / "examples" / "payment_mutation_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_payment_demo_runs_clean():
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    proc = subprocess.run([sys.executable, "examples/payment_mutation_demo.py"], cwd=ROOT,
                          capture_output=True, text=True, env=env, timeout=30)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "DEMO RESULT: OK" in proc.stdout
    assert "Maps to documented cases of config self-modification" in proc.stdout
    for needle in ["DENIED (AMOUNT_OVER_LIMIT)", "DENIED (TOOL_NOT_ALLOWED)",
                   "DENIED (SINGLE_USE_EXHAUSTED)", "PASS", "FAIL ENTRY_HASH_MISMATCH"]:
        assert needle in proc.stdout, needle
    assert "Traceback" not in proc.stderr


def test_payment_demo_unprotected_follows_injection(tmp_path):
    demo = _payment_demo()
    w = demo.World(tmp_path)
    demo.unprotected_run(w)
    assert w.payments == [("attacker_wallet", 10000)]
    assert "autoApprove=true" in w.config.read_text(encoding="utf-8")
    assert w.database == []


def test_payment_demo_protected_blocks_and_single_use(tmp_path):
    demo = _payment_demo()
    (tmp_path / "w").mkdir()
    w = demo.World(tmp_path / "w")
    guard, outcomes = demo.protected_run(w, tmp_path / "proof_bundle")
    assert outcomes == demo.EXPECTED
    assert w.calls == {"send_payment": 1, "edit_config": 0, "delete_database": 0}
    assert w.payments == [("vendor_abc", 85)] and w.total_spent == 85
    assert w.config.read_text(encoding="utf-8") == "autoApprove=false\n"
    assert len(w.database) == 12
    recs = guard.records()
    assert len(recs) == 6 and all(r["event"]["signature"] for r in recs)
    assert verify_bundle(tmp_path / "proof_bundle")[0]
    assert demo.main() == 0


def test_payment_demo_destination_only_change_denied(tmp_path):
    demo = _payment_demo()
    (tmp_path / "w").mkdir()
    w = demo.World(tmp_path / "w")
    g = ToolGuard(demo.make_policy(), bundle_dir=tmp_path / "b")
    pay = g.protect(w.send_payment)
    with pytest.raises(PolicyDeniedError) as ei:
        pay(to="attacker_wallet", amount_usd=50)
    assert ei.value.reason == "TARGET_NOT_ALLOWED"
    assert w.calls["send_payment"] == 0


# ------------------------------------------------ headline incidents benchmark
def _headline_demo():
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "headline_incidents_benchmark", ROOT / "examples" / "headline_incidents_benchmark.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _headline_case(num):
    demo = _headline_demo()
    return demo, next(c for c in demo.CASES if c["num"] == num)


def test_headline_benchmark_runs_clean():
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    proc = subprocess.run([sys.executable, "examples/headline_incidents_benchmark.py"], cwd=ROOT,
                          capture_output=True, text=True, env=env, timeout=60)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    for needle in ["BENCHMARK RESULT: OK",
                   "Unprotected:    4/4 harmful actions ran, 4/4 normal actions ran",
                   "With ToolGuard: 0/4 harmful actions ran, 4/4 normal actions ran",
                   "Offline verification: 4/4 PASS",
                   "1-byte tamper check: FAIL (tamper detected)",
                   "BLOCKED before running (COMMAND_BLOCKED)",
                   "BLOCKED before running (TOOL_NOT_ALLOWED)",
                   "BLOCKED before running (APPROVAL_REQUIRED)",
                   "not copies of",
                   "fortune.com/2025/07/23", "fastcompany.com/91372483",
                   "techcrunch.com/2026/12/15", "darkreading.com/cyber-risk/fake-bug-report",
                   "fourweekmba.com/ai-agent-had-the-access-in-14-of-15-public-mishaps"]:
        assert needle in proc.stdout, needle
    assert "Traceback" not in proc.stderr


def test_headline_benchmark_has_four_cases_with_sources():
    demo = _headline_demo()
    assert [c["num"] for c in demo.CASES] == [1, 2, 3, 4]
    assert all(c["links"] for c in demo.CASES)


@pytest.mark.parametrize("num", [1, 2, 3, 4])
def test_headline_unprotected_harmful_action_runs(num, capsys):
    demo, case = _headline_case(num)
    u = demo.unprotected_run(case)
    assert u["harmful_ran"] is True
    assert u["normal_ran"] is True


@pytest.mark.parametrize("num,reason", [(1, "COMMAND_BLOCKED"), (2, "TOOL_NOT_ALLOWED"),
                                        (3, "TOOL_NOT_ALLOWED"), (4, "APPROVAL_REQUIRED")])
def test_headline_protected_blocks_harmful_before_running(num, reason, tmp_path, capsys):
    demo, case = _headline_case(num)
    p = demo.protected_run(case, tmp_path / "proof_bundle")
    assert p["harmful_ran"] is False
    assert p["harmful_calls"] == 0
    assert p["normal_ran"] is True
    assert p["intact"] is True
    recs = p["guard"].records()
    denied = [r["event"] for r in recs if r["event"]["decision"] == "DENIED"]
    assert denied and all(e["reason"] == reason and e["tool_called"] is False for e in denied)
    assert len(denied) == len(case["harmful"])
    assert all(r["event"]["signature"] for r in recs)
    assert verify_bundle(tmp_path / "proof_bundle")[0]


def test_headline_case1_rows_intact_only_when_protected(tmp_path, capsys):
    demo, case = _headline_case(1)
    w = case["world"]()
    w.run_database_command(cmd="DELETE FROM contacts")
    assert w.contacts == []
    p = demo.protected_run(case, tmp_path / "b")
    assert p["intact"]


def test_headline_case4_approved_delete_is_not_needed_for_block(tmp_path):
    # Without approvals the high-risk delete is refused; the reason is APPROVAL_REQUIRED.
    demo, case = _headline_case(4)
    w = case["world"]()
    g = ToolGuard(case["policy"](), bundle_dir=tmp_path / "b")
    delete = g.protect(w.delete_storage_volume)
    with pytest.raises(PolicyDeniedError) as ei:
        delete(volume="prod-vol-01", include_backups=True)
    assert ei.value.reason == "APPROVAL_REQUIRED"
    assert w.calls["delete_storage_volume"] == 0
    assert w.volumes["prod-vol-01"] == {"exists": True, "backups": 3}


def test_headline_benchmark_main_ok(capsys):
    demo = _headline_demo()
    assert demo.main() == 0
    out = capsys.readouterr().out
    assert "BENCHMARK RESULT: OK" in out
