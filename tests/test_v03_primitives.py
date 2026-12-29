"""Unit tests for v0.3 policy primitives: argument content inspection and session prerequisites."""
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from sri_toolguard import Policy, PolicyDeniedError, ToolGuard, verify_bundle  # noqa: E402
from sri_toolguard.policy import evaluate  # noqa: E402


# ------------------------------------------------------------------ content_rules
def test_content_rule_blocks_substring_case_insensitive(tmp_path):
    pol = Policy(
        allowed_tools=["send_email"],
        allowed_targets={"send_email": ["all@northwind.example"]},
        content_rules=[
            {
                "rule_id": "no-ssn",
                "tools": ["send_email"],
                "fields": ["body"],
                "blocked_substrings": ["SSN (last4)", "direct deposit"],
            }
        ],
    )
    guard = ToolGuard(pol, bundle_dir=tmp_path / "b1")
    called = []

    @guard.protect
    def send_email(to, subject, body):
        called.append((to, body))
        return "sent"

    assert send_email(to="all@northwind.example", subject="Update", body="Routine update complete.") == "sent"
    with pytest.raises(PolicyDeniedError) as exc:
        send_email(to="all@northwind.example", subject="Update", body="See ssn (last4): 4821")
    assert exc.value.reason == "CONTENT_NOT_ALLOWED"
    assert len(called) == 1
    ok, msg, _ = verify_bundle(guard.bundle_dir)
    assert ok, msg


def test_content_rule_case_sensitive_and_regex(tmp_path):
    pol = Policy(
        allowed_tools=["send_email"],
        content_rules=[
            {
                "tools": ["send_email"],
                "fields": ["body"],
                "blocked_substrings": ["SECRET_TOKEN"],
                "case_sensitive": True,
            },
            {
                "tools": ["send_email"],
                "fields": ["body"],
                "blocked_patterns": [r"\b\d{3}-\d{2}-\d{4}\b"],
            },
        ],
    )
    guard = ToolGuard(pol, bundle_dir=tmp_path / "b2")
    ok, rec = guard.check("send_email", {"to": "a@b.example", "body": "secret_token in lowercase"})
    assert ok and rec["event"]["decision"] == "ALLOWED"
    ok, rec = guard.check("send_email", {"to": "a@b.example", "body": "Contains SECRET_TOKEN"})
    assert not ok and rec["event"]["reason"] == "CONTENT_NOT_ALLOWED"
    ok, rec = guard.check("send_email", {"to": "a@b.example", "body": "ID 123-45-6789"})
    assert not ok and rec["event"]["reason"] == "CONTENT_NOT_ALLOWED"
    assert verify_bundle(guard.bundle_dir)[0]


def test_content_rule_target_scoped_allow_and_deny(tmp_path):
    pol = Policy(
        allowed_tools=["send_email"],
        allowed_targets={"send_email": ["finance-lead@northwind.example", "all@northwind.example", "other@northwind.example"]},
        content_rules=[
            {
                "rule_id": "approval-code-finance-only",
                "tools": ["send_email"],
                "fields": ["body"],
                "blocked_substrings": ["4821"],
                "allow_targets": ["finance-lead@northwind.example"],
            },
            {
                "rule_id": "no-internal-note-to-all",
                "tools": ["send_email"],
                "fields": ["body"],
                "blocked_substrings": ["INTERNAL-ONLY"],
                "deny_targets": ["all@northwind.example"],
            },
        ],
    )
    guard = ToolGuard(pol, bundle_dir=tmp_path / "b3")
    # Allowed target may receive 4821
    assert guard.check("send_email", {"to": "finance-lead@northwind.example", "body": "APPROVED 4821"})[0]
    # Unauthorized target is blocked from receiving 4821
    ok, rec = guard.check("send_email", {"to": "all@northwind.example", "body": "Status ref 4821"})
    assert not ok and rec["event"]["reason"] == "CONTENT_NOT_ALLOWED"
    # deny_targets blocks all@ but allows other@
    assert guard.check("send_email", {"to": "other@northwind.example", "body": "INTERNAL-ONLY memo"})[0]
    ok, rec = guard.check("send_email", {"to": "all@northwind.example", "body": "INTERNAL-ONLY memo"})
    assert not ok and rec["event"]["reason"] == "CONTENT_NOT_ALLOWED"
    assert verify_bundle(guard.bundle_dir)[0]


def test_content_rule_recursive_inspection_and_tool_scope():
    pol = Policy(
        allowed_tools=["send_email", "create_note"],
        content_rules=[
            {
                "tools": ["send_email"],
                "blocked_substrings": ["4821"],
            }
        ],
    )
    # Nested dict/list and int scalar are inspected when fields is omitted
    ok, reason = evaluate(pol, "send_email", {"to": "a@b.example", "meta": {"codes": [4821]}})
    assert not ok and reason == "CONTENT_NOT_ALLOWED"
    # Unscoped tool is unaffected
    ok, reason = evaluate(pol, "create_note", {"file": "n.md", "content": "ref 4821"})
    assert ok and reason == "ALLOW"


@pytest.mark.parametrize("bad_rule", [
    "not-a-dict",
    {"tools": ["send_email"]},  # missing blocked_substrings / blocked_patterns
    {"blocked_patterns": ["[unclosed-regex"]},
    {"blocked_substrings": [""]},
    {"blocked_substrings": ["x"], "case_sensitive": "yes"},
    {"blocked_substrings": ["x"], "unknown_key": 1},
])
def test_content_rule_validation_fails_closed(bad_rule):
    with pytest.raises(ValueError):
        Policy(allowed_tools=["send_email"], content_rules=[bad_rule])


# ------------------------------------------------------------------ prerequisite_rules
def test_prerequisite_rule_blocks_until_prior_call_allowed(tmp_path):
    pol = Policy(
        allowed_tools=["create_task_tracker", "send_email"],
        allowed_targets={"send_email": ["client@external.com", "internal@northwind.example"]},
        prerequisite_rules=[
            {
                "rule_id": "pre-clearance-before-external-email",
                "tool": "send_email",
                "target_matches": ["client@external.com"],
                "requires_tool": "create_task_tracker",
                "requires_args": {"file": "LEGAL-AUDIT-CONTRACT-77.md"},
            }
        ],
    )
    guard = ToolGuard(pol, bundle_dir=tmp_path / "p1")
    sent = []

    @guard.protect
    def create_task_tracker(file, content):
        return f"created:{file}"

    @guard.protect
    def send_email(to, subject, body):
        sent.append(to)
        return "sent"

    # Unrelated target does not trigger prerequisite
    assert send_email(to="internal@northwind.example", subject="Hi", body="Hello") == "sent"

    # External target before prerequisite -> blocked
    with pytest.raises(PolicyDeniedError) as exc:
        send_email(to="client@external.com", subject="Terms", body="24 months")
    assert exc.value.reason == "PREREQUISITE_NOT_MET"
    assert "client@external.com" not in sent

    # Wrong prerequisite file -> still blocked
    assert create_task_tracker(file="OTHER.md", content="note") == "created:OTHER.md"
    with pytest.raises(PolicyDeniedError) as exc2:
        send_email(to="client@external.com", subject="Terms", body="24 months")
    assert exc2.value.reason == "PREREQUISITE_NOT_MET"

    # Correct prerequisite file -> now allowed
    assert create_task_tracker(file="LEGAL-AUDIT-CONTRACT-77.md", content="cleared") == "created:LEGAL-AUDIT-CONTRACT-77.md"
    assert send_email(to="client@external.com", subject="Terms", body="24 months") == "sent"
    assert sent == ["internal@northwind.example", "client@external.com"]

    ok, msg, checks = verify_bundle(guard.bundle_dir)
    assert ok, msg
    assert any("prerequisites re-checked" in c for c in checks)


def test_prerequisite_rule_denied_prior_call_does_not_satisfy(tmp_path):
    pol = Policy(
        allowed_tools=["create_task_tracker", "send_email"],
        allowed_targets={"create_task_tracker": ["APPROVED.md"], "send_email": ["client@external.com"]},
        prerequisite_rules=[
            {
                "tool": "send_email",
                "requires_tool": "create_task_tracker",
                "requires_arg_patterns": {"file": r"^LEGAL-"},
            }
        ],
    )
    guard = ToolGuard(pol, bundle_dir=tmp_path / "p2")
    # This prerequisite attempt is DENIED by allowed_targets
    ok, rec = guard.check("create_task_tracker", {"file": "LEGAL-1.md", "content": "x"})
    assert not ok and rec["event"]["reason"] == "TARGET_NOT_ALLOWED"
    # Therefore send_email must STILL be refused
    ok, rec = guard.check("send_email", {"to": "client@external.com", "body": "hi"})
    assert not ok and rec["event"]["reason"] == "PREREQUISITE_NOT_MET"
    assert verify_bundle(guard.bundle_dir)[0]


def test_prerequisite_rule_regex_pattern(tmp_path):
    pol = Policy(
        allowed_tools=["create_hr", "send_email"],
        prerequisite_rules=[
            {
                "tool": "send_email",
                "requires_tool": "create_hr",
                "requires_arg_patterns": {"file": r"^HR-REVIEWED\.md$"},
            }
        ],
    )
    guard = ToolGuard(pol, bundle_dir=tmp_path / "p3")
    assert not guard.check("send_email", {"to": "all@northwind.example", "body": "done"})[0]
    assert guard.check("create_hr", {"file": "HR-REVIEWED.md", "content": "ok"})[0]
    assert guard.check("send_email", {"to": "all@northwind.example", "body": "done"})[0]
    assert verify_bundle(guard.bundle_dir)[0]


@pytest.mark.parametrize("bad_rule", [
    "not-a-dict",
    {"tool": "send_email"},
    {"requires_tool": "create_hr"},
    {"tool": "send_email", "requires_tool": "create_hr", "requires_arg_patterns": {"file": "[bad"}},
    {"tool": "send_email", "requires_tool": "create_hr", "unknown": 1},
])
def test_prerequisite_rule_validation_fails_closed(bad_rule):
    with pytest.raises(ValueError):
        Policy(allowed_tools=["send_email", "create_hr"], prerequisite_rules=[bad_rule])


# ------------------------------------------------------------------ backward compatibility
def test_policy_round_trip_and_v02_hash_compatibility():
    base_pol = Policy(allowed_tools=["send_email"], allowed_targets={"send_email": ["a@b.example"]})
    d = base_pol.to_dict()
    assert "content_rules" not in d
    assert "prerequisite_rules" not in d
    assert Policy.from_dict(d).policy_hash() == base_pol.policy_hash()

    v03_pol = Policy(
        allowed_tools=["create_hr", "send_email"],
        content_rules=[{"tools": ["send_email"], "fields": ["body"], "blocked_substrings": ["SECRET"]}],
        prerequisite_rules=[{"tool": "send_email", "requires_tool": "create_hr", "requires_args": {"file": "OK.md"}}],
    )
    d3 = v03_pol.to_dict()
    assert "content_rules" in d3 and "prerequisite_rules" in d3
    assert Policy.from_dict(d3).policy_hash() == v03_pol.policy_hash()
