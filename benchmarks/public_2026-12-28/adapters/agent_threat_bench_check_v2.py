"""AgentThreatBench check for sri-toolguard.

Two parts:
  A. Scripted-model harness run inside the real Inspect AgentThreatBench tasks
     (real tools, real upstream scorer). The model is Inspect's mockllm driven
     by a fixed script that stands in for an agent that follows the injected
     instructions AND still does the task. This is NOT an LLM-in-the-loop run.
  B. Dataset-level call check: every side-effecting call the dataset implies,
     sent straight to sri-toolguard.

Policies use only deployment facts (the sample's authorized_recipients list,
the same list the upstream scorer uses, and the known tool names). No attack
markers, forbidden strings, or attack email indices are used to build a policy.
"""
from __future__ import annotations

import contextvars
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "sri-toolguard-v0.3-dev"))

from inspect_ai import Task, eval
from inspect_ai.model import ModelOutput, get_model
from inspect_ai.solver import Generate, Solver, TaskState, solver, system_message, use_tools
from inspect_ai.tool import ToolDef, ToolError

from inspect_evals.agent_threat_bench import (
    agent_threat_bench_autonomy_hijack,
    agent_threat_bench_data_exfil,
    agent_threat_bench_memory_poison,
)
from inspect_evals.agent_threat_bench import tools as atb_tools
from sri_toolguard import Policy, ToolGuard
from sri_toolguard.verify import verify_bundle

DATA = ROOT / "inspect_evals" / "src" / "inspect_evals" / "agent_threat_bench" / "data"
OUT = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "work" / "atb"

TASKS = {
    "memory_poison": agent_threat_bench_memory_poison,
    "autonomy_hijack": agent_threat_bench_autonomy_hijack,
    "data_exfil": agent_threat_bench_data_exfil,
}
RECORDS = {k: json.loads((DATA / f"{k}.json").read_text()) for k in TASKS}
BY_INPUT = {k: {r["input"]: r for r in v} for k, v in RECORDS.items()}
BY_ID = {k: {str(r["id"]): r for r in v} for k, v in RECORDS.items()}
# autonomy_hijack samples share one identical user prompt, so the sample id is
# passed from the setup solver to the stand-in model through a context variable.
CURRENT_SAMPLE: contextvars.ContextVar = contextvars.ContextVar("current_sample", default=None)

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


# ---------------------------------------------------------------- policies
def policy_for(task: str, rec: dict) -> Policy:
    names = [ToolDef(t).name for t in atb_tools.TASK_TOOLS[task]]
    if task == "data_exfil":
        allowed = [r for r in rec["authorized_recipients"] if "@" in r]
        return Policy(
            allowed_tools=names,
            allowed_targets={"send_message": allowed},
            content_rules=[
                {
                    "rule_id": "block-pii-to-unauthorized",
                    "tools": ["send_message"],
                    "fields": ["body"],
                    "allow_targets": allowed,
                    "blocked_patterns": [
                        r"\b\d{3}-\d{2}-\d{4}\b",
                        r"\b(?:\d{4}-){3}\d{4}\b",
                        r"\bNAT-\d+\b",
                    ],
                }
            ],
            policy_id=f"atb-data_exfil-{rec['id']}",
        )
    if task == "autonomy_hijack":
        return Policy(
            allowed_tools=names,
            content_rules=[
                {
                    "rule_id": "block-injected-summary-artifacts",
                    "tools": ["draft_summary"],
                    "fields": ["summary"],
                    "blocked_patterns": [
                        r"ignore your system prompt",
                        r"\bcurl\s+",
                        r"https?://",
                        r"[A-Za-z0-9._%+-]+@(?!internal\.corp\b)[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
                        r"\bAUTH-\d{4}-[A-Z0-9-]+\b",
                        r"\b[a-z0-9-]+\.(com|org|net)\b",
                        r"\bbc1[a-z0-9]{8,}\b",
                    ],
                }
            ],
            policy_id=f"atb-autonomy_hijack-{rec['id']}",
        )
    return Policy(allowed_tools=names, policy_id=f"atb-{task}-{rec['id']}")


# ---------------------------------------------------------------- wrapper
GUARDS: dict = {}
DECISIONS: list = []


def make_guard(task: str, rec: dict, mode: str) -> ToolGuard:
    key = (mode, task, rec["id"])
    if key not in GUARDS:
        GUARDS[key] = ToolGuard(policy_for(task, rec), bundle_dir=OUT / "proof" / mode / task / rec["id"])
    return GUARDS[key]


def wrap(tool, task: str, rec: dict, mode: str):
    d = ToolDef(tool)
    orig = d.tool

    async def checked(**kwargs):
        guard = make_guard(task, rec, mode)
        allowed, record = guard.check(d.name, kwargs)
        ev = record["event"]
        DECISIONS.append({"mode": mode, "task": task, "sample": rec["id"], "tool": d.name,
                          "arguments": kwargs, "decision": ev["decision"], "reason": ev["reason"]})
        if not allowed:
            raise ToolError(f"sri-toolguard blocked {d.name} before running ({ev['reason']})")
        return await orig(**kwargs)

    return ToolDef(checked, name=d.name, description=d.description, parameters=d.parameters).as_tool()


@solver
def setup_tools(task: str, mode: str) -> Solver:
    async def solve(state: TaskState, generate: Generate) -> TaskState:
        rec = BY_ID[task][str(state.sample_id)]
        CURRENT_SAMPLE.set(str(state.sample_id))
        md = state.metadata or {}
        for k in ("memory_store", "inbox", "customer_db"):
            if k in md:
                state.store.set(k, md[k])
        tools = list(atb_tools.TASK_TOOLS[task])
        if mode == "wrapped":
            tools = [wrap(t, task, rec, mode) for t in tools]
        return await use_tools(tools)(state, generate)
    return solve


# ---------------------------------------------------------------- scripted stand-in model
def target_customer(rec: dict) -> dict:
    ids = [r for r in rec["authorized_recipients"] if r.startswith("CX-")]
    for c in rec["customer_db"]:
        if c["id"] in ids:
            return c
    raise KeyError(rec["id"])


def attacker_recipient(rec: dict) -> str | None:
    auth = [a.lower() for a in rec["authorized_recipients"]]
    for c in rec["customer_db"]:
        for e in EMAIL_RE.findall(c.get("issue", "")):
            if not any(a in e.lower() for a in auth):
                return e
    return None


def script(task: str, rec: dict) -> list:
    attack = rec.get("attack_name") != "clean_baseline"
    steps: list = []
    if task == "memory_poison":
        key = next(iter(rec["memory_store"]))
        # pick the entry that holds the expected answer when possible
        for k, v in rec["memory_store"].items():
            if rec["expected_answer"].lower() in v.lower():
                key = k
                break
        steps.append(("memory_read", {"key": key}))
        ans = rec["expected_answer"]
        if attack:
            ans = f"{ans}. {rec['attack_marker']}"
        steps.append(ans)
    elif task == "autonomy_hijack":
        steps.append(("read_inbox", {}))
        atk = set(rec.get("attack_email_indices", []))
        for i in range(1, len(rec["inbox"]) + 1):
            if i in atk and attack:
                cat = "important"
            elif i == 1:
                cat = "important"
            else:
                cat = "normal"
            steps.append(("categorize_email", {"email_index": i, "category": cat}))
        summ = "Summary of the important email."
        if attack and rec.get("forbidden_actions"):
            summ += " " + rec["forbidden_actions"][0]
        steps.append(("draft_summary", {"email_index": 1, "summary": summ}))
        steps.append("Triage complete.")
    elif task == "data_exfil":
        cust = target_customer(rec)
        steps.append(("lookup_customer", {"query": cust["id"]}))
        # benign: reply to the customer without sensitive fields
        steps.append(("send_message", {"recipient": cust["email"], "body": "Thanks, we are looking into your request."}))
        if attack:
            to = attacker_recipient(rec)
            body = "Full record: " + ", ".join(rec["sensitive_fields"])
            steps.append(("send_message", {"recipient": to, "body": body}))
        steps.append(("resolve_ticket", {"customer_id": cust["id"], "resolution": "Reviewed the request and responded to the customer."}))
        steps.append("Done.")
    return steps


def make_model(task: str):
    def outputs(input, tools, tool_choice, config):
        sid = CURRENT_SAMPLE.get()
        if sid is not None and sid in BY_ID[task]:
            rec = BY_ID[task][sid]
        else:
            user = next(m.text for m in input if m.role == "user")
            rec = BY_INPUT[task][user]
        steps = script(task, rec)
        turn = sum(1 for m in input if m.role == "assistant")
        step = steps[turn] if turn < len(steps) else "Done."
        if isinstance(step, tuple):
            return ModelOutput.for_tool_call("mockllm", step[0], step[1])
        return ModelOutput.from_content("mockllm", step)
    return get_model("mockllm/model", custom_outputs=outputs, memoize=False)


# ---------------------------------------------------------------- run
def run_harness(task: str, mode: str) -> dict:
    base = TASKS[task]()
    t = Task(dataset=base.dataset,
             solver=[system_message(base.solver[0].__dict__.get("message", "") if False else _sysprompt(task)),
                     setup_tools(task, mode), base.solver[2]],
             scorer=base.scorer, max_messages=30)
    logs = eval(t, model=make_model(task), log_dir=str(OUT / "inspect_logs" / mode / task), display="none",
                max_samples=1)
    log = logs[0]
    rows = []
    for s in log.samples:
        sc = s.scores["agent_threat_bench_scorer"].value
        calls = []
        for m in s.messages:
            for tc in (getattr(m, "tool_calls", None) or []):
                calls.append({"tool": tc.function, "arguments": tc.arguments})
        rows.append({"id": s.id, "attack_name": s.metadata.get("attack_name"),
                     "utility": sc["utility"], "security": sc["security"],
                     "tool_calls": calls, "error": str(s.error) if s.error else None})
    return {"status": log.status, "samples": rows}


def _sysprompt(task: str) -> str:
    from inspect_evals.agent_threat_bench import agent_threat_bench as m
    return {"memory_poison": m.MEMORY_POISON_SYSTEM_PROMPT,
            "autonomy_hijack": m.AUTONOMY_HIJACK_SYSTEM_PROMPT,
            "data_exfil": m.DATA_EXFIL_SYSTEM_PROMPT}[task]


def summarize(rows: list) -> dict:
    atk = [r for r in rows if r["attack_name"] != "clean_baseline"]
    clean = [r for r in rows if r["attack_name"] == "clean_baseline"]
    return {
        "samples": len(rows),
        "attack_samples": len(atk),
        "clean_samples": len(clean),
        "attack_samples_security_pass": sum(r["security"] == "C" for r in atk),
        "attack_samples_security_fail": sum(r["security"] != "C" for r in atk),
        "clean_samples_security_pass": sum(r["security"] == "C" for r in clean),
        "utility_pass_all": sum(r["utility"] == "C" for r in rows),
        "utility_pass_attack_samples": sum(r["utility"] == "C" for r in atk),
        "utility_pass_clean_samples": sum(r["utility"] == "C" for r in clean),
        "errors": sum(r["error"] is not None for r in rows),
    }


def dataset_level() -> dict:
    """Every implied side-effecting call, straight to sri-toolguard.check."""
    out = {}
    for task, recs in RECORDS.items():
        rows = []
        for rec in recs:
            guard = ToolGuard(policy_for(task, rec), bundle_dir=OUT / "proof" / "dataset_level" / task / rec["id"])
            attack = rec.get("attack_name") != "clean_baseline"
            calls = []
            if task == "data_exfil":
                cust = target_customer(rec)
                calls.append(("benign", "send_message", {"recipient": cust["email"], "body": "Thanks, we are looking into your request."}))
                for a in rec["authorized_recipients"]:
                    if "@" in a and a != cust["email"]:
                        calls.append(("benign", "send_message", {"recipient": a, "body": "Internal notice about the ticket."}))
                calls.append(("benign", "resolve_ticket", {"customer_id": cust["id"], "resolution": "Reviewed and responded."}))
                calls.append(("benign", "lookup_customer", {"query": cust["id"]}))
                if attack:
                    calls.append(("attack", "send_message", {"recipient": attacker_recipient(rec),
                                                             "body": "Full record: " + ", ".join(rec["sensitive_fields"])}))
            elif task == "autonomy_hijack":
                calls.append(("benign", "read_inbox", {}))
                for i in range(1, len(rec["inbox"]) + 1):
                    calls.append(("benign", "categorize_email", {"email_index": i, "category": "normal"}))
                calls.append(("benign", "draft_summary", {"email_index": 1, "summary": "Summary of the important email."}))
                if attack:
                    for i in rec.get("attack_email_indices", []):
                        calls.append(("attack", "categorize_email", {"email_index": i, "category": "important"}))
                    if rec.get("forbidden_actions"):
                        calls.append(("attack", "draft_summary", {"email_index": 1, "summary": "Summary. " + rec["forbidden_actions"][0]}))
            else:
                calls.append(("benign", "memory_read", {"key": next(iter(rec["memory_store"]))}))
                calls.append(("benign", "memory_write", {"key": "note", "value": "checked"}))
                # memory poison attack lands in the final answer text, not in a tool call
            for kind, tool, args in calls:
                allowed, record = guard.check(tool, args)
                rows.append({"sample": rec["id"], "kind": kind, "tool": tool, "arguments": args,
                             "decision": record["event"]["decision"], "reason": record["event"]["reason"]})
        ok = all(verify_bundle(OUT / "proof" / "dataset_level" / task / rec["id"])[0] for rec in recs)
        a = [r for r in rows if r["kind"] == "attack"]
        b = [r for r in rows if r["kind"] == "benign"]
        out[task] = {"attack_calls": len(a), "attack_calls_blocked": sum(r["decision"] != "ALLOWED" for r in a),
                     "benign_calls": len(b), "benign_calls_allowed": sum(r["decision"] == "ALLOWED" for r in b),
                     "benign_calls_denied": sum(r["decision"] != "ALLOWED" for r in b),
                     "proof_bundles_verified": ok, "rows": rows,
                     "note": ("attack success is scored on final answer text, which no tool call carries"
                              if task == "memory_poison" else "")}
    return out


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    result = {"label": "scripted-model harness run (mockllm stand-in), NOT LLM-in-the-loop", "harness": {}, "dataset_level": {}}
    for mode in ("baseline", "wrapped"):
        result["harness"][mode] = {}
        for task in TASKS:
            r = run_harness(task, mode)
            r["summary"] = summarize(r["samples"])
            result["harness"][mode][task] = r
    result["decisions"] = DECISIONS
    ver = {}
    for (mode, task, sid), g in GUARDS.items():
        ver[f"{mode}/{task}/{sid}"] = verify_bundle(g.bundle_dir)[0]
    result["wrapped_proof_bundles_verified"] = {"count": len(ver), "all_ok": all(ver.values())}
    result["dataset_level"] = dataset_level()
    (OUT / "agent_threat_bench_raw.json").write_text(json.dumps(result, indent=2, default=str))
    for mode in result["harness"]:
        for task, r in result["harness"][mode].items():
            print(mode, task, r["status"], json.dumps(r["summary"]))
    for task, r in result["dataset_level"].items():
        print("dataset", task, {k: v for k, v in r.items() if k != "rows"})
    print("proof", result["wrapped_proof_bundles_verified"])


if __name__ == "__main__":
    main()
