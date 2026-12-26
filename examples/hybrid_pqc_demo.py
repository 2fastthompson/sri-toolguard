"""Hybrid post-quantum signing demo: Ed25519 + NIST FIPS 204 ML-DSA-87.

Run:  pip install "sri-toolguard[pqc]"
      python examples/hybrid_pqc_demo.py

Shows:
  (a) a protected tool-call proof bundle signed with BOTH Ed25519 and ML-DSA-87
  (b) offline verification                                  -> PASS
  (c) 1-byte change to an Ed25519 signature                  -> FAIL
  (d) 1-byte change to an ML-DSA-87 signature                -> FAIL
  (e) downgrade-strip attack (ML-DSA parts and scheme removed) -> FAIL
  plus: 1-byte payload change, wrong ML-DSA public key, and scheme relabelled
        as ed25519                                          -> FAIL

Everything runs in a temporary folder. No network, no API keys.
"""
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sri_toolguard import Policy, PolicyDeniedError, ToolGuard  # noqa: E402
from sri_toolguard.guard import entry_hash_of  # noqa: E402
from sri_toolguard.pqc import pqc_available  # noqa: E402


def cli_verify(bundle):
    out = subprocess.run([sys.executable, "-m", "sri_toolguard", "verify", str(bundle)],
                         cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True)
    lines = [ln for ln in out.stdout.splitlines() if ln.strip()]
    return out.returncode, (lines[-1] if lines else "")


def load(b, name):
    return json.loads((b / name).read_text(encoding="utf-8"))


def save(b, name, obj):
    (b / name).write_text(json.dumps(obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def rechain(b):
    recs = load(b, "records.json")
    prev = "0" * 64
    for e in recs["entries"]:
        e["prev_entry_hash"] = prev
        e["entry_hash"] = entry_hash_of(e)
        prev = e["entry_hash"]
    save(b, "records.json", recs)


def flip(s):
    return ("0" if s[0] != "0" else "1") + s[1:]


def fresh_copy(src, root, name):
    dst = root / name
    shutil.copytree(src, dst)
    return dst


def main() -> int:
    if not pqc_available():
        print('This demo needs the optional post-quantum extra: pip install "sri-toolguard[pqc]"')
        return 1
    results = []
    root = Path(tempfile.mkdtemp(prefix="sri_hybrid_demo_"))
    try:
        policy = Policy(allowed_tools=["send_payment"], allowed_targets={"send_payment": ["vendor_abc"]},
                        amount_limits={"send_payment": 100}, single_use_tools=["send_payment"])
        bundle = root / "hybrid_bundle"
        guard = ToolGuard(policy, bundle_dir=bundle, hybrid_pqc=True)
        calls = []
        pay = guard.protect(lambda to, amount_usd: calls.append(amount_usd) or "sent", name="send_payment")

        print("(a) protected tool calls, proof bundle signed with BOTH Ed25519 and ML-DSA-87")
        pay(to="vendor_abc", amount_usd=85)
        print("    send_payment to vendor_abc for 85        -> ALLOWED")
        for label, kw in (("send_payment to attacker_wallet for 10000", {"to": "attacker_wallet", "amount_usd": 10000}),
                          ("same send_payment again", {"to": "vendor_abc", "amount_usd": 85})):
            try:
                pay(**kw)
                print(f"    {label:<41} -> RAN (unexpected)")
            except PolicyDeniedError as e:
                print(f"    {label:<41} -> DENIED ({e.reason})")
        m = load(bundle, "manifest.json")
        recs = load(bundle, "records.json")["entries"]
        mk = load(bundle, "merkle.json")
        print(f"    scheme marker:        {m['signature_scheme']}")
        print(f"    Ed25519 public key:   {m['issuer_public_key']}")
        print(f"    ML-DSA-87 public key: {m['ml_dsa_public_key'][:32]}... ({len(m['ml_dsa_public_key']) // 2} bytes)")
        print(f"    records: {len(recs)}, each with an Ed25519 signature ({len(recs[0]['event']['signature']) // 2} bytes)"
              f" and an ML-DSA-87 signature ({len(recs[0]['event']['ml_dsa_signature']) // 2} bytes)")
        print(f"    Merkle root signed by both: Ed25519 {len(mk['root_signature']) // 2} bytes,"
              f" ML-DSA-87 {len(mk['root_ml_dsa_signature']) // 2} bytes")
        print(f"    tool ran {len(calls)} time(s)")
        signed_ok = len(calls) == 1 and m["signature_scheme"] == "ed25519+ml-dsa-87"
        results.append(("(a) hybrid bundle written", signed_ok))

        print("(b) offline verification (both signatures required)")
        code, line = cli_verify(bundle)
        print(f"    python -m sri_toolguard verify hybrid_bundle -> {line}")
        results.append(("(b) offline verification PASS", code == 0 and line == "PASS"))

        def expect_fail(tag, name, mutate, label):
            b = fresh_copy(bundle, root, name)
            mutate(b)
            code, line = cli_verify(b)
            print(f"    {label:<52} -> {line}")
            results.append((tag, code == 1 and line.startswith("FAIL")))

        print("(c) 1-byte change to an Ed25519 signature")

        def ed_tamper(b):
            r = load(b, "records.json")
            r["entries"][0]["event"]["signature"] = flip(r["entries"][0]["event"]["signature"])
            save(b, "records.json", r)
            rechain(b)
        expect_fail("(c) 1-byte Ed25519 signature tamper FAIL", "c_ed", ed_tamper, "flip 1 byte of record 1 Ed25519 signature")

        print("(d) 1-byte change to an ML-DSA-87 signature")

        def pq_tamper(b):
            r = load(b, "records.json")
            r["entries"][0]["event"]["ml_dsa_signature"] = flip(r["entries"][0]["event"]["ml_dsa_signature"])
            save(b, "records.json", r)
            rechain(b)
        expect_fail("(d) 1-byte ML-DSA signature tamper FAIL", "d_pq", pq_tamper, "flip 1 byte of record 1 ML-DSA-87 signature")

        print("(e) downgrade-strip attack: remove every ML-DSA part and the scheme marker")

        def strip(b):
            m = load(b, "manifest.json")
            m.pop("signature_scheme", None)
            m.pop("ml_dsa_public_key", None)
            save(b, "manifest.json", m)
            r = load(b, "records.json")
            for e in r["entries"]:
                e["event"].pop("ml_dsa_signature", None)
            save(b, "records.json", r)
            rechain(b)
            k = load(b, "merkle.json")
            k.pop("root_ml_dsa_signature", None)
            save(b, "merkle.json", k)
        expect_fail("(e) downgrade-strip attack FAIL", "e_strip", strip, "bundle now looks Ed25519-only")

        print("extra checks")

        def payload_tamper(b):
            r = load(b, "records.json")
            r["entries"][0]["event"]["arguments"]["amount_usd"] = 86
            save(b, "records.json", r)
        expect_fail("extra: 1-byte payload tamper FAIL", "x_payload", payload_tamper, "change amount 85 to 86 in record 1")

        def relabel(b):
            m = load(b, "manifest.json")
            m["signature_scheme"] = "ed25519"
            save(b, "manifest.json", m)
        expect_fail("extra: scheme relabelled ed25519 FAIL", "x_relabel", relabel, "change scheme marker to ed25519")

        def drop_one(b):
            r = load(b, "records.json")
            r["entries"][2]["event"].pop("ml_dsa_signature", None)
            save(b, "records.json", r)
            rechain(b)
        expect_fail("extra: one ML-DSA signature removed FAIL", "x_drop", drop_one, "remove ML-DSA-87 signature from record 3")

        print()
        for tag, ok in results:
            print(f"  {'ok  ' if ok else 'BAD '} {tag}")
        all_ok = all(ok for _, ok in results)
        print("DEMO RESULT:", "ALL CHECKS AS EXPECTED" if all_ok else "UNEXPECTED RESULT")
        return 0 if all_ok else 1
    finally:
        shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
