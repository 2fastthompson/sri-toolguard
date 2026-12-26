"""Hybrid post-quantum signing (Ed25519 + NIST FIPS 204 ML-DSA-87): positive and negative cases."""
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from sri_toolguard import Policy, ToolGuard, verify_bundle
from sri_toolguard.cli import main as cli_main
from sri_toolguard.guard import entry_hash_of
from sri_toolguard import pqc
from sri_toolguard.pqc import HYBRID_SCHEME, PQCBackendMissing

ROOT = Path(__file__).resolve().parents[1]
HAVE_PQC = pqc.pqc_available()
needs_pqc = pytest.mark.skipif(not HAVE_PQC, reason="optional dilithium-py not installed")


def _policy():
    return Policy(allowed_tools=["send_payment"], allowed_targets={"send_payment": ["vendor_abc"]},
                  amount_limits={"send_payment": 100}, single_use_tools=["send_payment"])


def _raw(k):
    return k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


def _hybrid_bundle(tmp_path, name="hyb"):
    g = ToolGuard(_policy(), bundle_dir=tmp_path / name, hybrid_pqc=True)
    pay = g.protect(lambda to, amount_usd: "sent", name="send_payment")
    pay(to="vendor_abc", amount_usd=85)
    with pytest.raises(Exception):
        pay(to="attacker_wallet", amount_usd=10000)
    with pytest.raises(Exception):
        pay(to="vendor_abc", amount_usd=85)
    return tmp_path / name


def _load(b, name):
    return json.loads((b / name).read_text(encoding="utf-8"))


def _save(b, name, obj):
    (b / name).write_text(json.dumps(obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _rechain(b):
    """Recompute entry hashes and hash links so a check reaches the signatures."""
    recs = _load(b, "records.json")
    prev = "0" * 64
    for e in recs["entries"]:
        e["prev_entry_hash"] = prev
        e["entry_hash"] = entry_hash_of(e)
        prev = e["entry_hash"]
    _save(b, "records.json", recs)


def _flip_hex(s):
    return ("0" if s[0] != "0" else "1") + s[1:]


def _copy(b, tmp_path, name):
    dst = tmp_path / name
    shutil.copytree(b, dst)
    return dst


def _strip_all_hybrid(b):
    m = _load(b, "manifest.json")
    m.pop("signature_scheme", None)
    m.pop("ml_dsa_public_key", None)
    _save(b, "manifest.json", m)
    r = _load(b, "records.json")
    for e in r["entries"]:
        e["event"].pop("ml_dsa_signature", None)
    _save(b, "records.json", r)
    _rechain(b)
    k = _load(b, "merkle.json")
    k.pop("root_ml_dsa_signature", None)
    _save(b, "merkle.json", k)


# ------------------------------------------------------------ default mode
def test_default_mode_has_no_hybrid_fields(tmp_path):
    g = ToolGuard(_policy(), bundle_dir=tmp_path / "d")
    g.check("send_payment", {"to": "vendor_abc", "amount_usd": 5})
    m = _load(tmp_path / "d", "manifest.json")
    assert "signature_scheme" not in m and "ml_dsa_public_key" not in m
    r = _load(tmp_path / "d", "records.json")
    assert all("ml_dsa_signature" not in e["event"] for e in r["entries"])
    assert "root_ml_dsa_signature" not in _load(tmp_path / "d", "merkle.json")
    assert verify_bundle(tmp_path / "d")[0]


def test_default_mode_does_not_import_pqc_backend():
    code = ("import sys; import sri_toolguard; from sri_toolguard import Policy, ToolGuard, verify_bundle; "
            "import tempfile; d = tempfile.mkdtemp(); g = ToolGuard(Policy(allowed_tools=['a']), bundle_dir=d); "
            "g.check('a', {}); assert verify_bundle(d)[0]; "
            "assert 'dilithium_py' not in sys.modules; print('NO_PQC_IMPORT')")
    out = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True,
                         env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
    assert out.returncode == 0, out.stderr
    assert "NO_PQC_IMPORT" in out.stdout


def test_explicit_ed25519_scheme_label_still_passes(tmp_path):
    g = ToolGuard(_policy(), bundle_dir=tmp_path / "d")
    g.check("send_payment", {"to": "vendor_abc", "amount_usd": 5})
    m = _load(tmp_path / "d", "manifest.json")
    m["signature_scheme"] = "ed25519"
    _save(tmp_path / "d", "manifest.json", m)
    assert verify_bundle(tmp_path / "d")[0]


# ------------------------------------------------------------ hybrid positive
@needs_pqc
def test_hybrid_bundle_carries_both_signatures_and_keys(tmp_path):
    b = _hybrid_bundle(tmp_path)
    m = _load(b, "manifest.json")
    assert m["signature_scheme"] == HYBRID_SCHEME == "ed25519+ml-dsa-87"
    assert len(m["issuer_public_key"]) == 64
    assert len(m["ml_dsa_public_key"]) == 2592 * 2
    r = _load(b, "records.json")
    assert len(r["entries"]) == 3
    for e in r["entries"]:
        assert len(e["event"]["signature"]) == 128
        assert len(e["event"]["ml_dsa_signature"]) == 4627 * 2
    k = _load(b, "merkle.json")
    assert len(k["root_signature"]) == 128
    assert len(k["root_ml_dsa_signature"]) == 4627 * 2


@needs_pqc
def test_hybrid_bundle_verifies_offline(tmp_path):
    b = _hybrid_bundle(tmp_path)
    ok, reason, checks = verify_bundle(b)
    assert ok and reason == "OK"
    assert any("ML-DSA-87" in c for c in checks)


@needs_pqc
def test_hybrid_cli_passes(tmp_path, capsys):
    b = _hybrid_bundle(tmp_path)
    assert cli_main(["verify", str(b)]) == 0
    assert capsys.readouterr().out.rstrip().endswith("PASS")


@needs_pqc
def test_hybrid_empty_bundle_verifies(tmp_path):
    ToolGuard(_policy(), bundle_dir=tmp_path / "e", hybrid_pqc=True)
    assert verify_bundle(tmp_path / "e")[0]


@needs_pqc
def test_hybrid_private_keys_never_written(tmp_path):
    g = ToolGuard(_policy(), bundle_dir=tmp_path / "p", hybrid_pqc=True)
    g.check("send_payment", {"to": "vendor_abc", "amount_usd": 5})
    ed_priv = g._priv.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                    serialization.NoEncryption()).hex()
    pqc_priv = g._pqc_sk.hex()
    names = sorted(p.name for p in (tmp_path / "p").iterdir())
    assert names == ["manifest.json", "merkle.json", "records.json"]
    for p in (tmp_path / "p").iterdir():
        text = p.read_text(encoding="utf-8")
        assert ed_priv not in text and pqc_priv not in text


@needs_pqc
def test_hybrid_still_enforces_policy_and_single_use(tmp_path):
    calls = []
    g = ToolGuard(_policy(), bundle_dir=tmp_path / "s", hybrid_pqc=True)
    pay = g.protect(lambda to, amount_usd: calls.append(amount_usd), name="send_payment")
    pay(to="vendor_abc", amount_usd=85)
    for kw in ({"to": "attacker_wallet", "amount_usd": 10000}, {"to": "vendor_abc", "amount_usd": 85}):
        with pytest.raises(Exception):
            pay(**kw)
    assert calls == [85]


# ------------------------------------------------------------ hybrid negative
@needs_pqc
def test_hybrid_payload_one_byte_tamper_fails(tmp_path):
    b = _hybrid_bundle(tmp_path)
    r = _load(b, "records.json")
    r["entries"][0]["event"]["arguments"]["amount_usd"] = 86
    _save(b, "records.json", r)
    assert not verify_bundle(b)[0]


@needs_pqc
def test_hybrid_ed25519_signature_one_byte_tamper_fails(tmp_path):
    b = _hybrid_bundle(tmp_path)
    r = _load(b, "records.json")
    r["entries"][0]["event"]["signature"] = _flip_hex(r["entries"][0]["event"]["signature"])
    _save(b, "records.json", r)
    _rechain(b)
    ok, reason, _ = verify_bundle(b)
    assert not ok and reason.startswith("SIGNATURE_INVALID")


@needs_pqc
def test_hybrid_ml_dsa_signature_one_byte_tamper_fails(tmp_path):
    b = _hybrid_bundle(tmp_path)
    r = _load(b, "records.json")
    r["entries"][0]["event"]["ml_dsa_signature"] = _flip_hex(r["entries"][0]["event"]["ml_dsa_signature"])
    _save(b, "records.json", r)
    _rechain(b)
    ok, reason, _ = verify_bundle(b)
    assert not ok and reason.startswith("ML_DSA_SIGNATURE_INVALID")


@needs_pqc
def test_hybrid_root_ed25519_signature_tamper_fails(tmp_path):
    b = _hybrid_bundle(tmp_path)
    k = _load(b, "merkle.json")
    k["root_signature"] = _flip_hex(k["root_signature"])
    _save(b, "merkle.json", k)
    ok, reason, _ = verify_bundle(b)
    assert not ok and reason == "MERKLE_ROOT_SIGNATURE_INVALID"


@needs_pqc
def test_hybrid_root_ml_dsa_signature_tamper_fails(tmp_path):
    b = _hybrid_bundle(tmp_path)
    k = _load(b, "merkle.json")
    k["root_ml_dsa_signature"] = _flip_hex(k["root_ml_dsa_signature"])
    _save(b, "merkle.json", k)
    ok, reason, _ = verify_bundle(b)
    assert not ok and reason.startswith("ML_DSA_SIGNATURE_INVALID:merkle root")


@needs_pqc
def test_hybrid_wrong_ed25519_public_key_fails(tmp_path):
    b = _hybrid_bundle(tmp_path)
    m = _load(b, "manifest.json")
    m["issuer_public_key"] = _raw(Ed25519PrivateKey.generate())
    _save(b, "manifest.json", m)
    assert not verify_bundle(b)[0]


@needs_pqc
def test_hybrid_wrong_ml_dsa_public_key_fails(tmp_path):
    b = _hybrid_bundle(tmp_path)
    other_pk, _ = pqc.ml_dsa_keygen()
    m = _load(b, "manifest.json")
    m["ml_dsa_public_key"] = other_pk.hex()
    _save(b, "manifest.json", m)
    ok, reason, _ = verify_bundle(b)
    assert not ok and reason.startswith("SIGNATURE_INVALID")


@needs_pqc
def test_hybrid_malformed_ml_dsa_public_key_fails(tmp_path):
    b = _hybrid_bundle(tmp_path)
    m = _load(b, "manifest.json")
    m["ml_dsa_public_key"] = m["ml_dsa_public_key"][:-2]
    _save(b, "manifest.json", m)
    ok, reason, _ = verify_bundle(b)
    assert not ok and reason == "BAD_ML_DSA_PUBLIC_KEY"


@needs_pqc
def test_downgrade_strip_record_ml_dsa_signature_fails(tmp_path):
    b = _hybrid_bundle(tmp_path)
    r = _load(b, "records.json")
    del r["entries"][1]["event"]["ml_dsa_signature"]
    _save(b, "records.json", r)
    _rechain(b)
    ok, reason, _ = verify_bundle(b)
    assert not ok and reason.startswith("ML_DSA_SIGNATURE_MISSING:entry 2")


@needs_pqc
def test_downgrade_strip_root_ml_dsa_signature_fails(tmp_path):
    b = _hybrid_bundle(tmp_path)
    k = _load(b, "merkle.json")
    del k["root_ml_dsa_signature"]
    _save(b, "merkle.json", k)
    ok, reason, _ = verify_bundle(b)
    assert not ok and reason.startswith("ML_DSA_SIGNATURE_MISSING:merkle root")


@needs_pqc
def test_downgrade_strip_all_ml_dsa_but_keep_scheme_fails(tmp_path):
    b = _hybrid_bundle(tmp_path)
    m = _load(b, "manifest.json")
    del m["ml_dsa_public_key"]
    _save(b, "manifest.json", m)
    r = _load(b, "records.json")
    for e in r["entries"]:
        del e["event"]["ml_dsa_signature"]
    _save(b, "records.json", r)
    _rechain(b)
    k = _load(b, "merkle.json")
    del k["root_ml_dsa_signature"]
    _save(b, "merkle.json", k)
    ok, reason, _ = verify_bundle(b)
    assert not ok and reason == "BAD_ML_DSA_PUBLIC_KEY"


@needs_pqc
def test_downgrade_remove_scheme_marker_fails(tmp_path):
    b = _hybrid_bundle(tmp_path)
    m = _load(b, "manifest.json")
    del m["signature_scheme"]
    _save(b, "manifest.json", m)
    ok, reason, _ = verify_bundle(b)
    assert not ok and reason == "HYBRID_SCHEME_MARKER_MISSING"


@needs_pqc
def test_downgrade_relabel_scheme_as_ed25519_fails(tmp_path):
    b = _hybrid_bundle(tmp_path)
    m = _load(b, "manifest.json")
    m["signature_scheme"] = "ed25519"
    _save(b, "manifest.json", m)
    ok, reason, _ = verify_bundle(b)
    assert not ok and reason == "HYBRID_DOWNGRADE_DETECTED"


@needs_pqc
def test_downgrade_strip_everything_to_look_ed25519_only_fails(tmp_path):
    b = _hybrid_bundle(tmp_path)
    _strip_all_hybrid(b)
    m = _load(b, "manifest.json")
    assert "signature_scheme" not in m
    ok, reason, _ = verify_bundle(b)
    assert not ok and reason.startswith("SIGNATURE_INVALID")


@needs_pqc
def test_downgrade_strip_everything_and_label_ed25519_fails(tmp_path):
    b = _hybrid_bundle(tmp_path)
    _strip_all_hybrid(b)
    m = _load(b, "manifest.json")
    m["signature_scheme"] = "ed25519"
    _save(b, "manifest.json", m)
    ok, reason, _ = verify_bundle(b)
    assert not ok and reason.startswith("SIGNATURE_INVALID")


@needs_pqc
def test_unknown_scheme_fails(tmp_path):
    b = _hybrid_bundle(tmp_path)
    m = _load(b, "manifest.json")
    m["signature_scheme"] = "ml-dsa-87"
    _save(b, "manifest.json", m)
    ok, reason, _ = verify_bundle(b)
    assert not ok and reason == "UNKNOWN_SIGNATURE_SCHEME"


@needs_pqc
def test_hybrid_signatures_swapped_between_records_fail(tmp_path):
    b = _hybrid_bundle(tmp_path)
    r = _load(b, "records.json")
    a, c = r["entries"][0]["event"], r["entries"][1]["event"]
    a["ml_dsa_signature"], c["ml_dsa_signature"] = c["ml_dsa_signature"], a["ml_dsa_signature"]
    _save(b, "records.json", r)
    _rechain(b)
    ok, reason, _ = verify_bundle(b)
    assert not ok and reason.startswith("ML_DSA_SIGNATURE_INVALID")


# ----------------------------------------- optional extra missing: fail closed
@needs_pqc
def test_hybrid_bundle_without_pqc_backend_fails_closed(tmp_path, monkeypatch):
    b = _hybrid_bundle(tmp_path)
    monkeypatch.setattr("sri_toolguard.verify.pqc_available", lambda: False)
    ok, reason, _ = verify_bundle(b)
    assert not ok and reason.startswith("PQC_BACKEND_MISSING")


@needs_pqc
def test_stripped_hybrid_without_pqc_backend_still_fails(tmp_path, monkeypatch):
    b = _hybrid_bundle(tmp_path)
    _strip_all_hybrid(b)
    monkeypatch.setattr("sri_toolguard.verify.pqc_available", lambda: False)
    assert not verify_bundle(b)[0]


@needs_pqc
def test_default_bundle_still_passes_without_pqc_backend(tmp_path, monkeypatch):
    g = ToolGuard(_policy(), bundle_dir=tmp_path / "d")
    g.check("send_payment", {"to": "vendor_abc", "amount_usd": 5})
    monkeypatch.setattr("sri_toolguard.verify.pqc_available", lambda: False)
    assert verify_bundle(tmp_path / "d")[0]


@needs_pqc
def test_hybrid_cli_without_pqc_backend_fails_closed_in_subprocess(tmp_path):
    """Hide dilithium_py from a fresh interpreter and check the CLI fails closed."""
    b = _hybrid_bundle(tmp_path)
    blocker = tmp_path / "blocker"
    blocker.mkdir()
    (blocker / "dilithium_py.py").write_text("raise ImportError('hidden for test')\n", encoding="utf-8")
    env = {**os.environ, "PYTHONPATH": str(blocker) + os.pathsep + str(ROOT), "PYTHONDONTWRITEBYTECODE": "1"}
    out = subprocess.run([sys.executable, "-m", "sri_toolguard", "verify", str(b)], cwd=ROOT,
                         capture_output=True, text=True, env=env)
    assert out.returncode == 1
    assert "FAIL PQC_BACKEND_MISSING" in out.stdout
    assert "PASS" not in out.stdout
    # default bundle in the same no-backend interpreter still passes
    g = ToolGuard(_policy(), bundle_dir=tmp_path / "d")
    g.check("send_payment", {"to": "vendor_abc", "amount_usd": 5})
    out2 = subprocess.run([sys.executable, "-m", "sri_toolguard", "verify", str(tmp_path / "d")], cwd=ROOT,
                          capture_output=True, text=True, env=env)
    assert out2.returncode == 0 and out2.stdout.rstrip().endswith("PASS")
    # asking for hybrid signing without the backend raises, never falls back
    out3 = subprocess.run([sys.executable, "-c",
                           "from sri_toolguard import Policy, ToolGuard\n"
                           "from sri_toolguard.pqc import PQCBackendMissing\n"
                           "try:\n"
                           "    ToolGuard(Policy(allowed_tools=['a']), bundle_dir='x_hyb', hybrid_pqc=True)\n"
                           "except PQCBackendMissing:\n"
                           "    print('RAISED')\n"],
                          cwd=tmp_path, capture_output=True, text=True, env=env)
    assert "RAISED" in out3.stdout, out3.stderr
    assert not (tmp_path / "x_hyb").exists()


def test_hybrid_requested_without_backend_raises(tmp_path, monkeypatch):
    if HAVE_PQC:
        real_import = __import__

        def fake_import(name, *a, **k):
            if name.startswith("dilithium_py"):
                raise ImportError("hidden for test")
            return real_import(name, *a, **k)
        monkeypatch.setattr("builtins.__import__", fake_import)
    with pytest.raises(PQCBackendMissing):
        ToolGuard(_policy(), bundle_dir=tmp_path / "n", hybrid_pqc=True)
