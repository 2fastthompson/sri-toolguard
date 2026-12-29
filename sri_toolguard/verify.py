"""Offline verification of a proof bundle written by ToolGuard.

A bundle folder holds public data only:
  manifest.json  format, issuer public key, the policy and its hash
  records.json   signed decision records, each hash-linked to the one before it
  merkle.json    record ids, Merkle root, signed root, inclusion proof per record

Checks, in order:
  1. every record signature (Ed25519) and event hash
  2. sequence numbers and hash links between records
  3. the Merkle root, its signature, and every inclusion proof
  4. the policy: each recorded decision is recomputed from the stored policy
     and must match, and an ALLOWED record must be one the policy allows
  5. single-use: walking the records in order, a single-use tool may be
     ALLOWED at most once; a later ALLOWED record for it fails even if the
     bundle was re-signed, and a later SINGLE_USE_EXHAUSTED refusal is valid
     only if that tool was already allowed earlier
No private keys and no network are needed.

Signature schemes:
  (no "signature_scheme" in the manifest)  Ed25519 only, the default.
  "ed25519+ml-dsa-87"                     hybrid: every record and the Merkle
      root carry BOTH an Ed25519 signature and an ML-DSA-87 signature, and BOTH
      must verify. Needs the optional extra (pip install "sri-toolguard[pqc]").
      If the extra is missing, a hybrid bundle FAILS with PQC_BACKEND_MISSING;
      it is never checked as Ed25519-only. Removing the ML-DSA parts or the
      scheme marker from a hybrid bundle also FAILS.
"""
from __future__ import annotations

import json
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .guard import BUNDLE_FORMAT, GENESIS_HASH, entry_hash_of, event_payload
from .hashutil import is_hex, sha256_hex
from .merkle import MerkleTree, signed_root_payload
from .policy import Policy, check_prerequisites, evaluate, is_single_use
from .pqc import (ED25519_SCHEME, HYBRID_SCHEME, ML_DSA_87_PUBLIC_KEY_BYTES,
                  ML_DSA_87_SIGNATURE_BYTES, PQCBackendMissing, hybrid_message,
                  ml_dsa_verify, pqc_available)

REQUIRED_FILES = ("manifest.json", "records.json", "merkle.json")


class BundleError(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def _load(path: Path):
    if not path.is_file():
        raise BundleError(f"MISSING_FILE:{path.name}")
    raw = path.read_bytes()
    if raw.startswith(b"\xef\xbb\xbf"):
        raise BundleError(f"BOM_NOT_ALLOWED:{path.name}")
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise BundleError(f"BAD_JSON:{path.name}")


def _verify_sig(pub: Ed25519PublicKey, payload: bytes, sig) -> bool:
    if not is_hex(sig, 128):
        return False
    try:
        pub.verify(bytes.fromhex(sig), payload)
        return True
    except (InvalidSignature, ValueError):
        return False


def _has_hybrid_markers(manifest: dict, records, merkle) -> bool:
    """True if any ML-DSA part is present anywhere in the bundle."""
    if "ml_dsa_public_key" in manifest:
        return True
    if isinstance(merkle, dict) and "root_ml_dsa_signature" in merkle:
        return True
    if isinstance(records, dict) and isinstance(records.get("entries"), list):
        for e in records["entries"]:
            if isinstance(e, dict) and isinstance(e.get("event"), dict) \
                    and "ml_dsa_signature" in e["event"]:
                return True
    return False


def _detect_scheme(manifest: dict, records, merkle) -> str:
    """Return ED25519_SCHEME or HYBRID_SCHEME, or raise BundleError (fail closed)."""
    markers = _has_hybrid_markers(manifest, records, merkle)
    if "signature_scheme" not in manifest:
        if markers:
            # Looks like a hybrid bundle whose scheme marker was removed.
            raise BundleError("HYBRID_SCHEME_MARKER_MISSING")
        return ED25519_SCHEME
    scheme = manifest.get("signature_scheme")
    if scheme == HYBRID_SCHEME:
        return HYBRID_SCHEME
    if scheme == ED25519_SCHEME and not markers:
        return ED25519_SCHEME
    if scheme == ED25519_SCHEME and markers:
        raise BundleError("HYBRID_DOWNGRADE_DETECTED")
    raise BundleError("UNKNOWN_SIGNATURE_SCHEME")


def verify_bundle(bundle_dir) -> tuple[bool, str, list[str]]:
    """Returns (ok, reason, checks_passed)."""
    checks: list[str] = []
    try:
        d = Path(bundle_dir)
        if not d.is_dir():
            raise BundleError("BUNDLE_NOT_A_FOLDER")
        manifest = _load(d / "manifest.json")
        records = _load(d / "records.json")
        merkle = _load(d / "merkle.json")
        if not all(isinstance(x, dict) for x in (manifest, records, merkle)):
            raise BundleError("BAD_SCHEMA")
        scheme = _detect_scheme(manifest, records, merkle)
        hybrid = scheme == HYBRID_SCHEME
        pqc_pub = None
        pqc_pub_hex = None
        if hybrid:
            if not pqc_available():
                raise BundleError("PQC_BACKEND_MISSING:hybrid ed25519+ml-dsa-87 bundle needs "
                                  "the optional extra (pip install sri-toolguard[pqc]); "
                                  "refusing to check it as Ed25519-only")
            pqc_pub_hex = manifest.get("ml_dsa_public_key")
            if not is_hex(pqc_pub_hex, ML_DSA_87_PUBLIC_KEY_BYTES * 2):
                raise BundleError("BAD_ML_DSA_PUBLIC_KEY")
            pqc_pub = bytes.fromhex(pqc_pub_hex)
        if manifest.get("format") != BUNDLE_FORMAT:
            raise BundleError("UNKNOWN_BUNDLE_FORMAT")
        pub_hex = manifest.get("issuer_public_key")
        if not is_hex(pub_hex, 64):
            raise BundleError("BAD_ISSUER_PUBLIC_KEY")
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex))
        try:
            policy = Policy.from_dict(manifest.get("policy"))
        except (ValueError, TypeError):
            raise BundleError("BAD_POLICY")
        if manifest.get("policy_hash") != policy.policy_hash():
            raise BundleError("POLICY_HASH_MISMATCH")
        checks.append("manifest loaded (public key and policy only)")
        if hybrid:
            checks.append("signature scheme: ed25519+ml-dsa-87 (both signatures required)")

        def signed_bytes(payload: bytes) -> bytes:
            if hybrid:
                return hybrid_message(payload, pub_hex, pqc_pub_hex)
            return payload

        def check_pqc(payload: bytes, sig, where: str) -> None:
            if not hybrid:
                return
            if sig is None:
                raise BundleError(f"ML_DSA_SIGNATURE_MISSING:{where}")
            if not is_hex(sig, ML_DSA_87_SIGNATURE_BYTES * 2):
                raise BundleError(f"ML_DSA_SIGNATURE_INVALID:{where}")
            try:
                ok = ml_dsa_verify(pqc_pub, signed_bytes(payload), bytes.fromhex(sig))
            except PQCBackendMissing:
                raise BundleError("PQC_BACKEND_MISSING")
            if not ok:
                raise BundleError(f"ML_DSA_SIGNATURE_INVALID:{where}")

        entries = records.get("entries")
        if not isinstance(entries, list):
            raise BundleError("RECORDS_MALFORMED")
        prev = GENESIS_HASH
        ids = []
        for i, e in enumerate(entries):
            if not isinstance(e, dict) or not isinstance(e.get("event"), dict):
                raise BundleError("RECORDS_MALFORMED")
            if e.get("seq") != i + 1 or isinstance(e.get("seq"), bool):
                raise BundleError(f"SEQ_BREAK:entry {i + 1}")
            if e.get("prev_entry_hash") != prev:
                raise BundleError(f"HASH_LINK_BREAK:entry {i + 1}")
            if e.get("entry_hash") != entry_hash_of(e):
                raise BundleError(f"ENTRY_HASH_MISMATCH:entry {i + 1}")
            ev = e["event"]
            payload = event_payload(ev)
            if ev.get("event_hash") != sha256_hex(payload):
                raise BundleError(f"EVENT_HASH_MISMATCH:entry {i + 1}")
            if not _verify_sig(pub, signed_bytes(payload), ev.get("signature")):
                raise BundleError(f"SIGNATURE_INVALID:entry {i + 1}")
            check_pqc(payload, ev.get("ml_dsa_signature"), f"entry {i + 1}")
            if ev.get("seq") != i + 1:
                raise BundleError(f"EVENT_SEQ_MISMATCH:entry {i + 1}")
            if ev.get("issuer_public_key") != pub_hex:
                raise BundleError(f"ISSUER_KEY_MISMATCH:entry {i + 1}")
            if ev.get("policy_hash") != manifest.get("policy_hash"):
                raise BundleError(f"RECORD_POLICY_MISMATCH:entry {i + 1}")
            rid = ev.get("record_id")
            if not isinstance(rid, str) or not rid or rid in ids:
                raise BundleError(f"BAD_RECORD_ID:entry {i + 1}")
            ids.append(rid)
            prev = e["entry_hash"]
        if hybrid:
            checks.append(f"records: {len(entries)} records, Ed25519 AND ML-DSA-87 signatures valid, hash links and sequence valid")
        else:
            checks.append(f"records: {len(entries)} signed records, hash links and sequence valid")

        allowed = denied = 0
        spent_single_use = set()
        completed_allowed = []
        for i, e in enumerate(entries):
            ev = e["event"]
            decision = ev.get("decision")
            if decision not in ("ALLOWED", "DENIED"):
                raise BundleError(f"BAD_DECISION:entry {i + 1}")
            if ev.get("tool_called") is not (decision == "ALLOWED"):
                raise BundleError(f"TOOL_CALLED_FLAG_INCONSISTENT:entry {i + 1}")
            tool = ev.get("tool")
            single = is_single_use(policy, tool)
            args = ev.get("arguments")
            ok, reason = evaluate(policy, tool, args, ev.get("approvals"))
            pre_ok, pre_reason = (True, "OK")
            if ok and policy.prerequisite_rules:
                pre_ok, pre_reason = check_prerequisites(policy, tool, args, completed_allowed)
            if decision == "ALLOWED":
                if not ok or ev.get("reason") != "ALLOW":
                    raise BundleError(f"ALLOWED_AGAINST_POLICY:entry {i + 1}")
                if not pre_ok:
                    raise BundleError(f"PREREQUISITE_VIOLATION:entry {i + 1}")
                if single and tool in spent_single_use:
                    raise BundleError(f"SINGLE_USE_VIOLATION:entry {i + 1}")
                if single:
                    spent_single_use.add(tool)
                completed_allowed.append({"tool": tool, "arguments": args if isinstance(args, dict) else {}})
                allowed += 1
            else:
                if ok and not pre_ok:
                    if ev.get("reason") != pre_reason:
                        raise BundleError(f"DENIAL_REASON_MISMATCH:entry {i + 1}")
                    denied += 1
                    continue
                if ok:
                    if not (single and tool in spent_single_use
                            and ev.get("reason") == "SINGLE_USE_EXHAUSTED"):
                        raise BundleError(f"DENIED_BUT_POLICY_ALLOWS:entry {i + 1}")
                    denied += 1
                    continue
                if ev.get("reason") in ("SINGLE_USE_EXHAUSTED", "PREREQUISITE_NOT_MET"):
                    raise BundleError(f"DENIAL_REASON_MISMATCH:entry {i + 1}")
                # Refusals made before the policy check keep their own reason.
                if ev.get("reason") != reason and ev.get("reason") not in (
                        "BAD_ARGUMENTS", "TOOL_NOT_ALLOWED"):
                    raise BundleError(f"DENIAL_REASON_MISMATCH:entry {i + 1}")
                denied += 1
        checks.append(f"policy re-checked: {allowed} allowed, {denied} denied, every decision matches")
        if policy.single_use or policy.single_use_tools:
            checks.append(f"single-use re-checked in order: {len(spent_single_use)} single-use tool(s) used at most once")
        if policy.prerequisite_rules:
            checks.append(f"prerequisites re-checked in order: {len(policy.prerequisite_rules)} prerequisite rule(s) enforced")

        leaf_ids = merkle.get("leaf_ids")
        if not isinstance(leaf_ids, list) or leaf_ids != ids:
            raise BundleError("MERKLE_LEAVES_DO_NOT_MATCH_RECORDS")
        tree = MerkleTree(leaf_ids)
        root = tree.root()
        if merkle.get("root") != root:
            raise BundleError("MERKLE_ROOT_MISMATCH")
        root_payload = signed_root_payload(root, len(leaf_ids))
        if not _verify_sig(pub, signed_bytes(root_payload), merkle.get("root_signature")):
            raise BundleError("MERKLE_ROOT_SIGNATURE_INVALID")
        check_pqc(root_payload, merkle.get("root_ml_dsa_signature"), "merkle root")
        proofs = merkle.get("proofs")
        if not isinstance(proofs, dict) or set(proofs) != set(leaf_ids):
            raise BundleError("MERKLE_PROOFS_MISSING")
        for lid in leaf_ids:
            if not MerkleTree.verify_proof(lid, proofs[lid], root):
                raise BundleError(f"MERKLE_PROOF_INVALID:{lid}")
        if hybrid:
            checks.append(f"merkle: root {root[:16]}... Ed25519 AND ML-DSA-87 signed, {len(leaf_ids)} inclusion proofs valid")
        else:
            checks.append(f"merkle: root {root[:16]}... signed, {len(leaf_ids)} inclusion proofs valid")
        return True, "OK", checks
    except BundleError as e:
        return False, e.reason, checks
    except Exception as e:  # fail closed on anything unexpected
        return False, f"VERIFY_ERROR:{type(e).__name__}", checks
