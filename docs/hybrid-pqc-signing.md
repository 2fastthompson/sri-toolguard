# Optional hybrid post-quantum signing (Ed25519 + ML-DSA-87)

Sentinel Risk Intelligence LLC.

## In plain English

By default, every proof record and the Merkle root in a ToolGuard bundle is signed with Ed25519. Ed25519 is a widely used digital signature that no normal computer can forge.

Hybrid post-quantum signing adds a second signature, made with **ML-DSA-87**, the NIST standard for post-quantum digital signatures (FIPS 204, security category 5). A checker accepts a hybrid bundle only if **both** signatures are valid over the same data. If a future quantum computer ever weakened Ed25519, the ML-DSA-87 signature would still have to be forged, and the other way round.

## Default mode stays the same

- `ToolGuard(policy, bundle_dir=...)` still signs with Ed25519 only.
- It needs only what it needed before (`cryptography`). The post-quantum package is not imported.
- Bundles written by version 0.1.0 still verify.

## Turn on hybrid signing

Install the optional extra (pure Python, no compiler needed):

```
pip install "sri-toolguard[pqc]"
```

Then ask for hybrid mode:

```python
from sri_toolguard import Policy, ToolGuard

guard = ToolGuard(Policy(allowed_tools=["send_payment"]), bundle_dir="proof_bundle", hybrid_pqc=True)
```

Check the bundle the same way as before:

```
python -m sri_toolguard verify proof_bundle
python examples/hybrid_pqc_demo.py
```

## What a hybrid bundle contains

| File | Extra contents in hybrid mode |
|---|---|
| `manifest.json` | `"signature_scheme": "ed25519+ml-dsa-87"` and `"ml_dsa_public_key"` (the ML-DSA-87 public key), next to the Ed25519 `issuer_public_key` |
| `records.json` | each `event` has `signature` (Ed25519) and `ml_dsa_signature` (ML-DSA-87) |
| `merkle.json` | `root_signature` (Ed25519) and `root_ml_dsa_signature` (ML-DSA-87) |

Both signatures cover the same bytes: a canonical JSON object holding the scheme name, both issuer public keys, and the original canonical payload (the record fields, or the Merkle root and leaf count). Because the scheme name and both public keys are inside the signed bytes, a hybrid signature cannot be passed off as an Ed25519-only signature.

Private keys for both algorithms are made in memory and never written to disk.

## Fails closed

The checker prints `FAIL` plus a reason when any of these happen:

| What was changed | Result |
|---|---|
| 1 byte of a record's content | `FAIL` |
| 1 byte of an Ed25519 signature (record or Merkle root) | `FAIL SIGNATURE_INVALID` or `FAIL MERKLE_ROOT_SIGNATURE_INVALID` |
| 1 byte of an ML-DSA-87 signature (record or Merkle root) | `FAIL ML_DSA_SIGNATURE_INVALID` |
| Wrong Ed25519 public key or wrong ML-DSA-87 public key | `FAIL` |
| An ML-DSA-87 signature removed | `FAIL ML_DSA_SIGNATURE_MISSING` |
| Scheme marker removed while ML-DSA parts remain | `FAIL HYBRID_SCHEME_MARKER_MISSING` |
| Scheme marker changed to `ed25519` | `FAIL HYBRID_DOWNGRADE_DETECTED` |
| Every ML-DSA part and the scheme marker removed (downgrade-strip) | `FAIL SIGNATURE_INVALID` |
| Unknown scheme name | `FAIL UNKNOWN_SIGNATURE_SCHEME` |
| Hybrid bundle checked where the `[pqc]` extra is not installed | `FAIL PQC_BACKEND_MISSING` (never checked as Ed25519-only) |

Asking for `hybrid_pqc=True` where the extra is not installed raises an error instead of quietly signing with Ed25519 only.

## Notes

- ML-DSA-87 signatures are 4,627 bytes and public keys are 2,592 bytes, so hybrid bundles are larger than Ed25519-only bundles.
- The optional backend is `dilithium-py`, a pure-Python implementation of NIST FIPS 204 ML-DSA.
- Multi-party approval signatures, when a policy uses them, stay Ed25519.
- Runs so far were done by the founder and are not yet independently verified.
