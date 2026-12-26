"""Optional hybrid post-quantum signing support (Ed25519 + NIST FIPS 204 ML-DSA-87).

The default mode of sri-toolguard signs with Ed25519 only and never imports
anything from this module's optional backend. Hybrid mode is opt-in:

    guard = ToolGuard(policy, bundle_dir="proof_bundle", hybrid_pqc=True)

Hybrid mode needs the optional extra:  pip install "sri-toolguard[pqc]"
which installs dilithium-py (pure Python, NIST FIPS 204 ML-DSA).

In hybrid mode every issuer signature (each record and the Merkle root) is a
pair: one Ed25519 signature and one ML-DSA-87 signature, both over the same
bytes. Those bytes bind the scheme name, both issuer public keys, and the
original canonical payload, so a hybrid signature cannot be re-labelled as an
Ed25519-only signature.
"""
from __future__ import annotations

from .hashutil import canonical_bytes

HYBRID_SCHEME = "ed25519+ml-dsa-87"
ED25519_SCHEME = "ed25519"
PQC_ALGORITHM = "ML-DSA-87"

ML_DSA_87_PUBLIC_KEY_BYTES = 2592
ML_DSA_87_SECRET_KEY_BYTES = 4896
ML_DSA_87_SIGNATURE_BYTES = 4627

INSTALL_HINT = 'pip install "sri-toolguard[pqc]"'


class PQCBackendMissing(RuntimeError):
    """Raised when hybrid mode is requested but the optional ML-DSA backend is not installed."""


def pqc_available() -> bool:
    try:
        from dilithium_py.ml_dsa import ML_DSA_87  # noqa: F401
    except Exception:
        return False
    return True


def _backend():
    try:
        from dilithium_py.ml_dsa import ML_DSA_87
    except Exception as e:
        raise PQCBackendMissing(
            "hybrid Ed25519 + ML-DSA-87 needs the optional package dilithium-py; "
            + INSTALL_HINT) from e
    return ML_DSA_87


def ml_dsa_keygen() -> tuple[bytes, bytes]:
    """Return (public_key, secret_key) for ML-DSA-87."""
    pk, sk = _backend().keygen()
    if len(pk) != ML_DSA_87_PUBLIC_KEY_BYTES or len(sk) != ML_DSA_87_SECRET_KEY_BYTES:
        raise RuntimeError("unexpected ML-DSA-87 key size from backend")
    return pk, sk


def ml_dsa_sign(secret_key: bytes, message: bytes) -> bytes:
    sig = _backend().sign(secret_key, message)
    if len(sig) != ML_DSA_87_SIGNATURE_BYTES:
        raise RuntimeError("unexpected ML-DSA-87 signature size from backend")
    return sig


def ml_dsa_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """True only if the ML-DSA-87 signature is valid. Any error counts as invalid.

    Raises PQCBackendMissing if the optional backend is not installed, so the
    caller can fail closed with a clear reason instead of skipping the check.
    """
    backend = _backend()
    try:
        return bool(backend.verify(public_key, message, signature))
    except Exception:
        return False


def hybrid_message(payload: bytes, ed25519_public_key_hex: str, ml_dsa_public_key_hex: str) -> bytes:
    """The exact bytes both signatures cover in hybrid mode."""
    return canonical_bytes({
        "signature_scheme": HYBRID_SCHEME,
        "issuer_public_key": ed25519_public_key_hex,
        "ml_dsa_public_key": ml_dsa_public_key_hex,
        "payload_hex": bytes(payload).hex(),
    })
