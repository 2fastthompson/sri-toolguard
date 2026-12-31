"""Folder hygiene: banned public wording, unrelated terms, public keys only, no leftovers."""
import os
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# Terms are assembled from hex so this file does not itself contain them.
def _t(h):
    return bytes.fromhex(h).decode()

BANNED_WORDS = [_t(h) for h in (
    "67617465",          # g-word
    "6578656375746f72",  # e-word (agent)
    "657865637574696f6e",  # e-word (noun)
    "72656365697074",
    "7265706c6179",
)]
BANNED_PHRASES = [_t(h) for h in (
    "6c6f6720636861696e",
    "7369676e656420746970",
    "65666665637420626f756e64617279",
    "736570742035",
    "73657074656d6265722035",
    "323032362d30392d3035",
    "706174656e742070656e64696e67",
)]
BANNED_WHOLE_WORDS = [_t("616769")]
UNRELATED = [_t(h) for h in (
    "73736d", "636f696e", "746565646576696365", "77737467617465",
)]
ALLOWED_EMAIL = _t("7372692e657865637574696f6e40676d61696c2e636f6d")
SKIP_DIRS = {"__pycache__", ".pytest_cache", ".git"}


ALLOWED_IMAGES = {
    "docs/sri-toolguard-diagram.png": (b"\x89PNG\r\n\x1a\n",),
    "docs/sri-integrity-demo.gif": (b"GIF87a", b"GIF89a"),
}

def _is_allowed_image(p):
    rel = p.relative_to(ROOT).as_posix()
    if rel not in ALLOWED_IMAGES:
        return False
    assert not p.is_symlink(), p
    assert p.read_bytes().startswith(ALLOWED_IMAGES[rel]), p
    return True


def _files():
    out = []
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for f in filenames:
            out.append(Path(dirpath) / f)
    return out


def test_no_banned_wording_in_contents_or_names():
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in dirnames + filenames:
            low = name.lower()
            for w in BANNED_WORDS + BANNED_PHRASES:
                assert w not in low, (name, w)
    for p in _files():
        if p.name == "SHA256SUMS":
            continue
        if _is_allowed_image(p):
            continue
        text = p.read_text(encoding="utf-8").lower().replace(ALLOWED_EMAIL, "")
        for w in BANNED_WORDS + BANNED_PHRASES:
            assert w not in text, (p, w)
        for w in BANNED_WHOLE_WORDS:
            assert not re.search(r"\b" + w + r"\b", text), (p, w)
        if p.name != "LICENSE":
            for w in UNRELATED:
                if w == _t("73736d"):
                    assert not re.search(r"\b" + w + r"\b", text), (p, w)
                else:
                    assert w not in text, (p, w)


def test_no_key_or_env_files():
    for p in _files():
        assert p.suffix not in (".pem", ".key", ".env"), p
        assert not p.name.startswith(".env"), p


def test_no_private_key_material_in_examples():
    for p in (ROOT / "examples").rglob("*"):
        if p.is_file():
            assert "private_bytes" not in p.read_text(encoding="utf-8"), p


def test_text_files_utf8_without_bom():
    for p in _files():
        raw = p.read_bytes()
        assert not raw.startswith(b"\xef\xbb\xbf"), p
        if _is_allowed_image(p):
            continue
        raw.decode("utf-8")


def test_docs_and_github_folders_are_scanned():
    scanned = {p.relative_to(ROOT).as_posix() for p in _files()}
    for needed in ("docs/incident-demo.md", ".github/ISSUE_TEMPLATE/verification-run.md",
                   "examples/incident_reproduction_demo.py", "README.md"):
        assert needed in scanned, needed
    assert (ROOT / "docs").is_dir() and (ROOT / ".github").is_dir()
