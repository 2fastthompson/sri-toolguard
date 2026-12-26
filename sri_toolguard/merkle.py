"""Merkle tree and inclusion proofs (same rules as the public SRI integrity verifier).

Leaf hash:   sha256(canonical_json({"leaf_id": id}))
Pair node:   sha256(canonical_json({"left": L, "right": R}))
Odd node:    sha256(canonical_json({"node": L}))   (last node with no sibling)
Empty tree:  sha256(b"empty")
A batch root is signed over canonical_json({"merkle_root": root, "leaf_count": n}).
"""
from __future__ import annotations

from .hashutil import canonical_bytes, is_hex, sha256_hex


def _h(data) -> str:
    return sha256_hex(canonical_bytes(data))


def leaf_hash(leaf_id: str) -> str:
    return _h({"leaf_id": leaf_id})


def root_of(leaf_hashes: list[str]) -> str:
    if not leaf_hashes:
        return sha256_hex(b"empty")
    level = list(leaf_hashes)
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else None
            nxt.append(_h({"node": left}) if right is None else _h({"left": left, "right": right}))
        level = nxt
    return level[0]


class MerkleTree:
    def __init__(self, leaf_ids=None) -> None:
        self.leaf_ids: list[str] = list(leaf_ids or [])
        self.leaves: list[str] = [leaf_hash(x) for x in self.leaf_ids]

    def root(self) -> str:
        return root_of(self.leaves)

    def proof(self, leaf_id: str):
        if leaf_id not in self.leaf_ids:
            return None
        idx = self.leaf_ids.index(leaf_id)
        proof = []
        level = list(self.leaves)
        while len(level) > 1:
            if idx % 2 == 0:
                sibling = level[idx + 1] if idx + 1 < len(level) else None
                proof.append({"sibling_hash": sibling, "side": "right" if sibling is not None else "odd"})
            else:
                proof.append({"sibling_hash": level[idx - 1], "side": "left"})
            nxt = []
            for i in range(0, len(level), 2):
                left = level[i]
                right = level[i + 1] if i + 1 < len(level) else None
                nxt.append(_h({"node": left}) if right is None else _h({"left": left, "right": right}))
            level = nxt
            idx //= 2
        return proof

    def proofs(self) -> dict:
        return {lid: self.proof(lid) for lid in self.leaf_ids}

    @staticmethod
    def verify_proof(leaf_id, proof, root) -> bool:
        if not isinstance(leaf_id, str) or not leaf_id or not isinstance(proof, list) or not is_hex(root, 64):
            return False
        cur = leaf_hash(leaf_id)
        for step in proof:
            if not isinstance(step, dict):
                return False
            side = step.get("side")
            sib = step.get("sibling_hash")
            if side == "odd":
                if sib is not None:
                    return False
                cur = _h({"node": cur})
                continue
            if not is_hex(sib, 64):
                return False
            if side == "left":
                cur = _h({"left": sib, "right": cur})
            elif side == "right":
                cur = _h({"left": cur, "right": sib})
            else:
                return False
        return cur == root


def signed_root_payload(root: str, leaf_count: int) -> bytes:
    return canonical_bytes({"merkle_root": root, "leaf_count": leaf_count})
