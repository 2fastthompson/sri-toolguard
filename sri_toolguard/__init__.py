"""SRI ToolGuard: drop-in policy wrapper for AI agent and MCP tool calls.

Wrap a tool in a few lines. Every call is checked against a deterministic
policy outside the model before the tool runs, and every decision (allowed or
blocked) is written as an Ed25519-signed, hash-linked proof record that can be
checked offline with: python -m sri_toolguard verify <bundle_folder>
"""
from .guard import PolicyDeniedError, ToolGuard
from .policy import Policy
from .verify import verify_bundle

__version__ = "0.3.0"
__all__ = ["Policy", "PolicyDeniedError", "ToolGuard", "verify_bundle", "__version__"]
