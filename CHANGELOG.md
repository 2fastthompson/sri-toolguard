# Changelog

## 0.3.0 - 2026-12-28

- Added optional `content_rules`, which deny tool calls whose arguments contain blocked text or match blocked patterns (`CONTENT_NOT_ALLOWED`). Rules can be limited to specific tools, fields, and targets.
- Added optional `prerequisite_rules`, which require an earlier allowed tool call before a dependent call is allowed (`PREREQUISITE_NOT_MET`). Offline verification checks the same order.
- Policies that do not use the new fields keep the same policy hash as in 0.2.0.
- Added tests in `tests/test_v03_primitives.py`.
- Added [public benchmark results](benchmarks/public_2026-12-28/README.md) for Bench-Corp and AgentThreatBench. These are founder-run deterministic scripted checks, not live-model runs, and not yet independently verified.

## Earlier releases

See the [GitHub releases](https://github.com/2fastthompson/sri-toolguard/releases) for 0.2.0 and 0.1.0.
