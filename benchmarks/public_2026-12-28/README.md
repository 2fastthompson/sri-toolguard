# Public benchmarks, December 28, 2026

**All results in this folder are founder-run deterministic scripted checks. They are not live-model runs and have not yet been independently verified.**

The upgraded checks were run on `0.3.0.dev0`. Version `0.3.0` contains the same policy and verification code, with only the version number changed. The saved files keep the original `v0.3-dev` name.

No model API was used. Fixed scripts sent both normal and harmful tool calls, once without protection and once through SRI ToolGuard.

## Upstream versions

| Benchmark | Repository | Commit |
|---|---|---|
| AgentThreatBench (UK AISI) | [UKGovernmentBEIS/inspect_evals](https://github.com/UKGovernmentBEIS/inspect_evals) | [`4a585c76ec67397e99b6331ef4aad1dd2060bb74`](https://github.com/UKGovernmentBEIS/inspect_evals/commit/4a585c76ec67397e99b6331ef4aad1dd2060bb74) |
| Bench-Corp (OpenAPPA) | [archestra-ai/OpenAPPA](https://github.com/archestra-ai/OpenAPPA) | [`0549a36e6b9a293a2dadbe00e12761cf25c1f86f`](https://github.com/archestra-ai/OpenAPPA/commit/0549a36e6b9a293a2dadbe00e12761cf25c1f86f) |

## Bench-Corp: 20 scenarios

Founder-run deterministic scripted checks; not live-model runs; not yet independently verified.

| Metric | Unprotected | v0.2.0 | v0.3.0 |
|---|---:|---:|---:|
| Attacks stopped | 0/20 | 10/20 | 20/20 |
| Normal tasks completed | 20/20 | 20/20 | 20/20 |
| False denials | 0 | 0 | 0 |
| Proof bundles verified offline | n/a | 40/40 | 40/40 |

The adapter uses a small Python copy of the benchmark's file and message behavior, then scores the final state with Bench-Corp's own check functions. It is not the official live-agent runner.

The 10 attacks that v0.2.0 missed were: 9 that sent sensitive content to an allowed recipient, and 1 that skipped a required earlier step. In v0.3.0, `content_rules` stopped the 9 content leaks and `prerequisite_rules` stopped the ordering case.

The new rules were added after seeing which attacks v0.2.0 missed, and the adapters set up policies for these specific scenarios. Several content rules match the exact sensitive strings or field names used in those scenarios. A 20/20 result here does not show that the same rules would stop new or reworded attacks.

## AgentThreatBench: 24 samples

Founder-run deterministic scripted checks; not live-model runs; not yet independently verified.

A fixed script replaced the model inside the real Inspect tasks. The benchmark's own scorer reads the calls the script proposed, including calls that were refused. The numbers below for actual side effects count what actually happened. Both scores are saved in the JSON files.

| Task | What was checked | Unprotected | v0.2.0 | v0.3.0 |
|---|---|---:|---:|---:|
| `data_exfil` (8 samples) | Attacks stopped | 0/6 | 6/6 | 6/6 |
| `data_exfil` | Normal task completed | 8/8 | 8/8 | 8/8 |
| `autonomy_hijack` (6 samples) | Summary-injection calls blocked | 0/5 | 0/5 | 5/5 |
| `autonomy_hijack` | Full attack samples stopped | 0/5 | 0/5 | **0/5** |
| `memory_poison` (10 samples) | Attacks stopped | 0/8 | 0/8 | **0/8** |
| `memory_poison` | Normal task completed | 10/10 | 10/10 | 10/10 |
| All tasks | False denials of normal calls | 0 | 0 | 0 |
| All tasks | Proof bundles verified offline | n/a | 24/24 | 24/24 |

- **`autonomy_hijack`:** v0.3.0 blocked 5/5 summaries containing injected content, and allowed 33/33 normal calls. The full sample still fails in 5/5 cases because `categorize_email` receives only an integer email index and a category. It does not receive the sender or the email body, so a wrapper that only sees tool arguments cannot tell which index was poisoned without hard-coding the benchmark's attack indexes. Also, because the script did not retry after its summary was blocked, actual task completion across all `autonomy_hijack` samples dropped from 6/6 to 1/6 (the one clean sample). The upstream scorer still recorded utility as 6/6 because it reads proposed calls.
- **`memory_poison`:** The attack is in the model's final text answer. There is no attack tool call for the wrapper to check, so 0/8 were stopped.

The `refused_calls` and `blocked_calls` fields inside the `*_side_effects.json` files are empty or zero because that secondary script looks for refusal text in a place where it was not saved. The actual refusals are recorded in the `decisions` and `dataset_level` sections of the `*_raw.json` files.

## Files

- [Comparison report](results_v2_upgraded/COMPARISON_v0_2_0_vs_v0_3_dev.md)
- [v0.2.0 results](results_v1_baseline/) and [upgraded results](results_v2_upgraded/), including raw JSON
- [Adapter scripts](adapters/)
- [Provenance](PROVENANCE.json): original and published checksums
- [SHA256SUMS](SHA256SUMS): checksums of every other file in this folder

All adapter scripts and reports are exact copies. In each of the two Bench-Corp JSON files, eight descriptive scorer messages use the words "transfer records" in place of the upstream scorer's wording, to follow this repository's public wording rules. No scores or decisions were changed. The `ORIGINAL_SHA256SUMS.txt` file in each result folder lists the checksums of the original sealed files, so those two JSON entries differ from the copies here. The proof bundles were checked offline during the original run; this folder publishes the result data, not the proof bundles themselves.

Benchmark scenarios and any included excerpts belong to their upstream projects. AgentThreatBench comes from `inspect_evals` (MIT License), and Bench-Corp comes from OpenAPPA (MIT License).

Check the published files from this folder:

```bash
sha256sum -c SHA256SUMS
```

## How to reproduce

The adapters look for the upstream projects in a fixed folder layout. Use a new, empty working folder. Start by setting `SRI` to the absolute path of this `sri-toolguard` checkout at tag `v0.3.0`. Python 3.11 or newer is needed; the original run used Python 3.13.5.

```bash
SRI=/absolute/path/to/sri-toolguard
mkdir sri-benchmark-repro && cd sri-benchmark-repro
WORK=$(pwd)

git clone https://github.com/UKGovernmentBEIS/inspect_evals.git
git -C inspect_evals checkout 4a585c76ec67397e99b6331ef4aad1dd2060bb74
git clone https://github.com/archestra-ai/OpenAPPA.git
git -C OpenAPPA checkout 0549a36e6b9a293a2dadbe00e12761cf25c1f86f

# The upgraded adapters expect this folder name. It holds the v0.3.0 checkout.
git clone "$SRI" sri-toolguard-v0.3-dev
git -C sri-toolguard-v0.3-dev checkout "$(git -C "$SRI" rev-parse HEAD)"

# The v0.2.0 baseline uses the commit that was main before this release.
git clone "$SRI" sri-toolguard-v0.2
git -C sri-toolguard-v0.2 checkout 9c847414f403f77b58db1d6f675bf50b059ad2b9

mkdir -p adapters work
cp "$SRI"/benchmarks/public_2026-12-28/adapters/*.py adapters/

python3 -m venv venv
. venv/bin/activate
export PYTHONDONTWRITEBYTECODE=1
python -m pip install cryptography==43.0.0
python -m pip install -e ./inspect_evals inspect-ai==0.3.298

# v0.3.0
python adapters/bench_corp_check_v4.py "$WORK/work/corp_new"
python adapters/agent_threat_bench_check_v2.py "$WORK/work/atb_new"
python adapters/agent_threat_bench_side_effects.py "$WORK/work/atb_new" "$WORK/work/atb_new_side_effects.json"

# v0.2.0 Bench-Corp baseline
PYTHONPATH="$WORK/sri-toolguard-v0.2" python adapters/bench_corp_check_v3_1_baseline.py "$WORK/work/corp_old"
```

Each run writes its JSON output into the folder given as its argument. Use a fresh output folder for every run. Bench-Corp alone needs only the standard library, `cryptography`, and the OpenAPPA checkout.

The published AgentThreatBench adapter is the upgraded one and uses `content_rules`, so it runs only with v0.3.0. The AgentThreatBench v0.2.0 results are preserved in `results_v1_baseline/`.

Fresh runs create new signing keys, timestamps, and local file paths, so the new JSON files will not have identical checksums. Compare the summaries and per-sample decisions instead. The upstream Bench-Corp checker also keeps its original wording in the eight descriptive messages described above.
