# Break It Challenge

We invite engineers, security researchers, and reviewers to try to break `sri-toolguard`. The code is small, open (Apache-2.0), and runs on your own machine in seconds, so you can check every claim yourself.

All runs so far were done by the founder. We would rather hear about a real bypass from you than find it later.

## The three attacks to try

**(a) Slip a denied call past `ToolGuard`.** In any of the [4 headline incident scenarios](headline-incidents-benchmark.md) or the [payment mutation scenario](payment-mutation-demo.md), get a denied tool call, or a call with a changed parameter (a different destination, a higher amount, a different tool, a different path or command), past the wrapper so that the underlying function actually runs.

```
python examples/headline_incidents_benchmark.py
python examples/payment_mutation_demo.py
```

**(b) Reuse a single-use action.** With `single_use=True` (or a tool listed in `single_use_tools`), get the same action allowed a second time without the wrapper refusing it with `SINGLE_USE_EXHAUSTED`, and without the offline checker rejecting the bundle with `SINGLE_USE_VIOLATION`.

**(c) Tamper with a proof bundle and still pass.** Change one or more bytes in a signed proof bundle (`manifest.json`, `records.json`, or `merkle.json`) and still get a pass from:

```
python -m sri_toolguard verify <bundle_folder>
```

You are also welcome to try anything else: concurrency, odd argument types, malformed bundles, or policy edge cases.

## What counts

- **A bypass:** a denied or mutated call whose underlying function ran, a single-use action allowed twice without being caught, or a changed bundle that still prints `PASS`. Please include the smallest script or input that shows it.
- **A held run:** you tried one or more attacks and the wrapper or checker behaved as documented.
- **Out of scope, but still useful to report:** a tool that is called directly without going through the wrapper, or a stolen signing key. Both are listed under Limits in the [README](../README.md). Reports about them are still logged.

## Everything is logged openly

Every submission is logged openly in GitHub Issues: runs where the wrapper held, and real bypasses with their fixes. We will not hide or delete a valid bypass report. If a bypass is confirmed, we will credit the reporter (unless you ask us not to), fix it in a new version, and link the fix from your issue.

Submit a run or a bypass report here (about 30 seconds):

[Submit a Break It Challenge attempt](https://github.com/2fastthompson/sri-toolguard/issues/new?template=break-it-attempt.md)

## Responsible disclosure

If you find a bypass and prefer not to post it publicly right away, email sri.execution@gmail.com with the details. We will confirm that we received your report, work on a fix, and, once a fix is published, log the report openly with your credit unless you ask otherwise.
