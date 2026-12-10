# Passive reference collector

The collector reuses the rusage_info_v4 definition and safety parsers from the backup reproduction harness. It samples kernel process resource counters once per second and preserves full Nick health snapshots every ten samples. It inventories NickExtension .ips reports, rejects stale health, PID/start-time changes, settings changes, counter resets and sample gaps, and applies the established memory, disk, swap, evidence-size and runtime limits.

The default invocation prints a plan. It creates no files or workload.

```sh
/usr/bin/python3 -IB Scripts/diagnostics/candidate-reference/collect.py \
  --expected-build 5132 --seconds 600 \
  --output /Volumes/Lacie/AI-Scratch/codex/UNIQUE-SESSION
```

For protected health and kernel counters, the operator runs the same command with sudo and --execute in Terminal. The parent directory must already exist on mounted LaCie. The collector requires a fresh session directory. A STOP file in that directory ends collection and records an incomplete result.

The collector records physical footprint, lifetime and interval maxima, CPU counters, disk bytes, raw health and termination-report inventory. CPU and write rates use monotonic time and counter deltas. Lifetime maxima can predate the window, so the initial lifetime maximum is recorded separately. The collector samples Endpoint Security. It verifies both extension versions at startup. Network-filter per-component sampling and workload-phase adapters remain required.

## Public 5132 observability gap

Inspection of the public 5132 source confirmed that FullCallbackTimingDiagnostics keeps a bounded history of callbacks exceeding duration or AUTH entry-lag thresholds. That history cannot establish the distribution of all callback-entry delays. The existing AUTH latency window also describes a retained window rather than a complete workload interval.

The collector preserves these records and marks gate_ready=false. It supplies no callback-lag p99 from that truncated history. Callback rates by family/client, percentile coverage, fixture completion, achieved rates, warm-up and recovery boundaries still require validated adapters.

Before the 25 physical reference repetitions, decide whether to measure unchanged public 5132 with those fields explicitly unverified, or create a 5132-based diagnostic build with aggregate timing counters. The latter is a different installed build and must be labeled accordingly. The full gate cannot pass until every required metric has adequate evidence.

No privileged capture, downgrade or four-hour workload campaign has been started by adding these files.
