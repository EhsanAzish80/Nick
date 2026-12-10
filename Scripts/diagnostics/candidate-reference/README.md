# Passive reference campaign

Private baseline 5142 starts at public 5132 source and adds cumulative timing and event-loss counters. It is a diagnostic baseline. CPU measurements include that instrumentation. Subsequent candidates must carry the same measurement implementation.

The collector samples both extensions with proc_pid_rusage once per second. It preserves original health JSON every ten samples and inventories NickExtension .ips reports. It checks kernel start identity, settings, signature-database state, threat provenance, health freshness and sample continuity. The established memory, disk, swap, evidence-size and time stops remain active.

## Preparing and running

prepare.py compiles and signs the synthetic credential reader, pins the signed package and component CDHashes, hashes the bundled resources, and pins every workload source and sparsebundle data file. Preparation creates a fresh kit on LaCie. Its manifest specifies offered rates of 100 credential opens and creates per second, with 95 per second as the minimum achieved rate. Background I/O is offered at one operation per second.

The signed-app argument points to the final signed installer payload’s Nick.app. This supplies the exact code hashes used by the package. The prepared image contains 69 synthetic files. None of the synthetic scripts are executed.

campaign.py defaults to a JSON plan. Execution requires a reviewed manifest and sudo in the operator’s Terminal. It verifies installed code, settings, resources, Mac and OS before starting. Each of the five workloads runs five times, with the schedule in Validation/Performance/README.md. Workload processes run as the invoking user. The sampler becomes ready before each measured workload starts. Phase transitions reject extension restarts.

The schedule contains four hours of warm-up, measurement and recovery. Fresh health-publication alignment and setup add time. Keep the Mac awake and available through the campaign. Close Xcode first. A STOP file in the campaign output requests a controlled stop. An interrupted run remains incomplete.

## Percentile and event coverage

The public 5132 callback history retained only slow events. Baseline 5142 also publishes bounded cumulative histograms that count fast and slow events. The adapter subtracts cumulative bucket counts between fresh health publications, merges client distributions and reports the finite upper bound for p99. The report preserves the actual health interval separately from the kernel-resource interval. This is a bucket-bound percentile estimate, with the bucket edges versioned in the source.

Empty distributions, bucket resets, invalid timing, counter saturation, changed clients, kernel event drops and unbounded percentile overflow reject the timing result. The AUTH maximum remains the observed lifetime maximum with a safety ceiling. The histogram and existing event-family counters supply interval callback rates by client and family.

The sensor preserves initial lifetime high-water marks as well as sampled and interval peaks. An all-time high may predate the workload. Kernel resource rates use counter differences and actual monotonic elapsed time.

## Turning collection into a gate input

assemble.py reads the recorded identity, all 75 phase captures and workload receipts. It rejects missing phases, changed settings or processes, termination reports, unavailable timing, missed offered-rate minimums and unproven volume completion. A volume result must correlate one newly completed scan with the expected 69 files.

It emits measured repetitions and hashes of their original sample files. It does not invent a frozen policy or installed protection replay. Review the raw five-run distributions, freeze the numeric budgets and full scorecard/replay inventory, then evaluate the combined candidate gate. PR 01 stays draft until that physical reference and protection acceptance are complete.
