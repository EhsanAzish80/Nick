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

## Protection adapters (separate from the passive campaign)

`validate-installed-scorecard.py --expected-build BUILD --gate-manifest MANIFEST --gate-output FRESH.json`
records the explicitly selected installed fixtures. Add `--strict` only when Strict Mode is already on.
The recorder verifies the signed installed candidate before and after the run. It does not change
settings, acknowledge or rewrite existing incidents, or update repository progress documents
in gate mode. Executed fixtures can append new findings through Nick normally. It does not import old PASS rows. Skips, field evidence, missing matches and unfinished
rows cannot become fresh gate evidence. Each successful observation includes the fixture digest,
observation window and durable matched-record/prevention proof. Deletion retains both creation
and deletion evidence. Keep these potentially identifying artifacts local.

`protection.py` combines fresh scorecard reports and **production decision observations** with a
reviewed inventory. Inputs use `--identity`, `--settings-except-mode-sha256`, `--inventory`, repeated
`--scorecard`/`--replay` and a fresh `--output`. The inventory's `scorecard_rows` entries contain `id`
and `fixture_sha256`. Its `replay_events` entries contain `id`, `fixture_sha256` and `producer_sha256`.
Use the same IDs and expectations in the versioned gate policy. Inventory and policy changes must
be reviewed with the PR. Exact inventories reject missing, duplicate or unexpected cases.

Each replay report has schema=1, kind=production-decision-replay, complete, identity,
inventory_sha256 and events. Each event carries all seven `DECISIONS` fields from candidate_gate.py,
an observation_artifact JSON path and observation_sha256. That artifact must independently contain
the same fields, id, complete, identity, fixture_sha256 and producer_sha256 from the actual production
replay harness. The adapter checks artifact bytes and provenance; it does not execute manifest
commands. Preserve the raw producer output and review its source. These local digests bind artifacts,
but are not signatures or remote attestation. A supplied identity is not proof of an installed replay.

An XCTest success alone is deliberately insufficient: the current app-side ReplayHarnessTests do
not measure kernel authorized flags or ES response ownership. Do not synthesize those fields from
expected outcomes. Until the production replay producer supplies every required observation, the
combined protection gate cannot pass. Adapter tests use explicitly synthetic receipts and establish
validation behavior only.

Normal and strict scorecards record their actual raw settings digests. Their candidate binary,
rules, OS and Mac must match. The only allowed configuration difference is `strictModeEnabled`;
`blockingKillSwitch` must be explicitly false. Derive the expected settings-except-mode digest from
the decoded candidate settings snapshot, preserving every other key. Mode switching remains an
explicit operator step outside the adapter. A mode's settings must remain byte-identical during
its capture. The combined output binds both sections to the performance candidate identity while
retaining the source files as provenance. No individual report can substitute for the full inventory.

The fresh exporter and receipt adapter are implemented. Physical scorecard/replay evidence,
production replay instrumentation/inventory review, five-run reference calibration and frozen
budgets remain acceptance work; PR 201 stays draft. Tonight's previously frozen passive kit is
unchanged by these offline adapters.

## One unattended overnight command

Use `sudo /usr/bin/python3 -IB KIT/Scripts/diagnostics/candidate-reference/overnight.py --manifest KIT/manifest.json --execute`.
The frozen kit verifies itself, launches a detached bounded child and holds a temporary sleep assertion.
Terminal may close after startup. No scheduled automation, settings mutation, profiler or upload is involved.
The child runs all 25 reference windows, assembles the observations and writes one `REPORT.md`, `report.json`,
source hashes and status alongside the campaign. A five-hour overall ceiling supplements each stage's safety
limits. A timeout requests controlled cleanup before terminating only its own child process group.

A collection/analysis failure stays explicit. Success means complete measurements, never a frozen-policy or
protection pass. Current baseline 5142 does not include 02a. Interactive protection-mode/UI checks and tests
requiring an uninstalled candidate appear as pending in the report; the launcher does not manufacture them.
The report preserves the original evidence paths. Running the same command twice refuses to overwrite them.
Use the launcher's default dry plan without `--execute` to inspect the report path and maximum runtime.

### Investigating creation-rate rejection

`creation_probe.py --execute --expected-build <installed-build>` is a separate,
short diagnostic, not a replacement reference campaign. It requires sudo from
your normal Terminal for the existing passive health collector and detaches so
Terminal may close. It runs 30 seconds of baseline, a separately labelled
30-second timer control, one 300-second creation worker at the unchanged
100/s offered rate, and 60 seconds of recovery. The single directory and five-minute
worker cover the late slowdown that one-minute fresh directories missed. The
corrected schema-3 context must establish a quiet baseline before any worker starts. The controller
has a nine-minute ceiling; collector limits and readiness checks are unchanged.

Workers run as the invoking non-root user and create only fresh synthetic files
in a unique LaCie scratch directory. Stage totals, maxima, stall counts, worker
CPU and five-second operation counts with per-stage time differences distinguish create/open, write/close and
pacing waits. The original worker's sleep(0) behavior is retained. Instrumentation
adds overhead: these results diagnose waits and cannot substitute performance
reference evidence. A timer control does not test file protection.

The directory contains status.json, REPORT.md, raw worker receipts and passive
capture evidence. Collector failure stops the workers; failed diagnostics remain
labelled incomplete. No original campaign, minimum rate, protection setting,
incident history, real credential file, installer or release artifact is changed.

### Ambient activity coverage (schema 3)

Reference context now records sampled CPU for cloud, build and development
processes, plus presence and CPU of recognized VM runtimes (QEMU, Apple
Virtualization, VMware, Parallels, VirtualBox and common lightweight/container
VM runners). A UTM library window alone is not a running VM. A recognized VM
runtime is conservatively incompatible with quiet-idle even at zero reported
CPU: a guest may perform disk I/O without sustained host CPU. Xcode presence,
backup activity, build CPU above 1%, cloud CPU above 5%, or development CPU above
1% also reject quiet-idle. The original build/cloud limits are unchanged.

The observer excludes only its own PID and ancestor chain so collector and
campaign Python processes do not contaminate their own measurements. Other
Python/Node/Java/agent processes remain measured. It stores aggregate numbers
and recognized executable basenames; no command arguments or full process paths.
`ps` CPU is a sampled operating-system estimate, not device-I/O attribution.
Unknown runtimes, brief activity between samples and unrelated processes remain
limitations; these checks cannot prove the whole machine is physically idle.

Quiet captures opt into a live guard: contaminated, malformed or unavailable
observations latch a failure, and missing publications fail after a bounded
grace period. This stops the candidate campaign instead of collecting four hours
that analysis must later reject. The assembler independently enforces the same
criteria and rejects old context evidence without VM/development coverage.
No old capture is silently upgraded, no performance minimum is lowered, and
non-idle workloads are still observed without pretending to be quiet-idle.

Before a corrected run, finish other work and stop guest VMs/container VMs,
Blossom builds, Xcode and other agent work. Leave the Mac idle throughout. The
controller does not stop those applications or change protection settings for
you. The four-hour collection, five-hour ceiling, passive memory/disk/swap
safeguards, fixed workload rates and manual acceptance gates remain unchanged.

Schema 3 keeps `comm` last in the macOS `ps` inventory and parses CPU before
the executable path. macOS truncates a nonfinal `comm` column to 16 characters
even with `-ww`; schema 2 could therefore report zero recognized activity for
long executable paths. Schema 1/2 observations cannot establish quiet context
and are rejected rather than relabelled. A native macOS test compares the
observer's complete `ps` path with its own read-only kernel executable path;
synthetic tests alone did not catch the operating-system column truncation.
No arguments or full paths are retained in the published context.
