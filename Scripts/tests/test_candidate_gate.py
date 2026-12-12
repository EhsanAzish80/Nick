import copy
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("gate", Path(__file__).parents[1] / "candidate_gate.py")
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


def fixture():
    identity = {k: "test-" + k for k in gate.IDENTITY}
    identity.update(build="5139", endpoint_build="5139", network_build="5139")
    conditions = dict(fixture_sha256="synthetic-fixture", warmup_seconds=30,
                      measurement_seconds=600, recovery_seconds=240, target_rate=100)
    metrics = {k: 1 for k in gate.METRICS}
    decision = dict(id="protected-open", decision="deny", authorized_flags=0,
                    response_count=1, durable_findings=["credential-access"],
                    severity="high", delivery="interrupt", benign_silent=False)
    policy = dict(schema=2, status="frozen", reference_commit="accepted-reference",
        reviewed_replay_changes=[], reviewed_budget_changes=[], release_writes_maximum_bytes=50_000_000,
        schedule={name: dict(warmup_seconds=30, measurement_seconds=600,
                            recovery_seconds=240) for name in gate.WORKLOADS}, scorecard_rows=[
        dict(id="strict/T1486", expected="PREVENTED")],
        replay_events=[decision], budgets={name: {
            m: dict(maximum=5 if m == "cpu_percent" else 100, noise_margin=2)
            for m in gate.METRICS} for name in gate.WORKLOADS})
    reference_identity = dict(identity, build="previous", commit="accepted-reference",
                              endpoint_build="previous", network_build="previous")
    reference = dict(identity=reference_identity,
                     acceptance=dict(status="accepted", idle_target_enforced=True), reference_mac=identity["reference_mac"], macos=identity["macos"],
                     workloads=[dict(workload=name, conditions=copy.deepcopy(conditions),
                        runs=[dict(run_id=str(i), identity=copy.deepcopy(reference_identity),
                                  conditions=copy.deepcopy(conditions), complete=True,
                                  metrics=copy.deepcopy(metrics))
                              for i in range(5)]) for name in gate.WORKLOADS])
    candidate = dict(stage="pr", identity=identity, policy_sha256=gate.digest(policy),
                     reference_sha256=gate.digest(reference), workloads=[
        dict(workload=name, identity=copy.deepcopy(identity), complete=True,
             settings_unchanged=True, stop_reason=None, restarts=0, event_gaps=0,
             conditions=copy.deepcopy(conditions), achieved_rate=100,
             bytes_written=10, process_identity="pid/start/version",
             peak_source="kernel-lifetime", metrics=copy.deepcopy(metrics),
             minimum_disk_free_bytes=60 * (1 << 30), swap_growth_bytes=0)
        for name in gate.WORKLOADS],
        scorecard=dict(identity=copy.deepcopy(identity), complete=True, rows=[
            dict(id="strict/T1486", result="PREVENTED", evidence_sha256="synthetic-evidence")]),
        replay=dict(identity=copy.deepcopy(identity), complete=True,
                    events=[copy.deepcopy(decision)]))
    return policy, reference, candidate


class CandidateGateTests(unittest.TestCase):
    def test_complete_record(self):
        self.assertTrue(gate.evaluate(*fixture())["passed"])

    def test_regressions_fail(self):
        changes = [
            lambda p, r, c: c["workloads"][0]["metrics"].update(cpu_percent=6),
            lambda p, r, c: c["replay"]["events"][0].update(authorized_flags=1),
            lambda p, r, c: c["scorecard"]["rows"][0].update(result="DETECTED"),
            lambda p, r, c: c["identity"].update(endpoint_build="old"),
            lambda p, r, c: c["workloads"][0].update(complete=False),
            lambda p, r, c: c["workloads"][0].update(restarts=1),
            lambda p, r, c: c["workloads"][0].update(bytes_written=120),
            lambda p, r, c: c["workloads"][0].update(achieved_rate=99),
            lambda p, r, c: c["workloads"][0].update(stop_reason="swap"),
            lambda p, r, c: c["replay"]["events"].clear(),
            lambda p, r, c: c["scorecard"]["rows"].clear(),
            lambda p, r, c: c.update(reference_sha256="stale"),
            lambda p, r, c: p.update(status="draft"),
            lambda p, r, c: r["workloads"][0]["runs"].pop(),
        ]
        for change in changes:
            with self.subTest(change=change):
                p, r, c = fixture()
                change(p, r, c)
                self.assertFalse(gate.evaluate(p, r, c)["passed"])

    def test_under_ceiling_regression_fails(self):
        p, r, c = fixture()
        p["budgets"]["background"]["cpu_percent"]["maximum"] = 25
        for run in r["workloads"][1]["runs"]:
            run["metrics"]["cpu_percent"] = 12
        c["workloads"][1]["metrics"]["cpu_percent"] = 20
        c["policy_sha256"], c["reference_sha256"] = gate.digest(p), gate.digest(r)
        report = gate.evaluate(p, r, c)
        self.assertTrue(any("regression in cpu_percent" in e for e in report["failures"]))

    def test_idle_target_can_be_approached_then_latches(self):
        p, r, c = fixture()
        p["budgets"]["quiet-idle"]["cpu_percent"]["maximum"] = 50
        r["acceptance"]["idle_target_enforced"] = False
        for run in r["workloads"][0]["runs"]:
            run["metrics"]["cpu_percent"] = 40
        c["workloads"][0]["metrics"]["cpu_percent"] = 35
        c["policy_sha256"], c["reference_sha256"] = gate.digest(p), gate.digest(r)
        report = gate.evaluate(p, r, c)
        self.assertTrue(report["passed"])
        self.assertFalse(report["idle_cpu_target"]["met"])
        r["acceptance"]["idle_target_enforced"] = True
        c["reference_sha256"] = gate.digest(r)
        self.assertFalse(gate.evaluate(p, r, c)["passed"])

    def test_auth_maximum_uses_safety_ceiling_only(self):
        p, r, c = fixture()
        c["workloads"][0]["metrics"]["auth_max_ms"] = 90
        self.assertTrue(gate.evaluate(p, r, c)["passed"])
        c["workloads"][0]["metrics"]["auth_max_ms"] = 101
        self.assertFalse(gate.evaluate(p, r, c)["passed"])

    def test_release_needs_one_real_daily_soak(self):
        p, r, c = fixture()
        c["stage"] = "release"
        self.assertFalse(gate.evaluate(p, r, c)["passed"])
        c["release_soak"] = dict(identity=c["identity"], complete=True,
            elapsed_seconds=86400, bytes_written=1000, restarts=0,
            event_gaps=0, stop_reason=None)
        self.assertTrue(gate.evaluate(p, r, c)["passed"])
        c["release_soak"]["elapsed_seconds"] = 600
        self.assertFalse(gate.evaluate(p, r, c)["passed"])

    def test_reviewed_replay_change_is_scoped_to_commit(self):
        p, r, c = fixture()
        before = {k: c["replay"]["events"][0][k] for k in gate.DECISIONS}
        after = dict(before, delivery="inform")
        c["replay"]["events"][0].update(after)
        self.assertFalse(gate.evaluate(p, r, c)["passed"])
        p["reviewed_replay_changes"] = [dict(id="protected-open", before=before,
            after=after, rationale="Intended delivery change", review_url="https://example.invalid/pr/04",
            candidate_commit=c["identity"]["commit"])]
        c["policy_sha256"] = gate.digest(p)
        self.assertTrue(gate.evaluate(p, r, c)["passed"])
        p["reviewed_replay_changes"][0]["candidate_commit"] = "old"
        c["policy_sha256"] = gate.digest(p)
        self.assertFalse(gate.evaluate(p, r, c)["passed"])

    def test_os_rebaseline_requires_matching_reference(self):
        p, r, c = fixture()
        c["identity"]["macos"] = "new-point-release"
        self.assertFalse(gate.evaluate(p, r, c)["passed"])

    def test_reference_binding_and_schedule_cannot_drift(self):
        changes = [
            lambda p, r, c: r["acceptance"].update(status="pending"),
            lambda p, r, c: r["identity"].update(commit="different"),
            lambda p, r, c: r["workloads"][0]["runs"][0]["identity"].update(build="different"),
            lambda p, r, c: p["schedule"]["quiet-idle"].update(measurement_seconds=300),
        ]
        for change in changes:
            with self.subTest(change=change):
                p, r, c = fixture()
                change(p, r, c)
                c["policy_sha256"], c["reference_sha256"] = gate.digest(p), gate.digest(r)
                self.assertFalse(gate.evaluate(p, r, c)["passed"])

    def test_daily_write_budget_and_soak_identity(self):
        p, r, c = fixture()
        c["stage"] = "release"
        c["release_soak"] = dict(identity=copy.deepcopy(c["identity"]), complete=True,
            elapsed_seconds=86400, bytes_written=50_000_001, restarts=0,
            event_gaps=0, stop_reason=None)
        self.assertFalse(gate.evaluate(p, r, c)["passed"])
        c["release_soak"]["bytes_written"] = 50_000_000
        self.assertTrue(gate.evaluate(p, r, c)["passed"])
        c["release_soak"]["identity"]["build"] = "different"
        self.assertFalse(gate.evaluate(p, r, c)["passed"])

    def test_idle_target_latches_on_acceptance(self):
        p, r, c = fixture()
        self.assertTrue(gate.evaluate(p, r, c)["idle_target_enforced_on_acceptance"])
        r["acceptance"]["idle_target_enforced"] = False
        c["reference_sha256"] = gate.digest(r)
        self.assertFalse(gate.evaluate(p, r, c)["passed"])

    def test_thirty_hour_soak_normalizes_daily_writes(self):
        p, r, c = fixture()
        c["stage"] = "release"
        c["release_soak"] = dict(identity=c["identity"], complete=True,
            elapsed_seconds=108000, bytes_written=62_500_000, restarts=0,
            event_gaps=0, stop_reason=None)
        result = gate.evaluate(p, r, c)
        self.assertTrue(result["passed"])
        self.assertEqual(result["normalized_soak_writes_24h_bytes"], 50_000_000)
        c["release_soak"]["bytes_written"] += 1
        self.assertFalse(gate.evaluate(p, r, c)["passed"])

    def test_reviewed_cost_change_is_visible_and_scoped(self):
        p, r, c = fixture()
        c["workloads"][1]["metrics"]["cpu_percent"] = 8
        self.assertFalse(gate.evaluate(p, r, c)["passed"])
        p["reviewed_budget_changes"] = [dict(id="background-coverage",
            workload="background", metric="cpu_percent",
            before=copy.deepcopy(p["budgets"]["background"]["cpu_percent"]),
            after=dict(maximum=10, noise_margin=2, regression_allowance=5),
            rationale="Reviewed additional coverage", review_url="https://example.invalid/review",
            candidate_commit=c["identity"]["commit"])]
        c["policy_sha256"] = gate.digest(p)
        self.assertTrue(gate.evaluate(p, r, c)["passed"])
        change = p["reviewed_budget_changes"][0]
        change["candidate_commit"] = "another-commit"
        c["policy_sha256"] = gate.digest(p)
        self.assertFalse(gate.evaluate(p, r, c)["passed"])

    def test_cost_change_cannot_inflate_noise(self):
        p, r, c = fixture()
        p["reviewed_budget_changes"] = [dict(id="cost", workload="background",
            metric="cpu_percent", before=copy.deepcopy(p["budgets"]["background"]["cpu_percent"]),
            after=dict(maximum=10, noise_margin=9, regression_allowance=5),
            rationale="reason", review_url="review", candidate_commit=c["identity"]["commit"])]
        c["policy_sha256"] = gate.digest(p)
        self.assertFalse(gate.evaluate(p, r, c)["passed"])

    def test_nonfinite_input_rejected(self):
        p, r, c = fixture()
        c["workloads"][0]["metrics"]["cpu_percent"] = float("nan")
        with self.assertRaises(ValueError):
            gate.evaluate(p, r, c)

    def test_duplicates_rejected(self):
        with self.assertRaises(ValueError):
            gate.no_duplicates([("build", 1), ("build", 2)])
        p, r, c = fixture()
        c["workloads"].append(copy.deepcopy(c["workloads"][0]))
        with self.assertRaises(ValueError):
            gate.evaluate(p, r, c)

    def test_noise_spread_reported_and_checked(self):
        p, r, c = fixture()
        r["workloads"][0]["runs"][0]["metrics"]["cpu_percent"] = 4
        c["reference_sha256"] = gate.digest(r)
        report = gate.evaluate(p, r, c)
        self.assertFalse(report["passed"])
        self.assertEqual(report["reference_spread"]["quiet-idle"]["cpu_percent"]["maximum"], 4)


if __name__ == "__main__":
    unittest.main()
