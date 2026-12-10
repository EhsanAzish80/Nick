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
                      measurement_seconds=86400, target_rate=100)
    metrics = {k: 1 for k in gate.METRICS}
    decision = dict(id="protected-open", decision="deny", authorized_flags=0,
                    response_count=1, durable_findings=["credential-access"],
                    severity="high", delivery="interrupt", benign_silent=False)
    policy = dict(schema=1, status="frozen", scorecard_rows=[
        dict(id="strict/T1486", expected="PREVENTED")],
        replay_events=[decision], budgets={name: {
            m: dict(maximum=5 if m == "cpu_percent" else 100, noise_margin=2)
            for m in gate.METRICS} for name in gate.WORKLOADS})
    reference = dict(reference_mac=identity["reference_mac"], macos=identity["macos"],
                     workloads=[dict(workload=name, conditions=copy.deepcopy(conditions),
                        runs=[dict(run_id=str(i), complete=True, metrics=copy.deepcopy(metrics))
                              for i in range(5)]) for name in gate.WORKLOADS])
    candidate = dict(identity=identity, policy_sha256=gate.digest(policy),
                     reference_sha256=gate.digest(reference), workloads=[
        dict(workload=name, identity=copy.deepcopy(identity), complete=True,
             settings_unchanged=True, stop_reason=None, restarts=0, event_gaps=0,
             conditions=copy.deepcopy(conditions), achieved_rate=100,
             writes_elapsed_seconds=86400, process_identity="pid/start/version",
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
            lambda p, r, c: c["workloads"][0].update(writes_elapsed_seconds=120),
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
