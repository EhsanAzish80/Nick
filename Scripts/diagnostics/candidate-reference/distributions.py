"""Convert cumulative disjoint timing buckets into interval upper-bound quantiles."""
import math


def difference(before, after):
    bounds = after["upperBoundsMilliseconds"]
    if (before["schemaVersion"] != 1 or after["schemaVersion"] != 1
            or before["upperBoundsMilliseconds"] != bounds
            or not bounds or any(type(x) not in (int, float) or not math.isfinite(x) or x <= 0 for x in bounds)
            or any(a >= b for a, b in zip(bounds, bounds[1:]))
            or before["saturated"] or after["saturated"]):
        raise ValueError("Invalid or incompatible timing distribution")
    a, b = before["counts"], after["counts"]
    if len(a) != len(bounds) + 1 or len(b) != len(a):
        raise ValueError("Timing bucket count mismatch")
    if any(type(x) is not int or x < 0 for x in a + b):
        raise ValueError("Invalid bucket count")
    if after["invalid"] != before["invalid"]:
        raise ValueError("Invalid timing samples appeared")
    delta = [y - x for x, y in zip(a, b)]
    if any(x < 0 for x in delta):
        raise ValueError("Timing counters reset")
    return dict(bounds=bounds, counts=delta)


def percentile(distribution, fraction):
    if not 0 < fraction <= 1:
        raise ValueError("Invalid percentile")
    total = sum(distribution["counts"])
    if total == 0:
        raise ValueError("No samples for required percentile")
    rank = math.ceil(total * fraction)
    cumulative = 0
    for index, count in enumerate(distribution["counts"]):
        cumulative += count
        if cumulative >= rank:
            if index == len(distribution["bounds"]):
                raise ValueError("Percentile exceeds largest finite timing bucket")
            return distribution["bounds"][index]
    raise ValueError("Invalid distribution")


def health_interval(before, after):
    """Snapshots must belong to the same process and publication interval."""
    if (before["processID"] != after["processID"] or before["version"] != after["version"]
            or before["kernelProcessStart"] != after["kernelProcessStart"]):
        raise ValueError("Health process identity changed")
    elapsed = after["updatedAt"] - before["updatedAt"]
    if not math.isfinite(elapsed) or elapsed <= 0:
        raise ValueError("No new health publication")
    a = before["cumulativeLatencyDistributions"]
    b = after["cumulativeLatencyDistributions"]
    if set(a["callbackEntryLag"]) != set(b["callbackEntryLag"]):
        raise ValueError("Callback clients changed")
    combined = None
    rates = {}
    for name in a["callbackEntryLag"]:
        old_client, new_client = a["callbackEntryLag"][name], b["callbackEntryLag"][name]
        for key in ("droppedEvents", "sequenceResets", "sequenceUnavailable"):
            if new_client[key] != old_client[key]:
                raise ValueError("Callback event loss, reset or unavailable sequence: " + name)
        delta = difference(old_client, new_client)
        rates[name] = sum(delta["counts"]) / elapsed
        if combined is None:
            combined = delta
        else:
            if combined["bounds"] != delta["bounds"]:
                raise ValueError("Client bucket bounds differ")
            combined["counts"] = [x + y for x, y in zip(combined["counts"], delta["counts"])]
    if combined is None:
        raise ValueError("No callback clients")
    families = {}
    before_counts = before["cumulativeEventCounts"]
    after_counts = after["cumulativeEventCounts"]
    for name in before_counts.keys() | after_counts.keys():
        old, new = before_counts.get(name, 0), after_counts.get(name, 0)
        if type(old) is not int or type(new) is not int or old < 0 or new < old:
            raise ValueError("Event-family counters reset")
        families[name] = (new - old) / elapsed
    auth = difference(a["authResponse"], b["authResponse"])
    return dict(callback_lag_p99_ms=percentile(combined, .99),
                auth_p99_ms=percentile(auth, .99), callbacks_per_second=sum(rates.values()),
                callbacks_per_second_by_client=rates, callbacks_per_second_by_family=families,
                auth_sample_count=sum(auth["counts"]),
                timing_interval_seconds=elapsed,
                quantile_method="upper bound of cumulative bucket differences")
