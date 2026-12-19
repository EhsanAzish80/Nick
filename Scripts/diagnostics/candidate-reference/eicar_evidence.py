"""Match fresh EICAR evidence, including coalesced incidents."""
def matches_eicar(before, row, path, digest, started, ended):
    old = before or {}
    fresh = not before or row["occurrences"] > old.get("occurrences", 0)
    return (fresh and path in row["paths"] and row["hash"] == digest
            and started <= row["signalUnix"] <= ended
            and started <= row["lastUnix"] <= ended)
