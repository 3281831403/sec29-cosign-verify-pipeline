"""Validating and answering one question."""

from __future__ import annotations

from . import BAND_AT, BANDS, GROUPS

KEYS = ("image", "band", "facet", "floor", "limit")


def check(spec):
    """Return (ok, reason); a refused question touches nothing."""
    if not isinstance(spec, dict) or set(spec) != set(KEYS):
        return False, "shape"
    group = spec["image"]
    band = spec["band"]
    facet = spec["facet"]
    floor = spec["floor"]
    limit = spec["limit"]
    if not isinstance(group, str) or (group != "*" and group not in GROUPS):
        return False, "group"
    if not isinstance(band, str) or (band != "*" and band not in BANDS):
        return False, "band"
    if not isinstance(facet, str) or not facet or len(facet) > 32:
        return False, "facet"
    if not isinstance(floor, int) or isinstance(floor, bool) or not 0 <= floor <= 130:
        return False, "floor"
    if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 40:
        return False, "limit"
    return True, ""


def _signature(spec):
    """The complete question identity; every filter participates."""
    return (spec["image"], spec["band"], spec["facet"],
            spec["floor"], spec["limit"])


def _row_key(row):
    # Largest worst weight first; ties follow the fixed band order
    # (critical, high, medium, low), then the object name.
    return (-row["worst"], BAND_AT[row["band"]], row["image"])


def run(state, spec, meter):
    """Return the rows one question asks for."""
    key = _signature(spec)
    kept = state["keeper"].get(key)
    if kept is not None:
        # A warm answer bills no scan work; the keeper already hands out a
        # private copy, so the caller cannot mutate the shelf entry.
        return kept

    names = GROUPS if spec["image"] == "*" else (spec["image"],)
    cells = {}
    for name in names:
        for record_id in state["index"]["buckets"].get(name, ()):
            meter.spend(1)  # one posting record touched
            rec = state["by_id"][record_id]
            if spec["band"] != "*" and rec["band"] != spec["band"]:
                continue
            if spec["facet"] != "*" and rec["rekor"] != spec["facet"]:
                continue
            # The floor is inclusive: a record whose weight equals the floor
            # is still part of the answer.
            if rec["weight"] < spec["floor"]:
                continue
            cell = cells.get((name, rec["band"]))
            if cell is None:
                cells[(name, rec["band"])] = {
                    "image": name, "band": rec["band"],
                    "hits": 1, "worst": rec["weight"],
                }
            else:
                cell["hits"] += 1
                if rec["weight"] > cell["worst"]:
                    cell["worst"] = rec["weight"]
    meter.spend(1)  # one assembly unit for the question itself
    rows = list(cells.values())
    rows.sort(key=_row_key)
    rows = rows[: spec["limit"]]
    state["keeper"].put(key, rows)
    # The keeper stores its own copy; hand the caller another private copy.
    return [dict(row) for row in rows]
