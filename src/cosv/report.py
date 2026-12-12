"""Turning one batch state into the published summary."""

from __future__ import annotations

from . import BANDS


def _top(counts):
    """Most frequent facet value; ties break on the facet name."""
    if not counts:
        return ""
    return sorted(counts.items(), key=lambda item: (-item[1], item[0]))[0][0]


def build(state):
    """Return the published summary for one batch state.

    The nine keys are the frozen summary contract.  Band and facet maps are
    emitted in sorted key order so the rendered text is byte-stable across
    rebuilt batches and across Python hash-seed randomisation.
    """
    table = state["index"]
    stats = state["stats"]
    rekor = {}
    for rec in state["records"]:
        name = rec["rekor"]
        rekor[name] = rekor.get(name, 0) + 1
    rekor = dict(sorted(rekor.items()))
    bands = {name: 0 for name in BANDS}
    for rec in state["records"]:
        bands[rec["band"]] = bands.get(rec["band"], 0) + 1
    bands = dict(sorted(bands.items()))
    return {
        "records": table["count"],
        "images": len(table["buckets"]),
        "refused": sum(stats["refused"].values()),
        "asks": stats["asks"],
        "rows": stats["rows"],
        "bands": bands,
        "rekor": rekor,
        "top_rekor": _top(rekor),
        "cache": state["keeper"].stats(),
    }


def render(summary):
    """Render the summary as stable text lines."""
    lines = ["records=%d" % summary["records"],
             "images=%d" % summary["images"],
             "refused=%d" % summary["refused"],
             "asks=%d" % summary["asks"],
             "rows=%d" % summary["rows"]]
    for band, count in summary["bands"].items():
        lines.append("band:%s=%d" % (band, count))
    for name, count in summary["rekor"].items():
        lines.append("facet:%s=%d" % (name, count))
    lines.append("top_rekor=%s" % summary["top_rekor"])
    cache = summary["cache"]
    lines.append("cache=%d/%d/%d/%d" % (cache["hits"], cache["misses"],
                                              cache["evictions"], cache["held"]))
    return "\n".join(lines)
