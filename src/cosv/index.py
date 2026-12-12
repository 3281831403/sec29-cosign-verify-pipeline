"""Turning one batch of admitted records into the lookup table queries read.

``buckets`` maps every object (image) to the *full* list of its record ids in
admission order; a bucket is never overwritten by a later record of the same
object.  ``bands`` and ``facets`` are the published tallies, counted from the
derived ``band`` and the rekor facet of each record.
"""

from __future__ import annotations

from . import BANDS, Meter


def build(records, meter=None):
    """Return the lookup table the later stages read."""
    meter = Meter() if meter is None else meter
    buckets = {}
    bands = {name: 0 for name in BANDS}
    facets = {}
    for rec in records:
        meter.spend(1)
        name = rec["image"]
        bucket = buckets.get(name)
        if bucket is None:
            buckets[name] = [rec["id"]]
        else:
            bucket.append(rec["id"])
        bands[rec["band"]] = bands.get(rec["band"], 0) + 1
        facets[rec["rekor"]] = facets.get(rec["rekor"], 0) + 1
    return {
        "buckets": buckets,
        "bands": bands,
        "facets": facets,
        "count": len(records),
    }
