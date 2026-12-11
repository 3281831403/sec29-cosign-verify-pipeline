"""cosign signature verification ledger.

Stages exchange plain dicts; the shapes below are the frozen contract.

    Record = {"id": int, "image": str, "rekor": str, ..., "weight": int, "band": str}
    Row    = {"image": str, "band": str, "hits": int, "worst": int}
    Spec   = {"image": str, "band": str, "facet": str, "floor": int, "limit": int}

One line is one audited object; the weight is the sum of the risk points its
attributes earn, and the band is that weight cut at fixed thresholds.  Rows
answer one question by grouping the surviving records by object and band.

Every stage bills abstract work units for what it touches.  A caller may hand
in a :class:`Meter`; without one the stage keeps a throw-away counter, so two
passes over one export bill the same.
"""

from __future__ import annotations

__all__ = ["BANDS", "BAND_AT", "GROUPS", "Meter"]

BANDS = ("critical", "high", "medium", "low")

BAND_AT = {name: position for position, name in enumerate(BANDS)}

GROUPS = (
    "registry.example/team-alpha/api",
    "registry.example/team-alpha/worker",
    "registry.example/team-beta/api",
    "registry.example/team-beta/ui",
    "registry.example/ops/agent",
    "registry.example/ops/proxy",
    "registry.example/data/etl",
    "registry.example/data/loader",
    "registry.example/core/runtime",
    "registry.example/core/scheduler",
    "registry.example/edge/cache",
    "registry.example/edge/router",
    "registry.example/lab/tools",
    "registry.example/lab/bench",
    "registry.example/sec/scanner",
    "registry.example/sec/audit",
    "registry.example/pay/ledger",
    "registry.example/pay/gateway",
    "registry.example/ml/trainer",
    "registry.example/ml/serving"
)


class Meter:
    """Counts abstract work units billed by the stages that touch a line."""

    __slots__ = ("units",)

    def __init__(self):
        self.units = 0

    def spend(self, amount=1):
        amount = int(amount)
        if amount > 0:
            self.units += amount

    def reset(self):
        self.units = 0

    def __repr__(self):  # pragma: no cover - debugging aid
        return "Meter(units=%d)" % self.units
