"""Reading one raw cosign signature verification export line by line.

A line that fails any check is refused with one reason code and never
reaches the ledger; the remaining fields are copied as they arrived and
the risk weight is summed from the attribute rules.

The validation and scoring rules here are the frozen contract shared with
the independent reference in ``tools/bench.py`` (and the public tests): the
issuer field must be an https URL within the length span, a signing
identity outside the published issuer list earns its risk points at score
time, and the weight cuts at the fixed ``CUTS`` thresholds.
"""

from __future__ import annotations

import re

from . import Meter

SEP = "|"
CUTS = (60, 36, 15)
REKOR = ("integrated", "absent", "unreachable")
ISSUERS = ("https://token.actions.githubusercontent.com",
           "https://oidc.example.internal")
SIGALGS = ("sha256", "sha384", "RSASSA-PKCS1-v1_5-SHA1", "sha1")
IMAGE_RE = re.compile(r"^registry\.example/[a-z0-9-]{2,20}/[a-z0-9-]{2,20}$")
DIGEST_RE = re.compile(r"^(sha256:[0-9a-f]{64}|sha1:[0-9a-f]{40})$")
SUBJECT_RE = re.compile(r"^repo:[A-Za-z0-9._/:-]{6,110}$")
CERTDAYS_RE = re.compile(r"^-?\d{1,3}$")


def _pull_request(rec):
    """Signatures minted for a pull request ref are not release evidence."""
    return ":pull_request" in rec["subject"] or "refs/pull/" in rec["subject"]


def _refuse(parts):
    """Return the first broken rule's reason code, or ``""`` when valid."""
    if len(parts) != 9:
        return "shape"
    if not parts[0].isdigit() or not 1 <= int(parts[0]) <= 999999999:
        return "id"
    if not IMAGE_RE.match(parts[1]):
        return "image"
    if not DIGEST_RE.match(parts[2]):
        return "digest"
    if not parts[3].startswith("https://") or len(parts[3]) > 80:
        return "issuer"
    if not SUBJECT_RE.match(parts[4]):
        return "subject"
    if parts[5] not in REKOR:
        return "rekor"
    if not parts[6].isdigit() or not 0 <= int(parts[6]) <= 999999999:
        return "tlog"
    if not CERTDAYS_RE.match(parts[7]) or not -400 <= int(parts[7]) <= 400:
        return "certdays"
    if parts[8] not in SIGALGS:
        return "sigalg"
    return ""


def _band(weight):
    critical, high, medium = CUTS
    if weight >= critical:
        return "critical"
    if weight >= high:
        return "high"
    if weight >= medium:
        return "medium"
    return "low"


def _score(rec):
    """Sum the risk points exactly as the independent reference does."""
    total = 0
    if rec["rekor"] != "integrated":
        total += 40
    if not rec["digest"].startswith("sha256:"):
        total += 32
    if rec["issuer"] not in ISSUERS:
        total += 24
    if _pull_request(rec):
        total += 18
    if int(rec["cert_days"]) < 0:
        total += 20
    if rec["sig_alg"] not in ("sha256", "sha384"):
        total += 10
    return total


def _shape(parts):
    rec = {"id": int(parts[0])}
    rec["image"] = parts[1]
    rec["digest"] = parts[2]
    rec["issuer"] = parts[3]
    rec["subject"] = parts[4]
    rec["rekor"] = parts[5]
    rec["tlog_index"] = parts[6]
    rec["cert_days"] = parts[7]
    rec["sig_alg"] = parts[8]
    return rec


def read(lines, meter=None):
    """Parse one export into records plus a refusal tally.

    Every raw line costs one intake unit; every admitted record costs one
    more for the parse/score fold.  Refused lines are counted under their
    reason and never become records.
    """
    meter = Meter() if meter is None else meter
    records = []
    refused = {}
    for raw in lines:
        meter.spend(1)
        parts = raw.split(SEP)
        why = _refuse(parts)
        if why:
            refused[why] = refused.get(why, 0) + 1
            continue
        rec = _shape(parts)
        rec["weight"] = _score(rec)
        rec["band"] = _band(rec["weight"])
        records.append(rec)
        meter.spend(1)
    return records, refused
