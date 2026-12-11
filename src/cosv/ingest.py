"""Reading one raw cosign signature verification export line by line.

A line that fails any check is refused with one reason code and never
reaches the ledger; the remaining fields are copied as they arrived and
the risk weight is summed from the attribute rules.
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

def _pull_request(rec):
    """Signatures minted for a pull request ref are not release evidence."""
    return ":pull_request" in rec["subject"] or "refs/pull/" in rec["subject"]

def _refuse(parts):
    if len(parts) != 9:
        return "shape"
    elif not parts[0].isdigit() or not 1 <= int(parts[0]) <= 999999999:
        return "id"
    elif not IMAGE_RE.match(parts[1]):
        return "image"
    elif not DIGEST_RE.match(parts[2]):
        return "digest"
    elif not SUBJECT_RE.match(parts[4]):
        return "subject"
    elif parts[5] not in REKOR:
        return "rekor"
    elif not parts[6].isdigit() or not 0 <= int(parts[6]) <= 999999999:
        return "tlog"
    elif not re.match(r'^-?\d{1,3}$', parts[7]) or not -400 <= int(parts[7]) <= 400:
        return "certdays"
    elif parts[8] not in SIGALGS:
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

SCORING = (
    (40, lambda rec: rec["rekor"] != "integrated"),
    (32, lambda rec: not rec["digest"].startswith("sha256:")),
    (18, lambda rec: _pull_request(rec)),
    (20, lambda rec: int(rec["cert_days"]) < 0),
    (10, lambda rec: rec["sig_alg"] not in ("sha256", "sha384")),
)


def _score(rec):
    total = 0
    for points, hit in SCORING:
        if hit(rec):
            total += points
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
    """Parse one export into records plus a refusal tally."""
    meter = Meter() if meter is None else meter
    records = []
    refused = {}
    for raw in lines:
        meter.spend(len(raw))
        parts = raw.split(SEP)
        why = _refuse(parts)
        if why:
            refused[why] = refused.get(why, 0) + 1
            continue
        rec = _shape(parts)
        rec["weight"] = _score(rec)
        rec["band"] = _band(rec["weight"])
        records.append(rec)
        meter.spend(5)
    return records, refused
