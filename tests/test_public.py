"""Public checks for the cosign signature verification ledger.

The export is generated from a fixed seed, so a red case is reproducible.  These
checks pin the contract the counted targets rest on: what a batch reports about
itself, what a bucket holds, how two questions about the same object stay
distinct, that the floor is inclusive, and that the published counters match the
rows actually handed back.
"""

from __future__ import annotations

import json
import random
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from cosv import BAND_AT, BANDS, GROUPS, Meter, index, pipeline  # noqa: E402

PACKAGE = "cosv"
GROUP = "image"
FACET = "rekor"
GROUPS_KEY = "images"
FACETS_KEY = "rekor"
TOP_KEY = "top_rekor"
SEED = 5
COUNT = 60
BAD = 20
CAPACITY = 3
EXPECTED_KEYS = {
    "records",
    "images",
    "refused",
    "asks",
    "rows",
    "bands",
    "rekor",
    "top_rekor",
    "cache",
}


SEP = "|"
FIELDS = ("id", "image", "digest", "issuer", "subject", "rekor", "tlog_index", "cert_days", "sig_alg")
REASONS = ("shape", "id", "image", "digest", "issuer", "subject", "rekor", "tlog", "certdays", "sigalg")
FACET_VALUES = ("integrated", "absent", "unreachable")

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

REKOR_VALUES = ("integrated", "absent", "unreachable", "integrated")
ISSUER_VALUES = ("https://token.actions.githubusercontent.com",
                 "https://oidc.example.internal")
SUBJECTS = ("repo:org/app:ref:refs/heads/main",
            "repo:org/app:ref:refs/tags/v1.2.3",
            "repo:org/app:pull_request",
            "repo:org/app:ref:refs/pull/88/merge")
SIGALG_VALUES = ("sha256", "sha384", "RSASSA-PKCS1-v1_5-SHA1", "sha1")

def sample(rng, pos):
    if rng.random() < 0.22:
        digest = "sha1:" + "".join(rng.choice("0123456789abcdef") for _ in range(40))
    else:
        digest = "sha256:" + "".join(rng.choice("0123456789abcdef") for _ in range(64))
    return {
        "image": GROUPS[pos % len(GROUPS)],
        "digest": digest,
        "issuer": rng.choice(ISSUER_VALUES),
        "subject": rng.choice(SUBJECTS),
        "rekor": rng.choice(REKOR_VALUES),
        "tlog_index": str(rng.randrange(100000, 999999)),
        "cert_days": str(rng.choice((-30, -3, 0, 5, 30, 90, 200))),
        "sig_alg": rng.choice(SIGALG_VALUES),
    }

def mangle(reason, fields):
    if reason == "shape":
        fields = dict(fields)
        del fields["issuer"]
        return fields
    if reason == "id":
        return dict(fields, id="0")
    if reason == "image":
        return dict(fields, image="registry.example/Team Alpha/api")
    if reason == "digest":
        return dict(fields, digest="sha256:abc")
    if reason == "issuer":
        return dict(fields, issuer="http://token.example")
    if reason == "subject":
        return dict(fields, subject="repo:org")
    if reason == "rekor":
        return dict(fields, rekor="unknown")
    if reason == "tlog":
        return dict(fields, tlog_index="-5")
    if reason == "certdays":
        return dict(fields, cert_days="999")
    if reason == "sigalg":
        return dict(fields, sig_alg="sha3")
    raise KeyError(reason)


def render(fields):
    return SEP.join(str(fields[name]) for name in FIELDS if name in fields)


def make_lines(seed, count, bad_count):
    rng = random.Random(seed)
    lines = []
    good = count - bad_count
    for pos in range(good):
        fields = sample(rng, pos)
        fields["id"] = str(pos + 1)
        lines.append(render(fields))
    for pos in range(bad_count):
        fields = sample(rng, good + pos)
        fields["id"] = str(good + pos + 1)
        reason = REASONS[pos % len(REASONS)]
        lines.append(render(mangle(reason, fields)))
    return lines


def spec_for(name, band, facet, floor, limit):
    return {GROUP: name, "band": band, "facet": facet,
            "floor": floor, "limit": limit}


def specs_for(seed, count):
    rng = random.Random(seed)
    out = []
    for pos in range(count):
        out.append(spec_for(
            GROUPS[pos % len(GROUPS)],
            rng.choice(BANDS + ("*",)),
            rng.choice(FACET_VALUES + ("*",)),
            rng.choice((0, 1, 2, 3, 5)),
            rng.choice((1, 2, 4, 7)),
        ))
    return out


CUTS = (60, 36, 15)

def ref_band(weight):
    if weight >= CUTS[0]:
        return "critical"
    if weight >= CUTS[1]:
        return "high"
    if weight >= CUTS[2]:
        return "medium"
    return "low"


def ref_score(rec):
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


def ref_parse(lines):
    records = []
    refused = {}
    for raw in lines:
        parts = raw.split(SEP)
        reason = ""
        if len(parts) != 9:
            reason = "shape"
        elif not parts[0].isdigit() or not 1 <= int(parts[0]) <= 999999999:
            reason = "id"
        elif not IMAGE_RE.match(parts[1]):
            reason = "image"
        elif not DIGEST_RE.match(parts[2]):
            reason = "digest"
        elif not parts[3].startswith('https://') or len(parts[3]) > 80:
            reason = "issuer"
        elif not SUBJECT_RE.match(parts[4]):
            reason = "subject"
        elif parts[5] not in REKOR:
            reason = "rekor"
        elif not parts[6].isdigit() or not 0 <= int(parts[6]) <= 999999999:
            reason = "tlog"
        elif not re.match(r'^-?\d{1,3}$', parts[7]) or not -400 <= int(parts[7]) <= 400:
            reason = "certdays"
        elif parts[8] not in SIGALGS:
            reason = "sigalg"
        if reason:
            refused[reason] = refused.get(reason, 0) + 1
            continue
        rec = {"id": int(parts[0])}
        rec["image"] = parts[1]
        rec["digest"] = parts[2]
        rec["issuer"] = parts[3]
        rec["subject"] = parts[4]
        rec["rekor"] = parts[5]
        rec["tlog_index"] = parts[6]
        rec["cert_days"] = parts[7]
        rec["sig_alg"] = parts[8]
        rec["weight"] = ref_score(rec)
        rec["band"] = ref_band(rec["weight"])
        records.append(rec)
    return records, refused


def ref_bands(records):
    counts = {name: 0 for name in BANDS}
    for rec in records:
        counts[rec["band"]] += 1
    return counts


def ref_facets(records):
    counts = {}
    for rec in records:
        counts[rec[FACET]] = counts.get(rec[FACET], 0) + 1
    return counts


def ref_top(records):
    counts = ref_facets(records)
    if not counts:
        return ""
    return sorted(counts.items(), key=lambda item: (-item[1], item[0]))[0][0]


def row_key(row):
    return (-row['worst'], BAND_AT[row['band']], row['image'])


def ref_rows(records, spec):
    names = GROUPS if spec[GROUP] == "*" else (spec[GROUP],)
    cells = {}
    for name in names:
        for rec in records:
            if rec[GROUP] != name:
                continue
            if spec["band"] != "*" and rec["band"] != spec["band"]:
                continue
            if spec["facet"] != "*" and rec[FACET] != spec["facet"]:
                continue
            if rec["weight"] < spec["floor"]:
                continue
            cell = cells.get((name, rec["band"]))
            if cell is None:
                cells[(name, rec["band"])] = {GROUP: name, "band": rec["band"],
                                              "hits": 1, "worst": rec["weight"]}
            else:
                cell["hits"] += 1
                if rec["weight"] > cell["worst"]:
                    cell["worst"] = rec["weight"]
    rows = list(cells.values())
    rows.sort(key=row_key)
    return rows[: spec["limit"]]



def rows_of(state, spec):
    answer = pipeline.ask(state, spec)
    assert answer.get("ok") is True, answer
    return answer["rows"]


def test_batch_publishes_its_counters():
    state = pipeline.open_batch(make_lines(SEED, COUNT, BAD), CAPACITY)
    summary = pipeline.summary(state)
    assert set(summary) == EXPECTED_KEYS
    assert summary["records"] == COUNT - BAD
    assert summary["refused"] == BAD
    assert sum(summary[FACETS_KEY].values()) == summary["records"]


def test_bucket_holds_every_id_of_its_object():
    records, _refused = ref_parse(make_lines(SEED, COUNT, BAD))
    table = index.build(records, Meter())
    for name in GROUPS[:4]:
        wanted = sorted(rec["id"] for rec in records if rec[GROUP] == name)
        assert sorted(table["buckets"].get(name, [])) == wanted


def test_two_bands_of_one_object_are_not_merged():
    state = pipeline.open_batch(make_lines(SEED, COUNT, BAD), 2)
    records, _refused = ref_parse(make_lines(SEED, COUNT, BAD))
    name = GROUPS[4]
    first = spec_for(name, BANDS[0], "*", 0, 8)
    second = spec_for(name, BANDS[1], "*", 0, 8)
    assert rows_of(state, first) == ref_rows(records, first)
    assert rows_of(state, second) == ref_rows(records, second)
    assert rows_of(state, first) == ref_rows(records, first)


def test_floor_includes_records_on_the_boundary():
    state = pipeline.open_batch(make_lines(SEED, COUNT, BAD), CAPACITY)
    records, _refused = ref_parse(make_lines(SEED, COUNT, BAD))
    for name in GROUPS[:2]:
        floor = min(rec["weight"] for rec in records if rec[GROUP] == name)
        spec = spec_for(name, "*", "*", floor, 40)
        rows = rows_of(state, spec)
        assert rows == ref_rows(records, spec)
        assert sum(row["hits"] for row in rows) == sum(
            1 for rec in records if rec[GROUP] == name)


def test_published_rows_match_the_answers():
    state = pipeline.open_batch(make_lines(SEED, COUNT, BAD), CAPACITY)
    records, _refused = ref_parse(make_lines(SEED, COUNT, BAD))
    total = 0
    specs = specs_for(SEED, 4)
    for spec in specs:
        rows = rows_of(state, spec)
        assert rows == ref_rows(records, spec)
        total += len(rows)
    summary = pipeline.summary(state)
    assert summary["asks"] == 4
    assert summary["rows"] == total
    assert json.loads(pipeline.dump(state))["count"] == summary["records"]

