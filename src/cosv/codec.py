"""Compact, deterministic byte codec for one cosign ledger batch.

The persisted envelope keeps the four frozen top-level keys the public bench
parses: ``count``, ``bands``, ``rekor`` and ``records``.  The ``records``
value is a self-contained vocabulary-coded row table: the low-cardinality
string fields are interned into one payload-local vocabulary and each record
becomes a short integer row.  The high-entropy digest is packed as its
algorithm tag plus the base64 of its fixed-width hex bytes, which keeps the
random hex payload compact without losing a single bit.

The encoding is deterministic (no hash-seed or clock dependence), general
for arbitrary string values in the vocabulary fields, and unpacks back to
the exact record dictionaries, so ``dump -> load -> dump`` is bit-identical.
"""

from __future__ import annotations

import base64
import json

from . import BANDS

FORMAT = "cosv-rows-v1"

# Canonical Record field order.  ``id`` and ``weight`` are integers; the
# digest occupies the special tagged pair described below; every other
# string field is interned in the payload vocabulary.
ROW_FIELDS = (
    "id", "image", "digest", "issuer", "subject", "rekor",
    "tlog_index", "cert_days", "sig_alg", "weight", "band",
)
INTEGER_FIELDS = frozenset(("id", "weight"))

# Digest slot tags.
DIGEST_SHA256 = 0  # sha256:<64 hex>; payload is base64(raw 32 bytes)
DIGEST_SHA1 = 1    # sha1:<40 hex>; payload is base64(raw 20 bytes)
DIGEST_RAW = 2     # anything else: the whole string is interned verbatim


def _intern(value, vocab, index):
    code = index.get(value)
    if code is None and value not in index:
        code = len(vocab)
        index[value] = code
        vocab.append(value)
    return index[value]


def _pack_digest(value, vocab, index):
    """Return the ``(tag, vocab_code)`` pair for one digest string."""
    text = str(value)
    if text.startswith("sha256:"):
        hexpart = text[len("sha256:"):]
        if len(hexpart) == 64:
            try:
                packed = base64.b64encode(bytes.fromhex(hexpart)).decode("ascii")
                return DIGEST_SHA256, _intern(packed, vocab, index)
            except ValueError:
                pass
    elif text.startswith("sha1:"):
        hexpart = text[len("sha1:"):]
        if len(hexpart) == 40:
            try:
                packed = base64.b64encode(bytes.fromhex(hexpart)).decode("ascii")
                return DIGEST_SHA1, _intern(packed, vocab, index)
            except ValueError:
                pass
    return DIGEST_RAW, _intern(text, vocab, index)


def _unpack_digest(tag, code, vocab):
    if tag == DIGEST_SHA256:
        raw = base64.b64decode(vocab[code].encode("ascii"))
        return "sha256:" + raw.hex()
    if tag == DIGEST_SHA1:
        raw = base64.b64decode(vocab[code].encode("ascii"))
        return "sha1:" + raw.hex()
    return vocab[code]


def pack_records(records):
    """Pack record dicts into the compact ``records`` envelope value."""
    vocab = []
    index = {}
    rows = []
    for rec in records:
        row = []
        for field in ROW_FIELDS:
            value = rec[field]
            if field in INTEGER_FIELDS:
                row.append(int(value))
            elif field == "digest":
                tag, code = _pack_digest(value, vocab, index)
                row.extend((tag, code))
            else:
                row.append(_intern(str(value), vocab, index))
        rows.append(row)
    return {"format": FORMAT, "vocab": vocab, "rows": rows}


def unpack_records(packed):
    """Inverse of :func:`pack_records`; returns fresh record dicts."""
    if isinstance(packed, list):
        # Tolerate a plain list of full record dicts.
        return [dict(rec) for rec in packed]
    if not isinstance(packed, dict) or packed.get("format") != FORMAT:
        raise ValueError("unknown cosv records envelope")
    vocab = packed["vocab"]
    records = []
    for row in packed["rows"]:
        rec = {}
        pos = 0
        for field in ROW_FIELDS:
            if field in INTEGER_FIELDS:
                rec[field] = int(row[pos])
                pos += 1
            elif field == "digest":
                tag = int(row[pos])
                code = int(row[pos + 1])
                pos += 2
                rec[field] = _unpack_digest(tag, code, vocab)
            else:
                rec[field] = vocab[int(row[pos])]
                pos += 1
        records.append(rec)
    return records


def _sorted_band_counts(records):
    counts = {name: 0 for name in BANDS}
    for rec in records:
        name = rec["band"]
        counts[name] = counts.get(name, 0) + 1
    return dict(sorted(counts.items()))


def _sorted_rekor_counts(records):
    counts = {}
    for rec in records:
        name = rec["rekor"]
        counts[name] = counts.get(name, 0) + 1
    return dict(sorted(counts.items()))


def dump_bytes(state):
    """Serialise one batch state to deterministic UTF-8 JSON bytes."""
    records = state["records"]
    payload = {
        "count": state["index"]["count"],
        # Sorted key order is part of the published envelope contract.
        "bands": _sorted_band_counts(records),
        "rekor": _sorted_rekor_counts(records),
        "records": pack_records(records),
    }
    return json.dumps(
        payload, ensure_ascii=False, separators=(",", ":"),
        sort_keys=True, allow_nan=False,
    ).encode("utf-8")


def load_payload(data):
    """Parse :func:`dump_bytes` output back into ``(payload, records)``."""
    if isinstance(data, bytes):
        data = data.decode("utf-8")
    payload = json.loads(data)
    records = unpack_records(payload["records"])
    return payload, records
