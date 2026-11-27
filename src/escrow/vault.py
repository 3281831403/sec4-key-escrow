"""Threshold key escrow with policy-bound recovery.

A master secret is split into one share per holder using Shamir's secret
sharing over GF(256).  The splitting polynomial has degree ``threshold - 1``,
so any policy-sized subset of distinct holders can reconstruct the master,
while smaller subsets learn nothing about it.  Shares are bound to an opaque
key identifier and carry a digest so malformed, altered, or cross-key shares
are rejected before reconstruction.
"""

from __future__ import annotations

import hashlib
import secrets
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone

AUDIT_LOG: list[dict] = []

_KEY_DOMAIN = b"escrow/key-id/v1\x00"
_SHARE_DOMAIN = b"escrow/share/v1\x00"

_MIN_THRESHOLD = 2
_MAX_THRESHOLD = 255


def _as_bytes(value, field):
    """Return an immutable bytes copy of a bytes-like value."""
    if isinstance(value, bytes):
        return value
    if isinstance(value, (bytearray, memoryview)):
        return bytes(value)
    raise TypeError(f"{field} must be bytes-like")


def _key_id(master):
    """Return the stable opaque identifier for one master secret."""
    return "kid-" + hashlib.sha256(_KEY_DOMAIN + master).hexdigest()[:24]


def _digest(share):
    """Return the digest that binds a share to its fields."""
    key_id = share["key_id"].encode("utf-8")
    holder = share["holder"].encode("utf-8")
    y = bytes(share["y"])

    message = hashlib.sha256()
    message.update(_SHARE_DOMAIN)
    message.update(len(key_id).to_bytes(4, "big"))
    message.update(key_id)
    message.update(len(holder).to_bytes(4, "big"))
    message.update(holder)
    message.update(bytes([share["x"]]))
    message.update(share["threshold"].to_bytes(2, "big"))
    message.update(len(y).to_bytes(4, "big"))
    message.update(y)
    return message.hexdigest()


def _gf_mul(a, b):
    """Multiply two elements of GF(256) modulo the AES polynomial."""
    result = 0
    while b:
        if b & 1:
            result ^= a
        high = a & 0x80
        a = (a << 1) & 0xFF
        if high:
            a ^= 0x1B
        b >>= 1
    return result


def _gf_pow(value, exponent):
    """Raise a GF(256) element to a non-negative power."""
    result = 1
    base = value
    power = exponent
    while power:
        if power & 1:
            result = _gf_mul(result, base)
        base = _gf_mul(base, base)
        power >>= 1
    return result


def _gf_inv(value):
    """Return the multiplicative inverse of a non-zero GF(256) element."""
    if value == 0:
        raise ZeroDivisionError("zero has no inverse")
    return _gf_pow(value, 254)


def _eval_poly(coefficients, x):
    """Evaluate a polynomial over GF(256) with Horner's rule."""
    value = 0
    for coefficient in reversed(coefficients):
        value = _gf_mul(value, x) ^ coefficient
    return value


def _lagrange(points):
    """Interpolate the value at zero from distinct (x, y) points."""
    if not points:
        raise ValueError("at least one point is required")

    xs = []
    values = []
    for x, y in points:
        if x in xs:
            raise ValueError("share coordinates must be distinct")
        xs.append(x)
        values.append(bytes(y))

    length = len(values[0])
    if any(len(value) != length for value in values):
        raise ValueError("share payload lengths must match")

    secret = bytearray(length)
    for i, xi in enumerate(xs):
        numerator = 1
        denominator = 1
        for j, xj in enumerate(xs):
            if i == j:
                continue
            numerator = _gf_mul(numerator, xj)
            denominator = _gf_mul(denominator, xj ^ xi)
        weight = _gf_mul(numerator, _gf_inv(denominator))
        for offset, value in enumerate(values[i]):
            secret[offset] ^= _gf_mul(value, weight)
    return bytes(secret)


def _threshold_value(value):
    """Return the integer threshold or None when it is not a valid threshold."""
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    if not _MIN_THRESHOLD <= value <= _MAX_THRESHOLD:
        return None
    return value


def _valid_share(share):
    """Return True when a share mapping is structurally sound and unaltered."""
    if not isinstance(share, Mapping):
        return False
    key_id = share.get("key_id")
    holder = share.get("holder")
    x = share.get("x")
    y = share.get("y")
    threshold = share.get("threshold")
    digest = share.get("digest")

    if not isinstance(key_id, str) or not key_id:
        return False
    if not isinstance(holder, str) or not holder:
        return False
    if isinstance(x, bool) or not isinstance(x, int) or not 1 <= x <= 255:
        return False
    if not isinstance(y, (bytes, bytearray, memoryview)):
        return False
    if _threshold_value(threshold) is None:
        return False
    if not isinstance(digest, str):
        return False
    try:
        expected = _digest(share)
    except Exception:
        return False
    return secrets.compare_digest(expected, digest)


def split(master, holders, threshold):
    """Split a master secret into one policy-bound share per holder."""
    material = _as_bytes(master, "master")
    if not material:
        raise ValueError("master must not be empty")

    holder_list = list(holders)
    if not holder_list:
        raise ValueError("at least one holder is required")
    if any(not isinstance(holder, str) or not holder for holder in holder_list):
        raise ValueError("holders must be non-empty strings")
    if len(set(holder_list)) != len(holder_list):
        raise ValueError("holders must be distinct")
    if len(holder_list) > _MAX_THRESHOLD:
        raise ValueError("at most 255 holders are supported")

    if isinstance(threshold, bool) or not isinstance(threshold, int):
        raise TypeError("threshold must be an integer")
    if threshold < _MIN_THRESHOLD:
        raise ValueError("threshold must be at least two")
    if threshold > len(holder_list):
        raise ValueError("threshold exceeds the holder count")
    if threshold > _MAX_THRESHOLD:
        raise ValueError("threshold must not exceed 255")

    key_id = _key_id(material)

    # One degree-(threshold - 1) polynomial per secret byte, with the byte as
    # the constant term.  The leading coefficient is forced non-zero so the
    # polynomial really has full degree and a lone share never equals the
    # master at any non-zero coordinate.
    polynomials = []
    for byte in material:
        coefficients = [byte] + [
            secrets.randbelow(256) for _ in range(threshold - 2)
        ]
        coefficients.append(secrets.randbelow(255) + 1)
        polynomials.append(coefficients)

    shares = []
    for x, holder in enumerate(holder_list, start=1):
        y = bytes(_eval_poly(polynomial, x) for polynomial in polynomials)
        share = {
            "key_id": key_id,
            "holder": holder,
            "x": x,
            "y": y,
            "threshold": threshold,
        }
        share["digest"] = _digest(share)
        shares.append(share)

    return {
        "key_id": key_id,
        "threshold": threshold,
        "holders": holder_list,
        "shares": shares,
    }


def check_share(share, holder, key_id):
    """Return True when a share is valid for the holder and key identifier."""
    if not _valid_share(share):
        return False
    if not isinstance(holder, str) or not isinstance(key_id, str):
        return False
    return share["holder"] == holder and share["key_id"] == key_id


def check_distinct(shares):
    """Return True when the shares are non-empty and use distinct holders."""
    if isinstance(shares, (str, bytes, bytearray)):
        return False
    if not isinstance(shares, Sequence):
        return False
    if not shares:
        return False

    holders = []
    for share in shares:
        if not isinstance(share, Mapping):
            return False
        holder = share.get("holder")
        if not isinstance(holder, str) or not holder:
            return False
        holders.append(holder)
    return len(set(holders)) == len(holders)


def audit(store, key_id, actor, now):
    """Append and return a recovery audit event."""
    if not isinstance(key_id, str) or not key_id:
        raise ValueError("key_id must be a non-empty string")
    if not isinstance(actor, str) or not actor:
        raise ValueError("actor must be a non-empty string")

    event = {
        "key_id": key_id,
        "actor": actor,
        "action": "recover",
        "at": now,
    }

    if store is None:
        store = AUDIT_LOG
    if isinstance(store, list):
        store.append(event)
    elif isinstance(store, Mapping):
        events = store.setdefault("events", [])
        if not isinstance(events, list):
            raise TypeError("store events must be a list")
        events.append(event)
    else:
        raise TypeError("store must be a list or a mapping")
    return event


def _recover_points(shares, key_id):
    """Validate shares and return the interpolation points for recovery."""
    if isinstance(shares, (str, bytes, bytearray)):
        raise TypeError("shares must be a sequence of share mappings")
    if not isinstance(shares, Sequence):
        raise TypeError("shares must be a sequence of share mappings")
    if not isinstance(key_id, str) or not key_id:
        raise ValueError("key_id must be a non-empty string")

    items = list(shares)
    if not items:
        raise ValueError("no shares were supplied")

    holders = []
    thresholds = set()
    key_ids = set()
    for share in items:
        if not isinstance(share, Mapping):
            raise TypeError("each share must be a mapping")
        if not _valid_share(share):
            raise ValueError("share is invalid or has been altered")
        holders.append(share["holder"])
        thresholds.add(share["threshold"])
        key_ids.add(share["key_id"])

    if len(set(holders)) != len(holders):
        raise ValueError("each holder may contribute at most one share")
    if len(thresholds) != 1:
        raise ValueError("shares disagree about the policy threshold")
    if len(key_ids) != 1:
        raise ValueError("shares belong to different key identifiers")
    if key_id not in key_ids:
        raise ValueError("shares do not belong to the requested key")

    policy_threshold = thresholds.pop()
    if len(items) < policy_threshold:
        raise ValueError("not enough shares were supplied")

    ordered = sorted(items, key=lambda share: share["x"])
    return [(share["x"], share["y"]) for share in ordered[:policy_threshold]]


def recover(shares, threshold, key_id, audit_store=None):
    """Recover the master secret using the policy threshold stored in shares.

    ``threshold`` is only the caller's declaration; the policy threshold is
    read from the share envelope itself and cannot be moved by the caller.
    A successful recovery appends one audit event, to ``audit_store`` when
    one is supplied and to the module-level :data:`AUDIT_LOG` otherwise.
    """
    if isinstance(threshold, bool) or not isinstance(threshold, int):
        raise TypeError("threshold must be an integer")

    points = _recover_points(shares, key_id)
    secret = _lagrange(points)

    audit(audit_store, key_id, "escrow", datetime.now(timezone.utc).isoformat())
    return secret


def destroy(shares, holders, policy=None):
    """Destroy all shares when every policy holder participates."""
    if isinstance(shares, (str, bytes, bytearray)) or not isinstance(
        shares, Sequence
    ):
        raise TypeError("shares must be a sequence")
    if isinstance(holders, (str, bytes, bytearray)) or not isinstance(
        holders, Sequence
    ):
        raise TypeError("holders must be a sequence")

    items = list(shares)
    if not items:
        raise ValueError("shares must not be empty")

    share_holders = []
    key_ids = set()
    for share in items:
        if not isinstance(share, Mapping):
            raise TypeError("each share must be a mapping")
        if not _valid_share(share):
            raise ValueError("share is invalid or has been altered")
        share_holders.append(share["holder"])
        key_ids.add(share["key_id"])
    if len(set(share_holders)) != len(share_holders):
        raise ValueError("each holder may contribute at most one share")
    if len(key_ids) != 1:
        raise ValueError("shares belong to different key identifiers")

    participants = []
    for holder in holders:
        if not isinstance(holder, str) or not holder:
            raise ValueError("holders must be non-empty strings")
        participants.append(holder)
    if len(set(participants)) != len(participants):
        raise ValueError("each holder may participate once")

    if policy is None:
        # Without an explicit policy the supplied shares define the set of
        # holders, and every one of them must take part in the destruction.
        required = sorted(set(share_holders))
    elif isinstance(policy, Mapping):
        required_raw = policy.get("holders")
        if isinstance(required_raw, (str, bytes)) or not isinstance(
            required_raw, Sequence
        ) or not required_raw:
            raise ValueError("policy requires a non-empty holders list")
        required = []
        for holder in required_raw:
            if not isinstance(holder, str) or not holder:
                raise ValueError("policy holders must be non-empty strings")
            required.append(holder)
        if len(set(required)) != len(required):
            raise ValueError("policy holders must be distinct")
    else:
        raise TypeError("policy must be a mapping")

    participants_set = set(participants)
    share_holder_set = set(share_holders)

    missing = [holder for holder in required if holder not in participants_set]
    if missing:
        raise ValueError(
            "all policy holders must participate: " + ", ".join(sorted(missing))
        )
    unbacked = [
        holder for holder in participants if holder not in share_holder_set
    ]
    if unbacked:
        raise ValueError(
            "participating holders must supply their share: "
            + ", ".join(sorted(unbacked))
        )
    uncovered = [holder for holder in required if holder not in share_holder_set]
    if uncovered:
        raise ValueError(
            "policy holders must supply their share: "
            + ", ".join(sorted(uncovered))
        )

    return {
        "destroyed": True,
        "key_id": key_ids.pop(),
        "holders": sorted(participants),
    }


def validate_config(config):
    """Return the problems found in an escrow configuration."""
    if not isinstance(config, Mapping):
        return ["config_not_mapping"]

    holders_raw = config.get("holders")
    holders_provided = (
        not isinstance(holders_raw, (str, bytes, bytearray))
        and isinstance(holders_raw, Sequence)
        and bool(holders_raw)
    )
    holder_list = list(holders_raw) if holders_provided else []

    valid_holders = all(
        isinstance(holder, str) and bool(holder) for holder in holder_list
    )
    try:
        duplicate_holders = len(set(holder_list)) != len(holder_list)
    except TypeError:
        duplicate_holders = False

    threshold = config.get("threshold")
    valid_threshold = _threshold_value(threshold) is not None
    threshold_exceeds = valid_threshold and holders_provided and threshold > len(
        holder_list
    )
    single_holder = holders_provided and len(holder_list) == 1
    audit_missing = config.get("audit") is not True

    issues = []
    if not valid_threshold:
        issues.append("threshold_too_low")
    if single_holder:
        issues.append("single_holder")
    if duplicate_holders:
        issues.append("duplicate_holders")
    if threshold_exceeds:
        issues.append("threshold_exceeds_holders")
    if audit_missing:
        issues.append("audit_required")
    if not holders_provided:
        issues.append("holders_required")
    if holders_provided and not valid_holders:
        issues.append("invalid_holder")
    return issues


def escrow_batch(requests, policy):
    """Split every request independently according to the batch policy."""
    if isinstance(requests, (str, bytes, bytearray)) or not isinstance(
        requests, Sequence
    ):
        raise TypeError("requests must be a sequence")
    if not isinstance(policy, Mapping):
        raise TypeError("policy must be a mapping")

    default_holders = policy.get("holders")
    default_threshold = policy.get("threshold")

    results = []
    for request in requests:
        if not isinstance(request, Mapping):
            raise TypeError("each request must be a mapping")
        if "master" not in request:
            raise ValueError("each request requires a master")

        holders = request.get("holders", default_holders)
        threshold = request.get("threshold", default_threshold)
        if holders is None:
            holders = default_holders
        if threshold is None:
            threshold = default_threshold
        # Every request is split on its own; keys never share an envelope.
        results.append(split(request["master"], holders, threshold))

    return {"results": results}
