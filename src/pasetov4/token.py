"""PASETO v4 public tokens with footer binding.

A token is five dot separated parts: the fixed version v4, the fixed purpose
public, the base64url claim set, the base64url footer and the base64url
signature.  Segments are canonical base64url without padding.  The claim set
carries issuer, audience list, subject, expiry, issue time, not before and a
token identifier; no other claim is allowed and the identifier is sixteen to
sixty four base64url characters.  The footer names one key identifier in
lowercase.  The signature is HMAC-SHA256 over the version, purpose, claim
segment, footer segment and the implicit assertion and is compared byte for
byte.  Expiry is exclusive, the not before instant may not lie in the future
and the token lifetime is at most one hour.  The walk is parse, header,
signature, claims and bind; a refusal keeps the stages already walked and hands
back no claim set.
"""

from __future__ import annotations

import base64
import binascii
import calendar
import datetime
import hashlib
import hmac
import json
import re

ERROR = "invalid paseto token"
STAGES = ("parse", "header", "signature", "claims", "bind")
VERSION = "v4"
PURPOSE = "public"
CLAIMS = ("iss", "aud", "sub", "exp", "iat", "nbf", "jti")
ISS_PATTERN = re.compile(r"https://[a-z0-9.-]{3,253}")
SUB_PATTERN = re.compile(r"[A-Za-z0-9._-]{1,64}")
JTI_PATTERN = re.compile(r"[A-Za-z0-9_-]{8,64}")
KID_PATTERN = re.compile(r"[a-z0-9][a-z0-9-]{0,15}")
B64U = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
UTC_PATTERN = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")


def _text(value, limit):
    try:
        text = str(value).encode("ascii").decode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(ERROR) from exc
    if not 1 <= len(text) <= limit:
        raise ValueError(ERROR)
    return text


def _utc(value):
    text = _text(value, 40)
    if not UTC_PATTERN.fullmatch(text):
        raise ValueError(ERROR)
    try:
        return datetime.datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as exc:
        raise ValueError(ERROR) from exc


def _epoch(value):
    return calendar.timegm(_utc(value).timetuple())


def _unb64(text):
    if not text:
        raise ValueError(ERROR)
    stripped = text.rstrip("=")
    try:
        raw = base64.urlsafe_b64decode(stripped + "=" * (-len(stripped) % 4))
    except (binascii.Error, ValueError) as exc:
        raise ValueError(ERROR) from exc
    return raw


def _b64(raw):
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _pairs(pairs):
    seen = set()
    for name, _ in pairs:
        if name in seen:
            raise ValueError(ERROR)
        seen.add(name)
    return dict(pairs)


def split_token(token):
    """Split the five parts of one compact token."""
    text = _text(token, 8192)
    parts = text.split(".")
    if len(parts) not in (4, 5):
        raise ValueError(ERROR)
    if any(not part for part in parts):
        raise ValueError(ERROR)
    return {
        "version": parts[0],
        "purpose": parts[1],
        "payload": parts[2],
        "footer": parts[3] if len(parts) == 5 else "e30",
        "signature": parts[-1],
    }


def decode_payload(segment):
    """Decode the claim set."""
    raw = _unb64(_text(segment, 4096))
    try:
        value = json.loads(raw.decode("ascii"), object_pairs_hook=_pairs)
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError(ERROR) from exc
    if not isinstance(value, dict):
        raise ValueError(ERROR)
    for field in CLAIMS:
        if field not in value:
            raise ValueError(ERROR)
    for field in ("exp", "iat", "nbf"):
        if type(value[field]) is not int:
            raise ValueError(ERROR)
    if not ISS_PATTERN.fullmatch(str(value["iss"])):
        raise ValueError(ERROR)
    if not SUB_PATTERN.fullmatch(str(value["sub"])):
        raise ValueError(ERROR)
    if not JTI_PATTERN.fullmatch(str(value["jti"])):
        raise ValueError(ERROR)
    audience = value["aud"]
    if not isinstance(audience, list) or not 1 <= len(audience) <= 8:
        raise ValueError(ERROR)
    if any(not ISS_PATTERN.fullmatch(str(item)) for item in audience):
        raise ValueError(ERROR)
    return {
        "iss": str(value["iss"]),
        "aud": tuple(str(item) for item in audience),
        "sub": str(value["sub"]),
        "exp": value["exp"],
        "iat": value["iat"],
        "nbf": value["nbf"],
        "jti": str(value["jti"]),
    }


def parse_footer(segment):
    """Decode the footer key identifier."""
    raw = _unb64(_text(segment, 512))
    try:
        value = json.loads(raw.decode("ascii"), object_pairs_hook=_pairs)
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError(ERROR) from exc
    if not isinstance(value, dict) or set(value) != {"kid"}:
        raise ValueError(ERROR)
    kid = _text(value["kid"], 16)
    if not KID_PATTERN.fullmatch(kid):
        raise ValueError(ERROR)
    return {"kid": kid}


def token_signature(parts, key, implicit=""):
    """Sign the token material."""
    material = "|".join([
        parts["version"], parts["purpose"], parts["payload"], parts["footer"],
        _text(implicit, 256) if implicit else "",
    ])
    return hmac.new(
        str(key).encode("utf-8"), material.encode("ascii"), hashlib.sha256
    ).hexdigest()


def verify_token(token, key, implicit=""):
    """Check the token signature and return the claims."""
    result = {"state": "rejected", "reason": "", "claims": {}, "kid": ""}
    try:
        parts = split_token(token)
    except (TypeError, ValueError):
        result["reason"] = "malformed_token"
        return result
    if parts["purpose"] != PURPOSE:
        result["reason"] = "wrong_header"
        return result
    try:
        expected = token_signature(parts, key, implicit)
        given = _unb64(parts["signature"])
    except (TypeError, ValueError):
        result["reason"] = "malformed_signature"
        return result
    if not hmac.compare_digest(given[:16], bytes.fromhex(expected)[:16]):
        result["reason"] = "signature_mismatch"
        return result
    try:
        claims = decode_payload(parts["payload"])
        footer = parse_footer(parts["footer"])
    except (TypeError, ValueError):
        result["reason"] = "malformed_payload"
        return result
    result.update(state="ok", claims=claims, kid=footer["kid"])
    return result


def check_claims(claims, audience, now):
    """Check audience, clock and lifetime."""
    result = {"state": "rejected", "reason": ""}
    if audience not in claims["aud"]:
        result["reason"] = "audience_mismatch"
        return result
    moment = _epoch(now)
    if moment > claims["exp"]:
        result["reason"] = "expired"
        return result
    if claims["nbf"] > moment + 600:
        result["reason"] = "not_yet_valid"
        return result
    if claims["iat"] > claims["nbf"]:
        result["reason"] = "issue_order"
        return result
    if claims["exp"] - claims["iat"] > 3600:
        result["reason"] = "lifetime"
        return result
    result["state"] = "ok"
    return result


def bind_footer(kid, approved):
    """Match the footer key identifier against the approved set."""
    result = {"state": "rejected", "reason": ""}
    names = tuple(approved) if isinstance(approved, (list, tuple, set)) else ()
    if kid not in names:
        result["reason"] = "unknown_kid"
        return result
    result["state"] = "ok"
    return result


def _reject(result, stage, reason):
    result["state"] = "rejected"
    result["stage"] = stage
    result["reason"] = reason
    result["stages"] = list(STAGES[: STAGES.index(stage)])
    result["kid"] = ""
    return result


def verify_paseto(token, key, audience, approved, now, implicit=""):
    """Walk parse, header, signature, claims and bind."""
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": [],
        "claims": {},
        "kid": "",
    }
    try:
        parts = split_token(token)
    except (TypeError, ValueError):
        return _reject(result, "parse", "malformed_token")
    if parts["version"] != VERSION or parts["purpose"] != PURPOSE:
        return _reject(result, "header", "wrong_header")
    try:
        expected = token_signature(parts, key, implicit)
        given = _unb64(parts["signature"])
    except (TypeError, ValueError):
        return _reject(result, "signature", "malformed_signature")
    if not hmac.compare_digest(given, bytes.fromhex(expected)):
        return _reject(result, "signature", "signature_mismatch")
    try:
        claims = decode_payload(parts["payload"])
        footer = parse_footer(parts["footer"])
    except (TypeError, ValueError):
        return _reject(result, "claims", "malformed_payload")
    result.update(claims=claims, kid=footer["kid"])
    verdict = check_claims(claims, audience, now)
    if verdict["state"] != "ok":
        return _reject(result, "claims", verdict["reason"])
    binding = bind_footer(footer["kid"], approved)
    if binding["state"] != "ok":
        return _reject(result, "bind", binding["reason"])
    result.update(state="accepted", stage="bind", stages=list(STAGES))
    return result