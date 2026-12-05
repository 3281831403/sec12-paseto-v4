"""Public smoke tests for PASETO v4 public tokens."""

from __future__ import annotations

import base64
import json

import pytest

from pasetov4 import (
    CLAIMS,
    STAGES,
    bind_footer,
    check_claims,
    decode_payload,
    parse_footer,
    split_token,
    token_signature,
    verify_paseto,
    verify_token,
)

KEY = "paseto-secret"
NOW = "2026-06-01T00:00:00Z"
NOW_EPOCH = 1780272000
ISS = "https://issuer.example.org"
AUD = "https://api.example.org"
KID = "key-one"
JTI = "jti-0123456789ab"


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def claims(**over):
    body = {
        "iss": ISS,
        "aud": [AUD],
        "sub": "alice",
        "exp": NOW_EPOCH + 600,
        "iat": NOW_EPOCH - 60,
        "nbf": NOW_EPOCH - 60,
        "jti": JTI,
    }
    body.update(over)
    return body


def token(payload=None, footer=None, key=KEY, implicit=""):
    body = claims() if payload is None else payload
    payload_seg = _b64(json.dumps(body, separators=(",", ":")).encode())
    footer_seg = _b64(json.dumps({"kid": KID} if footer is None else footer,
                                 separators=(",", ":")).encode())
    parts = {"version": "v4", "purpose": "public", "payload": payload_seg,
             "footer": footer_seg}
    signature = bytes.fromhex(token_signature(parts, key, implicit))
    return "v4.public.%s.%s.%s" % (payload_seg, footer_seg, _b64(signature))


def test_token_split_and_header() -> None:
    parts = split_token(token())
    assert parts["version"] == "v4"
    assert parts["purpose"] == "public"
    assert parts["footer"]
    assert split_token(token())["signature"]
    for broken in ("v4.public.abc.def", "v2.public.a.b.c.d.e", "v4..a.b.c", ""):
        with pytest.raises(ValueError):
            split_token(broken)
    older = "v2.public.%s.%s.%s" % tuple(token().split(".")[2:])
    assert verify_token(older, KEY)["reason"] == "wrong_header"
    assert verify_token(token(), KEY)["state"] == "ok"
    assert verify_token(token(), KEY)["kid"] == KID


def test_payload_claims_are_closed() -> None:
    claims_out = decode_payload(token().split(".")[2])
    assert claims_out["jti"] == JTI
    assert claims_out["aud"] == (AUD,)
    assert len(JTI) == 16
    extra = claims(scope="read")
    with pytest.raises(ValueError):
        decode_payload(_b64(json.dumps(extra).encode()))
    for broken in (
        claims(jti="jti-0123"),
        claims(jti=JTI + "x" * 50),
        claims(aud=[]),
        claims(aud="not-a-list"),
        claims(exp="soon"),
        claims(sub="bad subject"),
        claims(iss="http://issuer.example.org"),
    ):
        body = dict(claims())
        body.update(broken)
        with pytest.raises(ValueError):
            decode_payload(_b64(json.dumps(body).encode()))
    with pytest.raises(ValueError):
        decode_payload(token().split(".")[2] + "=")


def test_signature_is_compared_whole() -> None:
    text = token()
    assert verify_token(text, KEY)["state"] == "ok"
    head, purpose, payload, footer, signature = text.split(".")
    changed = signature[:-1] + ("A" if signature[-1] != "A" else "B")
    assert verify_token("%s.%s.%s.%s.%s" % (head, purpose, payload, footer, changed), KEY)[
        "reason"
    ] == "signature_mismatch"
    assert verify_token(token(key="other-secret"), KEY)["reason"] == "signature_mismatch"
    assert verify_token(token(implicit="ctx"), KEY)["reason"] == "signature_mismatch"
    assert verify_token(token(implicit="ctx"), KEY, "ctx")["state"] == "ok"
    with pytest.raises(ValueError):
        parse_footer(_b64(b'{"kid":"key-one","extra":1}'))
    assert bind_footer("key-one", ("key-one",))["state"] == "ok"
    assert bind_footer("key-two", ("key-one",))["reason"] == "unknown_kid"


def test_claim_clock_boundaries() -> None:
    base = check_claims(decode_payload(token().split(".")[2]), AUD, NOW)
    assert base["state"] == "ok"
    edge = claims(exp=NOW_EPOCH)
    assert check_claims(edge, AUD, NOW)["reason"] == "expired"
    future = claims(nbf=NOW_EPOCH + 120, iat=NOW_EPOCH - 60)
    assert check_claims(future, AUD, NOW)["reason"] == "not_yet_valid"
    ordered = claims(iat=NOW_EPOCH + 1, nbf=NOW_EPOCH - 60)
    assert check_claims(ordered, AUD, NOW)["reason"] == "issue_order"
    long_lived = claims(iat=NOW_EPOCH - 10, nbf=NOW_EPOCH - 10, exp=NOW_EPOCH + 3700)
    assert check_claims(long_lived, AUD, NOW)["reason"] == "lifetime"
    assert check_claims(claims(), "https://other.example.org", NOW)["reason"] == (
        "audience_mismatch"
    )


def test_pipeline_accepts_and_rolls_back() -> None:
    accepted = verify_paseto(token(), KEY, AUD, (KID,), NOW)
    assert accepted["state"] == "accepted"
    assert accepted["stage"] == "bind"
    assert accepted["stages"] == list(STAGES)
    assert accepted["kid"] == KID
    assert accepted["claims"]["sub"] == "alice"
    assert accepted["claims"]["exp"] == NOW_EPOCH + 600
    assert verify_paseto(token(), KEY, AUD, (KID,), NOW) == accepted
    unknown = verify_paseto(token(), KEY, AUD, ("other-key",), NOW)
    assert unknown["stage"] == "bind"
    assert unknown["reason"] == "unknown_kid"
    assert unknown["stages"] == ["parse", "header", "signature", "claims", "bind"]
    assert unknown["claims"] == {}
    assert unknown["kid"] == ""
    expired = verify_paseto(token(claims(exp=NOW_EPOCH)), KEY, AUD, (KID,), NOW)
    assert expired["stage"] == "claims"
    assert expired["claims"] == {}
    assert expired["stages"] == ["parse", "header", "signature", "claims"]