"""Detached JWS compact serialization parsing and verification."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json

_ALGORITHMS = {
    "HS256": hashlib.sha256,
    "HS384": hashlib.sha384,
    "HS512": hashlib.sha512,
}
_B64_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
)
_CRIT_ALLOWED = frozenset({"b64"})


def b64u_decode(value):
    """Decode unpadded base64url with no characters outside the alphabet."""
    if not isinstance(value, str):
        raise ValueError("invalid base64url value")
    if len(value) % 4 == 1:
        raise ValueError("invalid base64url value")
    for char in value:
        if char not in _B64_CHARS:
            raise ValueError("invalid base64url value")
    padded = value + "=" * (-len(value) % 4)
    try:
        return base64.b64decode(padded.encode("ascii"), altchars=b"-_", validate=True)
    except Exception as exc:  # noqa: BLE001 - normalised error type
        raise ValueError("invalid base64url value") from exc


def b64u_encode(raw):
    """Encode bytes as unpadded base64url text."""
    if not isinstance(raw, (bytes, bytearray)):
        raise ValueError("invalid base64url input")
    return base64.urlsafe_b64encode(bytes(raw)).rstrip(b"=").decode("ascii")


def _no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate header parameter")
        result[key] = value
    return result


def _reject_constant(value):  # noqa: ARG001 - JSON NaN/Infinity are not valid JSON
    raise ValueError("invalid JSON constant")


def decode_header(protected_b64):
    """Decode and validate the protected header of a detached JWS."""
    raw = b64u_decode(protected_b64)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("invalid header encoding") from exc
    try:
        header = json.loads(
            text,
            object_pairs_hook=_no_duplicates,
            parse_constant=_reject_constant,
        )
    except json.JSONDecodeError as exc:
        raise ValueError("invalid header") from exc
    if not isinstance(header, dict):
        raise ValueError("invalid header")

    alg = header.get("alg")
    if not isinstance(alg, str) or alg not in _ALGORITHMS:
        raise ValueError("invalid or unsupported alg header")

    crit = header.get("crit", [])
    if not isinstance(crit, list) or not all(isinstance(item, str) for item in crit):
        raise ValueError("invalid crit header")
    if any(item not in _CRIT_ALLOWED for item in crit):
        raise ValueError("unsupported critical header parameter")

    b64 = header.get("b64", True)
    if not isinstance(b64, bool):
        raise ValueError("invalid b64 header")
    if b64 is False and "b64" not in crit:
        raise ValueError("b64 must be marked critical")

    return header


def parse_compact(token):
    """Split a compact JWS into its three segments."""
    if not isinstance(token, str):
        raise ValueError("invalid JWS")
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("invalid JWS")
    protected, payload, signature = parts
    if payload:
        raise ValueError("detached payload segment must be empty")
    return {
        "protected_b64": protected,
        "payload_b64": payload,
        "signature_b64": signature,
    }


def signing_input(protected_b64, payload, b64=True):
    """Build the JWS signing input for a detached payload."""
    if not isinstance(protected_b64, str) or not protected_b64:
        raise ValueError("invalid protected header")
    if not isinstance(payload, (bytes, bytearray)):
        raise ValueError("invalid payload")
    try:
        encoded_header = protected_b64.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError("invalid protected header") from exc
    if b64:
        body = b64u_encode(bytes(payload)).encode("ascii")
    else:
        body = bytes(payload)
    return encoded_header + b"." + body


def verify(token, key, payload):
    """Verify a detached JWS over the supplied payload."""
    if not isinstance(key, (bytes, bytearray)):
        raise ValueError("invalid key")
    parsed = parse_compact(token)
    header = decode_header(parsed["protected_b64"])
    b64 = header.get("b64", True)
    digest = _ALGORITHMS[header["alg"]]
    signature = b64u_decode(parsed["signature_b64"])
    expected = hmac.new(
        bytes(key),
        signing_input(parsed["protected_b64"], payload, b64),
        digest,
    ).digest()
    if len(signature) != len(expected):
        raise ValueError("signature verification failed")
    if not hmac.compare_digest(signature, expected):
        raise ValueError("signature verification failed")
    return header
