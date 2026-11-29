"""Public contract tests for detached JWS."""

from __future__ import annotations

import base64
import json

import pytest

from jwsdet import b64u_decode, decode_header, parse_compact


def _b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def test_padded_signature_segment_is_rejected() -> None:
    with pytest.raises(ValueError):
        b64u_decode("QUJD==")


def test_invalid_base64url_character_is_rejected() -> None:
    with pytest.raises(ValueError):
        b64u_decode("A!A!A!A!")


def test_four_segments_are_rejected() -> None:
    with pytest.raises(ValueError):
        parse_compact("a.b.c.d")


def test_duplicate_json_header_key_is_rejected() -> None:
    with pytest.raises(ValueError):
        decode_header(_b64(b'{"alg":"HS256","alg":"HS256"}'))


def test_none_algorithm_is_rejected() -> None:
    with pytest.raises(ValueError):
        decode_header(_b64(b'{"alg":"none"}'))