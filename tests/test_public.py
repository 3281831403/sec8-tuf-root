"""Public contract tests for TUF root rotation."""

from __future__ import annotations

import hashlib
import json

import pytest

from tufroot import (
    advance_update,
    canonical_root,
    check_expiry,
    check_version,
    open_update,
    parse_metadata,
    sign_role,
    verify_root,
    verify_signatures,
)

KEY_A = ("a1" * 32, "b1" * 32)
KEY_B = ("a2" * 32, "b2" * 32)
KEY_C = ("a3" * 32, "b3" * 32)


def signed_root(version=1, expires="2027-01-01", root_keys=None, threshold=1):
    keys = {keyid: {"scheme": "ed25519", "keyval": keyval} for keyid, keyval in (KEY_A, KEY_B, KEY_C)}
    root_ids = root_keys or [KEY_A[0]]
    roles = {
        "root": {"threshold": threshold, "keyids": list(root_ids)},
        "snapshot": {"threshold": 1, "keyids": [KEY_A[0]]},
        "targets": {"threshold": 1, "keyids": [KEY_A[0]]},
        "timestamp": {"threshold": 1, "keyids": [KEY_A[0]]},
    }
    return {"version": version, "expires": expires, "keys": keys, "roles": roles}


def canonical(signed):
    return json.dumps(signed, sort_keys=True, separators=(",", ":"))


def make_signature(signed, role, keyval):
    payload = keyval + "|" + role + "|" + canonical(signed)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def envelope(signed, signers, role="root"):
    return {
        "signed": signed,
        "signatures": [{"keyid": keyid, "sig": make_signature(signed, role, keyval)} for keyid, keyval in signers],
    }


def test_metadata_envelope_and_fields() -> None:
    parsed = parse_metadata(envelope(signed_root(), [KEY_A]))
    assert parsed["signed"]["version"] == 1
    assert parsed["signed"]["roles"]["root"] == {"threshold": 1, "keyids": [KEY_A[0]]}
    assert parsed["signatures"][0]["keyid"] == KEY_A[0]
    upper = signed_root()
    upper["keys"][KEY_A[0].upper()] = upper["keys"][KEY_A[0]]
    with pytest.raises(ValueError):
        parse_metadata(envelope(upper, [KEY_A]))
    with pytest.raises(ValueError):
        parse_metadata(envelope(signed_root(expires="2027-02-30"), [KEY_A]))
    missing = signed_root()
    del missing["roles"]["timestamp"]
    with pytest.raises(ValueError):
        parse_metadata(envelope(missing, [KEY_A]))
    with pytest.raises(ValueError):
        parse_metadata(envelope(signed_root(threshold=0), [KEY_A]))
    short = envelope(signed_root(), [KEY_A])
    short["signatures"][0]["sig"] = short["signatures"][0]["sig"][:-2]
    with pytest.raises(ValueError):
        parse_metadata(short)
    with pytest.raises(ValueError):
        parse_metadata(envelope(signed_root(version=0), [KEY_A]))


def test_canonical_form_and_signatures() -> None:
    signed = signed_root()
    assert canonical_root(signed) == canonical(signed)
    assert sign_role(signed, "root", KEY_A[1]) == make_signature(signed, "root", KEY_A[1])
    metadata = envelope(signed, [KEY_A])
    assert verify_signatures(metadata, "root") == 1
    with pytest.raises(ValueError):
        verify_signatures(envelope(signed, [KEY_B]), "root")
    with pytest.raises(ValueError):
        verify_signatures(metadata, "snapshot")


def test_version_steps_and_freshness() -> None:
    old = parse_metadata(envelope(signed_root(1), [KEY_A]))
    second = parse_metadata(envelope(signed_root(2), [KEY_A]))
    third = parse_metadata(envelope(signed_root(3), [KEY_A]))
    assert check_version(old["signed"], second["signed"]) is True
    with pytest.raises(ValueError):
        check_version(old["signed"], old["signed"])
    with pytest.raises(ValueError):
        check_version(old["signed"], third["signed"])
    with pytest.raises(ValueError):
        check_version(second["signed"], old["signed"])
    assert check_expiry(second, "2026-12-31") is True
    with pytest.raises(ValueError):
        check_expiry(second, "2027-01-01")
    with pytest.raises(ValueError):
        check_expiry(second, "2027-02-30")


def test_thresholds_and_role_authorization() -> None:
    signed = signed_root(root_keys=[KEY_A[0], KEY_B[0]], threshold=2)
    assert verify_signatures(envelope(signed, [KEY_A, KEY_B]), "root") == 2
    with pytest.raises(ValueError):
        verify_signatures(envelope(signed, [KEY_A]), "root")
    with pytest.raises(ValueError):
        verify_signatures(envelope(signed, [KEY_A, KEY_A]), "root")
    single = signed_root()
    with pytest.raises(ValueError):
        verify_signatures(envelope(single, [KEY_C]), "root")


def test_rotation_pipeline_is_staged() -> None:
    old = envelope(signed_root(1), [KEY_A])
    new = envelope(signed_root(2), [KEY_A])
    assert verify_root(old, new, "2026-12-31") == {
        "version": 2,
        "expires": "2027-01-01",
        "root_threshold": 1,
        "trusted": True,
    }
    session = open_update(old, new, "2026-12-31")
    with pytest.raises(ValueError):
        advance_update(session, "signed")
    parsed = advance_update(session, "parsed")
    with pytest.raises(ValueError):
        advance_update(parsed, "parsed")
    signed = advance_update(parsed, "signed")
    versioned = advance_update(signed, "versioned")
    fresh = advance_update(versioned, "fresh")
    trusted = advance_update(fresh, "trusted")
    assert trusted["trusted"] is True
    assert session["stage"] == "received"
    assert session["old_meta"] is None
    with pytest.raises(ValueError):
        verify_root(old, envelope(signed_root(3), [KEY_A]), "2026-12-31")
    with pytest.raises(ValueError):
        verify_root(old, new, "2027-05-01")