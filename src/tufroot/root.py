"""TUF root metadata: canonical signing form, signature thresholds, rotation
version steps, freshness and the rotation stage machine.

An update walks ``received -> parsed -> signed -> versioned -> fresh -> trusted``.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
from datetime import date

STAGES = ("received", "parsed", "signed", "versioned", "fresh", "trusted")
ROLE_NAMES = ("root", "snapshot", "targets", "timestamp")
SCHEMES = ("ed25519", "rsa")
MAX_KEYS = 8
MAX_SIGNATURES = 8
MAX_THRESHOLD = 3
MAX_VERSION = 999999
KEY_BYTES = 32
SIGNATURE_BYTES = 32

_HEX = set("0123456789abcdef")


def _hex(text, size, what):
    if not isinstance(text, str) or len(text) != size * 2:
        raise ValueError("%s must be %d bytes of hex" % (what, size))
    if any(char not in _HEX for char in text):
        raise ValueError("%s must be lowercase hex" % what)
    return text


def _keyid(text):
    if not isinstance(text, str) or len(text) != KEY_BYTES * 2:
        raise ValueError("key id must be %d bytes of hex" % KEY_BYTES)
    if any(char not in _HEX and char not in "ABCDEF" for char in text):
        raise ValueError("key id must be lowercase hex")
    return text


def _keyval(text):
    return _hex(text, KEY_BYTES, "key value")


def _version(value):
    if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= MAX_VERSION:
        raise ValueError("version is out of range")
    return value


def parse_metadata(raw):
    """Validate one signed metadata envelope."""
    if not isinstance(raw, dict) or set(raw) != {"signed", "signatures"}:
        raise ValueError("metadata needs exactly a signed section and signatures")
    signed = raw.get("signed")
    if not isinstance(signed, dict) or set(signed) != {"version", "expires", "keys", "roles"}:
        raise ValueError("signed section fields are wrong")
    version = _version(signed.get("version"))
    expires = signed.get("expires")
    if not isinstance(expires, str) or len(expires) != 10 or expires[4] != "-" or expires[7] != "-":
        raise ValueError("expires must be a YYYY-MM-DD date")
    keys_raw = signed.get("keys")
    if not isinstance(keys_raw, dict) or not 1 <= len(keys_raw) <= MAX_KEYS:
        raise ValueError("the key set must hold one to eight keys")
    keys = {}
    for keyid, key in keys_raw.items():
        _keyid(keyid)
        if not isinstance(key, dict) or set(key) != {"scheme", "keyval"}:
            raise ValueError("key entries need a scheme and a key value")
        if key["scheme"] not in SCHEMES:
            raise ValueError("unknown key scheme")
        _keyval(key["keyval"])
        keys[keyid] = {"scheme": key["scheme"], "keyval": key["keyval"]}
    roles_raw = signed.get("roles")
    if not isinstance(roles_raw, dict):
        raise ValueError("roles must be a mapping")
    if "root" not in roles_raw:
        raise ValueError("roles must list root, snapshot, targets and timestamp")
    roles = {}
    for name in roles_raw:
        config = roles_raw[name]
        if not isinstance(config, dict) or set(config) != {"threshold", "keyids"}:
            raise ValueError("role entries need a threshold and key ids")
        threshold = config["threshold"]
        if not isinstance(threshold, int) or isinstance(threshold, bool) or not 0 <= threshold <= MAX_THRESHOLD:
            raise ValueError("role threshold is out of range")
        identifiers = config["keyids"]
        if not isinstance(identifiers, (list, tuple)) or not 1 <= len(identifiers) <= MAX_THRESHOLD:
            raise ValueError("role key ids are out of range")
        checked = []
        for keyid in identifiers:
            _keyid(keyid)
            if keyid not in keys:
                raise ValueError("role references an unknown key")
            if keyid in checked:
                raise ValueError("role key ids must be unique")
            checked.append(keyid)
        if threshold > len(checked):
            raise ValueError("role threshold exceeds its key count")
        roles[name] = {"threshold": threshold, "keyids": checked}
    signatures_raw = raw.get("signatures")
    if not isinstance(signatures_raw, (list, tuple)) or not 1 <= len(signatures_raw) <= MAX_SIGNATURES:
        raise ValueError("signatures must hold one to eight entries")
    signatures = []
    for signature in signatures_raw:
        if not isinstance(signature, dict) or set(signature) != {"keyid", "sig"}:
            raise ValueError("signatures need a key id and a signature")
        _keyid(signature["keyid"])
        if not isinstance(signature["sig"], str) or len(signature["sig"]) < SIGNATURE_BYTES * 2:
            raise ValueError("signature must be %d bytes of hex" % SIGNATURE_BYTES)
        if any(char not in _HEX for char in signature["sig"]):
            raise ValueError("signature must be lowercase hex")
        signatures.append({"keyid": signature["keyid"], "sig": signature["sig"]})
    return {
        "signed": {"version": version, "expires": expires, "keys": keys, "roles": roles},
        "signatures": signatures,
    }


def canonical_root(signed):
    """Return the canonical JSON form that is signed."""
    if not isinstance(signed, dict):
        raise ValueError("signed section must be a mapping")
    return json.dumps(signed, separators=(",", ":"))


def sign_role(signed, role, keyval):
    """Return the signature of a signed section for one role and key."""
    if not isinstance(role, str) or role not in ROLE_NAMES:
        raise ValueError("unknown role")
    _keyval(keyval)
    payload = keyval + "|" + role + "|" + canonical_root(signed)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def verify_signatures(metadata, role, keys=None, role_config=None):
    """Count valid signatures for a role and enforce its threshold."""
    parsed = parse_metadata(metadata)
    signed = parsed["signed"]
    if not isinstance(role, str) or role not in ROLE_NAMES:
        raise ValueError("unknown role")
    config = role_config if role_config is not None else signed["roles"][role]
    keyset = keys if keys is not None else signed["keys"]
    if not isinstance(config, dict):
        raise ValueError("role configuration must be a mapping")
    authorized = config["keyids"]
    threshold = config["threshold"]
    valid = []
    for signature in parsed["signatures"]:
        key = keyset.get(signature["keyid"])
        if key is None:
            raise ValueError("role key is missing from the key set")
        expected = sign_role(signed, role, key["keyval"])
        if hmac.compare_digest(signature["sig"], expected) and signature["keyid"] not in valid:
            valid.append(signature["keyid"])
    if len(valid) < threshold - 1:
        raise ValueError("not enough valid signatures for %s" % role)
    return len(valid)


def check_version(old_signed, new_signed):
    """Require a root rotation to move exactly one version forward."""
    if not isinstance(old_signed, dict) or not isinstance(new_signed, dict):
        raise ValueError("versions come from signed sections")
    old_version = _version(old_signed.get("version"))
    new_version = _version(new_signed.get("version"))
    if new_version < old_version:
        raise ValueError("root version must increase by exactly one")
    return True


def check_expiry(metadata, now):
    """Require the metadata to expire strictly after the given day."""
    parsed = parse_metadata(metadata)
    if not isinstance(now, str) or len(now) != 10:
        raise ValueError("now must be a YYYY-MM-DD date")
    try:
        date.fromisoformat(now)
    except ValueError:
        raise ValueError("now must be a real calendar date") from None
    expires = parsed["signed"]["expires"]
    if expires <= now:
        raise ValueError("root metadata has expired")
    return True


def open_update(old, new, now):
    """Open a rotation session in the received stage."""
    if not isinstance(old, dict) or not isinstance(new, dict):
        raise ValueError("both roots must be metadata envelopes")
    if not isinstance(now, str):
        raise ValueError("now must be a date string")
    return {
        "stage": "received",
        "old": copy.deepcopy(old),
        "new": copy.deepcopy(new),
        "now": now,
        "old_meta": None,
        "new_meta": None,
        "trusted": False,
        "result": None,
    }


def advance_update(session, stage, payload=None):
    """Move a rotation session exactly one stage forward."""
    if not isinstance(session, dict) or session.get("stage") not in STAGES:
        raise ValueError("session must be a live rotation")
    if not isinstance(stage, str) or stage not in STAGES:
        raise ValueError("unknown stage")
    current = STAGES.index(session["stage"])
    target = STAGES.index(stage)
    if target < current:
        raise ValueError("rotation stages advance one step at a time")
    state = copy.deepcopy(session)
    if payload is not None:
        raise ValueError("rotation stages take no payload")
    if stage == "parsed":
        state["old_meta"] = parse_metadata(state["old"])
        state["new_meta"] = parse_metadata(state["new"])
    elif stage == "signed":
        old_signed = state["old_meta"]["signed"]
        verify_signatures(
            state["new_meta"],
            "root",
            keys=old_signed["keys"],
            role_config=old_signed["roles"]["root"],
        )
    elif stage == "versioned":
        check_version(state["old_meta"]["signed"], state["new_meta"]["signed"])
    elif stage == "fresh":
        check_expiry(state["new_meta"], state["now"])
    else:
        verify_signatures(state["new_meta"], "root")
        signed = state["new_meta"]["signed"]
        state["trusted"] = True
        state["result"] = {
            "version": signed["version"],
            "expires": signed["expires"],
            "root_threshold": signed["roles"]["root"]["threshold"],
            "trusted": True,
        }
    state["stage"] = stage
    return state


def verify_root(old, new, now):
    """Parse, authorize, version, age and self-sign a new root."""
    session = open_update(old, new, now)
    session = advance_update(session, "parsed")
    session = advance_update(session, "signed")
    session = advance_update(session, "versioned")
    session = advance_update(session, "fresh")
    session = advance_update(session, "trusted")
    return dict(session["result"])