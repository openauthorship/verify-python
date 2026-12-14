"""Writence profile 1.1. Read original UTF-8 bytes and independently trusted keys."""

import base64
import hashlib
import json
import math
import re
from datetime import datetime
from pathlib import Path

import rfc8785
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from jsonschema import Draft202012Validator

MIB = 1024**2
BAD_INPUT = (TypeError, ValueError, RecursionError, OverflowError, UnsupportedAlgorithm)


def _validator(name):
    path = Path(__file__).parent / "schemas" / f"{name}.schema.json"
    return Draft202012Validator(json.loads(path.read_bytes()))


_CERT, _KEYS, _RECEIPT = map(_validator, ("certificate", "keys", "receipt"))


def _hash(data):
    return hashlib.sha256(data).hexdigest()


def _unique(items):
    obj = dict(items)
    if len(obj) != len(items):
        raise ValueError("Duplicate JSON member")
    return obj


def _visit(value, depth=0):
    if isinstance(value, (list, dict)):
        if depth >= 64:
            raise ValueError("JSON too deep")
        if isinstance(value, dict):
            for name in value:
                name.encode("utf8")
            value = value.values()
        for child in value:
            _visit(child, depth + 1)
    elif isinstance(value, str):
        value.encode("utf8")
    elif isinstance(value, (int, float)) and (
        not math.isfinite(value) or abs(value) > 2**53 - 1
    ):
        raise ValueError("Unsupported number")


def _read(raw, discriminator=None):
    if isinstance(raw, str):
        raw = raw.encode()
    if not isinstance(raw, bytes) or len(raw) > MIB:
        raise ValueError("Expected original JSON bytes, up to 1 MiB")
    obj = json.loads(raw.decode("utf8"), object_pairs_hook=_unique)
    _visit(obj)
    if not isinstance(obj, dict):
        raise TypeError()
    if discriminator and "data" in obj:
        if discriminator in obj or not isinstance(obj["data"], dict):
            raise ValueError()
        return obj["data"]
    return obj


def _instant(value):
    if not isinstance(value, str) or not re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z", value
    ):
        return False
    try:
        # The profile permits the ISO calendar year 0000, also a leap year.
        datetime.fromisoformat(
            ("2000" if value[:4] == "0000" else value[:4]) + value[4:-1]
        )
        return True
    except ValueError:
        return False


def _directory(raw):
    obj = _read(raw, "keyId")
    if not _KEYS.is_valid(obj):
        raise ValueError()
    keys = {}
    for entry, previous in [
        (obj, False),
        *((k, False) for k in obj.get("certificateKeys", [])),
        *((k, True) for k in obj.get("previousKeys", [])),
    ]:
        until = entry.get("validUntil")
        if (previous and not _instant(until)) or (
            not previous and "validUntil" in entry
        ):
            raise ValueError()
        lines = entry["pem"].strip().replace("\r\n", "\n").split("\n")
        if (
            lines[0] != "-----BEGIN PUBLIC KEY-----"
            or lines[-1] != "-----END PUBLIC KEY-----"
        ):
            raise ValueError()
        body = "".join(lines[1:-1]).encode("ascii")
        der = base64.b64decode(body, validate=True)
        key = serialization.load_der_public_key(der)
        if not isinstance(key, Ed25519PublicKey):
            raise TypeError()
        canonical = key.public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        key_id = "dgl-" + _hash(body)[:32]
        if (
            base64.b64encode(canonical) != body
            or not key_id.startswith(entry["keyId"])
            or key_id in keys
        ):
            raise ValueError()
        keys[key_id] = (key, until)
    return keys


def _check(envelope, keys, receipt=False):
    p = envelope["payload"]
    matches = [v for k, v in keys.items() if k.startswith(p["signingKeyId"])]
    if not matches:
        return "unknown_receipt_key" if receipt else "unknown_key"
    if len(matches) != 1:
        return "invalid_key_directory"
    [(key, until)] = matches
    try:
        encoded = envelope["signature"].encode("ascii")
        sig = base64.urlsafe_b64decode(encoded + b"==")
        if len(sig) != 64 or base64.urlsafe_b64encode(sig).rstrip(b"=") != encoded:
            raise ValueError()
        key.verify(sig, rfc8785.dumps(p))
    except (InvalidSignature, ValueError):
        return "invalid_receipt_signature" if receipt else "invalid_signature"
    if until is not None and p["issuedAt"] >= until:
        return "outside_receipt_key_window" if receipt else "outside_key_window"
    return None


def verify_certificate(certificate, trusted_keys, document=None):
    """Check a certificate and optionally the original stored body bytes."""
    result = {
        "signature": "unchecked",
        "document": "unchecked",
        "revocation": "unknown",
    }
    try:
        c = _read(certificate, "payload")
        if c.get("isSample") is True:
            return dict(result, status="sample")
        p = c.get("payload")
        if isinstance(p, dict) and "v" in p and p["v"] not in (1, 2):
            return dict(result, status="unsupported_version")
        if (
            not _CERT.is_valid(c)
            or not all(
                _instant(t)
                for t in (
                    p["issuedAt"],
                    p["period"]["firstEdit"],
                    p["period"]["lastEdit"],
                )
            )
            or (c.get("revokedAt") is not None and not _instant(c["revokedAt"]))
        ):
            raise ValueError()
        if any(c[k] != p[k] for k in ("issuedAt", "certificateId", "signingKeyId")):
            return dict(result, status="inconsistent_envelope")
    except BAD_INPUT:
        return dict(result, status="invalid_certificate")
    try:
        keys = _directory(trusted_keys)
    except BAD_INPUT:
        return dict(result, status="invalid_key_directory")
    status = _check(c, keys)
    if status == "invalid_signature":
        return dict(result, status=status, signature="invalid")
    if status and status != "outside_key_window":
        return dict(result, status=status)
    result.update(
        signature="valid", payloadVersion=p["v"], payloadSha256=_hash(rfc8785.dumps(p))
    )
    if c.get("revokedAt") is not None:
        result["revocation"] = "reported"
        status = status or "reported_revoked"
    if document is not None:
        if not isinstance(document, bytes):
            raise TypeError("Expected original bytes")
        if "contentHash" not in p:
            result["document"] = "hash_missing"
            status = status or "document_hash_missing"
        elif p["contentHash"] != _hash(document):
            result["document"] = "mismatch"
            status = status or "document_mismatch"
        else:
            result["document"] = "match"
    return dict(result, status=status or "signature_valid")


def verify_manuscript(certificate, trusted_keys, receipt, file):
    """Check a detached receipt and exact exported bytes. No file parsing or network."""
    result = dict(
        verify_certificate(certificate, trusted_keys),
        receipt="unchecked",
        file="unchecked",
    )
    if result["status"] != "signature_valid":
        return result
    original = _read(certificate, "payload")["payload"]
    if not original.get("contentHash"):
        return dict(result, status="document_hash_missing")
    try:
        record = _read(receipt)
        if not _RECEIPT.is_valid(record) or not _instant(record["payload"]["issuedAt"]):
            raise ValueError()
    except BAD_INPUT:
        return dict(result, status="invalid_receipt")
    status = _check(record, _directory(trusted_keys), receipt=True)
    if status == "invalid_receipt_signature":
        return dict(result, status=status, receipt="invalid")
    if status and status != "outside_receipt_key_window":
        return dict(result, status=status)
    result["receipt"] = "valid"
    if status:
        return dict(result, status=status)
    p = record["payload"]
    if (
        p["certificateId"] != original["certificateId"]
        or p["payloadSha256"] != result["payloadSha256"]
        or p["issuedAt"] < original["issuedAt"]
    ):
        return dict(result, status="receipt_mismatch")
    if not isinstance(file, bytes):
        raise TypeError("Expected original bytes")
    match = len(file) == p["byteLength"] and _hash(file) == p["sha256"]
    return dict(
        result,
        format=p["format"],
        file="match" if match else "mismatch",
        status="file_match" if match else "file_mismatch",
    )
