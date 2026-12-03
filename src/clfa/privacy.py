from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
from pathlib import Path
from typing import Callable


class PrivacyError(ValueError):
    """Raised when a path-redaction key or mode is invalid."""


def key_fingerprint(key: bytes) -> str:
    return hashlib.sha256(key).hexdigest()


def create_redaction_key() -> dict:
    key = secrets.token_bytes(32)
    return {
        "schema_version": "1.0",
        "purpose": "clfa-path-redaction",
        "key_base64": base64.b64encode(key).decode("ascii"),
        "fingerprint_sha256": key_fingerprint(key),
    }


def write_redaction_key(payload: dict, path: Path) -> Path:
    path = path.expanduser().resolve(strict=False)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    try:
        path.chmod(0o600)
    except OSError:
        pass
    return path


def decode_redaction_key(payload: dict) -> bytes:
    if not isinstance(payload, dict) or payload.get("purpose") != "clfa-path-redaction":
        raise PrivacyError("Invalid path-redaction key file.")
    try:
        key = base64.b64decode(payload["key_base64"], validate=True)
    except (KeyError, ValueError) as error:
        raise PrivacyError("Invalid path-redaction key encoding.") from error
    if len(key) != 32 or payload.get("fingerprint_sha256") != key_fingerprint(key):
        raise PrivacyError("Path-redaction key fingerprint mismatch.")
    return key


def load_redaction_key(path: Path) -> bytes:
    return decode_redaction_key(json.loads(path.read_text(encoding="utf-8")))


def path_encoder(mode: str, key: bytes | None = None) -> Callable[[str], str]:
    if mode == "relative":
        return lambda relative: relative
    if mode != "tokenized" or key is None:
        raise PrivacyError("Tokenized paths require a valid redaction key.")

    def encode(relative: str) -> str:
        digest = hmac.new(key, relative.encode("utf-8"), hashlib.sha256).hexdigest()
        return f"PATH-{digest}"

    return encode

