# SPDX-License-Identifier: Apache-2.0
"""Strict RFC-8259 JSON, A07 nesting-depth cap, Host/Origin CSRF, and SSRF guards."""

from __future__ import annotations

import ipaddress
import json
from typing import Any
from urllib.parse import urlparse

MAX_JSON_DEPTH = 64
MAX_MUTATION_BODY_BYTES = 32 * 1024  # 32 KiB


class HttpSafetyError(ValueError):
    """Structured HTTP validation error carrying an exact HTTP status code."""

    def __init__(self, status: int, code: str, detail: str) -> None:
        super().__init__(detail)
        self.status = status
        self.code = code
        self.detail = detail


def validate_json_depth_iterative(text: str, max_depth: int = MAX_JSON_DEPTH) -> None:
    """O(1)-stack iterative JSON nesting depth check (closes A07 deep nesting bomb)."""
    if not text:
        raise HttpSafetyError(400, "empty_json", "Empty JSON body.")
    if text.startswith("\ufeff"):
        raise HttpSafetyError(400, "bom_forbidden", "UTF-8 BOM is forbidden in JSON payloads.")
    depth = 0
    in_str = False
    esc = False
    for idx, ch in enumerate(text):
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
            esc = False
        elif ch in ("{", "["):
            depth += 1
            if depth > max_depth:
                raise HttpSafetyError(
                    400,
                    "json_depth_exceeded",
                    f"JSON nesting depth exceeds maximum allowed limit ({max_depth}).",
                )
        elif ch in ("}", "]"):
            if depth == 0:
                raise HttpSafetyError(400, "unmatched_bracket", f"Unmatched closing JSON bracket at index {idx}.")
            depth -= 1


def _reject_nonstandard_constant(token: str) -> Any:
    raise HttpSafetyError(400, "non_rfc8259_constant", f"RFC-8259 forbids JSON constant: {token}")


def parse_strict_json_bytes(raw: bytes, *, max_bytes: int = MAX_MUTATION_BODY_BYTES, allow_empty_object: bool = False) -> dict[str, Any]:
    """Parse an HTTP JSON object body under RFC-8259, A07 depth<=64, and byte-cap limits."""
    if len(raw) > max_bytes:
        raise HttpSafetyError(413, "payload_too_large", f"Request body exceeds {max_bytes} bytes.")
    if not raw or not raw.strip():
        if allow_empty_object:
            return {}
        raise HttpSafetyError(400, "empty_json", "Expected non-empty JSON object body.")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise HttpSafetyError(400, "invalid_utf8", f"Request body is not valid UTF-8: {exc}") from exc
    validate_json_depth_iterative(text, MAX_JSON_DEPTH)
    try:
        parsed = json.loads(text, parse_constant=_reject_nonstandard_constant)
    except HttpSafetyError:
        raise
    except json.JSONDecodeError as exc:
        raise HttpSafetyError(400, "invalid_json", f"Invalid JSON: {exc.msg}") from exc
    if not isinstance(parsed, dict):
        raise HttpSafetyError(400, "expected_object", "JSON root must be an object.")
    return parsed


def is_local_or_private_host(host: str) -> bool:
    """Return True only for loopback, RFC-1918 LAN, Tailscale CGNAT 100.64/10, or IPv6 ULA/loopback."""
    h = host.strip().lower().strip("[]")
    if not h:
        return False
    if h in ("localhost", "127.0.0.1", "::1"):
        return True
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return False
    if ip.is_loopback or ip.is_private:
        return True
    if isinstance(ip, ipaddress.IPv4Address):
        cgnat = ipaddress.ip_network("100.64.0.0/10")
        if ip in cgnat:
            return True
    return False


def is_safe_local_http_url(url: str) -> bool:
    """Validate an http(s) URL targets only loopback/LAN/Tailscale hosts (SSRF guard)."""
    try:
        parsed = urlparse(url)
    except ValueError:
        return False
    if parsed.scheme not in ("http", "https"):
        return False
    if not parsed.hostname:
        return False
    return is_local_or_private_host(parsed.hostname)


def validate_mutation_host_origin(host_header: str | None, origin_header: str | None) -> None:
    """Validate Host and Origin headers on mutating routes (POST/DELETE)."""
    if not host_header:
        raise HttpSafetyError(400, "missing_host", "Missing Host header.")
    host_only = host_header.strip()
    if host_only.startswith("["):
        end = host_only.find("]")
        hostname = host_only[1:end] if end != -1 else host_only
    else:
        hostname = host_only.split(":", 1)[0]
    if not is_local_or_private_host(hostname):
        raise HttpSafetyError(403, "untrusted_host", f"Host '{hostname}' is outside allowed local/LAN scope.")

    if origin_header:
        orig = origin_header.strip()
        if orig.lower() == "null":
            raise HttpSafetyError(403, "untrusted_origin", "Opaque 'null' Origin is rejected on mutating routes.")
        parsed = urlparse(orig)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise HttpSafetyError(403, "untrusted_origin", "Malformed Origin header.")
        if parsed.hostname.lower() == "appassets.androidplatform.net" and parsed.scheme == "https":
            return
        if not is_local_or_private_host(parsed.hostname):
            raise HttpSafetyError(403, "untrusted_origin", f"Cross-origin request rejected: {parsed.hostname}")
        if parsed.netloc.lower() != host_header.strip().lower():
            raise HttpSafetyError(403, "origin_host_mismatch", "Origin netloc does not match Host header.")
