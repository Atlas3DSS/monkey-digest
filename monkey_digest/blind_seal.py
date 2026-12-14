# SPDX-License-Identifier: Apache-2.0
"""Fail-closed Blind Seal enforcement for Monkey Digest.

Defense-in-depth:
  1. Path gate (`is_blind_path` / `assert_non_blind_path`): rejects any path whose
     unresolved or resolved segments match forbidden blind prefixes before any
     open() or scandir() call touches the filesystem.
  2. Output gate (`assert_blind_safe_payload`): rejects any serialized JSON payload
     containing forbidden blind directory paths or optional canary tokens.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Iterable


class BlindSealViolation(RuntimeError):
    """Raised fail-closed whenever a blind-sealed path or token is encountered."""


FORBIDDEN_DIR_PREFIXES: tuple[str, ...] = (
    "fold3",
    "blind_eval",
    "blind_vault",
    "blind_exp",
    "blind_",
)

FORBIDDEN_SEGMENT_RE = re.compile(
    r"^(?:fold3|blind(?:$|[_.-])).*|.*(?:^|[_/-])(fold3|blind_eval|blind_vault|blind_exp[0-9a-z]*).*",
    re.IGNORECASE,
)

FORBIDDEN_OUTPUT_PATH_RE = re.compile(
    r"results/(?:fold3|blind_eval|blind_vault|blind_exp[0-9a-z]*|blind_)[A-Za-z0-9_.-]*",
    re.IGNORECASE,
)

UNBLINDED_PLOT_PNG_RE = re.compile(r"^fold3_[A-Za-z0-9_.-]+\.png$", re.IGNORECASE)


def parse_allowlist_env(raw: str | None = None) -> frozenset[str]:
    val = raw if raw is not None else os.environ.get("MONKEY_DIGEST_ALLOW_UNBLINDED", "")
    names = {tok.strip() for tok in val.split(",") if tok.strip()}
    return frozenset(names)


def _is_allowed_output_path(matched: str, allowlist: frozenset[str]) -> bool:
    if "/" not in matched or not allowlist:
        return False
    prefix, dir_name = matched.split("/", 1)
    if prefix.lower() != "results":
        return False
    if dir_name in allowlist:
        return True
    return dir_name.endswith(".") and dir_name[:-1] in allowlist


def is_blind_name(name: str, *, allowlist: frozenset[str] = frozenset()) -> bool:
    """Return True if a single path segment matches any forbidden blind seal pattern."""
    if name in allowlist:
        return False
    low = name.lower()
    if any(low.startswith(p) for p in FORBIDDEN_DIR_PREFIXES):
        return True
    return bool(FORBIDDEN_SEGMENT_RE.match(low))


def _parts_contain_blind(parts: tuple[str, ...], allowlist: frozenset[str]) -> bool:
    unblinded_idx: int | None = None
    for idx, part in enumerate(parts):
        if part in ("", "/", "."):
            continue
        if part in allowlist:
            unblinded_idx = idx
            continue
        if (
            unblinded_idx is not None
            and idx == unblinded_idx + 2
            and idx == len(parts) - 1
            and parts[unblinded_idx + 1] == "plots"
            and UNBLINDED_PLOT_PNG_RE.match(part)
            and "blind" not in part.lower()
        ):
            continue
        if is_blind_name(part, allowlist=allowlist):
            return True
    return False


def is_blind_path(
    path: str | os.PathLike[str],
    *,
    check_resolved: bool = True,
    allowlist: frozenset[str] = frozenset(),
) -> bool:
    """Return True if ANY segment of `path` (or its symlink target) is blind-sealed."""
    p = Path(path)
    if _parts_contain_blind(p.parts, allowlist):
        return True
    if check_resolved:
        try:
            resolved = p.resolve(strict=False)
            if _parts_contain_blind(resolved.parts, allowlist):
                return True
        except OSError:
            return True
    return False


def assert_non_blind_path(
    path: str | os.PathLike[str],
    *,
    allowlist: frozenset[str] = frozenset(),
) -> Path:
    """Fail closed if `path` or its symlink target touches a blind-sealed location."""
    if is_blind_path(path, check_resolved=True, allowlist=allowlist):
        raise BlindSealViolation(f"Blocked access to blind-sealed path: {Path(path).name}")
    return Path(path)


def redact_blind_path_mentions(
    text: str,
    *,
    allowlist: frozenset[str] = frozenset(),
) -> str:
    """Replace any stray literal `results/(fold3|blind_...)*` citations in non-blind prose."""
    return FORBIDDEN_OUTPUT_PATH_RE.sub(
        lambda m: m.group(0) if _is_allowed_output_path(m.group(0), allowlist) else "[SEALED_BLIND_REF]",
        text,
    )


def safe_read_text(
    path: str | os.PathLike[str],
    *,
    max_bytes: int = 2_000_000,
    allowlist: frozenset[str] = frozenset(),
) -> str:
    """Read UTF-8 text ONLY after passing non-blind path and symlink checks."""
    p = assert_non_blind_path(path, allowlist=allowlist)
    if p.is_symlink() and is_blind_path(os.readlink(p), check_resolved=True, allowlist=allowlist):
        raise BlindSealViolation(f"Blocked symlink into blind-sealed path: {p.name}")
    with open(p, "rb") as fh:
        raw = fh.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raw = raw[:max_bytes]
    return redact_blind_path_mentions(raw.decode("utf-8", errors="replace"), allowlist=allowlist)


def assert_blind_safe_payload(
    serialized_json: str,
    *,
    extra_forbidden_tokens: Iterable[str] = (),
    allowlist: frozenset[str] = frozenset(),
) -> None:
    """Layer-2 fail-closed output verification over serialized JSON payloads."""
    for m in FORBIDDEN_OUTPUT_PATH_RE.finditer(serialized_json):
        if not _is_allowed_output_path(m.group(0), allowlist):
            raise BlindSealViolation(f"Blind-sealed path reference leaked into payload: {m.group(0)}")
    for tok in extra_forbidden_tokens:
        if tok and tok in serialized_json:
            raise BlindSealViolation("Forbidden blind canary token leaked into payload")
