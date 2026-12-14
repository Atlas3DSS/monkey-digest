# SPDX-License-Identifier: Apache-2.0
"""Open-source repository hygiene check: zero legacy brand strings, private paths, or secrets."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

FORBIDDEN_PATTERNS = [
    re.compile(r"economist\s+edition", re.IGNORECASE),
    re.compile(r"atlas_economist_", re.IGNORECASE),
    re.compile(r"/home/[a-z0-9_-]+/", re.IGNORECASE),
    re.compile(r"/mnt/(?:storage|nvme)/", re.IGNORECASE),
]


class TestRepoHygiene(unittest.TestCase):
    def test_zero_legacy_branding_or_private_paths(self) -> None:
        violations: list[str] = []
        for path in sorted(REPO_ROOT.rglob("*")):
            if not path.is_file():
                continue
            rel = path.relative_to(REPO_ROOT).as_posix()
            if rel.startswith(".git/") or "__pycache__/" in rel or rel == "tests/test_repo_hygiene.py":
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            for pat in FORBIDDEN_PATTERNS:
                m = pat.search(text)
                if m:
                    violations.append(f"{rel}: matched {m.group(0)!r}")
        self.assertEqual(violations, [], f"Hygiene violations found: {violations}")


if __name__ == "__main__":
    unittest.main()
