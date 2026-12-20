# SPDX-License-Identifier: Apache-2.0
"""Verify catalog.json structure, hash formats, and parity with README.md."""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
HEX40 = re.compile(r"^[0-9a-f]{40}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")


class TestPublishedDigestCatalog(unittest.TestCase):
    def test_catalog_schema_and_readme_parity(self) -> None:
        catalog_path = REPO_ROOT / "catalog.json"
        readme_text = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        data = json.loads(catalog_path.read_text(encoding="utf-8"))

        self.assertEqual(data["schema_version"], "monkey-digest-catalog/v1")
        self.assertEqual(data["hub_repository"], "Atlas3DSS/monkey-digest")
        self.assertIs(data["certifies_zero_unknowns"], False)

        editions = data["editions"]
        self.assertGreaterEqual(len(editions), 3)
        seen_ids: set[str] = set()
        for entry in editions:
            eid = entry["id"]
            self.assertNotIn(eid, seen_ids)
            seen_ids.add(eid)
            self.assertEqual(entry["layers"], ["L0", "L1", "L2", "L3", "L4", "L5"])
            self.assertRegex(entry["commit_sha"], HEX40)
            self.assertRegex(entry["sha256sums_sha256"], HEX64)
            self.assertGreater(entry["sha256sums_count"], 0)
            self.assertEqual(entry["tests_passed"], entry["tests_total"])
            self.assertIn(entry["url"], readme_text)
            self.assertIn(entry["commit_sha"][:7], readme_text)

            pvft = entry["companion_pvft"]
            self.assertRegex(pvft["commit_sha"], HEX40)
            self.assertRegex(pvft["sha256sums_sha256"], HEX64)
            self.assertGreater(pvft["sha256sums_count"], 0)
            self.assertEqual(pvft["tests_passed"], pvft["tests_total"])
            self.assertIn(pvft["url"], readme_text)
            self.assertIn(pvft["commit_sha"][:7], readme_text)


if __name__ == "__main__":
    unittest.main()
