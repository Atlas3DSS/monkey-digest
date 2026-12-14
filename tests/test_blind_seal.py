# SPDX-License-Identifier: Apache-2.0
"""Self-contained Blind Seal & HTTP isolation tests for Monkey Digest."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from monkey_digest.blind_seal import BlindSealViolation, assert_blind_safe_payload, is_blind_path
from monkey_digest.compile_digest import compile_digest
from monkey_digest.server import MonkeyDigestServer


def _make_sealed_stack(root: Path, name: str, top_md: str, l5_md: str = "# L5\nRaw receipt.\n") -> Path:
    d = root / name
    d.mkdir(parents=True, exist_ok=True)
    (d / "TOP_PAGE_SUMMARY.md").write_text(top_md, encoding="utf-8")
    (d / "L5_PROVENANCE.md").write_text(l5_md, encoding="utf-8")
    lines = []
    for p in sorted(d.glob("*.md")):
        h = hashlib.sha256(p.read_bytes()).hexdigest()
        lines.append(f"{h}  {p.name}")
    (d / "SHA256SUMS.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return d


class TestBlindSealAndDigest(unittest.TestCase):
    def test_blind_paths_blocked_and_symlink_escape_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "results"
            root.mkdir()
            canary = "BLIND_SECRET_CANARY_991188"
            blind_dir = root / "fold3_secret_eval"
            blind_dir.mkdir()
            (blind_dir / "TOP_PAGE_SUMMARY.md").write_text(f"# Secret\n{canary}\n", encoding="utf-8")
            os.symlink(blind_dir, root / "harmless_symlink_escape")

            _make_sealed_stack(
                root,
                "exp_clean_demo_20261214",
                (
                    "# Demo Clean Stack\n\n"
                    "## Primary Researchers Credited First\n\n"
                    "We credit Kaplan (1989) and Holm (1979).\n\n"
                    "- **Verdict:** `SURVIVED`\n\n"
                    "This clean experiment tests deterministic arithmetic checks across 64 inputs without regressions.\n\n"
                    "## What We Cannot Say\n\n"
                    "Does not certify behavior outside 64 synthetic inputs (`certifies_zero_unknowns: false`).\n"
                ),
            )

            ed = compile_digest([root], extra_forbidden_tokens=[canary])
            self.assertEqual(ed["publication_name"], "Monkey Digest")
            self.assertEqual(ed["schema"], "atlas-lab-edition/v1")
            self.assertEqual([s["id"] for s in ed["stacks"]], ["exp_clean_demo_20261214"])
            self.assertGreaterEqual(ed["blind_seal_policy"]["skipped_blind_dir_count"], 2)
            self.assertNotIn(canary, json.dumps(ed))
            st = ed["stacks"][0]
            self.assertTrue(st["sha256_verified"])
            self.assertIsNotNone(st["primary_credits"])
            self.assertNotIn("Primary Researchers Credited First", st["layers"]["top"]["display_markdown"])
            self.assertTrue(50 <= len(st["why_it_might_matter"].split()) <= 150)

            with self.assertRaises(BlindSealViolation):
                assert_blind_safe_payload(json.dumps({"ref": "results/fold3_secret_eval/top.md"}))

    def test_http_blind_403_and_sip_undo(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "results"
            root.mkdir()
            _make_sealed_stack(
                root,
                "exp_clean_demo",
                "# Demo\n\n- **Verdict:** `SURVIVED`\n\nMeasured baseline.\n\n## What We Cannot Say\n\nBounded scope.\n",
            )
            srv = MonkeyDigestServer(
                ("127.0.0.1", 0),
                roots=[root],
                state_dir=Path(td) / "srv_state",
                scratchpad_dir=Path(td) / "isolated_sp",
            )
            port = srv.server_address[1]
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            try:
                base = f"http://127.0.0.1:{port}"
                # Blind stack L5 returns HTTP 403
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(f"{base}/api/stack/fold3_secret/l5")
                self.assertEqual(ctx.exception.code, 403)

                # Mark sip -> Undo sip works atomically
                req_mark = urllib.request.Request(f"{base}/api/mark-sip", data=b"{}", method="POST")
                with urllib.request.urlopen(req_mark) as r:
                    self.assertEqual(r.status, 200)
                    self.assertIsNotNone(json.loads(r.read())["last_sip_utc"])

                req_undo = urllib.request.Request(f"{base}/api/undo-sip", data=b"{}", method="POST")
                with urllib.request.urlopen(req_undo) as r:
                    self.assertEqual(r.status, 200)
                    self.assertIsNone(json.loads(r.read())["restored_last_sip_utc"])
            finally:
                srv.shutdown()
                srv.server_close()


if __name__ == "__main__":
    unittest.main()
