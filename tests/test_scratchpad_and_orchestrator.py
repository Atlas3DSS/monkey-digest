# SPDX-License-Identifier: Apache-2.0
"""Tests for strictly isolated Scratchpad & Pluggable Zero-SB Orchestrator Adapter."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from monkey_digest.scratchpad import RECORD_CLASSIFICATION, assert_scratchpad_isolated
from monkey_digest.server import MonkeyDigestServer


def _req(url: str, method: str = "GET", body: bytes | None = None) -> tuple[int, dict]:
    hdrs = {"Content-Type": "application/json"} if body is not None else {}
    req = urllib.request.Request(url, data=body, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


class TestScratchpadAndOrchestrator(unittest.TestCase):
    def test_storage_isolation_rejects_repo_evidence_and_ferm_paths(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        with self.assertRaises(ValueError):
            assert_scratchpad_isolated(repo_root / "scratchpad")
        with self.assertRaises(ValueError):
            assert_scratchpad_isolated(Path("/tmp/ferm_ethnography_logs/scratch"))
        with self.assertRaises(ValueError):
            assert_scratchpad_isolated(Path("/tmp/experiments/kernals/scratch"))
        with tempfile.TemporaryDirectory() as td:
            forbidden_root = Path(td) / "my_results"
            with self.assertRaises(ValueError):
                assert_scratchpad_isolated(forbidden_root / "notes", forbidden_roots=[forbidden_root])

    def test_scratchpad_crud_promote_and_spinoff_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "results"
            root.mkdir()
            sp_dir = Path(td) / "user_state_scratch"
            srv = MonkeyDigestServer(
                ("127.0.0.1", 0),
                roots=[root],
                state_dir=Path(td) / "srv_state",
                scratchpad_dir=sp_dir,
                orchestrator_adapter="local_json_export",
            )
            port = srv.server_address[1]
            base = f"http://127.0.0.1:{port}"
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            try:
                # Orchestrator status defaults to zero-SB local_json_export
                st_o, orch = _req(f"{base}/api/orchestrator/status")
                self.assertEqual(st_o, 200)
                self.assertEqual(orch["adapter"], "local_json_export")
                self.assertTrue(orch["zero_sb_default"])
                self.assertTrue(orch["requires_explicit_click"])

                # Add scratchpad note -> stamped NOT_PROJECT_EVIDENCE
                st_add, added = _req(
                    f"{base}/api/scratchpad",
                    method="POST",
                    body=json.dumps({"text": "Test 4K GDN decay gate quantization sensitivity", "tags": ["gdn"]}).encode(),
                )
                self.assertEqual(st_add, 201)
                item = added["item"]
                self.assertEqual(item["record_classification"], RECORD_CLASSIFICATION)
                self.assertFalse(item["admissible_as_evidence"])
                self.assertTrue(item["ferm_isolated"])
                self.assertTrue(item["storage_isolated"])
                iid = item["id"]

                # GET /api/scratchpad lists item with ferm_isolated=true
                st_ls, listed = _req(f"{base}/api/scratchpad")
                self.assertEqual(st_ls, 200)
                self.assertTrue(listed["ferm_isolated"])
                self.assertEqual(len(listed["items"]), 1)

                # Promote to Candidate PVF-T Draft
                st_p, prom = _req(f"{base}/api/scratchpad/{iid}/promote-draft", method="POST", body=b"{}")
                self.assertEqual(st_p, 200)
                self.assertEqual(prom["status"], "UNVERIFIED_DRAFT_ONLY")
                self.assertEqual(len(prom["skeleton_sha256"]), 64)
                self.assertFalse(prom["certifies_zero_unknowns"])

                # Spinoff WITHOUT confirm_spinoff=true -> HTTP 400 fail-closed
                st_nc, _ = _req(
                    f"{base}/api/scratchpad/{iid}/spinoff-skeleton",
                    method="POST",
                    body=json.dumps({"confirm_spinoff": False}).encode(),
                )
                self.assertEqual(st_nc, 400)

                # Spinoff WITH submit_to_orchestrator=true when zero-SB local_json_export -> HTTP 409 (no silent fallback)
                st_409, _ = _req(
                    f"{base}/api/scratchpad/{iid}/spinoff-skeleton",
                    method="POST",
                    body=json.dumps({"confirm_spinoff": True, "submit_to_orchestrator": True}).encode(),
                )
                self.assertEqual(st_409, 409)

                # Spinoff local JSON/MD export WITH confirm_spinoff=true -> HTTP 200 + filename_hint + sha256
                st_ok, spin = _req(
                    f"{base}/api/scratchpad/{iid}/spinoff-skeleton",
                    method="POST",
                    body=json.dumps({"confirm_spinoff": True, "project_slug": "gdn-decay-check"}).encode(),
                )
                self.assertEqual(st_ok, 200)
                self.assertFalse(spin["submitted"])
                self.assertIn("gdn-decay-check", spin["filename_hint"])
                self.assertEqual(len(spin["skeleton_sha256"]), 64)
                self.assertFalse(spin["skeleton"]["certifies_zero_unknowns"])

                # POST /delete alias works (WebView parity)
                st_del, dresp = _req(f"{base}/api/scratchpad/{iid}/delete", method="POST", body=b"{}")
                self.assertEqual(st_del, 200)
                self.assertEqual(dresp["deleted_id"], iid)

                # Add + DELETE verb also works
                _, added2 = _req(f"{base}/api/scratchpad", method="POST", body=json.dumps({"text": "note 2"}).encode())
                st_del2, _ = _req(f"{base}/api/scratchpad/{added2['item']['id']}", method="DELETE")
                self.assertEqual(st_del2, 200)
            finally:
                srv.shutdown()
                srv.server_close()


if __name__ == "__main__":
    unittest.main()
