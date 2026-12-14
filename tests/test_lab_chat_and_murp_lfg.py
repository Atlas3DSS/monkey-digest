# SPDX-License-Identifier: Apache-2.0
"""Tests for Lab-Partner Chat (monkey-digest-chat/v1) and EXP3Q Murp-LFG tripwires."""

from __future__ import annotations

import hashlib
import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from monkey_digest.lab_chat import SessionEphemeralBrine, run_exp3q_murp_tripwires
from monkey_digest.server import MonkeyDigestServer


def _post(url: str, body: bytes, headers: dict[str, str] | None = None) -> tuple[int, dict]:
    hdrs = {"Content-Type": "application/json"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=body, headers=hdrs, method="POST")
    try:
        with urllib.request.urlopen(req) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


class TestLabChatAndMurpLFG(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.td = Path(self._td.name)
        self.root = self.td / "results"
        self.root.mkdir()
        d1 = self.root / "exp3p_kv_falsification_demo"
        d1.mkdir()
        top_md = (
            "# EXP3P KV Falsification Demo\n\n"
            "- **Verdict:** `KILLED`\n\n"
            "## Findings\n\n"
            "At 2.5% KV retention, CF-Witness beta=1 drops to 54/64 (-15.62 pp, p_holm=0.0195) "
            "while plain H2O-trueQ + Q4_0 holds 64/64.\n\n"
            "## What We Cannot Say\n\n"
            "Evaluates 3.4K single-token recall only; does not test 128K multi-turn generation.\n"
        )
        (d1 / "TOP_PAGE_SUMMARY.md").write_text(top_md, encoding="utf-8")
        h = hashlib.sha256(top_md.encode("utf-8")).hexdigest()
        (d1 / "SHA256SUMS.txt").write_text(f"{h}  TOP_PAGE_SUMMARY.md\n", encoding="utf-8")

        self.srv = MonkeyDigestServer(
            ("127.0.0.1", 0),
            roots=[self.root],
            state_dir=self.td / "srv_state",
            scratchpad_dir=self.td / "isolated_sp",
        )
        self.port = self.srv.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        self.th = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.th.start()

    def tearDown(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()
        self._td.cleanup()

    def test_chat_modes_and_grounded_citations(self) -> None:
        with urllib.request.urlopen(f"{self.base}/api/chat/modes") as r:
            self.assertEqual(r.status, 200)
            modes = json.loads(r.read())
            self.assertEqual({m["id"] for m in modes["modes"]}, {"off", "murp_sparse_poke", "strict_h0_skeptic"})

        # Mode 'off': empty lfg_tripwires & pokes, pinned context, SHA-256 citations
        st, resp = _post(
            f"{self.base}/api/chat",
            json.dumps(
                {
                    "message": "What happened to H2O-trueQ at 2.5% KV?",
                    "stack_id": "exp3p_kv_falsification_demo",
                    "layer": "top",
                    "lfg_mode": "off",
                }
            ).encode("utf-8"),
        )
        self.assertEqual(st, 200)
        self.assertEqual(resp["schema"], "monkey-digest-chat/v1")
        self.assertEqual(resp["backend_mode"], "extractive_offline_0nn")
        self.assertEqual(resp["lfg_tripwires"], [])
        self.assertEqual(resp["pokes"], [])
        self.assertEqual(resp["context_pinned"]["stack_id"], "exp3p_kv_falsification_demo")
        self.assertTrue(len(resp["citations"]) >= 1)
        self.assertEqual(len(resp["citations"][0]["file_sha256"]), 64)
        self.assertFalse(resp["certifies_zero_unknowns"])

        # Mode 'murp_sparse_poke': fires T2_WHEEL_BRINE on CF-Witness without mutating answer_markdown
        st2, resp2 = _post(
            f"{self.base}/api/chat",
            json.dumps(
                {
                    "message": "Should we deploy CF-Witness in production?",
                    "stack_id": "exp3p_kv_falsification_demo",
                    "lfg_mode": "murp_sparse_poke",
                }
            ).encode("utf-8"),
        )
        self.assertEqual(st2, 200)
        self.assertTrue(any(p["tripwire_id"] == "T2_WHEEL_BRINE" for p in resp2["pokes"]))
        self.assertTrue(any(tw["id"] == "T2_WHEEL_BRINE" and tw["non_destructive"] for tw in resp2["lfg_tripwires"]))
        self.assertLess(resp2["tripwire_summary"]["elapsed_ms"], 10.0)
        self.assertGreaterEqual(resp2["tripwire_summary"]["t2b_ephemeral_entries"], 1)

        # Mode 'strict_h0_skeptic': leads with What We Cannot Say
        st3, resp3 = _post(
            f"{self.base}/api/chat",
            json.dumps(
                {
                    "message": "Summarize results",
                    "stack_id": "exp3p_kv_falsification_demo",
                    "lfg_mode": "strict_h0_skeptic",
                }
            ).encode("utf-8"),
        )
        self.assertEqual(st3, 200)
        self.assertIn("What We Cannot Say", resp3["answer_markdown"])

    def test_security_guards_blind_403_a07_depth_400_body_413_csrf_403(self) -> None:
        # Blind-sealed stack_id -> HTTP 403
        st, _ = _post(
            f"{self.base}/api/chat",
            json.dumps({"message": "leak", "stack_id": "fold3_clean_survivors_20261213", "lfg_mode": "off"}).encode(),
        )
        self.assertEqual(st, 403)

        # A07 2000-level deep nesting bomb -> HTTP 400
        bomb = ('{"message":"x","a":' + "[" * 200 + "1" + "]" * 200 + "}").encode("utf-8")
        st_bomb, resp_bomb = _post(f"{self.base}/api/chat", bomb)
        self.assertEqual(st_bomb, 400)
        self.assertEqual(resp_bomb["error"], "json_depth_exceeded")

        # Non-RFC8259 NaN -> HTTP 400
        st_nan, _ = _post(f"{self.base}/api/chat", b'{"message":"hi","x":NaN}')
        self.assertEqual(st_nan, 400)

        # Payload > 32 KiB -> HTTP 413
        big = json.dumps({"message": "a" * 35000}).encode("utf-8")
        st_big, _ = _post(f"{self.base}/api/chat", big)
        self.assertEqual(st_big, 413)

        # Untrusted cross-origin CSRF -> HTTP 403
        st_csrf, _ = _post(
            f"{self.base}/api/chat",
            b'{"message":"hi"}',
            headers={"Origin": "https://evil.example"},
        )
        self.assertEqual(st_csrf, 403)

    def test_t2b_promotion_ratchet_and_t1_t3_tripwires(self) -> None:
        brine = SessionEphemeralBrine()
        tws, pokes, summary = run_exp3q_murp_tripwires(
            message="check",
            answer_markdown="This isn't caching — it's a rock-solid breakthrough! [C99]",
            citations=[],
            edition={"edition_id": "ed-test", "stacks": []},
            lfg_mode="murp_sparse_poke",
            ephemeral_brine=brine,
        )
        ids = {p["tripwire_id"] for p in pokes}
        self.assertIn("T1_LEDGER_FRAME", ids)
        self.assertIn("T3_MONKEY_SUTTON_FART", ids)
        self.assertFalse(brine.record_post_failure_win("[C99]", "ed-test"))  # 1st win stays ephemeral
        self.assertTrue(brine.record_post_failure_win("[C99]", "ed-test"))   # >=2nd win promotes


if __name__ == "__main__":
    unittest.main()
