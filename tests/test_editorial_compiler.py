# SPDX-License-Identifier: Apache-2.0
"""Editorial contracts shared by the standalone compiler and the live server."""

import contextlib
import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from monkey_digest.compile_digest import compile_digest, infer_verdict, main
from monkey_digest.server import MonkeyDigestServer


class TestEditorialCompiler(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.dossier = self.root / "field_guide"
        self.dossier.mkdir()
        self.top = self.dossier / "TOP_PAGE_SUMMARY.md"
        self.top.write_text("# Field Guide\n\nThe field trial has no overall verdict.\n")
        for n in range(1, 6):
            (self.dossier / f"L{n}_NOTES.md").write_text(f"# Layer {n}\n\nObservations from trial {n}.\n")
        (self.dossier / "summary_machine.json").write_text("{}\n")
        self.sums = self.dossier / "SHA256SUMS.txt"
        self.register = self.root / "receipts.json"
        self.write_manifest()

    def write_manifest(self):
        files = [p for p in sorted(self.dossier.iterdir()) if p.is_file() and p != self.sums]
        self.sums.write_text("".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n" for p in files))

    def stack(self, **kwargs):
        return compile_digest([], direct_stack_dirs=[self.dossier], **kwargs)["stacks"][0]

    def receipt(self):
        return {
            "sha256sums_sha256": hashlib.sha256(self.sums.read_bytes()).hexdigest(),
            "author_ne_auditor": True,
            "verdict": "PASS",
            "crit_count": 0,
            "mod_count": 0,
        }

    def write_receipt(self, receipt):
        self.register.write_text(json.dumps({self.dossier.name: receipt}))

    def test_intact_seven_files_do_not_seal_or_supply_a_verdict(self):
        stack = self.stack()
        self.assertEqual(stack["integrity_status"], "SHA256 OK (7/7)")
        self.assertEqual(stack["sha256_counts"], "7/7")
        self.assertIs(stack["sha256_verified"], True)
        self.assertEqual(stack["sha256sums_sha256"], hashlib.sha256(self.sums.read_bytes()).hexdigest())
        self.assertEqual((stack["verdict"], stack["audit_status"]), ("IN_AUDIT", "IN_AUDIT"))

    def test_explicit_verdict_and_provisional_statuses(self):
        for label in ("IN_AUDIT", "PENDING", "UNMEASURED", "SURVIVED_PENDING_VALIDATION"):
            with self.subTest(label=label):
                self.assertEqual(infer_verdict("pass", "", {"verdict": "SURVIVED", "status": label}), "IN_AUDIT")
                self.assertEqual(infer_verdict("pass", f"**Verdict:** {label}", None), "IN_AUDIT")
        self.assertEqual(infer_verdict("pass", "- **Verdict:** `SURVIVED`", None), "SURVIVED")
        self.assertEqual(infer_verdict("pass", "A component passed its own test.", None), "IN_AUDIT")
        self.assertEqual(infer_verdict("pass", "```text\nVerdict: PASS\n```", None), "IN_AUDIT")
        self.assertEqual(infer_verdict("pass", "", {"verdict": "NOT SURVIVED"}), "IN_AUDIT")
        self.assertEqual(infer_verdict("pass", "", {"verdict": "PARTIAL_BOUNDED_SURVIVAL"}), "MIXED")
        self.assertEqual(infer_verdict("pass", "", {"verdict": "SURVIVED_BOUNDED"}), "MIXED")
        self.assertEqual(infer_verdict("pass", "", {"verdict": "PASS_IF_VALIDATED"}), "IN_AUDIT")
        self.assertEqual(infer_verdict("pass", "", {"verdict": "FALSIFIED"}), "KILLED")

    def test_receipt_binds_current_manifest_and_all_rendered_layers(self):
        self.write_receipt(self.receipt())
        self.assertEqual(self.stack(audit_receipts=self.register)["audit_status"], "SEALED")
        self.top.write_text("# Updated field guide\n")
        stack = self.stack(audit_receipts=self.register)
        self.assertEqual(stack["audit_status"], "IN_AUDIT")
        self.assertEqual(stack["integrity_status"], "SHA_MISMATCH (6/7)")

        self.write_manifest()
        stack = self.stack(audit_receipts=self.register)
        self.assertEqual(stack["audit_status"], "IN_AUDIT")
        self.assertEqual(stack["integrity_status"], "SHA256 OK (7/7)")

        self.sums.write_text(next(line for line in self.sums.read_text().splitlines(True) if "L1_" in line))
        self.write_receipt(self.receipt())
        stack = self.stack(audit_receipts=self.register)
        self.assertEqual(stack["integrity_status"], "SHA256 OK (1/1)")
        self.assertEqual(stack["audit_status"], "IN_AUDIT")
        self.sums.unlink()
        self.assertEqual(self.stack(audit_receipts=self.register)["integrity_status"], "UNVERIFIED (no SHA256SUMS)")

    def test_clearance_requires_independence_explicit_pass_and_integer_zero_counts(self):
        valid = self.receipt()
        for changes in (
            {"author_ne_auditor": False}, {"author_ne_auditor": 1}, {"auditor_id": "Lead", "author_id": "lead"},
            {"crit_count": 1}, {"crit_count": False}, {"mod_count": 1}, {"mod_count": 0.0}, {"verdict": "PENDING"},
        ):
            with self.subTest(changes=changes):
                self.write_receipt({**valid, **changes})
                self.assertEqual(self.stack(audit_receipts=self.register)["audit_status"], "IN_AUDIT")
        for key in valid:
            with self.subTest(missing=key):
                self.write_receipt({k: v for k, v in valid.items() if k != key})
                self.assertEqual(self.stack(audit_receipts=self.register)["audit_status"], "IN_AUDIT")
        self.write_receipt(valid)
        self.register.write_text(self.register.read_text().replace('"crit_count": 0', '"crit_count": 1, "crit_count": 0'))
        self.assertEqual(self.stack(audit_receipts=self.register)["audit_status"], "IN_AUDIT")
        self.register.write_text("[]")
        self.assertEqual(self.stack(audit_receipts=self.register)["audit_status"], "IN_AUDIT")

    def test_authored_108_word_lead_survives_once_in_root_and_branch(self):
        sentence = "One pressure reading alone cannot tell us why the valve stayed closed."
        lead = sentence + "\n\n" + " ".join([sentence] * 8)
        self.assertEqual(len(lead.split()), 108)
        source = (
            "# Field Guide\n\n## Primary Credits and Prior Art\n\nValve team.\n\n"
            f"## Why It Might Matter\n\n{lead}\n\n## What We Cannot Say\n\nPressure was unmeasured.\n"
        )
        self.top.write_text(source)
        branch = self.dossier / "q1"
        branch.mkdir()
        (branch / self.top.name).write_text(source)
        self.write_manifest()
        stack = self.stack()
        for view in (stack, stack["branches"][0]):
            top = view["layers"]["top"]
            self.assertEqual(top["markdown"], source)
            self.assertEqual(view["why_it_might_matter"], lead)
            self.assertNotIn("Why It Might Matter", top["display_markdown"])
            self.assertNotIn(sentence, top["display_markdown"])
            self.assertIn("What We Cannot Say", top["display_markdown"])
            self.assertIn("Valve team.", view["primary_credits"]["markdown"])

    def test_fallback_lead_uses_the_verified_dossier_status(self):
        branch_top = self.dossier / "q1" / self.top.name
        branch_top.parent.mkdir()
        branch_top.write_text("# Trial details\n\nThe valve passed its pressure check.\n")
        with self.sums.open("a") as manifest:
            digest = hashlib.sha256(branch_top.read_bytes()).hexdigest()
            manifest.write(f"{digest}  q1/{self.top.name}\n")

        unsealed = self.stack()
        self.write_receipt(self.receipt())
        sealed = self.stack(audit_receipts=self.register)
        self.assertEqual((sealed["audit_status"], sealed["verdict"]), ("SEALED", "IN_AUDIT"))
        for view in (unsealed, unsealed["branches"][0]):
            self.assertIn("under review", view["why_it_might_matter"])
        for view in (sealed, sealed["branches"][0]):
            lead = view["why_it_might_matter"]
            self.assertIn("judgments for individual components", lead)
            self.assertNotIn("under review", lead)

    def test_lead_fallback_preserves_sentence_boundaries_and_off_budget_source(self):
        long_sentence = "The valve " + "remained " * 160 + "closed."
        self.top.write_text("# Field guide\n\n" + long_sentence + "\n")
        strip = self.stack()["why_it_might_matter"]
        self.assertTrue(50 <= len(strip.split()) <= 150)
        self.assertNotIn("remained", strip)
        self.top.write_text("# Field guide\n\n## Why It Might Matter\n\nA short authored note.\n")
        stack = self.stack()
        self.assertEqual(stack["why_it_might_matter"], "")
        self.assertIn("A short authored note.", stack["layers"]["top"]["display_markdown"])

    def test_desk_retains_first_three_primary_choices_and_one_secondary(self):
        choices = [{"id": n} for n in range(6)]
        for count in (0, 2, 4, 6):
            with self.subTest(count=count):
                result = compile_digest([], on_your_desk=choices[:count])
                shown = result["morning_briefing"]["on_your_desk_max5"]
                self.assertEqual([c["id"] for c in shown], list(range(min(count, 4))))
                self.assertEqual([c["choice_role"] for c in shown], (["primary"] * 3 + ["secondary"])[:count])
        self.assertTrue(all("choice_role" not in c for c in choices))

    def test_compiler_cli_and_server_refresh_use_the_external_register(self):
        self.write_receipt(self.receipt())
        output = self.root / "edition.json"
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(["--direct-dir", str(self.dossier), "--audit-receipts", str(self.register),
                                   "--out", str(output)]), 0)
        self.assertEqual(json.loads(output.read_text())["stacks"][0]["audit_status"], "SEALED")
        with MonkeyDigestServer(("127.0.0.1", 0), roots=[], direct_stack_dirs=[self.dossier],
                                audit_receipts=self.register, state_dir=self.root / "state",
                                scratchpad_dir=self.root / "scratch") as server:
            self.assertEqual(server.edition["stacks"][0]["audit_status"], "SEALED")
            self.register.write_text("{}")
            self.assertEqual(server.refresh_edition()["stacks"][0]["audit_status"], "IN_AUDIT")
