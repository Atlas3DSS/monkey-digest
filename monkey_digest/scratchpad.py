# SPDX-License-Identifier: Apache-2.0
"""Strictly isolated 'Ongoing Thoughts / Maybe-PVFT' Scratchpad & Pluggable Orchestrator Adapter.

Hard isolation invariants:
  - Storage path MUST reside outside the git repository, outside any dossier
    roots, and outside any FERM/chemistry/ethnographic log directories.
  - Every entry is unconditionally stamped:
      record_classification = "NOT_PROJECT_EVIDENCE / RAW_IDEA_SCRATCHPAD"
      admissible_as_evidence = False
      ferm_isolated = True
      storage_isolated = True
      certifies_zero_unknowns = False
  - Pluggable Orchestrator Adapter defaults to zero-SB `local_json_export`
    (external users require zero Switchboard). Optional `switchboard_cli` or
    `http_webhook` adapters fire ONLY on explicit user click with
    `confirm_spinoff === True` and fail closed (`HTTP 409`) if unavailable.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
import shutil
import subprocess
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Any

from monkey_digest.http_safety import HttpSafetyError, is_safe_local_http_url

SCRATCHPAD_SCHEMA = "monkey-digest-scratchpad/v1"
ORCHESTRATOR_SCHEMA = "monkey-digest-orchestrator/v1"
SKELETON_SCHEMA = "fmlrm-pvft-charter-skeleton/v1"
RECORD_CLASSIFICATION = "NOT_PROJECT_EVIDENCE / RAW_IDEA_SCRATCHPAD"

FORBIDDEN_SCRATCHPAD_SEGMENTS = ("ferm", "ethnograph", "kernals", "atlas-corpus", "evidence")


def default_isolated_scratchpad_dir() -> Path:
    env_dir = os.environ.get("MONKEY_DIGEST_SCRATCHPAD_DIR", "").strip()
    if env_dir:
        return Path(env_dir).expanduser()
    xdg = os.environ.get("XDG_STATE_HOME", "").strip()
    base = Path(xdg).expanduser() if xdg else Path.home() / ".local" / "state"
    return base / "monkey-digest" / "scratchpad"


def assert_scratchpad_isolated(scratchpad_dir: Path, *, forbidden_roots: list[Path] | None = None) -> Path:
    """Fail closed if scratchpad_dir overlaps the repo, dossier roots, or FERM/evidence paths."""
    resolved = scratchpad_dir.expanduser().resolve(strict=False)
    for seg in resolved.parts:
        low = seg.lower()
        if any(bad in low for bad in FORBIDDEN_SCRATCHPAD_SEGMENTS):
            raise ValueError(
                f"Scratchpad path '{resolved}' violates FERM/evidence isolation (matched '{seg}')."
            )
    repo_root = Path(__file__).resolve().parent.parent
    check_roots = [repo_root] + [p.expanduser().resolve(strict=False) for p in (forbidden_roots or [])]
    for root in check_roots:
        try:
            resolved.relative_to(root)
            raise ValueError(f"Scratchpad path '{resolved}' must stay strictly outside '{root}'.")
        except ValueError as exc:
            if "must stay strictly outside" in str(exc):
                raise
    return resolved


class IsolatedScratchpadStore:
    """Append/delete JSONL scratchpad with atomic 0600 writes and draft export."""

    def __init__(self, scratchpad_dir: Path, *, forbidden_roots: list[Path] | None = None) -> None:
        self.base_dir = assert_scratchpad_isolated(scratchpad_dir, forbidden_roots=forbidden_roots)
        self.jsonl_path = self.base_dir / "thoughts.jsonl"
        self.drafts_dir = self.base_dir / "candidate_pvft_drafts"

    def _ensure_dirs(self) -> None:
        self.base_dir.mkdir(parents=True, exist_ok=True)
        self.drafts_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.base_dir, 0o700)
            os.chmod(self.drafts_dir, 0o700)
        except OSError:
            pass

    def _read_all(self) -> list[dict[str, Any]]:
        if not self.jsonl_path.is_file():
            return []
        items: list[dict[str, Any]] = []
        for raw in self.jsonl_path.read_text(encoding="utf-8").splitlines():
            s = raw.strip()
            if not s:
                continue
            try:
                obj = json.loads(s)
                if isinstance(obj, dict) and obj.get("id"):
                    items.append(obj)
            except json.JSONDecodeError:
                continue
        return items

    def _write_all_atomic(self, items: list[dict[str, Any]]) -> None:
        self._ensure_dirs()
        tmp = self.jsonl_path.with_name("thoughts.jsonl.tmp")
        payload = "".join(json.dumps(it, sort_keys=True, ensure_ascii=False) + "\n" for it in items)
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, payload.encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, self.jsonl_path)

    def list_response(self) -> dict[str, Any]:
        return {
            "schema": SCRATCHPAD_SCHEMA,
            "storage_isolated": True,
            "ferm_isolated": True,
            "record_classification": RECORD_CLASSIFICATION,
            "admissible_as_evidence": False,
            "certifies_zero_unknowns": False,
            "items": list(reversed(self._read_all())),
        }

    def add_item(self, req: dict[str, Any]) -> dict[str, Any]:
        text = str(req.get("text", "")).strip()
        if not text:
            raise HttpSafetyError(400, "missing_text", "Field 'text' must be a non-empty string.")
        if len(text) > 8000:
            raise HttpSafetyError(400, "text_too_long", "Field 'text' exceeds 8000 characters.")
        now_utc = dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        item_id = f"idea-{now_utc[:10].replace('-', '')}-{uuid.uuid4().hex[:8]}"
        tags_raw = req.get("tags") if isinstance(req.get("tags"), list) else []
        tags = [str(t).strip()[:40] for t in tags_raw if str(t).strip()][:8]
        citations = req.get("citations") if isinstance(req.get("citations"), list) else []
        item: dict[str, Any] = {
            "id": item_id,
            "created_utc": now_utc,
            "text": text,
            "stack_id": str(req["stack_id"]) if req.get("stack_id") else None,
            "branch_id": str(req["branch_id"]) if req.get("branch_id") else None,
            "layer": str(req["layer"]) if req.get("layer") else None,
            "lfg_mode": str(req.get("lfg_mode", "off")),
            "citations": citations[:8],
            "tags": tags,
            "storage_isolated": True,
            "ferm_isolated": True,
            "record_classification": RECORD_CLASSIFICATION,
            "admissible_as_evidence": False,
            "certifies_zero_unknowns": False,
        }
        items = self._read_all()
        items.append(item)
        self._write_all_atomic(items)
        return item

    def get_item(self, item_id: str) -> dict[str, Any]:
        if not re.match(r"^[A-Za-z0-9_.-]{4,64}$", item_id):
            raise HttpSafetyError(400, "invalid_item_id", "Invalid scratchpad item id.")
        for it in self._read_all():
            if it["id"] == item_id:
                return it
        raise HttpSafetyError(404, "scratchpad_item_not_found", f"Scratchpad item '{item_id}' not found.")

    def delete_item(self, item_id: str) -> dict[str, Any]:
        if not re.match(r"^[A-Za-z0-9_.-]{4,64}$", item_id):
            raise HttpSafetyError(400, "invalid_item_id", "Invalid scratchpad item id.")
        items = self._read_all()
        kept = [it for it in items if it["id"] != item_id]
        if len(kept) == len(items):
            raise HttpSafetyError(404, "scratchpad_item_not_found", f"Scratchpad item '{item_id}' not found.")
        self._write_all_atomic(kept)
        return {
            "schema": SCRATCHPAD_SCHEMA,
            "ok": True,
            "deleted_id": item_id,
            "storage_isolated": True,
            "ferm_isolated": True,
        }

    def build_pvft_skeleton(
        self,
        item: dict[str, Any],
        *,
        project_slug: str | None = None,
        target_pool: str | None = None,
    ) -> tuple[dict[str, Any], str, str, str]:
        now_utc = dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        slug = re.sub(r"[^a-z0-9_-]+", "-", (project_slug or item["id"]).lower()).strip("-")[:48] or item["id"]
        cited = item.get("citations") or []
        skeleton: dict[str, Any] = {
            "schema": SKELETON_SCHEMA,
            "status": "UNVERIFIED_DRAFT_SKELETON",
            "record_classification": "UNVERIFIED_CANDIDATE_PVFT_DRAFT",
            "admissible_as_evidence": False,
            "certifies_zero_unknowns": False,
            "created_utc": now_utc,
            "project_slug": slug,
            "target_pool": target_pool or "cpu_first",
            "source_scratchpad_id": item["id"],
            "source_stack_id": item.get("stack_id"),
            "source_branch_id": item.get("branch_id"),
            "raw_idea_note": item["text"],
            "h0_null_hypothesis": (
                "H0 (assume false until disproven): Implementing this idea yields zero statistically "
                "significant lift over the matched simpler baseline or breaks an existing hard invariant (r_to_w > 0)."
            ),
            "rule0_prior_art_checklist": [
                "Search existing academic/open-source prior art before writing code.",
                "Verify deep transitive SPDX licenses (zero GPL/AGPL/NC/territorial quarantines).",
                "Check internal Brine Pool for prior kills of this mechanism.",
            ],
            "preregistration_stub": {
                "primary_metric": "<define single primary metric before running>",
                "matched_baseline": "<define compute- and budget-matched baseline>",
                "multiple_testing_correction": "Holm-Bonferroni (alpha=0.05) + Russo-Zou floor",
                "monotonic_invariant": "r_to_w == 0",
                "single_gpu_cc_per_contrast": True,
            },
            "kill_conditions": [
                "KILL-1: Fails to beat matched baseline under Holm-Bonferroni (alpha=0.05) + Russo-Zou.",
                "KILL-2: Any r_to_w > 0 regression on existing hard invariants.",
                "KILL-3: Fails independent fresh hostile audit (Author != Auditor, 0 CRIT / 0 MOD).",
            ],
            "cited_digest_artifacts": cited,
        }
        canonical_json = json.dumps(skeleton, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
        skeleton_sha256 = hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()
        filename_hint = f"pvft_skeleton_{slug}_{skeleton_sha256[:8]}.json"

        md = (
            f"# Candidate PVF-T Charter Skeleton: `{slug}`\n\n"
            f"- **Status:** `UNVERIFIED_DRAFT_SKELETON` (derived from isolated scratchpad `{item['id']}`; `admissible_as_evidence: false`)\n"
            f"- **Skeleton SHA-256:** `{skeleton_sha256}`\n"
            f"- **Source Digest Card:** `{item.get('stack_id') or 'none'}` (`branch={item.get('branch_id') or 'none'}`)\n"
            f"- **Scope Limit:** `certifies_zero_unknowns: false`\n\n"
            f"## Raw Idea Note\n\n{item['text']}\n\n"
            f"## H0 Null Hypothesis (Assume False)\n\n{skeleton['h0_null_hypothesis']}\n\n"
            "## Rule-0 Prior-Art & License Checklist\n"
            + "\n".join(f"- [ ] {x}" for x in skeleton["rule0_prior_art_checklist"])
            + "\n\n## Pre-Registration Kill Conditions\n"
            + "\n".join(f"- {x}" for x in skeleton["kill_conditions"])
            + "\n"
        )
        self._ensure_dirs()
        out_json = self.drafts_dir / filename_hint
        out_md = self.drafts_dir / filename_hint.replace(".json", ".md")
        out_json.write_text(canonical_json, encoding="utf-8")
        out_md.write_text(md, encoding="utf-8")
        return skeleton, md, filename_hint, skeleton_sha256


class PluggableOrchestratorAdapter:
    """Zero-SB default orchestrator adapter with opt-in Switchboard CLI or local HTTP webhook."""

    def __init__(
        self,
        adapter: str = "local_json_export",
        *,
        webhook_url: str | None = None,
        sb_project: str | None = None,
    ) -> None:
        if adapter not in ("local_json_export", "switchboard_cli", "http_webhook"):
            raise ValueError(f"Unsupported orchestrator adapter: {adapter}")
        self.adapter = adapter
        self.webhook_url = webhook_url
        self.sb_project = sb_project

    def is_available(self) -> bool:
        if self.adapter == "local_json_export":
            return True
        if self.adapter == "switchboard_cli":
            return shutil.which("sb") is not None
        if self.adapter == "http_webhook":
            return bool(self.webhook_url and is_safe_local_http_url(self.webhook_url))
        return False

    def status(self) -> dict[str, Any]:
        return {
            "schema": ORCHESTRATOR_SCHEMA,
            "adapter": self.adapter,
            "available": self.is_available(),
            "zero_sb_default": True,
            "requires_explicit_click": True,
        }

    def submit_skeleton(self, skeleton: dict[str, Any], *, skeleton_sha256: str) -> str:
        """Submit ONLY on explicit user click; fail closed HTTP 409 if adapter is unavailable."""
        if not self.is_available():
            raise HttpSafetyError(
                409,
                "orchestrator_unavailable",
                f"Configured orchestrator adapter '{self.adapter}' is not available; refusing silent fallback.",
            )
        if self.adapter == "local_json_export":
            raise HttpSafetyError(
                409,
                "orchestrator_not_configured",
                "Server is in zero-SB local_json_export mode; no remote orchestrator is configured.",
            )
        if self.adapter == "switchboard_cli":
            title = f"[Monkey Digest PVF-T Draft] {skeleton['project_slug']} ({skeleton_sha256[:8]})"
            cmd = ["sb", "work", "add", title, "--priority", "P3"]
            if self.sb_project:
                cmd.extend(["--project", self.sb_project])
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=10, check=False)
            if res.returncode != 0:
                raise HttpSafetyError(502, "switchboard_submit_failed", res.stderr.strip() or "sb work add failed")
            return res.stdout.strip().splitlines()[-1] if res.stdout.strip() else "sb_submitted"
        if self.adapter == "http_webhook":
            assert self.webhook_url and is_safe_local_http_url(self.webhook_url)
            payload = json.dumps({"skeleton_sha256": skeleton_sha256, "skeleton": skeleton}).encode("utf-8")
            req = urllib.request.Request(
                self.webhook_url,
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=8.0) as resp:
                    return f"webhook_http_{resp.status}"
            except (OSError, urllib.error.URLError) as exc:
                raise HttpSafetyError(502, "webhook_submit_failed", str(exc)) from exc
        raise HttpSafetyError(409, "orchestrator_unavailable", "Unsupported adapter state.")
