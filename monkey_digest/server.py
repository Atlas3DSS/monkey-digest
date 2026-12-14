# SPDX-License-Identifier: Apache-2.0
"""Local-first zero-dependency HTTP server for Monkey Digest.

Serves:
  - Existing `atlas-lab-edition/v1` routes:
      GET  /health, /api/edition, /edition.json
      GET  /api/stack/<id>/l5, /api/stack/<id>/branch/<bid>/l5
      POST /api/mark-sip, /api/undo-sip, /api/reset-sip, /api/refresh
  - Additive Lab-Partner Chat (`monkey-digest-chat/v1`):
      GET  /api/chat/modes
      POST /api/chat
  - Additive Isolated Scratchpad (`monkey-digest-scratchpad/v1`):
      GET    /api/scratchpad
      POST   /api/scratchpad
      DELETE /api/scratchpad/<id>
      POST   /api/scratchpad/<id>/delete
      POST   /api/scratchpad/<id>/promote-draft
  - Additive Pluggable Orchestrator (`monkey-digest-orchestrator/v1`):
      GET  /api/orchestrator/status
      POST /api/scratchpad/<id>/spinoff-skeleton

All GET routes are pure read-only (zero GET CSRF). All mutating routes enforce
strict RFC-8259 JSON, iterative A07 nesting depth <= 64, 32 KiB body cap (413),
and local/LAN Host + Origin checks (403).
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import mimetypes
import os
import re
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

from monkey_digest.blind_seal import (
    BlindSealViolation,
    assert_blind_safe_payload,
    is_blind_name,
    is_blind_path,
    parse_allowlist_env,
    safe_read_text,
)
from monkey_digest.compile_digest import (
    compile_digest,
    reset_sip_state,
    save_sip_state,
    undo_sip_state,
)
from monkey_digest.http_safety import (
    HttpSafetyError,
    parse_strict_json_bytes,
    validate_mutation_host_origin,
)
from monkey_digest.lab_chat import (
    LFG_MODES,
    SessionEphemeralBrine,
    handle_chat_request,
)
from monkey_digest.scratchpad import (
    IsolatedScratchpadStore,
    PluggableOrchestratorAdapter,
    default_isolated_scratchpad_dir,
)

DEFAULT_WEB_DIR = Path(__file__).resolve().parent / "web"

L5_ROUTE_RE = re.compile(r"^/api/stack/([^/]+)/l5$")
BRANCH_L5_ROUTE_RE = re.compile(r"^/api/stack/([^/]+)/branch/([^/]+)/l5$")
SCRATCHPAD_ITEM_RE = re.compile(r"^/api/scratchpad/([^/]+)$")
SCRATCHPAD_DELETE_ALIAS_RE = re.compile(r"^/api/scratchpad/([^/]+)/delete$")
SCRATCHPAD_PROMOTE_RE = re.compile(r"^/api/scratchpad/([^/]+)/promote-draft$")
SCRATCHPAD_SPINOFF_RE = re.compile(r"^/api/scratchpad/([^/]+)/spinoff-skeleton$")


class MonkeyDigestServer(ThreadingHTTPServer):
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        *,
        roots: list[Path],
        direct_stack_dirs: list[Path] | None = None,
        dag_path: Path | None = None,
        audit_receipts: Path | None = None,
        state_dir: Path,
        web_dir: Path = DEFAULT_WEB_DIR,
        scratchpad_dir: Path | None = None,
        allowlist: frozenset[str] = frozenset(),
        llm_url: str | None = None,
        llm_model: str = "local",
        orchestrator_adapter: str = "local_json_export",
        orchestrator_webhook_url: str | None = None,
        orchestrator_sb_project: str | None = None,
        on_your_desk: list[dict[str, Any]] | None = None,
    ) -> None:
        self.roots = list(roots)
        self.direct_stack_dirs = list(direct_stack_dirs or [])
        self.dag_path = dag_path
        self.audit_receipts = audit_receipts
        self.state_dir = state_dir
        self.sip_state_path = state_dir / "sip_state.json"
        self.web_dir = web_dir
        self.allowlist = allowlist
        self.llm_url = llm_url
        self.llm_model = llm_model
        self.on_your_desk = on_your_desk or []

        forbidden = list(self.roots) + list(self.direct_stack_dirs)
        self.scratchpad = IsolatedScratchpadStore(
            scratchpad_dir or default_isolated_scratchpad_dir(),
            forbidden_roots=forbidden,
        )
        self.orchestrator = PluggableOrchestratorAdapter(
            orchestrator_adapter,
            webhook_url=orchestrator_webhook_url,
            sb_project=orchestrator_sb_project,
        )
        self.ephemeral_brine = SessionEphemeralBrine()
        self._lock = threading.Lock()
        self.edition: dict[str, Any] = {}
        self.refresh_edition()
        super().__init__(server_address, MonkeyDigestHandler)

    def refresh_edition(self) -> dict[str, Any]:
        with self._lock:
            self.edition = compile_digest(
                self.roots,
                direct_stack_dirs=self.direct_stack_dirs,
                dag_path=self.dag_path,
                audit_receipts=self.audit_receipts,
                sip_state_path=self.sip_state_path,
                on_your_desk=self.on_your_desk,
                allowlist=self.allowlist,
                is_offline_snapshot=False,
                server_writable=True,
                inline_l5=False,
            )
            return self.edition

    def _find_stack_dir(self, stack_id: str) -> Path | None:
        if is_blind_name(stack_id, allowlist=self.allowlist) or ".." in stack_id or "/" in stack_id or "\\" in stack_id:
            return None
        for root in self.roots:
            cand = root / stack_id
            if cand.is_dir() and not is_blind_path(cand, check_resolved=True, allowlist=self.allowlist):
                return cand
        for d in self.direct_stack_dirs:
            if d.name == stack_id and d.is_dir() and not is_blind_path(d, check_resolved=True, allowlist=self.allowlist):
                return d
        return None

    def load_lazy_l5(self, stack_id: str, branch_id: str | None = None) -> tuple[int, dict[str, Any]]:
        if is_blind_name(stack_id, allowlist=self.allowlist):
            return (403, {"error": "blind_sealed", "detail": "Access to blind-sealed stack is forbidden."})
        if branch_id and is_blind_name(branch_id, allowlist=self.allowlist):
            return (403, {"error": "blind_sealed", "detail": "Access to blind-sealed branch is forbidden."})

        sdir = self._find_stack_dir(stack_id)
        if sdir is None:
            return (404, {"error": "not_found", "detail": f"Stack '{stack_id}' not found."})

        target_dir = sdir
        if branch_id is not None:
            if ".." in branch_id or "/" in branch_id or "\\" in branch_id:
                return (403, {"error": "invalid_branch", "detail": "Invalid branch id."})
            target_dir = sdir / branch_id
            if not target_dir.is_dir() or is_blind_path(target_dir, check_resolved=True, allowlist=self.allowlist):
                return (404, {"error": "branch_not_found", "detail": f"Branch '{branch_id}' not found."})

        l5_file: Path | None = None
        md_others: list[Path] = []
        for entry in sorted(os.scandir(target_dir), key=lambda e: e.name):
            if is_blind_name(entry.name, allowlist=self.allowlist) or not entry.is_file(follow_symlinks=False):
                continue
            if not entry.name.endswith(".md"):
                continue
            p = Path(entry.path)
            if entry.name.startswith("L5_"):
                l5_file = p
                break
            if not any(entry.name.startswith(pref) for pref in ("TOP_PAGE", "L1_", "L2_", "L3_", "L4_")):
                md_others.append(p)
        if l5_file is None and md_others:
            l5_file = max(md_others, key=lambda q: q.stat().st_size)
        if l5_file is None:
            return (404, {"error": "l5_not_found", "detail": "No L5 file found for target."})

        try:
            md = safe_read_text(l5_file, allowlist=self.allowlist)
        except BlindSealViolation as exc:
            return (403, {"error": "blind_sealed", "detail": str(exc)})
        payload = {
            "stack_id": stack_id,
            "branch_id": branch_id,
            "filename": l5_file.name,
            "sha256": hashlib.sha256(md.encode("utf-8")).hexdigest()[:16],
            "sha256_full": hashlib.sha256(md.encode("utf-8")).hexdigest(),
            "markdown": md,
            "certifies_zero_unknowns": False,
        }
        assert_blind_safe_payload(json.dumps(payload), allowlist=self.allowlist)
        return (200, payload)


class MonkeyDigestHandler(BaseHTTPRequestHandler):
    server_version = "MonkeyDigest/1.0"
    server: MonkeyDigestServer

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_json(self, status: int, data: dict[str, Any]) -> None:
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _send_bytes(self, status: int, data: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def _read_mutation_body(self, *, allow_empty_object: bool = False) -> dict[str, Any]:
        validate_mutation_host_origin(self.headers.get("Host"), self.headers.get("Origin"))
        clen_raw = self.headers.get("Content-Length")
        if clen_raw is not None:
            try:
                clen = int(clen_raw)
            except ValueError as exc:
                raise HttpSafetyError(400, "invalid_content_length", "Invalid Content-Length header.") from exc
            if clen < 0:
                raise HttpSafetyError(400, "invalid_content_length", "Negative Content-Length header.")
            if clen > 32 * 1024:
                raise HttpSafetyError(413, "payload_too_large", "Request body exceeds 32768 bytes.")
            raw = self.rfile.read(clen) if clen > 0 else b""
        else:
            raw = b""
        return parse_strict_json_bytes(raw, allow_empty_object=allow_empty_object)

    def do_GET(self) -> None:
        path = unquote(urlparse(self.path).path)
        if ".." in path or "\\" in path:
            self._send_json(403, {"error": "invalid_path", "detail": "Path traversal forbidden."})
            return

        if path == "/health":
            ed = self.server.edition
            self._send_json(
                200,
                {
                    "ok": True,
                    "publication_name": "Monkey Digest",
                    "edition_id": ed.get("edition_id"),
                    "stacks": len(ed.get("stacks", [])),
                    "blind_seal": "enforced",
                    "certifies_zero_unknowns": False,
                },
            )
            return

        if path in ("/api/edition", "/edition.json"):
            self._send_json(200, self.server.edition)
            return

        if path == "/api/chat/modes":
            self._send_json(
                200,
                {
                    "schema": "monkey-digest-chat-modes/v1",
                    "default_mode": "off",
                    "modes": list(LFG_MODES.values()),
                    "certifies_zero_unknowns": False,
                },
            )
            return

        if path == "/api/scratchpad":
            self._send_json(200, self.server.scratchpad.list_response())
            return

        if path == "/api/orchestrator/status":
            self._send_json(200, self.server.orchestrator.status())
            return

        m_b = BRANCH_L5_ROUTE_RE.match(path)
        if m_b:
            st, data = self.server.load_lazy_l5(m_b.group(1), m_b.group(2))
            self._send_json(st, data)
            return

        m_l5 = L5_ROUTE_RE.match(path)
        if m_l5:
            st, data = self.server.load_lazy_l5(m_l5.group(1), None)
            self._send_json(st, data)
            return

        # Serve static UI files from web_dir
        rel = "index.html" if path in ("", "/") else path.lstrip("/")
        if rel.startswith("api/"):
            self._send_json(404, {"error": "not_found"})
            return
        web_root = self.server.web_dir.resolve()
        target = (web_root / rel).resolve()
        try:
            target.relative_to(web_root)
        except ValueError:
            self._send_json(403, {"error": "invalid_path"})
            return
        if not target.is_file():
            self._send_json(404, {"error": "not_found"})
            return
        ctype, _ = mimetypes.guess_type(str(target))
        if target.suffix == ".js":
            ctype = "application/javascript; charset=utf-8"
        elif target.suffix == ".css":
            ctype = "text/css; charset=utf-8"
        elif target.suffix == ".html":
            ctype = "text/html; charset=utf-8"
        self._send_bytes(200, target.read_bytes(), ctype or "application/octet-stream")

    def do_POST(self) -> None:
        path = unquote(urlparse(self.path).path)
        if ".." in path or "\\" in path:
            self._send_json(403, {"error": "invalid_path"})
            return

        try:
            if path == "/api/mark-sip":
                self._read_mutation_body(allow_empty_object=True)
                ed = self.server.edition
                now_utc = dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
                seen_hashes = {s["id"]: s["content_hash"] for s in ed.get("stacks", [])}
                seen_meta = {
                    s["id"]: {"verdict": s["verdict"], "sha_verified": s["sha256_verified"], "audit_status": s["audit_status"]}
                    for s in ed.get("stacks", [])
                }
                save_sip_state(self.server.sip_state_path, seen_hashes, now_utc, seen_meta, backup_previous=True)
                ed_new = self.server.refresh_edition()
                self._send_json(200, {"ok": True, "last_sip_utc": ed_new["last_sip_utc"], "edition_id": ed_new["edition_id"]})
                return

            if path == "/api/undo-sip":
                self._read_mutation_body(allow_empty_object=True)
                restored_ok, st = undo_sip_state(self.server.sip_state_path)
                if not restored_ok:
                    self._send_json(409, {"ok": False, "error": "no_previous_sip_backup"})
                    return
                ed_new = self.server.refresh_edition()
                self._send_json(200, {"ok": True, "restored_last_sip_utc": st.get("last_sip_utc"), "edition_id": ed_new["edition_id"]})
                return

            if path == "/api/reset-sip":
                self._read_mutation_body(allow_empty_object=True)
                reset_sip_state(self.server.sip_state_path, backup_previous=True)
                ed_new = self.server.refresh_edition()
                self._send_json(200, {"ok": True, "last_sip_utc": ed_new["last_sip_utc"], "edition_id": ed_new["edition_id"]})
                return

            if path == "/api/refresh":
                self._read_mutation_body(allow_empty_object=True)
                ed_new = self.server.refresh_edition()
                self._send_json(200, {"ok": True, "edition_id": ed_new["edition_id"], "stacks": len(ed_new.get("stacks", []))})
                return

            if path == "/api/chat":
                req = self._read_mutation_body(allow_empty_object=False)
                resp = handle_chat_request(
                    self.server.edition,
                    req,
                    llm_url=self.server.llm_url,
                    llm_model=self.server.llm_model,
                    ephemeral_brine=self.server.ephemeral_brine,
                    allowlist=self.server.allowlist,
                )
                assert_blind_safe_payload(json.dumps(resp), allowlist=self.server.allowlist)
                self._send_json(200, resp)
                return

            if path == "/api/scratchpad":
                req = self._read_mutation_body(allow_empty_object=False)
                item = self.server.scratchpad.add_item(req)
                self._send_json(201, {"schema": "monkey-digest-scratchpad/v1", "ok": True, "item": item})
                return

            m_del = SCRATCHPAD_DELETE_ALIAS_RE.match(path)
            if m_del:
                self._read_mutation_body(allow_empty_object=True)
                self._send_json(200, self.server.scratchpad.delete_item(m_del.group(1)))
                return

            m_prom = SCRATCHPAD_PROMOTE_RE.match(path)
            if m_prom:
                req = self._read_mutation_body(allow_empty_object=True)
                item = self.server.scratchpad.get_item(m_prom.group(1))
                skeleton, md, filename_hint, skel_sha = self.server.scratchpad.build_pvft_skeleton(
                    item,
                    project_slug=req.get("project_slug"),
                    target_pool=req.get("target_pool"),
                )
                self._send_json(
                    200,
                    {
                        "schema": "candidate-pvft-draft/v1",
                        "ok": True,
                        "status": "UNVERIFIED_DRAFT_ONLY",
                        "source_scratchpad_id": item["id"],
                        "filename_hint": filename_hint,
                        "skeleton_sha256": skel_sha,
                        "skeleton": skeleton,
                        "draft_markdown": md,
                        "certifies_zero_unknowns": False,
                    },
                )
                return

            m_spin = SCRATCHPAD_SPINOFF_RE.match(path)
            if m_spin:
                req = self._read_mutation_body(allow_empty_object=False)
                if req.get("confirm_spinoff") is not True:
                    raise HttpSafetyError(
                        400,
                        "confirm_spinoff_required",
                        "Explicit user confirmation required: set confirm_spinoff=true.",
                    )
                submit_flag = bool(req.get("submit_to_orchestrator", False))
                item = self.server.scratchpad.get_item(m_spin.group(1))
                skeleton, md, filename_hint, skel_sha = self.server.scratchpad.build_pvft_skeleton(
                    item,
                    project_slug=req.get("project_slug"),
                    target_pool=req.get("target_pool"),
                )
                external_ref: str | None = None
                submitted = False
                if submit_flag:
                    external_ref = self.server.orchestrator.submit_skeleton(skeleton, skeleton_sha256=skel_sha)
                    submitted = True
                self._send_json(
                    200,
                    {
                        "schema": "fmlrm-pvft-charter-skeleton/v1",
                        "ok": True,
                        "adapter": self.server.orchestrator.adapter,
                        "submitted": submitted,
                        "external_ref": external_ref,
                        "filename_hint": filename_hint,
                        "skeleton_sha256": skel_sha,
                        "skeleton": skeleton,
                        "skeleton_markdown": md,
                        "record_classification": "UNVERIFIED_DRAFT_SKELETON",
                        "certifies_zero_unknowns": False,
                    },
                )
                return

            self._send_json(404, {"error": "not_found"})
        except HttpSafetyError as exc:
            self._send_json(exc.status, {"ok": False, "error": exc.code, "detail": exc.detail})
        except BlindSealViolation as exc:
            self._send_json(403, {"ok": False, "error": "blind_sealed", "detail": str(exc)})

    def do_DELETE(self) -> None:
        path = unquote(urlparse(self.path).path)
        if ".." in path or "\\" in path:
            self._send_json(403, {"error": "invalid_path"})
            return
        try:
            validate_mutation_host_origin(self.headers.get("Host"), self.headers.get("Origin"))
            m = SCRATCHPAD_ITEM_RE.match(path)
            if not m:
                self._send_json(404, {"error": "not_found"})
                return
            self._send_json(200, self.server.scratchpad.delete_item(m.group(1)))
        except HttpSafetyError as exc:
            self._send_json(exc.status, {"ok": False, "error": exc.code, "detail": exc.detail})


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Serve Monkey Digest locally (zero third-party dependencies).")
    ap.add_argument("--bind", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8788)
    ap.add_argument("--root", action="append", type=Path, default=[], help="Results root directory (repeatable)")
    ap.add_argument("--direct-dir", action="append", type=Path, default=[], help="Direct stack directory (repeatable)")
    ap.add_argument("--dag-path", type=Path, default=None)
    ap.add_argument("--audit-receipts", type=Path, help="Independent audit receipt JSON keyed by stack ID")
    ap.add_argument("--state-dir", type=Path, default=None)
    ap.add_argument("--scratchpad-dir", type=Path, default=None)
    ap.add_argument("--web-dir", type=Path, default=DEFAULT_WEB_DIR)
    ap.add_argument("--allow-unblinded", action="append", default=[])
    ap.add_argument("--llm-url", default=os.environ.get("MONKEY_DIGEST_LLM_URL", ""))
    ap.add_argument("--llm-model", default=os.environ.get("MONKEY_DIGEST_LLM_MODEL", "local"))
    ap.add_argument(
        "--orchestrator-adapter",
        choices=("local_json_export", "switchboard_cli", "http_webhook"),
        default=os.environ.get("MONKEY_DIGEST_ORCHESTRATOR", "local_json_export"),
    )
    ap.add_argument("--orchestrator-webhook-url", default=os.environ.get("MONKEY_DIGEST_WEBHOOK_URL", ""))
    ap.add_argument("--orchestrator-sb-project", default=os.environ.get("MONKEY_DIGEST_SB_PROJECT", ""))
    args = ap.parse_args(argv)

    env_roots = [Path(p) for p in os.environ.get("MONKEY_DIGEST_ROOTS", "").split(os.pathsep) if p.strip()]
    roots = list(args.root) or env_roots
    state_dir = args.state_dir or (default_isolated_scratchpad_dir().parent / "server_state")
    allowlist = parse_allowlist_env() | frozenset(args.allow_unblinded)

    srv = MonkeyDigestServer(
        (args.bind, args.port),
        roots=roots,
        direct_stack_dirs=args.direct_dir,
        dag_path=args.dag_path,
        audit_receipts=args.audit_receipts,
        state_dir=state_dir,
        web_dir=args.web_dir,
        scratchpad_dir=args.scratchpad_dir,
        allowlist=allowlist,
        llm_url=args.llm_url or None,
        llm_model=args.llm_model,
        orchestrator_adapter=args.orchestrator_adapter,
        orchestrator_webhook_url=args.orchestrator_webhook_url or None,
        orchestrator_sb_project=args.orchestrator_sb_project or None,
    )
    print(
        f"MONKEY_DIGEST_SERVER listening=http://{args.bind}:{args.port} "
        f"stacks={len(srv.edition.get('stacks', []))} orchestrator={args.orchestrator_adapter}",
        flush=True,
    )
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
