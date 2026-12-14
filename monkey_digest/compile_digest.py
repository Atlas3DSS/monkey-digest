# SPDX-License-Identifier: Apache-2.0
"""Compile blind-safe atlas-lab-edition/v1 digests for Monkey Digest.

Zero hardcoded private paths: dossier roots, direct stack directories, optional
DAG file, and optional explicit unblinded allowlist are supplied via CLI flags
or environment variables (`MONKEY_DIGEST_ROOTS`, `MONKEY_DIGEST_DIRECT_DIRS`,
`MONKEY_DIGEST_DAG_PATH`, `MONKEY_DIGEST_ALLOW_UNBLINDED`).
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from monkey_digest.blind_seal import (
    FORBIDDEN_DIR_PREFIXES,
    assert_blind_safe_payload,
    is_blind_name,
    is_blind_path,
    parse_allowlist_env,
    safe_read_text,
)

SCHEMA_VERSION = "atlas-lab-edition/v1"

SECTION_RULES: list[tuple[str, str]] = [
    (r"atlas[-_]?corpus|research_corpus", "Research Corpus"),
    (r"unlv|ferm|tales|ethnograph", "UNLV / FERM"),
    (r"pre_llm|nlp|frm|linguistics|multilingual|diachronic|narratolog|planning|pedagogy|game_theory|archaeology|bio_|visual_demoscene|pinball|creative_tool|procedural_audio|tier2_tiny", "Pre-LLM / Tooling"),
    (r"audit_|harmony|diffusers|redrsi|polyregular|context_folding|evolving_infra|yunagi|openai_math|vloc_defender|recursive_c1|prior_art_full_stack", "External Audits"),
    (r"pr_clearance|handoff|batch_b|silo|android|zero_chrome|blackwell|sm120", "Offloaded Silos"),
    (r"exp|fold|phase|wave", "Core Science"),
]

ENTITY_PATTERNS: list[str] = [
    "Qwen3.5-4B",
    "Qwen2.5-7B",
    "Qwen3.8-27B",
    "Inkling-2-Mini",
    "Verified Ledger",
    "Blackwell",
    "Volta",
    "Holm-Bonferroni",
    "Russo-Zou",
    "PolyForm Noncommercial",
    "Apache-2.0",
    "MIT",
]

PRIMARY_CREDITS_HEADING_RE = re.compile(
    r"^##\s+([^\n]*(?:primary\s+(?:credit|researcher|engineer|author)|prior[-\s]+art\s+(?:credit|thank)|credits?\s+(?:and|first)|historical\s+authors?|acknowledg|thanks|prior\s+art,\s*citations)[^\n]*)$",
    re.IGNORECASE,
)

PRIMARY_CREDITS_BOLD_RE = re.compile(
    r"^\*\*((?:prior[-\s]+art\s+(?:credited|thanked)|primary\s+(?:credits?|researchers?|engineers?|authors?)|acknowledgements?|credits?\s+first)[^*]{0,60})\*\*\s*[:—-]*\s*(.+)$",
    re.IGNORECASE,
)


def _trim_on_word(text: str, max_chars: int = 280) -> str:
    if len(text) <= max_chars:
        return text
    cut = text[: max_chars - 3].rsplit(" ", 1)[0].rstrip(",;:-(")
    return (cut if cut else text[: max_chars - 3]) + "..."


def extract_primary_credits(markdown: str) -> tuple[dict[str, Any] | None, str]:
    """Extract a leading Primary Credits / Prior Art block without mutating raw markdown."""
    lines = markdown.splitlines()
    start_idx: int | None = None
    heading_text = ""
    is_bold_para = False
    for i, raw in enumerate(lines):
        s = raw.strip()
        m = PRIMARY_CREDITS_HEADING_RE.match(s)
        if m:
            start_idx = i
            heading_text = m.group(1).strip()
            break
        mb = PRIMARY_CREDITS_BOLD_RE.match(s)
        if mb:
            start_idx = i
            heading_text = mb.group(1).strip().rstrip(":")
            is_bold_para = True
            break
    if start_idx is None:
        return (None, markdown)

    end_idx = len(lines)
    if is_bold_para:
        for j in range(start_idx + 1, len(lines)):
            sj = lines[j].strip()
            if not sj or sj.startswith("#"):
                end_idx = j
                break
    else:
        for j in range(start_idx + 1, len(lines)):
            if re.match(r"^#{1,2}\s+", lines[j].strip()):
                end_idx = j
                break

    block_lines = lines[start_idx:end_idx]
    block_md = "\n".join(block_lines).strip()
    body_text = block_md if is_bold_para else "\n".join(block_lines[1:]).strip()

    year_hits = re.findall(r"\((?:1[0-9]{3}|20[0-9]{2})[^)]*\)", body_text)
    bullet_hits = [ln for ln in block_lines[1:] if re.match(r"^\s*[-*]\s+\S", ln)]
    backtick_handles = re.findall(r"`[A-Za-z0-9_.-]+`", body_text)
    credit_count = max(len(year_hits) + len(backtick_handles), len(bullet_hits))
    if credit_count == 0 and body_text:
        credit_count = max(1, body_text.count(",") + 1)

    label = f"Primary Credits & Prior Art ({credit_count})" if credit_count > 0 else "Primary Credits & Prior Art"
    remaining = lines[:start_idx] + lines[end_idx:]
    display_md = re.sub(r"\n{3,}", "\n\n", "\n".join(remaining)).strip() + "\n"
    return (
        {
            "heading": heading_text,
            "credit_count": credit_count,
            "label": label,
            "markdown": block_md,
        },
        display_md,
    )


def _strip_md_for_prose(text: str) -> str:
    s = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", text)
    s = re.sub(r"`([^`]+)`", r"\1", s)
    s = s.replace("**", "").replace("*", "").replace("__", "")
    return re.sub(r"\s+", " ", s).strip()


def _prose_lines(lines: list[str]) -> Iterator[tuple[int, str]]:
    """Skip code examples when looking for editorial headings and declarations."""
    fence = ""
    for index, line in enumerate(lines):
        if line.startswith(("    ", "\t")):
            continue
        stripped = line.strip()
        if fence:
            if len(stripped) >= len(fence) and not stripped.strip(fence[0]):
                fence = ""
        elif mark := re.match(r"^(`{3,}|~{3,})", stripped):
            fence = mark.group()
        else:
            yield index, stripped


def extract_authored_lead(markdown: str) -> tuple[str | None, str]:
    """Keep an off-budget section in the source view for editorial correction."""
    lines = markdown.splitlines(keepends=True)
    start = None
    end = len(lines)
    for index, line in _prose_lines(lines):
        if start is not None and re.match(r"^#{1,2}[ \t]", line):
            end = index
            break
        if start is None and re.fullmatch(r"##[ \t]+Why It Might Matter(?:[ \t]+#+)?", line, re.I):
            start = index
    if start is None:
        return None, markdown
    lead = "".join(lines[start + 1:end]).strip()
    if not 50 <= len(lead.split()) <= 150:
        return "", markdown
    return lead, "".join(lines[:start] + lines[end:])


def build_why_it_might_matter(
    title: str, section: str, verdict: str, display_md: str, wwcs: str, audit_status: str = "IN_AUDIT",
) -> str:
    """Prefer the author's strip and quote only whole passages in a fallback."""
    lead, _ = extract_authored_lead(display_md)
    if lead is not None:
        return lead
    pending = "This dossier may help readers decide what to test while its overall result remains under review."
    frame = {
        "KILLED": "The reported result may help readers decide which approach to set aside.",
        "MIXED": "The reported result may help readers distinguish where an approach worked from where it failed.",
        "SURVIVED": "The reported result may help readers choose what to test under different conditions.",
    }.get(verdict, pending)
    if verdict == "IN_AUDIT" and audit_status == "SEALED":
        frame = "This sealed dossier reports judgments for individual components. This summary gives no overall verdict."
    guide = (
        "The summary describes the scope of the work. Read its limitations alongside the observations "
        "before applying them to a different case. The deeper layers provide the details needed to "
        "check which conclusions the evidence supports and which questions are still open."
    )
    for paragraph in display_md.split("\n\n"):
        candidate = paragraph.strip()
        if not candidate or candidate.startswith(("#", "-", "*", "|", "`", ">", "~")):
            continue
        prose = _strip_md_for_prose(candidate)
        if prose.endswith((".", "?", "!")) and 5 <= len(prose.split()) <= 75:
            frame += " " + prose
            break
    body = f"{frame} {guide}"
    limit = _strip_md_for_prose(wwcs)
    if limit.endswith(".") and not limit.endswith("...") and limit not in frame and len((body + " " + limit).split()) <= 150:
        body += " " + limit
    return body


def prepare_top_layer(
    layer: dict[str, Any], section: str, verdict: str, audit_status: str = "IN_AUDIT",
) -> tuple[dict[str, Any] | None, str, str]:
    lead, remaining = extract_authored_lead(layer["markdown"])
    credits, display_md = extract_primary_credits(remaining)
    layer["display_markdown"] = display_md
    wwcs = extract_what_we_cannot_say(display_md)
    if lead is None:
        lead = build_why_it_might_matter(layer["title"], section, verdict, display_md, wwcs, audit_status)
    return credits, lead, wwcs


def build_edition_why_it_might_matter(stacks: list[dict[str, Any]], since_last_sip: list[dict[str, Any]]) -> str:
    n_total = len(stacks)
    n_killed = sum(1 for s in stacks if s["verdict"] == "KILLED")
    n_mixed = sum(1 for s in stacks if s["verdict"] == "MIXED")
    n_survived = sum(1 for s in stacks if s["verdict"] == "SURVIVED")
    n_new = len(since_last_sip)
    n_verified = sum(s["sha256_verified"] for s in stacks)
    n_pending = n_total - n_survived - n_mixed - n_killed
    return (
        f"This edition contains {n_total} dossiers. Checksums match for {n_verified}. The reported verdicts "
        f"are {n_survived} survived, {n_mixed} mixed, {n_killed} killed and {n_pending} in review. "
        f"There are {n_new} updates since your last visit. These summaries may help you decide which "
        "findings to examine. Each dossier gives its audit status separately and links to the underlying evidence."
    )


def format_branch_label(branch_id: str, branch_title: str) -> str:
    m = re.match(r"^cat[-_]?0*(\d+)[-_](.+)$", branch_id, re.IGNORECASE)
    if m:
        num = int(m.group(1))
        slug = m.group(2).replace("_", " ").replace("-", " ").strip().title()
        return f"CAT-{num:02d}: {slug}"
    m_q = re.match(r"^q0*(\d+)(?:[-_](.+))?$", branch_id, re.IGNORECASE)
    if m_q:
        num = int(m_q.group(1))
        rest = (m_q.group(2) or "").replace("_", " ").replace("-", " ").strip().title()
        return f"Q{num}: {rest}" if rest else f"Q{num}: {branch_title[:48]}"
    clean = branch_id.replace("_", " ").replace("-", " ").strip().title()
    return clean[:64]


def word_count(text: str) -> int:
    return len(re.findall(r"\S+", text))


def extract_title(markdown: str, fallback: str) -> str:
    for line in markdown.splitlines():
        s = line.strip()
        if s.startswith("# "):
            return s[2:].strip()
    return fallback.replace("_", " ")


def extract_summary_short(markdown: str) -> str:
    paras: list[str] = []
    buf: list[str] = []
    for line in markdown.splitlines():
        s = line.strip()
        if not s:
            if buf:
                paras.append(" ".join(buf))
                buf = []
            continue
        if s.startswith("#") or s.startswith("**Nav:**") or s.startswith("Nav:") or s.startswith("Descent:"):
            continue
        buf.append(s)
    if buf:
        paras.append(" ".join(buf))
    for p in paras:
        clean = _strip_md_for_prose(p)
        if len(clean) >= 40:
            return _trim_on_word(clean, 240)
    return _trim_on_word(_strip_md_for_prose(paras[0]), 240) if paras else ""


def extract_what_we_cannot_say(markdown: str) -> str:
    lines = markdown.splitlines()
    for idx, raw in enumerate(lines):
        s = raw.strip()
        if s.startswith("#") and re.search(r"\b(what we cannot say|limits)\b", s, re.IGNORECASE):
            collected: list[str] = []
            for nxt in lines[idx + 1 :]:
                ns = nxt.strip()
                if not ns:
                    if collected:
                        break
                    continue
                if ns.startswith("#"):
                    break
                if ns.startswith("|"):
                    continue
                collected.append(ns.lstrip("-* ").strip())
                if sum(len(x) for x in collected) >= 220:
                    break
            if collected:
                clean = _strip_md_for_prose(" ".join(collected))
                return _trim_on_word(clean, 280)
    for raw in lines:
        s = raw.strip()
        if not s or s.startswith("|") or s.startswith("#"):
            continue
        m = re.match(
            r"^(?:[-*]\s*)?\*{0,2}(?:what we cannot say(?:\s*\([^)]*\))?|limits)\*{0,2}\s*[:—-]+\s*(.+)$",
            s,
            re.IGNORECASE,
        )
        if m:
            clean = _strip_md_for_prose(m.group(1))
            if len(clean) >= 20:
                return _trim_on_word(clean, 280)
    return "Pure-scope verified summary only; does not certify zero unknowns (certifies_zero_unknowns: false)."


def infer_section(dir_name: str, text: str) -> str:
    hay = f"{dir_name} {text[:300]}".lower()
    for pat, sec in SECTION_RULES:
        if re.search(pat, hay):
            return sec
    return "External Audits"


def infer_verdict(dir_name: str, top_text: str, summary_json: dict[str, Any] | None) -> str:
    metadata = summary_json or {}
    values = [metadata.get(k) for k in ("verdict", "overall_verdict", "audit_verdict", "status")]
    declaration = re.compile(
        r"(?:[-*][ \t]+)?[*_`]*(?:overall[ \t]+)?(?:verdict|status)[*_`]*"
        r"[ \t]*[:—-][*_`]*[ \t]*(.+)$", re.I,
    )
    for _, line in _prose_lines(top_text.splitlines()):
        if match := declaration.fullmatch(line):
            values.append(match.group(1))
    labels = [re.sub(r"[_-]+", " ", v.strip(" .!*_`").upper()) for v in values if isinstance(v, str)]
    # A provisional status can qualify a positive verdict in a different field.
    pending = r"\b(IN AUDIT|PENDING|UNMEASURED|UNVERIFIED|NOT (?:YET )?(?:AUDITED|CLEARED|VERIFIED|SURVIVED))\b"
    if any(re.search(pending, label) for label in labels):
        return "IN_AUDIT"
    for label in labels:
        if re.match(r"(?:KILLED|FALSIFIED|REJECTED)\b", label):
            return "KILLED"
        if re.search(r"\b(?:MIXED|PARTIAL|BOUNDED|DO NOT INTEGRATE|CLEAN ROOM)\b", label):
            return "MIXED"
    if any(label in {"SURVIVED", "PASS", "CLEARED"} for label in labels):
        return "SURVIVED"
    return "IN_AUDIT"


@dataclass
class _Manifest:
    sha256: str | None
    total: int
    verified_files: dict[str, str]

    @property
    def ok(self) -> bool:
        return bool(self.total) and self.total == len(self.verified_files)

    @property
    def status(self) -> str:
        if self.sha256 is None:
            return "UNVERIFIED (no SHA256SUMS)"
        counts = f"{len(self.verified_files)}/{self.total}"
        return f"SHA256 OK ({counts})" if self.ok else f"SHA_MISMATCH ({counts})"


def _verify_manifest(stack_dir: Path, allowlist: frozenset[str]) -> _Manifest:
    sums = stack_dir / "SHA256SUMS.txt"
    if is_blind_path(sums, allowlist=allowlist) or not sums.is_file():
        return _Manifest(None, 0, {})
    root = stack_dir.resolve()
    with sums.open("rb") as stream:
        digest = hashlib.sha256()
        verified: dict[str, str] = {}
        total = 0
        for raw in stream:
            digest.update(raw)
            line = raw.decode("utf-8", errors="replace").strip()
            if not line:
                continue
            total += 1
            entry = re.fullmatch(r"([0-9a-fA-F]{64})[ \t]+\*?(.+)", line)
            if not entry:
                continue
            expected, filename = entry.groups()
            rel = Path(filename)
            target = stack_dir / rel
            if rel.is_absolute() or ".." in rel.parts or is_blind_path(target, allowlist=allowlist):
                continue
            if not target.resolve().is_relative_to(root) or not target.is_file():
                continue
            actual = hashlib.sha256()
            with target.open("rb") as fh:
                for chunk in iter(lambda: fh.read(1 << 16), b""):
                    actual.update(chunk)
            if actual.hexdigest() == expected.lower():
                verified[rel.as_posix()] = expected.lower()
    return _Manifest(digest.hexdigest(), total, verified)


def verify_sha256sums(stack_dir: Path, *, allowlist: frozenset[str] = frozenset()) -> tuple[bool, int, int]:
    manifest = _verify_manifest(stack_dir, allowlist)
    return manifest.ok, len(manifest.verified_files), manifest.total


def _load_audit_receipts(path: Path | None, allowlist: frozenset[str]) -> dict[str, Any]:
    """Only the explicitly supplied register, keyed by stack ID, can attest an audit."""
    if path is None or is_blind_path(path, allowlist=allowlist) or not path.is_file():
        return {}

    def unique_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        record = dict(pairs)
        if len(record) != len(pairs):
            raise ValueError("Duplicate field in audit receipt register")
        return record

    try:
        with path.open(encoding="utf-8") as stream:
            register = json.load(stream, object_pairs_hook=unique_fields)
    except (ValueError, OSError, RecursionError):
        return {}
    return register if isinstance(register, dict) else {}


def _audit_status(receipt: Any, manifest: _Manifest, published_files: dict[str, str]) -> str:
    if not manifest.ok or not isinstance(receipt, dict):
        return "IN_AUDIT"
    if receipt.get("sha256sums_sha256") != manifest.sha256 or receipt.get("verdict") != "PASS":
        return "IN_AUDIT"
    if receipt.get("author_ne_auditor") is not True:
        return "IN_AUDIT"
    if "author_id" in receipt and "auditor_id" in receipt:
        author, auditor = receipt["author_id"], receipt["auditor_id"]
        if not isinstance(author, str) or not isinstance(auditor, str) or author.strip().casefold() == auditor.strip().casefold():
            return "IN_AUDIT"
    for severity in ("crit_count", "mod_count"):
        count = receipt.get(severity)
        if type(count) is not int or count != 0:
            return "IN_AUDIT"
    # A passing manifest of unrelated files cannot seal the layers shown to the reader.
    if not published_files.items() <= manifest.verified_files.items():
        return "IN_AUDIT"
    return "SEALED"


def classify_layer_files(
    stack_dir: Path,
    stack_id: str,
    *,
    inline_l5: bool = False,
    l5_url_prefix: str | None = None,
    allowlist: frozenset[str] = frozenset(),
) -> dict[str, dict[str, Any]]:
    md_files: list[Path] = []
    with os.scandir(stack_dir) as it:
        for entry in sorted(it, key=lambda e: e.name):
            if is_blind_name(entry.name, allowlist=allowlist) or not entry.is_file(follow_symlinks=False):
                continue
            if entry.name.endswith(".md"):
                p = Path(entry.path)
                if not is_blind_path(p, allowlist=allowlist):
                    md_files.append(p)

    layers: dict[str, dict[str, Any]] = {}
    used: set[str] = set()

    def make_inline_layer(p: Path) -> dict[str, Any]:
        txt = safe_read_text(p, allowlist=allowlist)
        full_sha = hashlib.sha256(txt.encode("utf-8")).hexdigest()
        return {
            "filename": p.name,
            "title": extract_title(txt, p.stem),
            "word_count": word_count(txt),
            "size_bytes": len(txt.encode("utf-8")),
            "sha256": full_sha[:16],
            "sha256_full": full_sha,
            "markdown": txt,
        }

    def make_l5_layer(p: Path) -> dict[str, Any]:
        txt = safe_read_text(p, allowlist=allowlist)
        full_sha = hashlib.sha256(txt.encode("utf-8")).hexdigest()
        url = f"{l5_url_prefix}/l5" if l5_url_prefix else f"/api/stack/{stack_id}/l5"
        return {
            "filename": p.name,
            "title": extract_title(txt, p.stem),
            "word_count": word_count(txt),
            "size_bytes": len(txt.encode("utf-8")),
            "sha256": full_sha[:16],
            "sha256_full": full_sha,
            "url": url,
            "inline_markdown_optional": txt if inline_l5 else None,
        }

    for p in md_files:
        if p.name.startswith("TOP_PAGE"):
            layers["top"] = make_inline_layer(p)
            used.add(p.name)
            break

    for idx in (1, 2, 3, 4):
        prefix = f"L{idx}_"
        for p in md_files:
            if p.name.startswith(prefix) and p.name not in used:
                layers[f"l{idx}"] = make_inline_layer(p)
                used.add(p.name)
                break

    l5_candidates = [p for p in md_files if p.name not in used]
    l5_pick: Path | None = None
    for p in l5_candidates:
        if p.name.startswith("L5_"):
            l5_pick = p
            break
    if l5_pick is None and l5_candidates:
        l5_pick = max(l5_candidates, key=lambda q: q.stat().st_size)

    if l5_pick is not None:
        if "top" not in layers:
            layers["top"] = make_inline_layer(l5_pick)
            used.add(l5_pick.name)
            for idx in (1, 2, 3, 4):
                for p in md_files:
                    if p.name.lower().startswith(f"w{idx}_") and p.name not in used:
                        layers[f"l{idx}"] = make_inline_layer(p)
                        used.add(p.name)
                        break
        else:
            layers["l5"] = make_l5_layer(l5_pick)
            used.add(l5_pick.name)
    return layers


def classify_branches(
    stack_dir: Path,
    stack_id: str,
    *,
    inline_l5: bool = False,
    allowlist: frozenset[str] = frozenset(),
) -> list[dict[str, Any]]:
    branches: list[dict[str, Any]] = []
    with os.scandir(stack_dir) as it:
        subdirs = sorted(it, key=lambda e: e.name)
    for entry in subdirs:
        if is_blind_name(entry.name, allowlist=allowlist) or not entry.is_dir(follow_symlinks=False):
            continue
        bdir = Path(entry.path)
        if is_blind_path(bdir, allowlist=allowlist):
            continue
        has_top = any(
            (bdir / f).is_file()
            for f in os.listdir(bdir)
            if f.startswith("TOP_PAGE") and f.endswith(".md") and not is_blind_name(f, allowlist=allowlist)
        )
        if not has_top:
            continue
        bid = entry.name
        blayers = classify_layer_files(
            bdir,
            stack_id,
            inline_l5=inline_l5,
            l5_url_prefix=f"/api/stack/{stack_id}/branch/{bid}",
            allowlist=allowlist,
        )
        if "top" not in blayers:
            continue
        btitle = blayers["top"]["title"]
        branches.append(
            {
                "id": bid,
                "label": format_branch_label(bid, btitle),
                "title": btitle,
                "layer_order": [k for k in ("top", "l1", "l2", "l3", "l4", "l5") if k in blayers],
                "layers": blayers,
                "certifies_zero_unknowns": False,
            }
        )
    return branches


def extract_tags_and_entities(dir_name: str, layers: dict[str, dict[str, Any]]) -> tuple[list[str], list[str]]:
    combined = dir_name + "\n" + "\n".join(
        layers[k].get("markdown", "")[:4000] for k in ("top", "l1", "l2", "l3", "l4") if k in layers
    )
    entities = [e for e in ENTITY_PATTERNS if e.lower() in combined.lower()]
    tags = sorted(
        {tok.lower() for tok in re.split(r"[^a-zA-Z0-9]+", dir_name) if len(tok) >= 3 and not tok.isdigit()}
    )
    return tags[:12], entities


def load_sip_state(sip_state_path: Path) -> dict[str, Any]:
    if sip_state_path.is_file():
        try:
            data = json.loads(sip_state_path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return {
                    "last_sip_utc": data.get("last_sip_utc"),
                    "seen_hashes": data.get("seen_hashes", {}) if isinstance(data.get("seen_hashes"), dict) else {},
                    "seen_meta": data.get("seen_meta", {}) if isinstance(data.get("seen_meta"), dict) else {},
                }
        except (OSError, json.JSONDecodeError):
            pass
    return {"last_sip_utc": None, "seen_hashes": {}, "seen_meta": {}}


def sip_prev_path(sip_state_path: Path) -> Path:
    return sip_state_path.with_name(f"{sip_state_path.name}.prev")


def _write_sip_json_atomic(path: Path, state: dict[str, Any]) -> dict[str, Any]:
    path.parent.mkdir(parents=True, exist_ok=True)
    normalized = {
        "last_sip_utc": state.get("last_sip_utc"),
        "seen_hashes": dict(sorted((state.get("seen_hashes") or {}).items())),
        "seen_meta": dict(sorted((state.get("seen_meta") or {}).items())),
    }
    tmp = path.with_name(f"{path.name}.tmp")
    tmp.write_text(json.dumps(normalized, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, path)
    return normalized


def save_sip_state(
    sip_state_path: Path,
    seen_hashes: dict[str, str],
    now_utc: str,
    seen_meta: dict[str, dict[str, Any]] | None = None,
    *,
    backup_previous: bool = False,
) -> dict[str, Any]:
    if backup_previous:
        _write_sip_json_atomic(sip_prev_path(sip_state_path), load_sip_state(sip_state_path))
    return _write_sip_json_atomic(
        sip_state_path,
        {"last_sip_utc": now_utc, "seen_hashes": seen_hashes, "seen_meta": seen_meta or {}},
    )


def reset_sip_state(sip_state_path: Path, *, backup_previous: bool = False) -> dict[str, Any]:
    if backup_previous:
        _write_sip_json_atomic(sip_prev_path(sip_state_path), load_sip_state(sip_state_path))
    return _write_sip_json_atomic(sip_state_path, {"last_sip_utc": None, "seen_hashes": {}, "seen_meta": {}})


def undo_sip_state(sip_state_path: Path) -> tuple[bool, dict[str, Any]]:
    prev_file = sip_prev_path(sip_state_path)
    if not prev_file.is_file():
        return (False, load_sip_state(sip_state_path))
    restored = _write_sip_json_atomic(sip_state_path, load_sip_state(prev_file))
    try:
        prev_file.unlink()
    except OSError:
        pass
    return (True, restored)


def compile_gsn_and_padlocks(
    dag_path: Path | None,
    *,
    allowlist: frozenset[str] = frozenset(),
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    if dag_path is None or not dag_path.is_file() or is_blind_path(dag_path, allowlist=allowlist):
        return ({"nodes": [], "edges": [], "certifies_zero_unknowns": False}, [])
    dag = json.loads(safe_read_text(dag_path, allowlist=allowlist))
    gsn_nodes: list[dict[str, Any]] = []
    padlocks: list[dict[str, Any]] = []
    for node in dag.get("nodes", []):
        nid = str(node.get("id", ""))
        raw_state = str(node.get("state", "PENDING"))
        up_state = raw_state.upper()
        group = str(node.get("group", "core"))
        is_blind = ("BLIND" in up_state) or (
            ("BLIND" in nid.upper() or "FOLD3" in nid.upper())
            and up_state not in ("FALSIFIED", "KILLED", "AUDITED_SURVIVOR", "CLEARED")
        )
        if is_blind and up_state == "ACTIVE_BLIND":
            kind, status = "BLIND_EXPERIMENT", "BLIND"
        elif up_state in ("FALSIFIED", "KILLED"):
            kind, status = "EVIDENCE", "KILLED"
        elif up_state in ("AUDITED_SURVIVOR", "CLEARED"):
            kind, status = "EVIDENCE", "CLEARED"
        elif "ACTIVE" in up_state:
            kind, status = "GATE", "ACTIVE"
        else:
            kind, status = "GATE", "CONDITIONAL"
        gsn_nodes.append(
            {
                "id": nid,
                "label": nid.replace("_", " "),
                "kind": kind,
                "status": status,
                "group": group,
                "alpha_weight": str(node.get("alpha_weight", "0")),
                "locked_blind": is_blind,
                "stack_id": None if is_blind else node.get("stack_id"),
                "short_note": (
                    "Locked under Blind Seal (zero metrics emitted until unblind)."
                    if is_blind
                    else str(node.get("notes", f"Conditional DAG node ({raw_state})"))[:160]
                ),
            }
        )
        if up_state == "ACTIVE_BLIND":
            padlocks.append(
                {
                    "id": nid,
                    "title": f"{nid} — Active Blind Experiment",
                    "label": "BLIND SEALED",
                    "status": "BLIND_SEALED",
                    "reason": "Metrics and artifacts are withheld under Blind Seal; zero bytes read from blind vaults.",
                    "unlock_gate_id": nid,
                }
            )
    gsn_nodes = gsn_nodes[:25]
    valid_ids = {n["id"] for n in gsn_nodes}
    gsn_edges = [
        {"from": str(e["from"]), "to": str(e["to"]), "kind": str(e.get("kind", "completion_only")), "label": str(e.get("kind", "completion_only")).replace("_", " ")}
        for e in dag.get("edges", [])
        if str(e.get("from", "")) in valid_ids and str(e.get("to", "")) in valid_ids
    ]
    return ({"nodes": gsn_nodes, "edges": gsn_edges, "updated_utc": dag.get("updated_utc"), "certifies_zero_unknowns": False}, padlocks)


def compile_digest(
    roots: list[Path],
    *,
    direct_stack_dirs: list[Path] | None = None,
    dag_path: Path | None = None,
    audit_receipts: Path | None = None,
    sip_state_path: Path | None = None,
    on_your_desk: list[dict[str, Any]] | None = None,
    allowlist: frozenset[str] | None = None,
    extra_forbidden_tokens: list[str] | None = None,
    now_utc: str | None = None,
    is_offline_snapshot: bool = False,
    server_writable: bool = True,
    inline_l5: bool = False,
) -> dict[str, Any]:
    effective_allowlist = allowlist if allowlist is not None else parse_allowlist_env()
    generated_utc = now_utc or dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    sip_state = load_sip_state(sip_state_path) if sip_state_path else {"last_sip_utc": None, "seen_hashes": {}, "seen_meta": {}}
    seen_hashes: dict[str, str] = sip_state["seen_hashes"]
    seen_meta: dict[str, dict[str, Any]] = sip_state["seen_meta"]

    receipts = _load_audit_receipts(audit_receipts, effective_allowlist)
    candidate_dirs: list[Path] = []
    seen_resolved: set[Path] = set()
    skipped_blind_count = 0

    for root in roots:
        if not root.is_dir() or is_blind_path(root, allowlist=effective_allowlist):
            if is_blind_path(root, allowlist=effective_allowlist):
                skipped_blind_count += 1
            continue
        with os.scandir(root) as it:
            entries = sorted(it, key=lambda e: e.name)
        for entry in entries:
            if is_blind_name(entry.name, allowlist=effective_allowlist):
                skipped_blind_count += 1
                continue
            if entry.is_symlink() and is_blind_path(entry.path, check_resolved=True, allowlist=effective_allowlist):
                skipped_blind_count += 1
                continue
            if not entry.is_dir(follow_symlinks=False):
                continue
            sdir = Path(entry.path)
            if is_blind_path(sdir, check_resolved=True, allowlist=effective_allowlist):
                skipped_blind_count += 1
                continue
            rdir = sdir.resolve()
            if rdir not in seen_resolved:
                seen_resolved.add(rdir)
                candidate_dirs.append(sdir)

    for d in direct_stack_dirs or []:
        if d.is_dir() and not is_blind_path(d, check_resolved=True, allowlist=effective_allowlist):
            rdir = d.resolve()
            if rdir not in seen_resolved:
                seen_resolved.add(rdir)
                candidate_dirs.append(d)

    stacks: list[dict[str, Any]] = []
    for stack_dir in candidate_dirs:
        stack_name = stack_dir.name
        has_marker = False
        with os.scandir(stack_dir) as sub_it:
            for fe in sub_it:
                if is_blind_name(fe.name, allowlist=effective_allowlist):
                    continue
                if fe.is_file(follow_symlinks=False) and (
                    (fe.name.startswith("TOP_PAGE") and fe.name.endswith(".md"))
                    or fe.name in ("FMLRM_PROTOCOL_STANDARD_v1.md", "CORPUS_ATLAS.md")
                ):
                    has_marker = True
                    break
        if not has_marker:
            continue

        layers = classify_layer_files(stack_dir, stack_name, inline_l5=inline_l5, allowlist=effective_allowlist)
        if "top" not in layers:
            continue
        branches = classify_branches(stack_dir, stack_name, inline_l5=inline_l5, allowlist=effective_allowlist)

        published_files = {layer["filename"]: layer["sha256_full"] for layer in layers.values()}
        for branch in branches:
            for layer in branch["layers"].values():
                published_files[f"{branch['id']}/{layer['filename']}"] = layer["sha256_full"]

        summary_json = None
        for cand in ("summary_machine.json", "cat_summary.json", "audit_summary.json", "verification_summary.json"):
            sp = stack_dir / cand
            if sp.is_file() and not is_blind_path(sp, allowlist=effective_allowlist):
                try:
                    raw_summary = safe_read_text(sp, allowlist=effective_allowlist)
                    published_files[cand] = hashlib.sha256(raw_summary.encode("utf-8")).hexdigest()
                    data = json.loads(raw_summary)
                    if isinstance(data, dict):
                        summary_json = data
                except (OSError, ValueError):
                    pass
                break

        manifest = _verify_manifest(stack_dir, effective_allowlist)
        audit_status = _audit_status(receipts.get(stack_name), manifest, published_files)
        top_md = layers["top"]["markdown"]
        title = layers["top"]["title"]
        section = infer_section(stack_name, top_md)
        verdict = infer_verdict(stack_name, top_md, summary_json) if manifest.ok else "IN_AUDIT"
        primary_credits, why_might_matter, wwcs_text = prepare_top_layer(layers["top"], section, verdict, audit_status)
        for branch in branches:
            branch_top = branch["layers"]["top"]
            branch_verdict = infer_verdict(branch["id"], branch_top["markdown"], None)
            branch["primary_credits"], branch["why_it_might_matter"], branch["what_we_cannot_say"] = prepare_top_layer(
                branch_top, "Branch", branch_verdict, audit_status,
            )
        top_display_md = layers["top"]["display_markdown"]
        tags, entities = extract_tags_and_entities(stack_name, layers)
        mtime = dt.datetime.fromtimestamp(stack_dir.stat().st_mtime, tz=dt.timezone.utc).replace(
            microsecond=0
        ).isoformat().replace("+00:00", "Z")

        hash_input = json.dumps(
            {
                "integrity_status": manifest.status,
                "sha256sums_sha256": manifest.sha256,
                "audit_status": audit_status,
                "layers": {k: layers[k]["sha256"] for k in sorted(layers.keys())},
                "branches": {
                    b["id"]: {k: b["layers"][k]["sha256"] for k in sorted(b["layers"].keys())}
                    for b in branches
                },
            },
            sort_keys=True,
        )
        content_hash = hashlib.sha256(hash_input.encode("utf-8")).hexdigest()[:16]
        prev_hash = seen_hashes.get(stack_name)
        prev_info = seen_meta.get(stack_name, {})
        prev_verdict = prev_info.get("verdict")

        change_kind: str | None = None
        if prev_hash is None:
            change_kind = "NEW_STACK"
        elif prev_verdict and prev_verdict != verdict:
            change_kind = "VERDICT_CHANGED"
        elif prev_info.get("audit_status") == "IN_AUDIT" and audit_status == "SEALED":
            change_kind = "AUDIT_SEALED"
        elif prev_hash != content_hash:
            change_kind = "SHA_UPDATED"

        stacks.append(
            {
                "id": stack_name,
                "title": title,
                "section": section,
                "verdict": verdict,
                "audit_status": audit_status,
                "primary_credits": primary_credits,
                "why_it_might_matter": why_might_matter,
                "what_we_cannot_say": wwcs_text,
                "locked": False,
                "integrity_status": manifest.status,
                "sha256sums_sha256": manifest.sha256,
                "sha256_verified": manifest.ok,
                "sha256_counts": f"{len(manifest.verified_files)}/{manifest.total}",
                "updated_utc": mtime,
                "content_hash": content_hash,
                "change_kind": change_kind,
                "is_new_since_sip": change_kind is not None,
                "summary_short": extract_summary_short(top_display_md),
                "tags": tags,
                "entities": entities,
                "layer_order": [k for k in ("top", "l1", "l2", "l3", "l4", "l5") if k in layers],
                "layers": layers,
                "is_telescoping_tree": bool(branches),
                "branches": branches,
                "certifies_zero_unknowns": False,
            }
        )

    stacks.sort(key=lambda s: (s["section"], s["id"]))
    gsn_gate_map, blind_padlocks = compile_gsn_and_padlocks(dag_path, allowlist=effective_allowlist)

    since_last_sip = []
    for s in stacks:
        if not s["is_new_since_sip"]:
            continue
        prev_info = seen_meta.get(s["id"], {})
        prev_v = prev_info.get("verdict")
        ck = s["change_kind"] or "NEW_STACK"
        delta = (
            f"New {s['section']} stack ({s['verdict']}, {s['audit_status']})."
            if ck == "NEW_STACK"
            else (
                f"Verdict changed {prev_v} -> {s['verdict']} ({s['audit_status']})."
                if ck == "VERDICT_CHANGED"
                else f"Updated ({s['audit_status']})."
            )
        )
        since_last_sip.append(
            {
                "stack_id": s["id"],
                "title": s["title"],
                "section": s["section"],
                "change_kind": ck,
                "prev_verdict": prev_v,
                "curr_verdict": s["verdict"],
                "one_line_delta": delta,
                "sha256_counts": s["sha256_counts"],
                "updated_utc": s["updated_utc"],
            }
        )

    section_order = ["Core Science", "Research Corpus", "External Audits", "Pre-LLM / Tooling", "Offloaded Silos", "UNLV / FERM"]
    present_sections = sorted(
        {s["section"] for s in stacks} | ({"Core Science"} if blind_padlocks else set()),
        key=lambda sec: (section_order.index(sec) if sec in section_order else 99, sec),
    )
    edition_fingerprint = hashlib.sha256(
        json.dumps([(s["id"], s["content_hash"], s["verdict"]) for s in stacks], sort_keys=True).encode("utf-8")
    ).hexdigest()[:12]
    edition_id = f"ed-{generated_utc[:10].replace('-', '')}-{edition_fingerprint}"

    edition: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "publication_name": "Monkey Digest",
        "edition_id": edition_id,
        "generated_utc": generated_utc,
        "last_sip_utc": sip_state["last_sip_utc"],
        "certifies_zero_unknowns": False,
        "is_offline_snapshot": is_offline_snapshot,
        "server_writable": server_writable,
        "blind_seal_policy": {
            "enforced": True,
            "zero_bytes_read_from_blind": True,
            "forbidden_prefixes": list(FORBIDDEN_DIR_PREFIXES),
            "explicit_unblinded_allowlist": sorted(effective_allowlist),
            "skipped_blind_dir_count": skipped_blind_count,
        },
        "morning_briefing": {
            "why_this_edition_might_matter": build_edition_why_it_might_matter(stacks, since_last_sip),
            "since_last_sip": since_last_sip,
            # Preserve the v1 key. Input priority determines the three primary choices.
            "on_your_desk_max5": [
                {**item, "choice_role": "primary" if index < 3 else "secondary"}
                for index, item in enumerate((on_your_desk or [])[:4])
            ],
            "blind_padlocks": blind_padlocks,
        },
        "sections": present_sections,
        "stacks": stacks,
        "gsn_gate_map": gsn_gate_map,
    }
    serialized = json.dumps(edition, indent=2, ensure_ascii=False)
    assert_blind_safe_payload(serialized, extra_forbidden_tokens=extra_forbidden_tokens or (), allowlist=effective_allowlist)
    return edition


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Compile blind-safe Monkey Digest edition.json (atlas-lab-edition/v1)")
    ap.add_argument("--root", action="append", type=Path, default=[], help="Results root directory (repeatable)")
    ap.add_argument("--direct-dir", action="append", type=Path, default=[], help="Direct stack directory (repeatable)")
    ap.add_argument("--dag-path", type=Path, default=None, help="Optional GSN/DAG JSON file")
    ap.add_argument("--audit-receipts", type=Path, help="Independent audit receipt JSON keyed by stack ID")
    ap.add_argument("--sip-state", type=Path, default=None, help="Optional sip_state.json path")
    ap.add_argument("--allow-unblinded", action="append", default=[], help="Explicitly unblinded directory name")
    ap.add_argument("--offline-snapshot", action="store_true")
    ap.add_argument("--inline-l5", action="store_true")
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args(argv)

    env_roots = [Path(p) for p in os.environ.get("MONKEY_DIGEST_ROOTS", "").split(os.pathsep) if p.strip()]
    roots = list(args.root) or env_roots
    allowlist = parse_allowlist_env() | frozenset(args.allow_unblinded)
    ed = compile_digest(
        roots,
        direct_stack_dirs=args.direct_dir,
        dag_path=args.dag_path,
        audit_receipts=args.audit_receipts,
        sip_state_path=args.sip_state,
        allowlist=allowlist,
        is_offline_snapshot=args.offline_snapshot,
        server_writable=not args.offline_snapshot,
        inline_l5=args.inline_l5,
    )
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(ed, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"COMPILED edition_id={ed['edition_id']} stacks={len(ed['stacks'])} out={args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
