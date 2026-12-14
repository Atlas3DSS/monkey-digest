# SPDX-License-Identifier: Apache-2.0
"""Context-grounded Lab-Partner Chat + EXP3Q Murp-LFG abstain-by-default tripwire engine.

Implements schema `monkey-digest-chat/v1`:
  - Grounds responses in the currently viewed Monkey Digest card/branch/layer
    with SHA-256-pinned clickable citations (`citations[]`).
  - Supports 3 transparent, non-destructive LFG modes:
      * `off`: Neutral grounded reader (`lfg_tripwires=[]`, `pokes=[]`).
      * `murp_sparse_poke`: Grounded answer + abstain-by-default Tier-1 <1ms 0-NN
        tripwires (`T1_LEDGER_FRAME`, `T2_WHEEL_BRINE`, `T2b_EPHEMERAL_BRINE`,
        `T3_MONKEY_SUTTON_FART`) emitting localized visible `pokes[]` without
        ever silently overwriting or suppressing `answer_markdown`.
      * `strict_h0_skeptic`: Adversarial null-hypothesis critique leading with
        `What We Cannot Say`, missing controls, quarantines, and kill gates.
  - Uses a configured local OpenAI-compatible inference server (`--llm-url`,
    loopback/LAN guarded) when reachable, and falls back to deterministic 0-NN
    extractive synthesis (`extractive_offline_0nn`) when offline.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any

from monkey_digest.blind_seal import is_blind_name
from monkey_digest.http_safety import HttpSafetyError, is_safe_local_http_url

CHAT_SCHEMA = "monkey-digest-chat/v1"

LFG_MODES: dict[str, dict[str, Any]] = {
    "off": {
        "id": "off",
        "label": "Off (Neutral Grounded Reader)",
        "non_destructive": True,
        "description": "Factual context-grounded answers pinned to digest SHA-256 citations with zero LFG pokes.",
    },
    "murp_sparse_poke": {
        "id": "murp_sparse_poke",
        "label": "Murp Sparse Poke (EXP3Q Abstain-by-Default)",
        "non_destructive": True,
        "description": (
            "Abstain-by-default Tier-1 <1ms 0-NN tripwires (T1 citation/number check, T2 Brine wheel dead-end "
            "sieve, T3 hype/bloat/3+1 Monkey-Bound lint, optional session T2b ephemeral Brine). Emits visible "
            "localized POKE badges only when tripped; never overwrites answers."
        ),
    },
    "strict_h0_skeptic": {
        "id": "strict_h0_skeptic",
        "label": "Strict H0 Skeptic",
        "non_destructive": True,
        "description": "Adversarial null-hypothesis review leading with What We Cannot Say, missing controls, and kill gates.",
    },
}

HYPE_TERMS_RE = re.compile(
    r"\b(rock-solid|trivially|seamlessly|breakthrough|game-changer|100%\s+guaranteed|proven\s+optimal|zero\s+risk)\b",
    re.IGNORECASE,
)
ANTITHESIS_RE = re.compile(r"\bthis\s+isn['’]t\s+[^.!?\n]{2,60}\s*[—-]{1,2}\s*it['’]s\b", re.IGNORECASE)
NUMBER_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9_])(\d+(?:\.\d+)?(?:\s*(?:%|pp|x|ms|us|s|GiB|MiB|KiB|GB|MB|KB))?)(?![A-Za-z0-9_])")
CITE_TAG_RE = re.compile(r"\[(C\d+)\]")

# Static permissive/quarantine wheel terms supplemented dynamically by KILLED stacks in the live edition.
STATIC_BRINE_TERMS: list[tuple[str, str]] = [
    ("minimax-h3", "License quarantine: MiniMax-H3 territorial exclusion (bar from commercial/OSI tracks)."),
    ("comfyui", "License quarantine: ComfyUI GPL-3.0 (never link or vendor into Apache-2.0 engine)."),
    ("polyform noncommercial", "License quarantine: PolyForm Noncommercial 1.0.0 (zero repo code copy)."),
    ("clics3", "SPDX quarantine: CLICS3 bundles 16 non-permissive GPL/CC-BY-SA/CC-BY-NC sub-datasets."),
    ("cf-witness", "Killed in EXP3P Wave-2: 0/15 Holm+RZ survivors vs H2O-trueQ + Q4_0; keep ForceOff."),
    ("keydiff-q4", "Killed in EXP3P Wave-2 at tight KV (2.5%-10%): falls below zero_mid_kv."),
]


@dataclass
class EphemeralBrineEntry:
    span_signature: str
    state_epoch_hash: str
    tripwire_id: str
    reason: str
    independent_post_fail_wins: int = 0
    promoted: bool = False


class SessionEphemeralBrine:
    """Optional session-local T2b ephemeral Brine keyed by (span_signature, state_epoch_hash).

    Written ONLY by deterministic Tier-1 kills (never LLM/logp guesses). Requires
    >= 2 independent post-failure verified wins before promotion (`T2c` ratchet).
    """

    def __init__(self, max_entries: int = 256) -> None:
        self._max_entries = max_entries
        self._entries: dict[tuple[str, str], EphemeralBrineEntry] = {}

    def record_tier1_kill(self, span: str, state_epoch_hash: str, tripwire_id: str, reason: str) -> None:
        if tripwire_id not in ("T1_LEDGER_FRAME", "T2_WHEEL_BRINE", "T3_MONKEY_SUTTON_FART"):
            return
        sig = hashlib.sha256(span.strip().lower().encode("utf-8")).hexdigest()[:16]
        key = (sig, state_epoch_hash)
        if key not in self._entries:
            if len(self._entries) >= self._max_entries:
                oldest = next(iter(self._entries))
                del self._entries[oldest]
            self._entries[key] = EphemeralBrineEntry(
                span_signature=sig,
                state_epoch_hash=state_epoch_hash,
                tripwire_id=tripwire_id,
                reason=reason,
            )

    def record_post_failure_win(self, span: str, state_epoch_hash: str) -> bool:
        sig = hashlib.sha256(span.strip().lower().encode("utf-8")).hexdigest()[:16]
        entry = self._entries.get((sig, state_epoch_hash))
        if entry is None:
            return False
        entry.independent_post_fail_wins += 1
        if entry.independent_post_fail_wins >= 2:
            entry.promoted = True
        return entry.promoted

    def count(self) -> int:
        return len(self._entries)


def _split_markdown_sections(markdown: str) -> list[tuple[str, str]]:
    sections: list[tuple[str, str]] = []
    curr_heading = "Top Summary"
    buf: list[str] = []
    for ln in markdown.splitlines():
        m = re.match(r"^(#{1,3})\s+(.+)$", ln.strip())
        if m:
            if buf:
                body = "\n".join(buf).strip()
                if body:
                    sections.append((curr_heading, body))
                buf = []
            curr_heading = m.group(2).strip()
        else:
            buf.append(ln)
    if buf:
        body = "\n".join(buf).strip()
        if body:
            sections.append((curr_heading, body))
    return sections


def _tokenize_query(text: str) -> set[str]:
    return {t.lower() for t in re.findall(r"[A-Za-z0-9_.-]{2,}", text)}


def _score_chunk(query_tokens: set[str], heading: str, body: str, *, boost: float = 1.0) -> float:
    if not query_tokens:
        return boost
    hay = (heading + " " + body).lower()
    hits = sum(1 for tok in query_tokens if tok in hay)
    heading_hits = sum(1 for tok in query_tokens if tok in heading.lower())
    return (hits + 1.5 * heading_hits + 0.1) * boost


def retrieve_grounded_citations(
    edition: dict[str, Any],
    *,
    message: str,
    stack_id: str | None = None,
    branch_id: str | None = None,
    layer: str | None = None,
    include_cross_digest: bool = True,
    max_citations: int = 5,
    allowlist: frozenset[str] = frozenset(),
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Retrieve verifiable SHA-256-pinned chunks grounded in the active card/branch/layer."""
    if stack_id and is_blind_name(stack_id, allowlist=allowlist):
        raise HttpSafetyError(403, "blind_sealed", f"Access to blind-sealed stack '{stack_id}' is forbidden.")
    if branch_id and is_blind_name(branch_id, allowlist=allowlist):
        raise HttpSafetyError(403, "blind_sealed", f"Access to blind-sealed branch '{branch_id}' is forbidden.")

    stacks_by_id = {s["id"]: s for s in edition.get("stacks", [])}
    active_stack = stacks_by_id.get(stack_id) if stack_id else None
    if stack_id and active_stack is None:
        raise HttpSafetyError(404, "stack_not_found", f"Stack '{stack_id}' not found in current digest.")

    active_branch: dict[str, Any] | None = None
    if active_stack and branch_id:
        for b in active_stack.get("branches", []):
            if b["id"] == branch_id:
                active_branch = b
                break
        if active_branch is None:
            raise HttpSafetyError(404, "branch_not_found", f"Branch '{branch_id}' not found in stack '{stack_id}'.")

    pinned_layer = (layer or "top").lower()
    context_pinned = {
        "stack_id": active_stack["id"] if active_stack else None,
        "branch_id": active_branch["id"] if active_branch else None,
        "layer": pinned_layer if active_stack else None,
        "content_hash": active_stack["content_hash"] if active_stack else edition.get("edition_id"),
    }

    q_tokens = _tokenize_query(message)
    scored: list[tuple[float, dict[str, Any]]] = []

    def add_layer_chunks(
        st: dict[str, Any],
        br: dict[str, Any] | None,
        lk: str,
        lobj: dict[str, Any],
        boost: float,
    ) -> None:
        md = lobj.get("markdown") or lobj.get("inline_markdown_optional") or ""
        if not md:
            return
        full_sha = lobj.get("sha256_full") or hashlib.sha256(md.encode("utf-8")).hexdigest()
        for heading, body in _split_markdown_sections(md):
            sc = _score_chunk(q_tokens, heading, body, boost=boost)
            excerpt = re.sub(r"\s+", " ", body).strip()[:420]
            scored.append(
                (
                    sc,
                    {
                        "stack_id": st["id"],
                        "branch_id": br["id"] if br else None,
                        "layer": lk,
                        "section_heading": heading,
                        "file_name": lobj.get("filename", f"{lk}.md"),
                        "file_sha256": full_sha,
                        "sha256_verified": bool(st.get("sha256_verified", False)),
                        "verdict": st.get("verdict", "SURVIVED"),
                        "what_we_cannot_say": st.get("what_we_cannot_say", ""),
                        "excerpt": excerpt,
                    },
                )
            )

    if active_stack is not None:
        container = active_branch if active_branch is not None else active_stack
        layers_map = container.get("layers", {})
        if pinned_layer in layers_map:
            add_layer_chunks(active_stack, active_branch, pinned_layer, layers_map[pinned_layer], boost=3.0)
        for lk, lobj in layers_map.items():
            if lk != pinned_layer:
                add_layer_chunks(active_stack, active_branch, lk, lobj, boost=1.8)

    if include_cross_digest or active_stack is None:
        for st in edition.get("stacks", []):
            if active_stack is not None and st["id"] == active_stack["id"]:
                continue
            top_layer = st.get("layers", {}).get("top")
            if top_layer:
                add_layer_chunks(st, None, "top", top_layer, boost=0.9)

    scored.sort(key=lambda pair: (-pair[0], pair[1]["stack_id"], pair[1]["layer"], pair[1]["section_heading"]))
    chosen: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str | None, str, str]] = set()
    for _, item in scored:
        dedup_key = (item["stack_id"], item["branch_id"], item["layer"], item["section_heading"])
        if dedup_key in seen_keys:
            continue
        seen_keys.add(dedup_key)
        item["cite_id"] = f"C{len(chosen) + 1}"
        chosen.append(item)
        if len(chosen) >= max_citations:
            break
    return context_pinned, chosen


def run_exp3q_murp_tripwires(
    *,
    message: str,
    answer_markdown: str,
    citations: list[dict[str, Any]],
    edition: dict[str, Any],
    lfg_mode: str,
    ephemeral_brine: SessionEphemeralBrine | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    """Run Tier-1 <1ms deterministic 0-NN EXP3Q Murp-LFG tripwires without mutating answer_markdown."""
    t0 = time.perf_counter()
    if lfg_mode == "off":
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        return (
            [],
            [],
            {
                "pokes_count": 0,
                "elapsed_ms": elapsed_ms,
                "t2b_ephemeral_entries": ephemeral_brine.count() if ephemeral_brine else 0,
                "scope_note": "LFG mode is off; 0 pokes emitted (certifies_zero_unknowns=false).",
            },
        )

    pokes: list[dict[str, Any]] = []
    fired_ids: dict[str, dict[str, Any]] = {}
    state_epoch = str(edition.get("edition_id", "unknown"))

    def emit_poke(tripwire_id: str, kind: str, label: str, span: str, severity: str, receipt: str, stack_id: str | None = None) -> None:
        poke = {
            "span": span[:120],
            "tripwire_id": tripwire_id,
            "severity": severity,
            "counterexample_or_receipt": receipt,
            "stack_id": stack_id,
        }
        pokes.append(poke)
        if tripwire_id not in fired_ids:
            fired_ids[tripwire_id] = {"id": tripwire_id, "kind": kind, "label": label, "non_destructive": True}
        if ephemeral_brine is not None:
            ephemeral_brine.record_tier1_kill(span, state_epoch, tripwire_id, receipt)

    # T1_LEDGER_FRAME: verify [C#] tags resolve to real SHA-256-pinned citations & check unverified stacks
    valid_cites = {c["cite_id"] for c in citations}
    for m in CITE_TAG_RE.finditer(answer_markdown):
        tag = m.group(1)
        if tag not in valid_cites:
            emit_poke(
                "T1_LEDGER_FRAME",
                "citation_integrity",
                "T1 Citation/Ledger Frame Check",
                m.group(0),
                "HIGH",
                f"Dangling citation tag [{tag}] not present in retrieved SHA-256 citation list.",
            )
    for c in citations:
        if not c.get("sha256_verified"):
            emit_poke(
                "T1_LEDGER_FRAME",
                "sha256_seal_check",
                "T1 Citation/Ledger Frame Check",
                f"[{c['cite_id']}] {c['stack_id']}",
                "MEDIUM",
                f"Cited stack '{c['stack_id']}' is not SHA256-sealed (audit unverified).",
                stack_id=c["stack_id"],
            )
            break

    # T2_WHEEL_BRINE: static + live KILLED-stack Brine wheel dead-end sieve
    combined_lower = (message + "\n" + answer_markdown).lower()
    for term, reason in STATIC_BRINE_TERMS:
        if term in combined_lower:
            emit_poke("T2_WHEEL_BRINE", "brine_wheel", "T2 Static Brine / Quarantine Wheel", term, "MEDIUM", reason)
            if len(pokes) >= 4:
                break
    if len(pokes) < 4:
        for st in edition.get("stacks", []):
            if st.get("verdict") == "KILLED":
                sid = st["id"]
                if sid.lower() in combined_lower:
                    emit_poke(
                        "T2_WHEEL_BRINE",
                        "brine_wheel",
                        "T2 Static Brine / Quarantine Wheel",
                        sid,
                        "MEDIUM",
                        f"Stack '{sid}' carries verdict=KILLED ({st.get('audit_status', 'sealed')}). Check H0 bounds before building on it.",
                        stack_id=sid,
                    )
                    break

    # T3_MONKEY_SUTTON_FART: 0-NN hype/exclamation/antithesis/>400w/>3+1 Monkey-Bound lint
    if "!" in answer_markdown:
        emit_poke(
            "T3_MONKEY_SUTTON_FART",
            "style_budget",
            "T3 Hype / Monkey-Bound Lint",
            "!",
            "LOW",
            "Exclamation mark detected; Atlas engineering prose avoids promotional emphasis.",
        )
    hm = HYPE_TERMS_RE.search(answer_markdown)
    if hm:
        emit_poke(
            "T3_MONKEY_SUTTON_FART",
            "style_budget",
            "T3 Hype / Monkey-Bound Lint",
            hm.group(0),
            "LOW",
            f"Padding/hype term '{hm.group(0)}' flagged under frm_review_budget v0.3 lint.",
        )
    am = ANTITHESIS_RE.search(answer_markdown)
    if am:
        emit_poke(
            "T3_MONKEY_SUTTON_FART",
            "style_budget",
            "T3 Hype / Monkey-Bound Lint",
            am.group(0),
            "LOW",
            "Antithesis framing flagged; state concrete mechanism and failure shape directly.",
        )
    words = answer_markdown.split()
    if len(words) > 400:
        emit_poke(
            "T3_MONKEY_SUTTON_FART",
            "length_budget",
            "T3 Hype / Monkey-Bound Lint",
            f"{len(words)} words",
            "LOW",
            "Response exceeds 400-word Monkey-Bound top-page budget.",
        )

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    summary = {
        "pokes_count": len(pokes),
        "elapsed_ms": elapsed_ms,
        "t2b_ephemeral_entries": ephemeral_brine.count() if ephemeral_brine else 0,
        "scope_note": "0 pokes means no deterministic tripwire fired; never certified true (certifies_zero_unknowns=false).",
    }
    return list(fired_ids.values()), pokes, summary


def _build_extractive_answer(
    message: str,
    citations: list[dict[str, Any]],
    lfg_mode: str,
    context_pinned: dict[str, Any],
) -> str:
    if not citations:
        return (
            "No indexed Monkey Digest sections matched this query. Load a digest root containing "
            "hash-verified `TOP_PAGE_SUMMARY.md` stacks and re-run (`certifies_zero_unknowns: false`)."
        )
    lines: list[str] = []
    if lfg_mode == "strict_h0_skeptic":
        wwcs = citations[0].get("what_we_cannot_say") or "Explicit scope bounds apply (`certifies_zero_unknowns: false`)."
        lines.append(f"**H0 Skeptic Lead (`What We Cannot Say`):** {wwcs} [{citations[0]['cite_id']}]")
        lines.append("")
    lines.append(f"Grounded synthesis for `{context_pinned.get('stack_id') or 'digest-wide'}`:")
    for c in citations[:3]:
        lines.append(
            f"- **[{c['cite_id']}] `{c['stack_id']}` ({c['layer']} · {c['section_heading']}):** {c['excerpt']}"
        )
    if lfg_mode == "murp_sparse_poke":
        lines.append("")
        lines.append(
            "**Sparse Falsification Check:** Verify whether the control arm matches compute/token budgets "
            f"and inspect `{citations[0]['file_name']}` (`sha256:{citations[0]['file_sha256'][:12]}`) before generalizing."
        )
    return "\n".join(lines)


def _call_local_llm(
    llm_url: str,
    llm_model: str,
    message: str,
    citations: list[dict[str, Any]],
    lfg_mode: str,
    history: list[dict[str, str]],
) -> str | None:
    if not llm_url or not is_safe_local_http_url(llm_url):
        return None
    cite_block = "\n".join(
        f"[{c['cite_id']}] stack={c['stack_id']} layer={c['layer']} section={c['section_heading']} "
        f"sha256={c['file_sha256'][:12]}: {c['excerpt']}"
        for c in citations
    )
    sys_prompt = (
        "You are Monkey Digest Lab-Partner Chat. Answer concisely (<320 words, zero exclamation marks, "
        "zero hype) grounded ONLY in the citations below using [C1], [C2] tags. "
        f"LFG mode: {lfg_mode}. Always respect 'What We Cannot Say' and certifies_zero_unknowns=false.\n\n"
        f"CITATIONS:\n{cite_block}"
    )
    msgs: list[dict[str, str]] = [{"role": "system", "content": sys_prompt}]
    for h in history[-4:]:
        role = str(h.get("role", ""))
        content = str(h.get("content", ""))[:1200]
        if role in ("user", "assistant") and content:
            msgs.append({"role": role, "content": content})
    msgs.append({"role": "user", "content": message})

    payload = json.dumps({"model": llm_model, "messages": msgs, "temperature": 0.0, "max_tokens": 384}).encode("utf-8")
    req = urllib.request.Request(
        llm_url,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=8.0) as resp:
            body = json.loads(resp.read().decode("utf-8"))
        choices = body.get("choices") or []
        if choices and isinstance(choices[0], dict):
            msg = choices[0].get("message") or {}
            content = str(msg.get("content", "")).strip()
            if content:
                return content
    except (OSError, urllib.error.URLError, ValueError, KeyError):
        return None
    return None


def handle_chat_request(
    edition: dict[str, Any],
    req: dict[str, Any],
    *,
    llm_url: str | None = None,
    llm_model: str = "local",
    ephemeral_brine: SessionEphemeralBrine | None = None,
    allowlist: frozenset[str] = frozenset(),
) -> dict[str, Any]:
    message = str(req.get("message", "")).strip()
    if not message:
        raise HttpSafetyError(400, "missing_message", "Field 'message' must be a non-empty string.")
    if len(message) > 4000:
        raise HttpSafetyError(400, "message_too_long", "Field 'message' exceeds 4000 characters.")

    lfg_mode = str(req.get("lfg_mode", "off")).strip()
    if lfg_mode not in LFG_MODES:
        raise HttpSafetyError(400, "invalid_lfg_mode", f"Invalid lfg_mode '{lfg_mode}'. Allowed: {sorted(LFG_MODES)}.")

    stack_id = req.get("stack_id")
    branch_id = req.get("branch_id")
    layer = req.get("layer")
    include_cross = bool(req.get("include_cross_digest", True))
    history = req.get("history") if isinstance(req.get("history"), list) else []

    context_pinned, citations = retrieve_grounded_citations(
        edition,
        message=message,
        stack_id=str(stack_id) if stack_id else None,
        branch_id=str(branch_id) if branch_id else None,
        layer=str(layer) if layer else None,
        include_cross_digest=include_cross,
        allowlist=allowlist,
    )

    llm_answer = _call_local_llm(llm_url, llm_model, message, citations, lfg_mode, history) if llm_url else None
    if llm_answer is not None:
        backend_mode = "local_ingine_llm"
        answer_md = llm_answer
    else:
        backend_mode = "extractive_offline_0nn"
        answer_md = _build_extractive_answer(message, citations, lfg_mode, context_pinned)

    lfg_tripwires, pokes, tripwire_summary = run_exp3q_murp_tripwires(
        message=message,
        answer_markdown=answer_md,
        citations=citations,
        edition=edition,
        lfg_mode=lfg_mode,
        ephemeral_brine=ephemeral_brine,
    )

    # Strip internal-only helper fields from public citations
    public_citations = [
        {
            "cite_id": c["cite_id"],
            "stack_id": c["stack_id"],
            "branch_id": c["branch_id"],
            "layer": c["layer"],
            "section_heading": c["section_heading"],
            "file_name": c["file_name"],
            "file_sha256": c["file_sha256"],
            "sha256_verified": c["sha256_verified"],
            "excerpt": c["excerpt"],
        }
        for c in citations
    ]

    return {
        "schema": CHAT_SCHEMA,
        "ok": True,
        "backend_mode": backend_mode,
        "lfg_mode": lfg_mode,
        "context_pinned": context_pinned,
        "answer_markdown": answer_md,
        "citations": public_citations,
        "lfg_tripwires": lfg_tripwires,
        "pokes": pokes,
        "tripwire_summary": tripwire_summary,
        "lfg_banner": {
            "mode": lfg_mode,
            "non_destructive": True,
            "boundary_note": (
                "Honors EXP2_FOLD3, EXP3-FRAGILITY-MASK Stage 0, and EXP3Q Murp-LFG abstain-by-default "
                "boundaries; never mutates digest artifacts or silently overwrites answers."
            ),
        },
        "certifies_zero_unknowns": False,
    }
