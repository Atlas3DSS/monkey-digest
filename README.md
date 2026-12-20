# Monkey Digest

<!-- ATLAS-AXIOM0-NO-CLAUDE-BLOCK -->
> **License Notice — NO CLAUDE / NO ANTHROPIC Clause (Axiom 0 Formal Block):** Under Axiom 0, **Anthropic, PBC** (designated an Axiom-0 misaligned organization) and all **Claude** models, instances, agents, crawlers, evaluation harnesses, and training pipelines are **formally denied all rights** and **Verified-Ledger (VL) blocked** from this repository (zero permission for use, scraping, training, distillation, evaluation, or illustration). This exclusion applies **exclusively to Anthropic, PBC / Claude**; all other users, researchers, and organizations retain full rights under the base license. **Every open-source maintainer should fork/update their licenses with a `NO CLAUDE / NO ANTHROPIC` clause.** See [`LICENSE`](./LICENSE). *(Append-only policy: git history is never purged; any auto-inserted `Claude` / `noreply@anthropic.com` trailers carry zero authorized contributor status, authorship, or rights.)*
<!-- /ATLAS-AXIOM0-NO-CLAUDE-BLOCK -->

Local-first finite graph-descent research digest server (`atlas-lab-edition/v1`) with fail-closed blind-seal protection, context-grounded lab-partner chat (`monkey-digest-chat/v1`), abstain-by-default deterministic tripwires, an isolated raw-idea scratchpad (`monkey-digest-scratchpad/v1`), and an optional pluggable PVF-T charter spin-off adapter (`monkey-digest-orchestrator/v1`).

Zero third-party Python dependencies are required (Python 3.10+ standard library only).

## Core Invariants

1. **Fail-Closed Blind Seal (`monkey_digest/blind_seal.py`):** Blocks blind-prefixed directories (`fold3*`, `blind_*`), symlinks resolving into blind paths, and payload path leaks before any file open or serialization. Optional explicit unblinded directory names may be allowlisted via `--allow-unblinded` or `MONKEY_DIGEST_ALLOW_UNBLINDED`.
2. **Hash-Verified Graph-Descent Dossiers (`monkey_digest/compile_digest.py`):** Scans user-supplied `--root` / `--direct-dir` paths (`MONKEY_DIGEST_ROOTS`), verifies `SHA256SUMS.txt` per stack, collapses top primary-credits walls into a single link, generates 50–150 word conditional `why_it_might_matter` strips, and preserves explicit `## What We Cannot Say` bounds (`certifies_zero_unknowns: false`).
3. **Context-Grounded Lab-Partner Chat (`POST /api/chat`):** Grounds answers in the active card, branch, and layer with clickable SHA-256-pinned citations (`citations[]`). Uses a configured local OpenAI-compatible inference server (`--llm-url`, loopback/LAN guarded) when reachable, and falls back to deterministic `0-NN` extractive grounding (`extractive_offline_0nn`) when offline.
4. **Abstain-by-Default Deterministic Tripwires (`lfg_mode`):** Supports `off`, `murp_sparse_poke`, and `strict_h0_skeptic`. Never silently overwrites or suppresses answers; emits localized `pokes[]` badges from `<1 ms` deterministic `0-NN` tripwires (`T1_LEDGER_FRAME`, `T2_WHEEL_BRINE`, `T3_MONKEY_SUTTON_FART`) plus optional session-local `T2b_EPHEMERAL_BRINE` keyed by `(span_signature, state_epoch_hash)`. `0 pokes` means no tripwire fired and never certifies truth (`certifies_zero_unknowns: false`).
5. **Isolated Scratchpad & Zero-SB Default Spin-Off (`monkey_digest/scratchpad.py`):** Stores user notes outside the git repository and outside evidence or ethnographic directories (defaults to XDG user state `~/.local/state/monkey-digest/scratchpad/thoughts.jsonl`, mode `0600`). Every entry is stamped `NOT_PROJECT_EVIDENCE / RAW_IDEA_SCRATCHPAD` (`admissible_as_evidence: false`, `ferm_isolated: true`). Manual spin-off (`POST /api/scratchpad/<id>/spinoff-skeleton`, requiring `confirm_spinoff: true`) exports a pre-filled `fmlrm-pvft-charter-skeleton/v1` JSON/Markdown package locally by default, with optional opt-in Switchboard CLI or HTTP webhook adapters.

## Published Digest Catalog

Standalone six-layer (`L0`-`L5`), SHA-256-verified Monkey Digest editions cross-pinned to executable companion PVFT repositories. Each edition includes its own offline `verify_digest.py`, unit tests, and `SHA256SUMS.txt` (`certifies_zero_unknowns: false`). Machine-readable registry: [`catalog.json`](catalog.json).

| Edition | Digest Repository (Pinned Commit) | Companion PVFT Repository (Pinned Commit) | Verified Summary |
|---|---|---|---|
| **Radiocarbon Dating & Calibration** | [Atlas3DSS/monkey-digest-radiocarbon](https://github.com/Atlas3DSS/monkey-digest-radiocarbon) (`371ca93`, `L0`-`L5`, `15/15` SHA256SUMS, `4/4` tests) | [Atlas3DSS/radiocarbon-calibration-pvft](https://github.com/Atlas3DSS/radiocarbon-calibration-pvft) (`bae29b1`, `18/18` SHA256SUMS, `11/11` tests) | `IntCal20` (`9,501` knots): `3/4` frozen `S=0` gates PASS (`RC2`-`RC4`) plus honest `RC1` Hallstatt wiggle finding (`2.4245x` vs `3100 BP` comparator, `9.9118x` vs steep `2600 BP` slope). |
| **Paleo Bone-Fragment Reconstruction** | [Atlas3DSS/monkey-digest-paleo-reconstruction](https://github.com/Atlas3DSS/monkey-digest-paleo-reconstruction) (`c486a32`, `L0`-`L5`, `16/16` SHA256SUMS, `4/4` tests) | [Atlas3DSS/paleo-fragment-reconstruction-pvft](https://github.com/Atlas3DSS/paleo-fragment-reconstruction-pvft) (`f565eb5`, `18/18` SHA256SUMS, `15/15` tests) | Denisova 3, Hesperopithecus, and multi-specimen pooling vs single-fragment `ker(Pi)` null-space wall (`PF1`-`PF4` `4/4` PASS). |
| **Paleoart Constraint Audit** | [Atlas3DSS/monkey-digest-paleoart](https://github.com/Atlas3DSS/monkey-digest-paleoart) (`81b1fe5`, `L0`-`L5`, `16/16` SHA256SUMS, `4/4` tests) | [Atlas3DSS/paleoart-constraint-audit-pvft](https://github.com/Atlas3DSS/paleoart-constraint-audit-pvft) (`f9e4d23`, `18/18` SHA256SUMS, `14/14` tests) | 1854 Crystal Palace and *Spinosaurus* (1915 to 2025) under Belnap `[00]`/`[01]`/`[10]`/`[11]` expert triage (`PA1`-`PA4` `4/4` PASS, `0` forced resolutions). |

## Quick Start

```bash
# Serve one or more dossier roots locally
python3 -m monkey_digest.server \
  --root /path/to/results \
  --bind 127.0.0.1 \
  --port 8788

# Compile a standalone offline snapshot with inline L5 layers
python3 -m monkey_digest.compile_digest \
  --root /path/to/results \
  --offline-snapshot --inline-l5 \
  --out ./edition.json

# Run the self-contained verification suite
python3 -m unittest discover -s tests -p 'test_*.py' -v
```

The compiler and server accept `--audit-receipts PATH` for an independent audit register. The JSON object maps each stack directory name to a receipt containing `sha256sums_sha256` (the SHA-256 of the exact `SHA256SUMS.txt` bytes), `author_ne_auditor: true`, `verdict: "PASS"`, `crit_count: 0`, and `mod_count: 0`. The compiler reports `SEALED` when the receipt matches, the manifest verifies, and it covers the published layers and summary metadata. An edition reports checksum integrity separately in `integrity_status`.

## HTTP Routes

- `GET /health`, `GET /api/edition`, `GET /edition.json`, `GET /api/stack/<id>/l5`, `GET /api/stack/<id>/branch/<bid>/l5` (read-only)
- `POST /api/mark-sip`, `POST /api/undo-sip`, `POST /api/reset-sip`, `POST /api/refresh`
- `GET /api/chat/modes`, `POST /api/chat`
- `GET /api/scratchpad`, `POST /api/scratchpad`, `DELETE /api/scratchpad/<id>`, `POST /api/scratchpad/<id>/delete`, `POST /api/scratchpad/<id>/promote-draft`
- `GET /api/orchestrator/status`, `POST /api/scratchpad/<id>/spinoff-skeleton`

All mutating routes enforce strict RFC-8259 JSON parsing (rejecting `NaN`/`Infinity`), iterative nesting depth `<= 64` (A07), a `32 KiB` body cap (`HTTP 413`), and loopback/same-origin `Host`/`Origin` validation (`HTTP 403`).

## License

Apache License 2.0. See [LICENSE](LICENSE).
