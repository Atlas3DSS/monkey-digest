/* Monkey Digest — Decoupled Zero-CDN Reader (atlas-lab-edition/v1)
 * Contract: ED-01..ED-10 + HSI-01..HSI-10
 * - 100% DOM element construction + strict URL scheme/origin allowlist (zero HTML-string sinks)
 * - ZERO horizontal edge-swipe hijack (ED-05)
 * - 2-Axis Telescoping (horizontal branch pills OUT + vertical L1..L5 depth tabs DOWN)
 * - Explicit monotonic Mark Edition Read + 1-step Undo + Tier-1 regression interlock (ED-01)
 * - Honest LIVE / OFFLINE SNAPSHOT / STALE provenance rail (ED-02)
 */
(() => {
  "use strict";

  const STORAGE_THEME = "monkey_digest_theme_v1";
  const STORAGE_LOCAL_SIP = "monkey_digest_local_sip_v1";
  const STORAGE_UNDO_SIP = "monkey_digest_undo_sip_v1";
  const STALE_MS = 6 * 3600 * 1000;
  const L5_PATH_RE = /^api\/stack\/[A-Za-z0-9_.-]+(?:\/branch\/[A-Za-z0-9_.-]+)?\/l5$/;
  const DEFAULT_WWCS = "Bounded pre-registered scope only; passing deterministic gates does not certify zero unknown defects.";

  const VERDICT_META = {
    SURVIVED: { glyph: "✓", label: "SURVIVED", cls: "pill-survived" },
    CLEARED:  { glyph: "✓", label: "CLEARED", cls: "pill-survived" },
    MIXED:    { glyph: "◐", label: "MIXED", cls: "pill-mixed" },
    CONDITIONAL: { glyph: "◐", label: "CONDITIONAL", cls: "pill-mixed" },
    KILLED:   { glyph: "✕", label: "KILLED", cls: "pill-killed" },
    BLOCKED:  { glyph: "✕", label: "BLOCKED", cls: "pill-killed" },
    BLIND:    { glyph: "■", label: "BLIND SEALED", cls: "pill-blind" },
    BLIND_SEALED: { glyph: "■", label: "BLIND SEALED", cls: "pill-blind" },
    IN_AUDIT: { glyph: "⋯", label: "IN AUDIT", cls: "pill-in-audit" },
    ACTIVE:   { glyph: "⋯", label: "ACTIVE", cls: "pill-in-audit" },
  };

  const LAYER_LABELS = {
    top: "Brief",
    l1: "L1",
    l2: "L2",
    l3: "L3",
    l4: "L4",
    l5: "L5 Dossier",
  };

  const state = {
    edition: null,
    loadedFromOfflineFallback: false,
    activeView: "briefing",
    lastNonReaderView: "briefing",
    returnView: "briefing",
    returnScrollY: 0,
    atlasQuery: "",
    atlasSection: "ALL",
    atlasVerdict: "ALL",
    readerStackId: null,
    readerBranchId: "root",
    readerLayerKey: "top",
    l5Cache: new Map(),
    selectedGsnNodeId: null,
    gsnCache: null,
    undoSnapshot: null,
    sipInFlight: false,
    refreshInFlight: false,
  };

  const $ = (id) => document.getElementById(id);

  function el(tag, attrs, ...children) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v === null || v === undefined || v === false) continue;
        if (k === "class") node.className = String(v);
        else if (k === "text") node.textContent = String(v);
        else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2), v);
        else node.setAttribute(k, v === true ? "" : String(v));
      }
    }
    for (const ch of children) {
      if (ch === null || ch === undefined || ch === false) continue;
      if (Array.isArray(ch)) ch.forEach((c) => c && node.appendChild(typeof c === "string" ? document.createTextNode(c) : c));
      else node.appendChild(typeof ch === "string" ? document.createTextNode(ch) : ch);
    }
    return node;
  }

  function svgEl(tag, attrs, ...children) {
    const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v !== null && v !== undefined) node.setAttribute(k, String(v));
      }
    }
    for (const ch of children) {
      if (ch) node.appendChild(typeof ch === "string" ? document.createTextNode(ch) : ch);
    }
    return node;
  }

  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  /* ---- Subpath-Safe API Base & Strict URL Allowlists (CRIT-01, MOD-05) ---- */
  function getApiBase() {
    const attr = document.documentElement.getAttribute("data-api-base");
    if (attr && attr.trim()) {
      try {
        return new URL(attr.trim(), document.baseURI).href;
      } catch (_) {
        // Fall through to document.baseURI.
      }
    }
    return document.baseURI;
  }

  function apiUrl(relPath) {
    const clean = String(relPath || "").replace(/^\/+/, "");
    return new URL(clean, getApiBase()).href;
  }

  function safeLinkUrl(raw) {
    if (typeof raw !== "string") return null;
    const s = raw.trim();
    if (!s || /[\x00-\x1f\x7f\\]/.test(s)) return null;
    if (/^\/[\/\\]/.test(s)) return null; // Reject protocol-relative // and /\ bypasses.
    if (s.startsWith("#")) return { href: s, isExt: false };
    if (!/^https?:\/\//i.test(s)) return null; // Never turn relative repo files into dead same-window navigation.
    try {
      const resolved = new URL(s);
      if (resolved.protocol !== "http:" && resolved.protocol !== "https:") return null;
      return {
        href: resolved.href,
        isExt: true,
      };
    } catch (_) {
      return null;
    }
  }

  function normalizeRelSegments(baseDirSegments, relPath) {
    const segs = [...baseDirSegments];
    for (const part of relPath.split("/")) {
      if (!part || part === ".") continue;
      if (part === "..") segs.pop();
      else segs.push(part);
    }
    return segs;
  }

  function resolveStackLayerLink(raw, linkCtx) {
    if (typeof raw !== "string" || !linkCtx || !linkCtx.stack) return null;
    const s = raw.trim();
    if (!s || /[\x00-\x1f\x7f\\]/.test(s) || /^\/[\/\\]/.test(s)) return null;
    if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(s)) return null;
    const noHash = s.split("#", 1)[0].split("?", 1)[0].trim();
    if (!noHash || noHash.startsWith("/")) return null;

    const stack = linkCtx.stack;
    const curBranchId = linkCtx.branchId || "root";
    const baseSegs = curBranchId !== "root" ? [curBranchId] : [];

    // Route sibling-stack links (../<other_stack_id>/<layer_file>) when that stack is present in edition.
    if (noHash.startsWith("../")) {
      const rawParts = noHash.split("/").filter((p) => p && p !== ".");
      let depth = baseSegs.length;
      let escapedRoot = false;
      for (const p of rawParts) {
        if (p === "..") {
          depth -= 1;
          if (depth < 0) { escapedRoot = true; break; }
        } else {
          depth += 1;
        }
      }
      if (escapedRoot) {
        const stripped = noHash.replace(/^(?:\.\.\/)+/, "");
        const parts = stripped.split("/").filter(Boolean);
        if (parts.length >= 2 && state.edition && Array.isArray(state.edition.stacks)) {
          const sibling = state.edition.stacks.find((st) => st.id === parts[0]);
          if (sibling) {
            if (parts.length === 2) {
              const fn = parts[1];
              for (const [lk, lObj] of Object.entries(sibling.layers || {})) {
                if (lObj && lObj.filename === fn) {
                  return { stackId: sibling.id, branchId: "root", layerKey: lk };
                }
              }
            } else if (parts.length === 3) {
              const br = (sibling.branches || []).find((b) => b.id === parts[1]);
              const fn = parts[2];
              if (br) {
                for (const [lk, lObj] of Object.entries(br.layers || {})) {
                  if (lObj && lObj.filename === fn) {
                    return { stackId: sibling.id, branchId: br.id, layerKey: lk };
                  }
                }
              }
            }
          }
        }
        return null;
      }
    }

    const normSegs = normalizeRelSegments(baseSegs, noHash);
    if (normSegs.length === 1) {
      const fn = normSegs[0];
      for (const [lk, lObj] of Object.entries(stack.layers || {})) {
        if (lObj && lObj.filename === fn) {
          return { stackId: stack.id, branchId: "root", layerKey: lk };
        }
      }
      const brOnly = (stack.branches || []).find((b) => b.id === fn);
      if (brOnly) {
        const bo = brOnly.layer_order || Object.keys(brOnly.layers || {});
        return { stackId: stack.id, branchId: brOnly.id, layerKey: bo[0] || "l1" };
      }
    } else if (normSegs.length === 2) {
      const [brName, fn] = normSegs;
      const br = (stack.branches || []).find((b) => b.id === brName);
      if (br) {
        for (const [lk, lObj] of Object.entries(br.layers || {})) {
          if (lObj && lObj.filename === fn) {
            return { stackId: stack.id, branchId: br.id, layerKey: lk };
          }
        }
      }
    }
    return null;
  }

  function isLocalFileRef(raw) {
    if (typeof raw !== "string") return false;
    const s = raw.trim();
    if (!s || /[\x00-\x1f\x7f\\:]/.test(s) || /^\/[\/\\]/.test(s) || s.startsWith("/")) return false;
    return /^(?:\.\.?\/|[A-Za-z0-9_.-]+\/|[A-Za-z0-9_.-]+\.[A-Za-z0-9]{1,10}(?:[#?].*)?$)/.test(s);
  }

  function navigateToResolvedLayer(target) {
    if (!target || !target.stackId) return;
    if (target.stackId !== state.readerStackId) {
      openStackInReader(target.stackId, { branchId: target.branchId, layerKey: target.layerKey });
      return;
    }
    state.readerBranchId = target.branchId || "root";
    state.readerLayerKey = target.layerKey || "top";
    renderReader();
    scrollReaderToTopIfScrolled();
  }

  function safeSameOriginL5Url(raw) {
    if (typeof raw !== "string") return null;
    const s = raw.trim();
    if (!s || /[\x00-\x1f\x7f\\]/.test(s) || /^\/[\/\\]/.test(s) || s.includes("..")) return null;
    const rel = s.replace(/^\/+/, "");
    if (!L5_PATH_RE.test(rel)) return null;
    try {
      const resolved = new URL(rel, getApiBase());
      if (resolved.origin !== window.location.origin) return null;
      if (resolved.protocol !== "http:" && resolved.protocol !== "https:") return null;
      return resolved.href;
    } catch (_) {
      return null;
    }
  }

  function makeVerdictPill(verdict) {
    const key = String(verdict || "IN_AUDIT").toUpperCase().replace(/\s+/g, "_");
    const m = VERDICT_META[key] || { glyph: "○", label: key, cls: "pill-blind" };
    return el("span", { class: `pill ${m.cls}` }, `${m.glyph} ${m.label}`);
  }

  function normalizeCaveatBody(text) {
    let body = (typeof text === "string" && text.trim()) ? text.trim() : DEFAULT_WWCS;
    body = body
      .replace(/^what we cannot say\s*(?:\(\s*certifies_zero_unknowns\s*[:=]\s*false\s*\))?\s*:?\s*/i, "")
      .replace(/^certifies_zero_unknowns\s*[:=]\s*false\.?\s*/i, "")
      .replace(/\s*\(\s*`?certifies_zero_unknowns\s*[:=]\s*false`?\s*\)/gi, "")
      .replace(/\s*`?certifies_zero_unknowns\s*[:=]\s*false`?\.?\s*/gi, " ")
      .replace(/\s+([.,;:])/g, "$1")
      .replace(/\s{2,}/g, " ")
      .trim();
    if (!body) body = DEFAULT_WWCS;
    if (!/[.!?:]$/.test(body)) body += ".";
    return body;
  }

  function makeCaveatChip(text) {
    return el("div", { class: "card-wwcs-mini" },
      el("strong", { text: "What we cannot say (certifies_zero_unknowns: false): " }),
      normalizeCaveatBody(text)
    );
  }

  function makeWhyMattersEl(text) {
    if (typeof text !== "string" || !text.trim()) return null;
    return el("p", { class: "card-why-matters" },
      el("strong", { text: "Why it might matter: " }),
      text.trim()
    );
  }

  function formatBranchLabel(branch) {
    const rawId = String((branch && branch.id) || "").trim();
    // Keep concise question tags (Q1, Q2, Q3) compact on buttons while exposing full title via aria-label/title
    if (/^q\d+$/i.test(rawId)) {
      return rawId.toUpperCase();
    }
    if (branch && typeof branch.label === "string" && branch.label.trim()) {
      return branch.label.trim();
    }
    if (!rawId) return "Branch";
    return rawId
      .replace(/^cat(\d+)[_-]+/i, "CAT-$1: ")
      .replace(/[_-]+/g, " ")
      .replace(/\s{2,}/g, " ")
      .trim();
  }

  function extractFallbackPrimaryCredits(markdown) {
    if (typeof markdown !== "string" || !markdown.trim()) return null;
    const lines = markdown.replace(/\r\n?/g, "\n").split("\n");
    const creditHeadingRe = /^#{1,4}\s+(?:primary\s+(?:researchers\s+credited\s+first|credits(?:\s*(?:and|&)\s*prior\s*art)?)|credits\s*(?:and|&)\s*prior\s*art|acknowledgments?|thanks)\b/i;
    let startIdx = -1;
    let startLvl = 2;
    for (let i = 0; i < Math.min(lines.length, 25); i += 1) {
      const m = /^(#{1,4})\s+(.+)$/.exec(lines[i].trim());
      if (m && creditHeadingRe.test(lines[i].trim())) {
        startIdx = i;
        startLvl = m[1].length;
        break;
      }
    }
    if (startIdx === -1) return null;
    let endIdx = lines.length;
    for (let j = startIdx + 1; j < lines.length; j += 1) {
      const m = /^(#{1,6})\s+/.exec(lines[j].trim());
      if (m && m[1].length <= startLvl) {
        endIdx = j;
        break;
      }
    }
    const creditsMd = lines.slice(startIdx, endIdx).join("\n").trim();
    const displayMd = [...lines.slice(0, startIdx), ...lines.slice(endIdx)].join("\n").replace(/\n{3,}/g, "\n\n").trim();
    if (!creditsMd || !displayMd) return null;
    return {
      credits: {
        heading: lines[startIdx].replace(/^#+\s*/, "").trim(),
        label: "Primary Credits & Prior Art",
        markdown: creditsMd,
      },
      displayMarkdown: displayMd,
    };
  }

  function formatUtcShort(iso) {
    if (!iso) return "Never";
    const ms = Date.parse(iso);
    if (!Number.isFinite(ms)) return String(iso);
    const diffSec = Math.floor((Date.now() - ms) / 1000);
    const utcFmt = iso.replace("T", " ").replace("Z", " UTC");
    if (diffSec < -60) {
      const aheadMin = Math.ceil(Math.abs(diffSec) / 60);
      return `in ${aheadMin}m (clock ahead · ${utcFmt})`;
    }
    const clamped = Math.max(0, diffSec);
    let rel;
    if (clamped < 60) rel = `${clamped}s ago`;
    else if (clamped < 3600) rel = `${Math.floor(clamped / 60)}m ago`;
    else if (clamped < 86400) rel = `${Math.floor(clamped / 3600)}h ago`;
    else rel = `${Math.floor(clamped / 86400)}d ago`;
    return `${rel} (${utcFmt})`;
  }

  function safeJsonGet(storageKey) {
    try {
      const raw = window.localStorage.getItem(storageKey);
      return raw ? JSON.parse(raw) : null;
    } catch (_) {
      return null;
    }
  }

  function safeJsonSet(storageKey, value) {
    try {
      if (value === null) window.localStorage.removeItem(storageKey);
      else window.localStorage.setItem(storageKey, JSON.stringify(value));
    } catch (_) {
      // Ignore storage quota or private-mode failures.
    }
  }

  /* ---- Theme Polarity (ED-10: Paper Day default, Soft Dark anti-halation) ---- */
  function applyTheme(theme) {
    const resolved = theme === "soft-dark" ? "soft-dark" : "paper-day";
    document.documentElement.setAttribute("data-theme", resolved);
    const btn = $("btn-theme");
    const lbl = $("theme-label");
    const stateMeta = $("theme-state-meta");
    const isDark = resolved === "soft-dark";
    if (btn && lbl) {
      btn.setAttribute("aria-pressed", isDark ? "true" : "false");
      lbl.textContent = "Soft Dark";
    }
    if (stateMeta) {
      stateMeta.textContent = `Theme: ${isDark ? "Soft Dark" : "Paper Day"}`;
    }
    safeJsonSet(STORAGE_THEME, resolved);
  }

  function initTheme() {
    const saved = safeJsonGet(STORAGE_THEME);
    applyTheme(saved === "soft-dark" ? "soft-dark" : "paper-day");
  }

  /* ---- Safe Recursive DOM-Only Markdown Renderer (MOD-01, CRIT-01) ---- */
  function findClosingParen(str, openIdx) {
    let depth = 0;
    for (let i = openIdx; i < str.length; i++) {
      if (str[i] === "\\") {
        i += 1;
        continue;
      }
      if (str[i] === "(") depth += 1;
      else if (str[i] === ")") {
        depth -= 1;
        if (depth === 0) return i;
      }
    }
    return -1;
  }

  function skipCodeSpan(str, startIdx) {
    let len = 1;
    while (startIdx + len < str.length && str[startIdx + len] === "`") len += 1;
    const fence = "`".repeat(len);
    const closeIdx = str.indexOf(fence, startIdx + len);
    return closeIdx !== -1 ? closeIdx + len - 1 : startIdx + len - 1;
  }

  function findClosingBracket(str, openIdx) {
    let depth = 0;
    for (let i = openIdx; i < str.length; i++) {
      if (str[i] === "\\") {
        i += 1;
        continue;
      }
      if (str[i] === "`") {
        i = skipCodeSpan(str, i);
        continue;
      }
      if (str[i] === "[") depth += 1;
      else if (str[i] === "]") {
        depth -= 1;
        if (depth === 0) return i;
      }
    }
    return -1;
  }

  function renderInline(text, depth = 0, linkCtx = null) {
    const frag = document.createDocumentFragment();
    if (depth > 8) {
      frag.appendChild(document.createTextNode(text));
      return frag;
    }

    let i = 0;
    let buf = "";
    const flush = () => {
      if (buf) {
        frag.appendChild(document.createTextNode(buf));
        buf = "";
      }
    };

    while (i < text.length) {
      const ch = text[i];

      // 1. Inline code span (highest precedence: protects nested **, *, [], etc.)
      if (ch === "`") {
        let tickLen = 1;
        while (i + tickLen < text.length && text[i + tickLen] === "`") tickLen += 1;
        const fence = "`".repeat(tickLen);
        const closeIdx = text.indexOf(fence, i + tickLen);
        if (closeIdx !== -1) {
          flush();
          let codeText = text.slice(i + tickLen, closeIdx);
          if (codeText.length >= 2 && codeText.startsWith(" ") && codeText.endsWith(" ") && codeText.trim()) {
            codeText = codeText.slice(1, -1);
          }
          frag.appendChild(el("code", { text: codeText }));
          i = closeIdx + tickLen;
          continue;
        }
      }

      // 2. Inline link [label](url): external https/http, #anchor, in-stack layer route, or non-navigating local ref
      if (ch === "[") {
        const closeBr = findClosingBracket(text, i);
        if (closeBr !== -1 && text[closeBr + 1] === "(") {
          const closePar = findClosingParen(text, closeBr + 1);
          if (closePar !== -1) {
            flush();
            const label = text.slice(i + 1, closeBr);
            const rawHref = text.slice(closeBr + 2, closePar);
            const checked = safeLinkUrl(rawHref);
            if (checked) {
              const aEl = el("a", {
                href: checked.href,
                target: checked.isExt ? "_blank" : null,
                rel: checked.isExt ? "noopener noreferrer" : null,
              });
              aEl.appendChild(renderInline(label, depth + 1, linkCtx));
              frag.appendChild(aEl);
            } else {
              const inStack = resolveStackLayerLink(rawHref, linkCtx);
              if (inStack) {
                const navEl = el("a", {
                  href: "#reader-article-shell",
                  class: "inline-layer-link",
                  role: "button",
                  "data-target-stack": inStack.stackId,
                  "data-target-branch": inStack.branchId,
                  "data-target-layer": inStack.layerKey,
                  onclick: (ev) => {
                    ev.preventDefault();
                    navigateToResolvedLayer(inStack);
                  },
                  onkeydown: (ev) => {
                    if (ev.key === " ") {
                      ev.preventDefault();
                      navigateToResolvedLayer(inStack);
                    }
                  },
                });
                navEl.appendChild(renderInline(label, depth + 1, linkCtx));
                frag.appendChild(navEl);
              } else if (isLocalFileRef(rawHref)) {
                const refEl = el("span", {
                  class: "local-ref",
                  title: `Local repository reference: ${rawHref.trim()}`,
                });
                refEl.appendChild(renderInline(label, depth + 1, linkCtx));
                frag.appendChild(refEl);
              } else {
                frag.appendChild(renderInline(label, depth + 1, linkCtx));
              }
            }
            i = closePar + 1;
            continue;
          }
        }
      }

      // 3. Bold **...** (code-span-aware + triple-asterisk safe for **bold *italic*** & ***both***)
      if (ch === "*" && text[i + 1] === "*") {
        let closeBold = -1;
        for (let j = i + 2; j < text.length - 1; j++) {
          if (text[j] === "`") {
            j = skipCodeSpan(text, j);
            continue;
          }
          if (text[j] === "*" && text[j + 1] === "*") {
            let runEnd = j + 2;
            while (runEnd < text.length && text[runEnd] === "*") runEnd += 1;
            const cand = runEnd - 2;
            if (cand > i + 2) {
              closeBold = cand;
              break;
            }
            j = runEnd - 1;
          }
        }
        if (closeBold !== -1 && closeBold > i + 2) {
          flush();
          const strong = el("strong");
          strong.appendChild(renderInline(text.slice(i + 2, closeBold), depth + 1, linkCtx));
          frag.appendChild(strong);
          i = closeBold + 2;
          continue;
        }
      }

      // 4. Italic *...* (single asterisk, code-span & nested-bold aware)
      if (ch === "*" && text[i + 1] && text[i + 1] !== "*" && text[i + 1] !== " ") {
        let closeEm = -1;
        for (let j = i + 1; j < text.length; j++) {
          if (text[j] === "`") {
            j = skipCodeSpan(text, j);
            continue;
          }
          if (text[j] === "*" && text[j + 1] === "*") {
            let runEnd = j + 2;
            while (runEnd < text.length && text[runEnd] === "*") runEnd += 1;
            if (runEnd - j === 2) {
              j = runEnd - 1;
              continue;
            }
          }
          if (text[j] === "*" && text[j + 1] !== "*" && text[j - 1] !== " ") {
            closeEm = j;
            break;
          }
        }
        if (closeEm !== -1 && closeEm > i + 1) {
          flush();
          const em = el("em");
          em.appendChild(renderInline(text.slice(i + 1, closeEm), depth + 1, linkCtx));
          frag.appendChild(em);
          i = closeEm + 1;
          continue;
        }
      }

      buf += ch;
      i += 1;
    }

    flush();
    return frag;
  }

  function splitTableRow(line) {
    let s = line.trim();
    if (s.startsWith("|")) s = s.slice(1);
    if (s.endsWith("|") && !s.endsWith("\\|")) s = s.slice(0, -1);
    const cells = [];
    let cur = "";
    let codeFenceLen = 0;
    for (let i = 0; i < s.length; i++) {
      const ch = s[i];
      if (ch === "\\" && codeFenceLen === 0 && i + 1 < s.length && s[i + 1] === "|") {
        cur += "|";
        i += 1;
        continue;
      }
      if (ch === "`") {
        let run = 1;
        while (i + run < s.length && s[i + run] === "`") run += 1;
        if (codeFenceLen === 0) codeFenceLen = run;
        else if (run === codeFenceLen) codeFenceLen = 0;
        cur += s.slice(i, i + run);
        i += run - 1;
        continue;
      }
      if (ch === "|" && codeFenceLen === 0) {
        cells.push(cur.trim());
        cur = "";
        continue;
      }
      cur += ch;
    }
    cells.push(cur.trim());
    return cells;
  }

  function isTableDelim(line) {
    if (!line.includes("|") || !line.includes("-")) return false;
    const cells = splitTableRow(line);
    return cells.length >= 2 && cells.every((c) => /^:?-+:?$/.test(c));
  }

  function isBlockStart(trimmed) {
    return (
      /^#{1,6}\s+/.test(trimmed) ||
      /^[-*+]\s+/.test(trimmed) ||
      /^\d+[.)]\s+/.test(trimmed) ||
      /^>\s?/.test(trimmed) ||
      /^(`{3,}|~{3,})/.test(trimmed) ||
      /^(?:---+|\*\*\*+|___+)$/.test(trimmed)
    );
  }

  function renderMarkdownSafe(markdown, linkCtx = null) {
    const frag = document.createDocumentFragment();
    const lines = String(markdown || "").replace(/\r\n?/g, "\n").split("\n");
    const normTitle = linkCtx && typeof linkCtx.readerTitle === "string"
      ? linkCtx.readerTitle.trim().toLowerCase()
      : "";
    let headingShift = null;
    let i = 0;

    while (i < lines.length) {
      const line = lines[i];
      const trimmed = line.trim();

      if (!trimmed) {
        i += 1;
        continue;
      }

      // Fenced code block (focusable scroll container for keyboard/WebKit users, R5-MOD-01)
      const fenceMatch = /^(`{3,}|~{3,})(.*)$/.exec(trimmed);
      if (fenceMatch) {
        const fenceChar = fenceMatch[1][0];
        const fenceLen = fenceMatch[1].length;
        const codeLines = [];
        i += 1;
        while (i < lines.length) {
          const cl = lines[i].trim();
          if (cl.startsWith(fenceChar.repeat(fenceLen)) && cl.replaceAll(fenceChar, "").trim() === "") {
            i += 1;
            break;
          }
          codeLines.push(lines[i]);
          i += 1;
        }
        frag.appendChild(el("pre", { tabindex: "0", role: "group", "aria-label": "Code block" }, el("code", { text: codeLines.join("\n") })));
        continue;
      }

      // Horizontal rule
      if (/^(?:---+|\*\*\*+|___+)$/.test(trimmed)) {
        frag.appendChild(el("hr"));
        i += 1;
        continue;
      }

      // ATX Heading (anchor first emitted heading at h3 under page h1 + reader h2 so zero h2->h4 skip, R5-MIN-01)
      const hMatch = /^(#{1,6})\s+(.+)$/.exec(trimmed);
      if (hMatch) {
        const lvl = hMatch[1].length;
        const rawHeadingText = hMatch[2].replace(/\s+#+\s*$/, "").trim();
        if (lvl === 1 && !frag.firstChild && normTitle && rawHeadingText.toLowerCase() === normTitle) {
          i += 1;
          continue;
        }
        if (headingShift === null) {
          headingShift = Math.max(0, 3 - lvl);
        }
        const hEl = el(`h${Math.max(3, Math.min(6, lvl + headingShift))}`);
        hEl.appendChild(renderInline(rawHeadingText, 0, linkCtx));
        frag.appendChild(hEl);
        i += 1;
        continue;
      }

      // GFM Table (focusable scroll wrapper for keyboard/WebKit users, R5-MOD-01)
      if (line.includes("|") && i + 1 < lines.length && isTableDelim(lines[i + 1])) {
        const headers = splitTableRow(line);
        const theadRow = el("tr");
        headers.forEach((h) => {
          const th = el("th");
          th.appendChild(renderInline(h, 0, linkCtx));
          theadRow.appendChild(th);
        });
        const tbody = el("tbody");
        i += 2;
        while (i < lines.length && lines[i].trim() && lines[i].includes("|")) {
          const cols = splitTableRow(lines[i]);
          const tr = el("tr");
          headers.forEach((_, ci) => {
            const td = el("td");
            td.appendChild(renderInline(cols[ci] || "", 0, linkCtx));
            tr.appendChild(td);
          });
          tbody.appendChild(tr);
          i += 1;
        }
        const tbl = el("table", null, el("thead", null, theadRow), tbody);
        frag.appendChild(el("div", { class: "md-table-wrap", tabindex: "0", role: "group", "aria-label": "Data table" }, tbl));
        continue;
      }

      // Blockquote
      if (trimmed.startsWith(">")) {
        const bqLines = [];
        while (i < lines.length && lines[i].trim().startsWith(">")) {
          bqLines.push(lines[i].trim().replace(/^>\s?/, ""));
          i += 1;
        }
        const bq = el("blockquote");
        bq.appendChild(renderInline(bqLines.join(" "), 0, linkCtx));
        frag.appendChild(bq);
        continue;
      }

      // Unordered list
      if (/^[-*+]\s+/.test(trimmed)) {
        const ul = el("ul");
        while (i < lines.length && /^[-*+]\s+/.test(lines[i].trim())) {
          const li = el("li");
          li.appendChild(renderInline(lines[i].trim().replace(/^[-*+]\s+/, ""), 0, linkCtx));
          ul.appendChild(li);
          i += 1;
        }
        frag.appendChild(ul);
        continue;
      }

      // Ordered list
      if (/^\d+[.)]\s+/.test(trimmed)) {
        const ol = el("ol");
        while (i < lines.length && /^\d+[.)]\s+/.test(lines[i].trim())) {
          const li = el("li");
          li.appendChild(renderInline(lines[i].trim().replace(/^\d+[.)]\s+/, ""), 0, linkCtx));
          ol.appendChild(li);
          i += 1;
        }
        frag.appendChild(ol);
        continue;
      }

      // Paragraph (stops cleanly at ANY block start or table start)
      const pLines = [];
      while (
        i < lines.length &&
        lines[i].trim() &&
        !isBlockStart(lines[i].trim()) &&
        !(lines[i].includes("|") && i + 1 < lines.length && isTableDelim(lines[i + 1]))
      ) {
        pLines.push(lines[i].trim());
        i += 1;
      }
      const p = el("p");
      p.appendChild(renderInline(pLines.join(" "), 0, linkCtx));
      frag.appendChild(p);
    }

    return frag;
  }

  /* ---- Offline Local Sip Overlay ---- */
  function isServerWritable() {
    return Boolean(state.edition && state.edition.server_writable && !state.loadedFromOfflineFallback);
  }

  function loadValidatedUndoSnapshot() {
    const snap = safeJsonGet(STORAGE_UNDO_SIP);
    if (!snap || !state.edition) return null;
    if (snap.edition_id !== state.edition.edition_id) return null;
    if (Boolean(snap.wasOffline) !== !isServerWritable()) return null;
    return snap;
  }

  function effectiveSipState() {
    const ed = state.edition;
    if (!ed) return { lastSipUtc: null, sinceLastSip: [], quietStacks: [] };

    if (isServerWritable()) {
      const diff = (ed.morning_briefing && ed.morning_briefing.since_last_sip) || [];
      const diffIds = new Set(diff.map((d) => d.stack_id));
      const quiet = (ed.stacks || []).filter((s) => !diffIds.has(s.id));
      return { lastSipUtc: ed.last_sip_utc || null, sinceLastSip: diff, quietStacks: quiet };
    }

    const local = safeJsonGet(STORAGE_LOCAL_SIP);
    if (!local || !local.seen_hashes) {
      const diff = (ed.morning_briefing && ed.morning_briefing.since_last_sip) || [];
      const diffIds = new Set(diff.map((d) => d.stack_id));
      const quiet = (ed.stacks || []).filter((s) => !diffIds.has(s.id));
      return { lastSipUtc: ed.last_sip_utc || null, sinceLastSip: diff, quietStacks: quiet };
    }

    const diff = [];
    const quiet = [];
    for (const s of ed.stacks || []) {
      const prevHash = local.seen_hashes[s.id];
      const prevVerdict = local.seen_verdicts ? local.seen_verdicts[s.id] : null;
      if (!prevHash) {
        diff.push({
          stack_id: s.id,
          title: s.title,
          section: s.section,
          change_kind: "NEW_STACK",
          prev_verdict: null,
          curr_verdict: s.verdict,
          one_line_delta: `New ${s.section} stack (${s.verdict}, ${s.audit_status || "unverified"}).`,
          sha256_counts: s.sha256_counts || "",
          updated_utc: s.updated_utc,
        });
      } else if (prevHash !== s.content_hash || (prevVerdict && prevVerdict !== s.verdict)) {
        diff.push({
          stack_id: s.id,
          title: s.title,
          section: s.section,
          change_kind: prevVerdict && prevVerdict !== s.verdict ? "VERDICT_CHANGED" : "SHA_UPDATED",
          prev_verdict: prevVerdict || null,
          curr_verdict: s.verdict,
          one_line_delta: `Updated since local sip (${prevVerdict || "?"} → ${s.verdict}).`,
          sha256_counts: s.sha256_counts || "",
          updated_utc: s.updated_utc,
        });
      } else {
        quiet.push(s);
      }
    }
    return { lastSipUtc: local.last_sip_utc || null, sinceLastSip: diff, quietStacks: quiet };
  }

  /* ---- Data Loading (Subpath-Safe, Honest Fallback) ---- */
  function showError(msg) {
    const b = $("error-banner");
    if (!msg) {
      b.hidden = true;
      b.textContent = "";
    } else {
      b.hidden = false;
      b.textContent = `▲ ${msg}`;
    }
  }

  async function fetchEdition() {
    showError("");
    state.loadedFromOfflineFallback = false;
    try {
      const res = await fetch(apiUrl("api/edition"), { cache: "no-store", headers: { Accept: "application/json" } });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      if (!data || data.schema !== "atlas-lab-edition/v1") {
        throw new Error("Unexpected edition schema");
      }
      if (state.edition && state.edition.edition_id !== data.edition_id) {
        state.l5Cache.clear();
      }
      state.edition = data;
      state.undoSnapshot = loadValidatedUndoSnapshot();
      renderAll();
      return { ok: true, live: !data.is_offline_snapshot && Boolean(data.server_writable) };
    } catch (_) {
      // Fall back cleanly to relative ./edition.json for offline APK snapshot or GitHub Pages.
    }

    try {
      const res = await fetch(apiUrl("edition.json"), { cache: "no-store", headers: { Accept: "application/json" } });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      if (!data || data.schema !== "atlas-lab-edition/v1") {
        throw new Error("Unexpected static edition schema");
      }
      state.edition = data;
      state.loadedFromOfflineFallback = true;
      state.undoSnapshot = loadValidatedUndoSnapshot();
      renderAll();
      return { ok: true, live: false };
    } catch (err) {
      showError(`Could not load edition.json (${err && err.message ? err.message : "network error"}).`);
      const badge = $("freshness-badge");
      badge.className = "pill pill-killed";
      badge.textContent = "✕ EDITION UNREACHABLE";
      return { ok: false, live: false };
    }
  }

  /* ---- Provenance Rail (ED-02) ---- */
  function renderProvenanceRail() {
    const ed = state.edition;
    if (!ed) return;
    const badge = $("freshness-badge");
    const offline = Boolean(ed.is_offline_snapshot || state.loadedFromOfflineFallback || !ed.server_writable);
    const genMs = Date.parse(ed.generated_utc || "");
    const isStale = Number.isFinite(genMs) && (Date.now() - genMs > STALE_MS);

    if (isStale) {
      badge.className = "pill pill-mixed";
      badge.textContent = offline ? "▲ STALE OFFLINE SNAPSHOT" : "▲ STALE (>6H)";
    } else if (offline) {
      badge.className = "pill pill-in-audit";
      badge.textContent = "◇ OFFLINE SNAPSHOT";
    } else {
      badge.className = "pill pill-survived";
      badge.textContent = "○ LIVE";
    }

    $("edition-meta").textContent = `${ed.edition_id || "edition"} · Built ${formatUtcShort(ed.generated_utc)}`;
    const sip = effectiveSipState();
    $("sip-meta").textContent = `Last sip: ${sip.lastSipUtc ? formatUtcShort(sip.lastSipUtc) : "Never"}`;

    const pol = ed.blind_seal_policy || {};
    const skipped = Number.isFinite(pol.skipped_blind_dir_count) ? pol.skipped_blind_dir_count : 0;
    $("blind-seal-badge").textContent = `■ Blind Seal: ${skipped} dirs untouched`;

    const btnRefresh = $("btn-refresh");
    btnRefresh.hidden = !isServerWritable();
    btnRefresh.disabled = Boolean(state.refreshInFlight);
  }

  /* ---- View Switching & Scroll Restoration (ED-03, MIN-02) ---- */
  function setActiveView(viewName, opts = {}) {
    const valid = ["briefing", "atlas", "reader", "gsn"];
    if (!valid.includes(viewName)) return;

    if (viewName !== "reader") {
      state.lastNonReaderView = viewName;
    } else if (opts.fromNavTab && state.activeView !== "reader") {
      state.returnView = state.lastNonReaderView || "briefing";
      state.returnScrollY = Math.round(window.scrollY || 0);
      renderReaderBackLabel();
    }

    state.activeView = viewName;
    for (const v of valid) {
      const panel = $(`view-${v}`);
      const tab = $(`nav-${v}`);
      const active = v === viewName;
      if (panel) panel.hidden = !active;
      if (tab) {
        tab.setAttribute("aria-selected", active ? "true" : "false");
        tab.setAttribute("tabindex", active ? "0" : "-1");
      }
    }

    if (viewName === "gsn") {
      updateGsnPanHint();
      requestAnimationFrame(updateGsnPanHint);
    }

    if (typeof opts.restoreScrollY === "number") {
      window.scrollTo(0, opts.restoreScrollY);
    } else if (!opts.preserveScroll) {
      window.scrollTo(0, 0);
    }
  }

  function renderReaderBackLabel() {
    const backNames = { briefing: "Back to Briefing", atlas: "Back to Lab Atlas", gsn: "Back to Gate Map" };
    $("reader-back-label").textContent = backNames[state.returnView] || "Back to Briefing";
  }

  function openStackInReader(stackId, opts = {}) {
    const ed = state.edition;
    if (!ed) return;
    const stack = (ed.stacks || []).find((s) => s.id === stackId);
    if (!stack) return;

    if (state.activeView !== "reader") {
      state.returnView = state.activeView;
      state.lastNonReaderView = state.activeView;
      state.returnScrollY = Math.round(window.scrollY || 0);
    }

    state.readerStackId = stack.id;
    state.readerBranchId = opts.branchId || "root";
    const order = getActiveLayerOrder(stack, state.readerBranchId);
    state.readerLayerKey = opts.layerKey && order.includes(opts.layerKey) ? opts.layerKey : (order[0] || "top");

    renderReader();
    setActiveView("reader");
  }

  /* ---- View 1: Morning Briefing ("Since My Last Sip") ---- */
  function isTier1Diff(item) {
    const cv = String(item.curr_verdict || "").toUpperCase();
    const ck = String(item.change_kind || "").toUpperCase();
    return cv === "KILLED" || ck === "VERDICT_CHANGED";
  }

  function renderBriefing() {
    const ed = state.edition;
    if (!ed) return;
    const mb = ed.morning_briefing || {};
    const sip = effectiveSipState();
    const desk = (mb.on_your_desk_max5 || []).slice(0, 5);
    const padlocks = mb.blind_padlocks || [];
    const diffs = sip.sinceLastSip || [];

    const tier1 = diffs.filter(isTier1Diff);
    const tier2 = diffs.filter((d) => !isTier1Diff(d));

    $("sip-headline").textContent =
      diffs.length > 0
        ? `${diffs.length} stack transition${diffs.length === 1 ? "" : "s"} since last sip · ${desk.length} on your desk`
        : `All caught up · ${desk.length} decision${desk.length === 1 ? "" : "s"} on your desk`;

    $("btn-mark-sip").disabled = state.sipInFlight || diffs.length === 0;
    $("btn-undo-sip").hidden = !state.undoSnapshot;
    $("btn-undo-sip").disabled = state.sipInFlight;

    // 0. Calm 50-150w Digest Narrative ("Why This Digest Might Matter")
    const mbWhyBox = $("briefing-why-matters");
    const mbWhyText = $("briefing-why-matters-text");
    const whyDigest = typeof mb.why_this_edition_might_matter === "string" ? mb.why_this_edition_might_matter.trim() : "";
    if (mbWhyBox && mbWhyText) {
      if (whyDigest) {
        mbWhyBox.hidden = false;
        mbWhyText.textContent = whyDigest;
      } else {
        mbWhyBox.hidden = true;
        mbWhyText.textContent = "";
      }
    }

    // 1. On Your Desk (max 5, with ED-04 non-collapsible caveat chip)
    $("desk-cap-label").textContent = `${desk.length} / 5 max`;
    const deskEl = $("desk-list");
    clear(deskEl);
    if (desk.length === 0) {
      deskEl.appendChild(el("div", { class: "card calm-empty", text: "No pending owner GO decisions right now." }));
    } else {
      for (const item of desk) {
        const unlocks = Array.isArray(item.blocking_unlocks) ? item.blocking_unlocks : [];
        const srcStack = item.source_stack_id ? (ed.stacks || []).find((s) => s.id === item.source_stack_id) : null;
        const caveat = (srcStack && srcStack.what_we_cannot_say) ||
          "Decision summary only; open supporting stack and L5 receipts before issuing external GO.";
        const card = el("article", { class: "card desk-card" },
          el("div", { class: "card-top-row" },
            el("span", { class: "pill pill-killed", text: `▲ ${item.severity || "HIGH"} · NEEDS GO` }),
            item.work_item_id ? el("span", { class: "meta-code", text: item.work_item_id }) : null
          ),
          el("h3", { class: "card-title", text: item.title || item.id }),
          el("p", { class: "card-body", text: item.why_needs_go || "" }),
          unlocks.length > 0
            ? el("div", { class: "unlock-chips" }, unlocks.map((u) => el("span", { class: "unlock-chip", text: `Unlocks: ${u}` })))
            : null,
          makeCaveatChip(caveat),
          item.source_stack_id
            ? el("div", { class: "card-actions" },
                el("button", {
                  class: "btn btn-quiet",
                  type: "button",
                  onclick: () => openStackInReader(item.source_stack_id),
                }, "Read Supporting Stack →")
              )
            : null
        );
        deskEl.appendChild(card);
      }
    }

    // 2. Since My Last Sip (Tier 1 above Tier 2, always carrying ED-04 caveat chip)
    $("diff-count-label").textContent = `${diffs.length} transition${diffs.length === 1 ? "" : "s"}`;
    const t1El = $("diff-tier1-list");
    const t2El = $("diff-tier2-list");
    const emptyEl = $("diff-empty-state");
    clear(t1El);
    clear(t2El);
    clear(emptyEl);

    if (diffs.length === 0) {
      emptyEl.hidden = false;
      emptyEl.appendChild(el("p", { class: "rubric", text: "FINITE BRIEFING COMPLETE" }));
      emptyEl.appendChild(el("h3", { class: "card-title", text: "Nothing changed since your last sip." }));
      emptyEl.appendChild(el("p", { class: "card-body", text: "All sealed stacks in this edition have been reviewed. Browse Lab Atlas or Gate Map to re-open any dossier." }));
      emptyEl.appendChild(el("button", {
        class: "btn btn-quiet",
        type: "button",
        onclick: () => setActiveView("atlas"),
      }, "Open Lab Atlas →"));
    } else {
      emptyEl.hidden = true;
      const renderDiffCard = (d, isT1) => {
        const fullStack = (ed.stacks || []).find((s) => s.id === d.stack_id);
        const verdictTransition = d.prev_verdict
          ? `${d.prev_verdict} → ${d.curr_verdict}`
          : `${d.change_kind || "NEW_STACK"}`;
        return el("article", { class: `card ${isT1 ? "diff-card-tier1" : ""}` },
          el("div", { class: "card-top-row" },
            el("span", { class: "rubric", text: d.section || "Lab Stack" }),
            makeVerdictPill(d.curr_verdict),
            el("span", { class: "meta-code", text: verdictTransition }),
            d.sha256_counts ? el("span", { class: "meta-code", text: `SHA ${d.sha256_counts}` }) : null
          ),
          el("h3", { class: "card-title", text: d.title || d.stack_id }),
          el("p", { class: "card-delta", text: d.one_line_delta || "" }),
          makeWhyMattersEl(fullStack && fullStack.why_it_might_matter),
          makeCaveatChip(fullStack && fullStack.what_we_cannot_say),
          el("div", { class: "card-actions" },
            el("span", { class: "meta-code", text: formatUtcShort(d.updated_utc) }),
            el("button", {
              class: "btn btn-primary",
              type: "button",
              onclick: () => openStackInReader(d.stack_id),
            }, "Read 60s Leader →")
          )
        );
      };
      tier1.forEach((d) => t1El.appendChild(renderDiffCard(d, true)));
      tier2.forEach((d) => t2El.appendChild(renderDiffCard(d, false)));
    }

    // 3. Blind Padlocks (Strictly Metadata-Only)
    const blindEl = $("blind-padlocks-list");
    clear(blindEl);
    if (padlocks.length === 0) {
      blindEl.appendChild(el("article", { class: "card blind-card calm-empty" },
        el("div", { class: "card-top-row" },
          makeVerdictPill("BLIND_SEALED")
        ),
        el("h3", { class: "card-title", text: "No active blind-sealed locks in this edition." }),
        el("p", { class: "card-body", text: "All previously blind-locked experiments in this digest have cleared unblinding, while fail-closed blind path guards remain active on the compiler." }),
        makeCaveatChip("Owner Blind Seal remains enforced on all blind_* and fold3* paths; zero blind vault metrics are exposed.")
      ));
    } else {
      for (const bp of padlocks) {
        blindEl.appendChild(el("article", { class: "card blind-card" },
          el("div", { class: "card-top-row" },
            makeVerdictPill(bp.status || "BLIND_SEALED"),
            bp.unlock_gate_id ? el("span", { class: "meta-code", text: `Gate: ${bp.unlock_gate_id}` }) : null
          ),
          el("h3", { class: "card-title", text: bp.title || bp.id }),
          el("p", { class: "card-body", text: bp.reason || "Withheld under Owner Blind Seal." }),
          makeCaveatChip("Owner Blind Seal active; zero blind vault metrics, paths, or intermediate scores are surfaced.")
        ));
      }
    }

    // 4. Quiet / Unchanged (Collapsed Tier 3, with ED-04 caveat chip)
    const quiet = sip.quietStacks || [];
    $("quiet-unchanged-summary").textContent = `Quiet / Unchanged Stacks (${quiet.length})`;
    const qList = $("quiet-unchanged-list");
    clear(qList);
    if (quiet.length === 0) {
      qList.appendChild(el("p", { class: "meta-code", text: "All stacks are listed in Since My Last Sip above." }));
    } else {
      for (const s of quiet) {
        qList.appendChild(el("div", { class: "card" },
          el("div", { class: "card-top-row" },
            el("span", { class: "rubric", text: s.section || "" }),
            makeVerdictPill(s.verdict)
          ),
          el("h3", { class: "card-title", text: s.title }),
          makeCaveatChip(s.what_we_cannot_say),
          el("div", { class: "card-actions" },
            el("span", { class: "meta-code", text: s.audit_status || "" }),
            el("button", {
              class: "btn btn-quiet",
              type: "button",
              onclick: () => openStackInReader(s.id),
            }, "Open Stack →")
          )
        ));
      }
    }
  }

  /* ---- Explicit Mark Edition Read + Atomic 1-Step Undo + Tier-1 Interlock (ED-01, CRIT-02, CRIT-03) ---- */
  function showSipNote(msg) {
    const note = $("sip-status-note");
    if (!msg) {
      note.hidden = true;
      note.textContent = "";
    } else {
      note.hidden = false;
      note.textContent = msg;
    }
  }

  async function commitMarkSip() {
    const ed = state.edition;
    if (!ed || state.sipInFlight) return;
    showError("");
    showSipNote("");
    const prevSip = effectiveSipState();
    const seenHashes = {};
    const seenVerdicts = {};
    for (const s of ed.stacks || []) {
      seenHashes[s.id] = s.content_hash || "";
      seenVerdicts[s.id] = s.verdict || "";
    }

    const undoRecord = {
      edition_id: ed.edition_id,
      wasOffline: !isServerWritable(),
      hadPriorSip: Boolean(prevSip.lastSipUtc),
      priorLocal: safeJsonGet(STORAGE_LOCAL_SIP),
    };

    if (isServerWritable()) {
      state.sipInFlight = true;
      $("btn-mark-sip").disabled = true;
      $("btn-undo-sip").disabled = true;
      try {
        const res = await fetch(apiUrl("api/mark-sip"), {
          method: "POST",
          headers: { "Content-Type": "application/json", Accept: "application/json" },
          body: JSON.stringify({ edition_id: ed.edition_id, seen_hashes: seenHashes }),
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const body = await res.json();
        if (body && body.offline_local_only === true) {
          await fetchEdition();
          showError("Live server unreachable (switched to offline snapshot) — sip NOT saved on server.");
          showSipNote("");
          return;
        }
        if (!body || body.ok !== true) {
          throw new Error((body && body.error) || "Server declined mark-sip");
        }
        undoRecord.edition_id = (typeof body.edition_id === "string" && body.edition_id) ? body.edition_id : ed.edition_id;
        state.undoSnapshot = undoRecord;
        safeJsonSet(STORAGE_UNDO_SIP, undoRecord);
        const reloaded = await fetchEdition();
        if (reloaded.ok && reloaded.live) {
          showSipNote("✓ Marked edition read on server. Use Undo Sip to revert one step.");
        } else {
          showError("Mark-sip saved on server, but reloading live edition failed.");
        }
        return;
      } catch (err) {
        // Fail closed honestly (CRIT-03, NEW-MOD-04): never pretend offline fallback succeeded while LIVE.
        showError(`Server mark-sip failed (${err && err.message ? err.message : "network error"}) — sip NOT saved.`);
        showSipNote("");
        return;
      } finally {
        state.sipInFlight = false;
        renderBriefing();
      }
    }

    // Offline / static snapshot mode: persist explicitly to localStorage with honest notice.
    state.undoSnapshot = undoRecord;
    safeJsonSet(STORAGE_UNDO_SIP, undoRecord);
    const nowIso = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
    safeJsonSet(STORAGE_LOCAL_SIP, {
      edition_id: ed.edition_id,
      last_sip_utc: nowIso,
      seen_hashes: seenHashes,
      seen_verdicts: seenVerdicts,
    });
    renderProvenanceRail();
    renderBriefing();
    renderAtlas();
    showSipNote("◇ Marked read locally in this browser (offline snapshot — server state unchanged).");
  }

  async function undoLastSip() {
    const snap = state.undoSnapshot;
    if (!snap || !state.edition || state.sipInFlight) return;
    showError("");
    showSipNote("");

    if (isServerWritable()) {
      state.sipInFlight = true;
      $("btn-mark-sip").disabled = true;
      $("btn-undo-sip").disabled = true;
      try {
        // Prefer exact server-side 1-step atomic backup restore (POST api/undo-sip).
        let res = await fetch(apiUrl("api/undo-sip"), {
          method: "POST",
          headers: { "Content-Type": "application/json", Accept: "application/json" },
          body: "{}",
        });
        if (res.status === 404 && !snap.hadPriorSip) {
          res = await fetch(apiUrl("api/reset-sip"), {
            method: "POST",
            headers: { "Content-Type": "application/json", Accept: "application/json" },
            body: "{}",
          });
        }
        if (res.status === 409) {
          state.undoSnapshot = null;
          safeJsonSet(STORAGE_UNDO_SIP, null);
          showError("No previous server sip backup remains (HTTP 409) — undo history cleared.");
          showSipNote("");
          return;
        }
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const body = await res.json();
        if (body && body.offline_local_only === true) {
          await fetchEdition();
          showError("Live server unreachable (switched to offline snapshot) — server sip state was NOT reverted.");
          showSipNote("");
          return;
        }
        if (!body || body.ok !== true) throw new Error((body && body.error) || "Server declined undo");
        state.undoSnapshot = null;
        safeJsonSet(STORAGE_UNDO_SIP, null);
        const reloaded = await fetchEdition();
        if (reloaded.ok && reloaded.live) {
          showSipNote("↩ Reverted last sip state on server.");
        } else {
          showError("Undo succeeded on server, but reloading live edition failed.");
        }
        return;
      } catch (err) {
        showError(`Could not revert server sip (${err && err.message ? err.message : "error"}) — sip state unchanged.`);
        showSipNote("");
        return;
      } finally {
        state.sipInFlight = false;
        renderBriefing();
      }
    }

    safeJsonSet(STORAGE_LOCAL_SIP, snap.priorLocal || null);
    state.undoSnapshot = null;
    safeJsonSet(STORAGE_UNDO_SIP, null);
    renderProvenanceRail();
    renderBriefing();
    renderAtlas();
    showSipNote("↩ Reverted local browser sip state.");
  }

  function handleMarkSipClick() {
    const sip = effectiveSipState();
    const tier1 = (sip.sinceLastSip || []).filter(isTier1Diff);
    if (tier1.length > 0) {
      const dlg = $("sip-confirm-dialog");
      $("sip-dialog-desc").textContent =
        `${tier1.length} Tier-1 verdict change${tier1.length === 1 ? "" : "s"} or kill${tier1.length === 1 ? "" : "s"} remain unread in this edition. Confirm you have reviewed them before marking read:`;
      const ul = $("sip-dialog-list");
      clear(ul);
      for (const item of tier1) {
        ul.appendChild(el("li", { text: `${item.title || item.stack_id} (${item.prev_verdict || "NEW"} → ${item.curr_verdict})` }));
      }
      if (dlg && typeof dlg.showModal === "function") {
        dlg.showModal();
      } else {
        // Fail-closed fallback (CRIT-03): require explicit confirm, never auto-commit.
        const names = tier1.map((x) => `${x.title || x.stack_id} (${x.prev_verdict || "NEW"} -> ${x.curr_verdict})`).join("; ");
        if (window.confirm(`Acknowledge ${tier1.length} Tier-1 verdict change(s) before marking read?\n${names}`)) {
          commitMarkSip();
        }
      }
      return;
    }
    commitMarkSip();
  }

  /* ---- View 2: Lab Atlas (L(-1) + Deterministic Client Search) ---- */
  function stackSearchBlob(s) {
    const parts = [
      s.id, s.title, s.section, s.verdict, s.audit_status,
      s.summary_short, s.what_we_cannot_say,
      ...(s.tags || []), ...(s.entities || []),
    ];
    for (const l of Object.values(s.layers || {})) {
      if (l && l.title) parts.push(l.title);
      if (l && l.markdown) parts.push(l.markdown);
    }
    for (const b of s.branches || []) {
      parts.push(b.id, b.title);
      for (const l of Object.values(b.layers || {})) {
        if (l && l.title) parts.push(l.title);
        if (l && l.markdown) parts.push(l.markdown);
      }
    }
    return parts.filter(Boolean).join("\n").toLowerCase();
  }

  function renderAtlasFilters() {
    const ed = state.edition;
    if (!ed) return;
    const secWrap = $("section-filters");
    const verWrap = $("verdict-filters");
    const activeEl = document.activeElement;
    const focusSec = activeEl && secWrap.contains(activeEl) ? activeEl.getAttribute("data-section-key") : null;
    const focusVer = activeEl && verWrap.contains(activeEl) ? activeEl.getAttribute("data-verdict-key") : null;

    const sections = ["ALL", ...(ed.sections || [])];
    clear(secWrap);
    let secToFocus = null;
    for (const sec of sections) {
      const btn = el("button", {
        class: "chip-btn",
        type: "button",
        "data-section-key": sec,
        "aria-pressed": state.atlasSection === sec ? "true" : "false",
        onclick: () => {
          state.atlasSection = sec;
          renderAtlas();
        },
        text: sec === "ALL" ? "All Sections" : sec,
      });
      secWrap.appendChild(btn);
      if (focusSec !== null && sec === focusSec) secToFocus = btn;
    }

    const verdicts = ["ALL", "SURVIVED", "MIXED", "KILLED", "IN_AUDIT"];
    clear(verWrap);
    let verToFocus = null;
    for (const v of verdicts) {
      const btn = el("button", {
        class: "chip-btn",
        type: "button",
        "data-verdict-key": v,
        "aria-pressed": state.atlasVerdict === v ? "true" : "false",
        onclick: () => {
          state.atlasVerdict = v;
          renderAtlas();
        },
        text: v === "ALL" ? "All Verdicts" : v.replace("_", " "),
      });
      verWrap.appendChild(btn);
      if (focusVer !== null && v === focusVer) verToFocus = btn;
    }

    if (secToFocus) secToFocus.focus({ preventScroll: true });
    else if (verToFocus) verToFocus.focus({ preventScroll: true });
  }

  function renderAtlas() {
    const ed = state.edition;
    if (!ed) return;
    renderAtlasFilters();

    const q = state.atlasQuery.trim().toLowerCase();
    const tokens = q ? q.split(/\s+/).filter(Boolean) : [];
    const sip = effectiveSipState();
    const newIds = new Set((sip.sinceLastSip || []).map((d) => d.stack_id));

    const matched = (ed.stacks || []).filter((s) => {
      if (state.atlasSection !== "ALL" && s.section !== state.atlasSection) return false;
      if (state.atlasVerdict !== "ALL" && String(s.verdict || "").toUpperCase() !== state.atlasVerdict) return false;
      if (tokens.length > 0) {
        const blob = stackSearchBlob(s);
        if (!tokens.every((t) => blob.includes(t))) return false;
      }
      return true;
    });

    $("btn-clear-search").hidden = !q;
    $("atlas-result-meta").textContent =
      `Showing ${matched.length} of ${(ed.stacks || []).length} non-blind stacks${q ? ` matching "${state.atlasQuery.trim()}"` : ""} · certifies_zero_unknowns: false`;

    const container = $("atlas-sections-container");
    clear(container);

    if (matched.length === 0) {
      container.appendChild(el("div", { class: "card calm-empty" },
        el("h3", { class: "card-title", text: "No stacks match your current search or filters." }),
        el("button", {
          class: "btn btn-quiet",
          type: "button",
          onclick: () => {
            state.atlasQuery = "";
            state.atlasSection = "ALL";
            state.atlasVerdict = "ALL";
            $("atlas-search").value = "";
            renderAtlas();
          },
        }, "Reset Filters")
      ));
      return;
    }

    const bySection = new Map();
    for (const s of matched) {
      const sec = s.section || "Uncategorized";
      if (!bySection.has(sec)) bySection.set(sec, []);
      bySection.get(sec).push(s);
    }

    for (const [sec, items] of bySection.entries()) {
      const secBlock = el("section", { class: "atlas-section" },
        el("div", { class: "section-header" },
          el("h2", { class: "section-title", text: sec }),
          el("span", { class: "section-meta", text: `${items.length} stack${items.length === 1 ? "" : "s"}` })
        )
      );
      const stackList = el("div", { class: "card-stack" });
      for (const s of items) {
        const branches = Array.isArray(s.branches) ? s.branches : [];
        const card = el("article", { class: "card" },
          el("div", { class: "card-top-row" },
            makeVerdictPill(s.verdict),
            newIds.has(s.id) ? el("span", { class: "pill pill-in-audit", text: "★ NEW SINCE SIP" }) : null,
            branches.length > 0 ? el("span", { class: "meta-code", text: `⇄ ${branches.length} branches` }) : null,
            el("span", { class: "meta-code", text: s.audit_status || "" })
          ),
          el("h3", { class: "card-title", text: s.title }),
          el("p", { class: "card-body", text: s.summary_short || "" }),
          makeWhyMattersEl(s.why_it_might_matter),
          makeCaveatChip(s.what_we_cannot_say),
          el("div", { class: "card-actions" },
            el("span", { class: "meta-code", text: `Layers: ${(s.layer_order || []).map((k) => LAYER_LABELS[k] || k).join(" · ")}` }),
            el("button", {
              class: "btn btn-primary",
              type: "button",
              onclick: () => openStackInReader(s.id),
            }, "Open Leader →")
          )
        );
        stackList.appendChild(card);
      }
      secBlock.appendChild(stackList);
      container.appendChild(secBlock);
    }
  }

  /* ---- View 3: 5-Layer Zero-Chrome Descent Reader + 2-Axis Telescoping ---- */
  function getActiveBranchObj(stack, branchId) {
    if (!branchId || branchId === "root") return null;
    return (stack.branches || []).find((b) => b.id === branchId) || null;
  }

  function getActiveLayerOrder(stack, branchId) {
    const branch = getActiveBranchObj(stack, branchId);
    if (branch) return branch.layer_order || Object.keys(branch.layers || {});
    return stack.layer_order || Object.keys(stack.layers || {});
  }

  function getActiveLayerObj(stack, branchId, layerKey) {
    const branch = getActiveBranchObj(stack, branchId);
    const map = branch ? (branch.layers || {}) : (stack.layers || {});
    return map[layerKey] || null;
  }

  function scrollReaderToTopIfScrolled() {
    const shell = $("reader-article-shell");
    if (!shell) return;
    const rect = shell.getBoundingClientRect();
    if (rect.top < 0) {
      window.scrollTo(0, Math.max(0, window.scrollY + rect.top - 8));
    }
  }

  async function renderReader() {
    const ed = state.edition;
    const emptyEl = $("reader-empty");
    const shellEl = $("reader-article-shell");

    renderReaderBackLabel();

    const stack = ed && (ed.stacks || []).find((s) => s.id === state.readerStackId);
    if (!stack) {
      emptyEl.hidden = false;
      shellEl.hidden = true;
      $("reader-breadcrumb").textContent = "No stack selected";
      return;
    }

    emptyEl.hidden = true;
    shellEl.hidden = false;

    const branches = Array.isArray(stack.branches) ? stack.branches : [];
    const activeBranch = getActiveBranchObj(stack, state.readerBranchId);
    const layerOrder = getActiveLayerOrder(stack, state.readerBranchId);
    if (!layerOrder.includes(state.readerLayerKey)) {
      state.readerLayerKey = layerOrder[0] || "top";
    }
    const activeLayer = getActiveLayerObj(stack, state.readerBranchId, state.readerLayerKey);

    const crumbParts = [stack.section || "Lab", stack.id];
    if (activeBranch) crumbParts.push(activeBranch.id.toUpperCase());
    crumbParts.push(LAYER_LABELS[state.readerLayerKey] || state.readerLayerKey.toUpperCase());
    $("reader-breadcrumb").textContent = crumbParts.join(" / ");

    $("reader-rubric").textContent = stack.section || "LAB BRIEFING";
    const vb = $("reader-verdict-badge");
    const replacementPill = makeVerdictPill(stack.verdict);
    vb.className = replacementPill.className;
    vb.textContent = replacementPill.textContent;
    $("reader-audit-badge").textContent = stack.audit_status || "";
    $("reader-title").textContent = activeBranch ? `${stack.title} — ${activeBranch.title || activeBranch.id}` : stack.title;
    $("reader-updated").textContent = `Updated ${formatUtcShort(stack.updated_utc)} · Digest ${stack.content_hash || "—"}`;

    // Axis 1: Horizontal Branch Pills OUT (aria-pressed + keyboard focus preservation, NEW-MOD-03)
    const branchBar = $("reader-branch-bar");
    const branchPills = $("reader-branch-pills");
    const tabsWrap = $("reader-layer-tabs");
    const activeEl = document.activeElement;
    const focusBranch = activeEl && branchPills.contains(activeEl) ? activeEl.getAttribute("data-branch-key") : null;
    const focusLayer = activeEl && tabsWrap.contains(activeEl) ? activeEl.getAttribute("data-layer-key") : null;

    clear(branchPills);
    let branchToFocus = null;
    if (branches.length > 0) {
      branchBar.hidden = false;
      const rootBtn = el("button", {
        class: "chip-btn",
        type: "button",
        "data-branch-key": "root",
        "aria-pressed": state.readerBranchId === "root" ? "true" : "false",
        onclick: () => {
          state.readerBranchId = "root";
          state.readerLayerKey = (stack.layer_order || ["top"])[0];
          renderReader();
          scrollReaderToTopIfScrolled();
        },
        text: "Overview (Root)",
      });
      branchPills.appendChild(rootBtn);
      if (focusBranch === "root") branchToFocus = rootBtn;
      for (const b of branches) {
        const label = formatBranchLabel(b);
        const fullTitle = (b.label && b.label !== label) ? b.label : (b.title || label);
        const bBtn = el("button", {
          class: "chip-btn",
          type: "button",
          "data-branch-key": b.id,
          title: fullTitle !== label ? fullTitle : null,
          "aria-label": fullTitle !== label ? fullTitle : null,
          "aria-pressed": state.readerBranchId === b.id ? "true" : "false",
          onclick: () => {
            state.readerBranchId = b.id;
            const bo = b.layer_order || Object.keys(b.layers || {});
            state.readerLayerKey = bo[0] || "l1";
            renderReader();
            scrollReaderToTopIfScrolled();
          },
          text: label,
        });
        branchPills.appendChild(bBtn);
        if (focusBranch === b.id) branchToFocus = bBtn;
      }
    } else {
      branchBar.hidden = true;
    }

    // Axis 2: Sticky Vertical Depth Tabs DOWN (MOD-02, NEW-MOD-03 focus preservation, R4-MIN-04 tabpanel linkage)
    clear(tabsWrap);
    let layerToFocus = null;
    for (const lk of layerOrder) {
      const lObj = getActiveLayerObj(stack, state.readerBranchId, lk);
      const wc = lObj && Number.isFinite(lObj.word_count) ? `${lObj.word_count}w` : "";
      const btn = el("button", {
        id: `reader-tab-${lk}`,
        class: "depth-tab",
        type: "button",
        role: "tab",
        tabindex: state.readerLayerKey === lk ? "0" : "-1",
        "aria-controls": "reader-prose",
        "data-layer-key": lk,
        "aria-selected": state.readerLayerKey === lk ? "true" : "false",
        onclick: () => {
          state.readerLayerKey = lk;
          renderReader();
          scrollReaderToTopIfScrolled();
        },
      },
        el("span", { text: LAYER_LABELS[lk] || lk.toUpperCase() }),
        wc ? el("span", { class: "depth-wc", text: wc }) : null
      );
      tabsWrap.appendChild(btn);
      if (focusLayer === lk) layerToFocus = btn;
    }

    if (branchToFocus) branchToFocus.focus({ preventScroll: true });
    else if (layerToFocus) layerToFocus.focus({ preventScroll: true });

    // Layer Meta Bar (positioned below prose on mobile so prose starts above the fold, MIN-01)
    const metaBar = $("reader-layer-meta");
    clear(metaBar);
    if (activeLayer) {
      metaBar.appendChild(el("span", { text: `File: ${activeLayer.filename || "—"}` }));
      metaBar.appendChild(el("span", { text: `Words: ${activeLayer.word_count ?? "—"}` }));
      metaBar.appendChild(el("span", { text: `SHA-256: ${activeLayer.sha256 || "—"}` }));
    }

    // Calm 50-150w "Why It Might Matter" narrative bridge (mounted as the opening lead inside #reader-prose so phone prose starts above the fold)
    const activeWhy = (activeBranch && typeof activeBranch.why_it_might_matter === "string" && activeBranch.why_it_might_matter.trim())
      ? activeBranch.why_it_might_matter.trim()
      : (typeof stack.why_it_might_matter === "string" ? stack.why_it_might_matter.trim() : "");
    const makeReaderWhyNode = () => (
      activeWhy
        ? el("aside", { id: "reader-why-matters", class: "why-matters-box reader-why-matters", "aria-label": "Why this result might matter" },
            el("p", { class: "rubric", text: "WHY IT MIGHT MATTER" }),
            el("p", { id: "reader-why-matters-text", class: "why-matters-body", text: activeWhy })
          )
        : null
    );

    // Prose Render (in-stack relative link routing NEW-MOD-01 + SHA-keyed L5 cache NEW-MOD-02 + same-origin allowlist CRIT-01)
    const linkCtx = {
      stack,
      branchId: state.readerBranchId,
      readerTitle: $("reader-title").textContent || "",
    };

    // Single Compact FIRST Link for Primary Credits & Prior Art (collapses verbose top wall without losing attribution)
    const rawCredits = activeBranch ? activeBranch.primary_credits : stack.primary_credits;
    let activeCredits = (rawCredits && typeof rawCredits.markdown === "string" && rawCredits.markdown.trim())
      ? rawCredits
      : null;
    let activeDisplayMd = null;
    if (activeLayer && typeof activeLayer.display_markdown === "string") {
      activeDisplayMd = activeLayer.display_markdown;
    } else if (activeLayer && typeof activeLayer.markdown === "string") {
      if (!activeCredits && state.readerLayerKey === "top") {
        const fallback = extractFallbackPrimaryCredits(activeLayer.markdown);
        if (fallback) {
          activeCredits = fallback.credits;
          activeDisplayMd = fallback.displayMarkdown;
        } else {
          activeDisplayMd = activeLayer.markdown;
        }
      } else {
        activeDisplayMd = activeLayer.markdown;
      }
    }

    const creditsTop = $("reader-credits-top");
    const creditsLink = $("reader-credits-link");
    const creditsDrawer = $("reader-primary-credits");
    const creditsSummary = $("reader-primary-credits-summary");
    const creditsBody = $("reader-primary-credits-body");
    if (creditsTop && creditsLink && creditsDrawer && creditsSummary && creditsBody) {
      clear(creditsBody);
      if (activeCredits && typeof activeCredits.markdown === "string" && activeCredits.markdown.trim()) {
        const cLabel = (typeof activeCredits.label === "string" && activeCredits.label.trim())
          ? activeCredits.label.trim()
          : (activeCredits.heading || "Primary Credits & Prior Art");
        creditsTop.hidden = false;
        creditsLink.textContent = `${cLabel} ↓`;
        creditsDrawer.hidden = false;
        creditsDrawer.open = false;
        creditsSummary.textContent = cLabel;
        creditsBody.appendChild(renderMarkdownSafe(activeCredits.markdown, linkCtx));
      } else {
        creditsTop.hidden = true;
        creditsDrawer.hidden = true;
        creditsDrawer.open = false;
      }
    }

    const prose = $("reader-prose");
    prose.setAttribute("aria-labelledby", `reader-tab-${state.readerLayerKey}`);
    clear(prose);
    const whyLeadNode = makeReaderWhyNode();
    if (whyLeadNode) prose.appendChild(whyLeadNode);
    if (!activeLayer) {
      prose.appendChild(el("p", { text: "Layer unavailable in this edition." }));
    } else if (typeof activeDisplayMd === "string") {
      prose.appendChild(renderMarkdownSafe(activeDisplayMd, linkCtx));
    } else if (typeof activeLayer.inline_markdown_optional === "string") {
      prose.appendChild(renderMarkdownSafe(activeLayer.inline_markdown_optional, linkCtx));
    } else if (activeLayer.url) {
      const cacheKey = `${stack.id}:${state.readerBranchId}:${state.readerLayerKey}:${activeLayer.sha256 || ""}`;
      if (state.l5Cache.has(cacheKey)) {
        prose.appendChild(renderMarkdownSafe(state.l5Cache.get(cacheKey), linkCtx));
      } else {
        const l5Url = safeSameOriginL5Url(activeLayer.url);
        if (!l5Url) {
          prose.appendChild(el("div", { class: "card calm-empty" },
            el("h3", { class: "card-title", text: "Blocked Unsafe L5 URL" }),
            el("p", { text: "Only same-origin /api/stack/<id>/l5 endpoints are permitted for lazy L5 loading." })
          ));
        } else {
          prose.appendChild(el("p", { class: "meta-code", text: `Loading ${activeLayer.filename || "L5 dossier"} (${activeLayer.word_count || "?"} words)…` }));
          const reqEditionId = ed.edition_id;
          const reqStack = state.readerStackId;
          const reqBranch = state.readerBranchId;
          const reqLayer = state.readerLayerKey;
          const reqSha = activeLayer.sha256 || "";
          try {
            const res = await fetch(l5Url, { cache: "no-store", headers: { Accept: "application/json" } });
            if (!res.ok) throw new Error(`HTTP ${res.status}`);
            const payload = await res.json();
            const md = payload && typeof payload.markdown === "string" ? payload.markdown : "";
            state.l5Cache.set(cacheKey, md);
            const curStack = state.edition && (state.edition.stacks || []).find((s) => s.id === reqStack);
            const curLayerObj = curStack ? getActiveLayerObj(curStack, state.readerBranchId, state.readerLayerKey) : null;
            const curSha = (curLayerObj && curLayerObj.sha256) || "";
            if (state.edition && state.edition.edition_id === reqEditionId && state.readerStackId === reqStack && state.readerBranchId === reqBranch && state.readerLayerKey === reqLayer && curSha === reqSha) {
              clear(prose);
              const l5Why = makeReaderWhyNode();
              if (l5Why) prose.appendChild(l5Why);
              prose.appendChild(renderMarkdownSafe(md, linkCtx));
            }
          } catch (err) {
            if (state.edition && state.edition.edition_id === reqEditionId && state.readerStackId === reqStack && state.readerBranchId === reqBranch && state.readerLayerKey === reqLayer) {
              clear(prose);
              const errWhy = makeReaderWhyNode();
              if (errWhy) prose.appendChild(errWhy);
              prose.appendChild(el("div", { class: "card calm-empty" },
                el("h3", { class: "card-title", text: "L5 Forensic Dossier Not Cached Offline" }),
                el("p", { text: `Could not fetch ${activeLayer.url} (${err && err.message ? err.message : "offline"}). TOP and L1–L4 remain fully readable offline.` })
              ));
            }
          }
        }
      }
    }

    // Non-Collapsible What We Cannot Say Footer (ED-04, R4-MIN-01 shared de-dup normalizer)
    $("reader-wwcs-text").textContent = normalizeCaveatBody(
      (activeBranch && activeBranch.what_we_cannot_say) ||
      stack.what_we_cannot_say ||
      DEFAULT_WWCS
    );

    // Stepper Buttons
    const idx = layerOrder.indexOf(state.readerLayerKey);
    const prevBtn = $("btn-layer-prev");
    const nextBtn = $("btn-layer-next");
    prevBtn.disabled = idx <= 0;
    nextBtn.disabled = idx < 0 || idx >= layerOrder.length - 1;
    prevBtn.textContent = idx > 0 ? `← ${LAYER_LABELS[layerOrder[idx - 1]] || layerOrder[idx - 1]}` : "← Top Layer";
    nextBtn.textContent = idx >= 0 && idx < layerOrder.length - 1
      ? `Descend: ${LAYER_LABELS[layerOrder[idx + 1]] || layerOrder[idx + 1]} →`
      : "Deepest Layer Reached";
  }

  /* ---- View 4: GSN Gate Map (Desktop >900px 1:1 SVG + <=900px Holloway FAN, ED-08, MOD-03) ---- */
  function computeGsnColumns(nodes, edges) {
    const incoming = new Map();
    const outgoing = new Map();
    for (const n of nodes) {
      incoming.set(n.id, []);
      outgoing.set(n.id, []);
    }
    for (const e of edges) {
      if (outgoing.has(e.from) && incoming.has(e.to)) {
        outgoing.get(e.from).push(e);
        incoming.get(e.to).push(e);
      }
    }
    // Unclamped longest-path topological depth (zero same-column backwards edges; bounded against cycles)
    const depth = new Map();
    const roots = nodes.filter((n) => (incoming.get(n.id) || []).length === 0);
    roots.forEach((r) => depth.set(r.id, 0));
    const maxCap = Math.max(1, nodes.length - 1);
    for (let iter = 0; iter < nodes.length; iter++) {
      let changed = false;
      for (const e of edges) {
        if (!outgoing.has(e.from) || !incoming.has(e.to)) continue;
        const dFrom = depth.has(e.from) ? depth.get(e.from) : 0;
        const cand = Math.min(dFrom + 1, maxCap);
        if (!depth.has(e.to) || cand > depth.get(e.to)) {
          depth.set(e.to, cand);
          changed = true;
        }
      }
      if (!changed) break;
    }
    for (const n of nodes) {
      if (!depth.has(n.id)) depth.set(n.id, 0);
    }
    return { depth, incoming, outgoing };
  }

  function wrapSvgLabel(raw, maxCharsPerLine = 22) {
    const words = String(raw || "").split(/\s+/).filter(Boolean);
    const lines = [];
    let cur = "";
    let truncated = false;
    for (let idx = 0; idx < words.length; idx++) {
      const w = words[idx];
      if (!cur) cur = w;
      else if (cur.length + 1 + w.length <= maxCharsPerLine) cur += ` ${w}`;
      else {
        lines.push(cur);
        cur = w;
        if (lines.length === 2) {
          truncated = true;
          break;
        }
      }
    }
    if (!truncated && cur && lines.length < 2) lines.push(cur);
    return lines.map((ln, idx) => {
      if (ln.length > maxCharsPerLine) return `${ln.slice(0, maxCharsPerLine - 1)}…`;
      if (truncated && idx === lines.length - 1) {
        const base = ln.length >= maxCharsPerLine ? ln.slice(0, maxCharsPerLine - 1).trimEnd() : ln;
        return `${base}…`;
      }
      return ln;
    });
  }

  function renderGsnDetailCard(node, incoming, outgoing, nodeById) {
    const card = $("gsn-detail-card");
    if (!node) {
      card.hidden = true;
      clear(card);
      return;
    }
    card.hidden = false;
    clear(card);

    const deps = (incoming.get(node.id) || []).map((e) => `${(nodeById.get(e.from) || {}).label || e.from} (${e.label || e.kind})`);
    const unlocks = (outgoing.get(node.id) || []).map((e) => `${(nodeById.get(e.to) || {}).label || e.to} (${e.label || e.kind})`);

    card.appendChild(el("div", { class: "card-top-row" },
      el("span", { class: "rubric", text: `${node.kind || "GATE"} · ${node.group || "LAB"}` }),
      makeVerdictPill(node.status || "CONDITIONAL"),
      node.alpha_weight ? el("span", { class: "meta-code", text: `α = ${node.alpha_weight}` }) : null
    ));
    card.appendChild(el("h3", { class: "card-title", text: node.label || node.id }));
    card.appendChild(el("p", { class: "card-body", text: node.short_note || "No additional note." }));
    if (deps.length > 0) {
      card.appendChild(el("p", { class: "meta-code", text: `Depends on: ${deps.join(" · ")}` }));
    }
    if (unlocks.length > 0) {
      card.appendChild(el("p", { class: "meta-code", text: `Unlocks: ${unlocks.join(" · ")}` }));
    }
    card.appendChild(makeCaveatChip(
      node.locked_blind
        ? "Locked under Owner Blind Seal; zero vault metrics or intermediate scores exposed."
        : "Conditional assurance node; pre-registered gating does not guarantee downstream survival."
    ));
    if (node.stack_id) {
      card.appendChild(el("div", { class: "card-actions" },
        el("button", {
          class: "btn btn-primary",
          type: "button",
          onclick: () => openStackInReader(node.stack_id),
        }, "Open Linked Stack →")
      ));
    }
  }

  function updateGsnPanHint() {
    const stage = $("gsn-svg-stage");
    const hint = $("gsn-pan-hint");
    if (!stage || !hint) return;
    hint.hidden = !(stage.scrollWidth > stage.clientWidth + 2);
  }

  function updateGsnSelectionInPlace(nodeId) {
    state.selectedGsnNodeId = nodeId;
    const cache = state.gsnCache;
    if (!cache) return;
    for (const [id, rectEl] of cache.rectById.entries()) {
      rectEl.setAttribute("stroke-width", id === nodeId ? "3" : "1.75");
    }
    if (cache.groupById) {
      for (const [id, gEl] of cache.groupById.entries()) {
        gEl.setAttribute("aria-pressed", id === nodeId ? "true" : "false");
      }
    }
    const node = cache.nodeById.get(nodeId) || null;
    renderGsnDetailCard(node, cache.incoming, cache.outgoing, cache.nodeById);
  }

  function renderGsn() {
    const ed = state.edition;
    if (!ed) return;
    const gsn = ed.gsn_gate_map || {};
    const nodes = (gsn.nodes || []).slice(0, 25);
    const nodeById = new Map(nodes.map((n) => [n.id, n]));
    const edges = (gsn.edges || []).filter((e) => nodeById.has(e.from) && nodeById.has(e.to));

    $("gsn-count-label").textContent = `${nodes.length} nodes · ${edges.length} edges`;
    const mount = $("gsn-svg-mount");
    const fanList = $("gsn-fan-list");
    if (nodes.length === 0) {
      clear(mount);
      mount.appendChild(el("p", { class: "meta-code", text: "No gate nodes in this edition." }));
      const hint = $("gsn-pan-hint");
      if (hint) hint.hidden = true;
      state.selectedGsnNodeId = null;
      state.gsnCache = null;
      renderGsnDetailCard(null, new Map(), new Map(), nodeById);
      clear(fanList);
      fanList.appendChild(el("div", { class: "card calm-empty", text: "No gate nodes in this edition." }));
      return;
    }

    const { depth, incoming, outgoing } = computeGsnColumns(nodes, edges);

    const cols = new Map();
    for (const n of nodes) {
      const c = depth.get(n.id) || 0;
      if (!cols.has(c)) cols.set(c, []);
      cols.get(c).push(n);
    }
    const sortedColKeys = Array.from(cols.keys()).sort((a, b) => a - b);

    // 1:1 CSS-pixel SVG dimensions (never downscaled below 12px text; horizontal scroll inside stage if needed)
    const nodeW = 208;
    const nodeH = 74;
    const colGap = 44;
    const colW = nodeW + colGap;
    const rowGap = 16;
    const padX = 20;
    const padY = 20;

    const maxRows = Math.max(1, ...sortedColKeys.map((k) => cols.get(k).length));
    const totalW = padX * 2 + sortedColKeys.length * colW - colGap;
    const totalH = padY * 2 + maxRows * (nodeH + rowGap) - rowGap;

    const pos = new Map();
    sortedColKeys.forEach((ck, ci) => {
      const list = cols.get(ck);
      const colHeight = list.length * (nodeH + rowGap) - rowGap;
      const startY = Math.max(padY, (totalH - colHeight) / 2);
      list.forEach((n, ri) => {
        pos.set(n.id, {
          x: padX + ci * colW,
          y: startY + ri * (nodeH + rowGap),
        });
      });
    });

    clear(mount);

    // Explicit width/height = viewBox guarantees 1:1 CSS pixels (font-size 13px / 12px stays >= 12px!)
    // role="group" (not "img") preserves WAI-ARIA 1.2 interactive <g role="button"> descendants (NEW-MOD-03)
    const svg = svgEl("svg", {
      width: totalW,
      height: totalH,
      viewBox: `0 0 ${totalW} ${totalH}`,
      role: "group",
      "aria-label": `GSN Gate Map with ${nodes.length} nodes and ${edges.length} directed gate edges`,
    });

    const defs = svgEl("defs", null,
      svgEl("marker", { id: "gsn-arrow", viewBox: "0 0 10 10", refX: 9, refY: 5, markerWidth: 6, markerHeight: 6, orient: "auto" },
        svgEl("path", { d: "M 0 1 L 10 5 L 0 9 z", fill: "var(--border)" })
      )
    );
    svg.appendChild(defs);

    for (const e of edges) {
      const p1 = pos.get(e.from);
      const p2 = pos.get(e.to);
      if (!p1 || !p2) continue;
      const x1 = p1.x + nodeW;
      const y1 = p1.y + nodeH / 2;
      const x2 = p2.x;
      const y2 = p2.y + nodeH / 2;
      const midX = (x1 + x2) / 2;
      const dPath = `M ${x1} ${y1} C ${midX} ${y1}, ${midX} ${y2}, ${x2} ${y2}`;
      const isBoundary = String(e.kind || "").includes("boundary");
      svg.appendChild(svgEl("path", {
        d: dPath,
        fill: "none",
        stroke: "var(--border)",
        "stroke-width": isBoundary ? "2" : "1.5",
        "stroke-dasharray": isBoundary ? "5 4" : "none",
        "marker-end": "url(#gsn-arrow)",
      }));
    }

    const statusColors = {
      BLIND:        { fill: "var(--blind-bg)", stroke: "var(--blind-fg)", fg: "var(--blind-fg)", glyph: "■" },
      BLIND_SEALED: { fill: "var(--blind-bg)", stroke: "var(--blind-fg)", fg: "var(--blind-fg)", glyph: "■" },
      CLEARED:      { fill: "var(--survived-bg)", stroke: "var(--survived-fg)", fg: "var(--survived-fg)", glyph: "✓" },
      SURVIVED:     { fill: "var(--survived-bg)", stroke: "var(--survived-fg)", fg: "var(--survived-fg)", glyph: "✓" },
      CONDITIONAL:  { fill: "var(--mixed-bg)", stroke: "var(--mixed-fg)", fg: "var(--mixed-fg)", glyph: "◐" },
      MIXED:        { fill: "var(--mixed-bg)", stroke: "var(--mixed-fg)", fg: "var(--mixed-fg)", glyph: "◐" },
      ACTIVE:       { fill: "var(--audit-bg)", stroke: "var(--audit-fg)", fg: "var(--audit-fg)", glyph: "⋯" },
      IN_AUDIT:     { fill: "var(--audit-bg)", stroke: "var(--audit-fg)", fg: "var(--audit-fg)", glyph: "⋯" },
      BLOCKED:      { fill: "var(--killed-bg)", stroke: "var(--killed-fg)", fg: "var(--killed-fg)", glyph: "✕" },
      KILLED:       { fill: "var(--killed-bg)", stroke: "var(--killed-fg)", fg: "var(--killed-fg)", glyph: "✕" },
    };

    const rectById = new Map();
    const groupById = new Map();
    if (!state.selectedGsnNodeId || !nodeById.has(state.selectedGsnNodeId)) {
      state.selectedGsnNodeId = nodes[0] ? nodes[0].id : null;
    }

    for (const n of nodes) {
      const p = pos.get(n.id);
      if (!p) continue;
      const st = statusColors[String(n.status || "CONDITIONAL").toUpperCase()] || statusColors.CONDITIONAL;
      const rx = n.kind === "EVIDENCE" ? 18 : (n.kind === "GOAL" ? 4 : 8);
      const lblLines = wrapSvgLabel(n.label || n.id, 21);
      const subText = `${st.glyph} ${n.status || "CONDITIONAL"}${n.stack_id ? " · Stack" : ""}`;
      const isSelected = state.selectedGsnNodeId === n.id;

      const rectEl = svgEl("rect", {
        x: p.x,
        y: p.y,
        width: nodeW,
        height: nodeH,
        rx,
        fill: st.fill,
        stroke: st.stroke,
        "stroke-width": isSelected ? "3" : "1.75",
      });
      rectById.set(n.id, rectEl);

      const g = svgEl("g", {
        class: "gsn-node-group",
        tabindex: "0",
        role: "button",
        "aria-pressed": isSelected ? "true" : "false",
        "data-node-id": n.id,
        "aria-label": `${n.label || n.id}, ${n.status || "CONDITIONAL"}`,
      }, rectEl);
      groupById.set(n.id, g);

      lblLines.forEach((ln, li) => {
        g.appendChild(svgEl("text", {
          x: p.x + 12,
          y: p.y + 22 + li * 16,
          fill: st.fg,
          "font-size": "13",
          "font-weight": "700",
          "font-family": "system-ui, sans-serif",
        }, ln));
      });

      g.appendChild(svgEl("text", {
        x: p.x + 12,
        y: p.y + nodeH - 12,
        fill: st.fg,
        "font-size": "12",
        "font-family": "ui-monospace, monospace",
      }, subText));

      // Update selection in-place (MOD-03: preserves keyboard focus on g!)
      const selectThis = () => updateGsnSelectionInPlace(n.id);
      g.addEventListener("click", selectThis);
      g.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter" || ev.key === " ") {
          ev.preventDefault();
          selectThis();
        }
      });
      svg.appendChild(g);
    }

    mount.appendChild(svg);
    state.gsnCache = { nodeById, incoming, outgoing, rectById, groupById };
    renderGsnDetailCard(nodeById.get(state.selectedGsnNodeId) || null, incoming, outgoing, nodeById);
    requestAnimationFrame(updateGsnPanHint);

    // Mobile & <=900px: C. Michael Holloway FAN Structured Prose (ED-08, ED-04)
    clear(fanList);
    for (const ck of sortedColKeys) {
      for (const n of cols.get(ck)) {
        const deps = (incoming.get(n.id) || []).map((e) => (nodeById.get(e.from) || {}).label || e.from);
        const unlocks = (outgoing.get(n.id) || []).map((e) => (nodeById.get(e.to) || {}).label || e.to);
        const fanRole = n.kind === "GOAL" ? "Conclusion"
          : (n.kind === "EVIDENCE" ? "Premise"
          : (n.kind === "BLIND_EXPERIMENT" ? "Blind Gate" : "Reasoning / Gate"));

        const card = el("article", { class: "card fan-card", "data-status": n.status || "CONDITIONAL" },
          el("div", { class: "card-top-row" },
            el("span", { class: "rubric", text: `${fanRole} · Stage ${ck + 1}` }),
            makeVerdictPill(n.status || "CONDITIONAL")
          ),
          el("h3", { class: "card-title", text: n.label || n.id }),
          el("div", { class: "fan-clauses" },
            n.short_note ? el("p", { class: "fan-clause", text: `Note: ${n.short_note}` }) : null,
            deps.length > 0 ? el("p", { class: "fan-clause", text: `Premise / Depends On: ${deps.join(", ")}` }) : null,
            unlocks.length > 0 ? el("p", { class: "fan-clause", text: `Unlocks: ${unlocks.join(", ")}` }) : null
          ),
          makeCaveatChip(
            n.locked_blind
              ? "Locked under Owner Blind Seal; zero blind vault metrics exposed."
              : "Conditional gate node; does not certify downstream survival."
          ),
          n.stack_id
            ? el("div", { class: "card-actions" },
                el("button", {
                  class: "btn btn-primary",
                  type: "button",
                  onclick: () => openStackInReader(n.stack_id),
                }, "Open Linked Stack →")
              )
            : null
        );
        fanList.appendChild(card);
      }
    }
  }

  function renderAll() {
    const pubName = state.edition && typeof state.edition.publication_name === "string" && state.edition.publication_name.trim()
      ? state.edition.publication_name.trim()
      : "Monkey Digest";
    const titleEl = $("masthead-title");
    if (titleEl) titleEl.textContent = pubName;
    document.title = `${pubName} — Graph-Descent Lab Navigator`;
    renderProvenanceRail();
    renderBriefing();
    renderAtlas();
    renderReader();
    renderGsn();
  }

  /* ---- Event Wiring & Strict LIFO Escape (ED-09) ---- */
  function bindEvents() {
    $("btn-theme").addEventListener("click", () => {
      const cur = document.documentElement.getAttribute("data-theme");
      applyTheme(cur === "soft-dark" ? "paper-day" : "soft-dark");
    });

    $("btn-refresh").addEventListener("click", async () => {
      if (!isServerWritable() || state.refreshInFlight) return;
      state.refreshInFlight = true;
      $("btn-refresh").disabled = true;
      showError("");
      showSipNote("");
      try {
        const res = await fetch(apiUrl("api/refresh"), {
          method: "POST",
          headers: { "Content-Type": "application/json", Accept: "application/json" },
          body: "{}",
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const body = await res.json();
        if (body && body.offline_local_only === true) {
          state.l5Cache.clear();
          await fetchEdition();
          showError("Live server unreachable (switched to offline snapshot) — live refresh unavailable.");
          return;
        }
        if (!body || body.ok !== true) throw new Error((body && body.error) || "Server declined refresh");
        state.l5Cache.clear();
        const loaded = await fetchEdition();
        if (loaded.ok && loaded.live) {
          showSipNote("↻ Edition refreshed from live server.");
        } else {
          showError("Refresh completed, but reloading live edition failed.");
        }
      } catch (err) {
        showError(`Live refresh failed (${err && err.message ? err.message : "network error"}).`);
      } finally {
        state.refreshInFlight = false;
        $("btn-refresh").disabled = false;
      }
    });

    window.addEventListener("resize", updateGsnPanHint);

    function handleTablistArrowKey(ev, container) {
      if (!["ArrowLeft", "ArrowRight", "Home", "End"].includes(ev.key)) return;
      const tabs = Array.from(container.querySelectorAll('[role="tab"]'));
      if (tabs.length < 2) return;
      const curIdx = tabs.indexOf(document.activeElement);
      if (curIdx === -1) return;
      ev.preventDefault();
      let nextIdx = curIdx;
      if (ev.key === "ArrowRight") nextIdx = (curIdx + 1) % tabs.length;
      else if (ev.key === "ArrowLeft") nextIdx = (curIdx - 1 + tabs.length) % tabs.length;
      else if (ev.key === "Home") nextIdx = 0;
      else if (ev.key === "End") nextIdx = tabs.length - 1;
      tabs[nextIdx].focus();
      tabs[nextIdx].click();
    }

    const primaryNav = document.querySelector(".primary-nav");
    if (primaryNav) {
      primaryNav.addEventListener("keydown", (ev) => handleTablistArrowKey(ev, primaryNav));
    }
    const readerLayerTabs = $("reader-layer-tabs");
    if (readerLayerTabs) {
      readerLayerTabs.addEventListener("keydown", (ev) => handleTablistArrowKey(ev, readerLayerTabs));
    }

    document.querySelectorAll(".nav-tab").forEach((btn) => {
      btn.addEventListener("click", () => setActiveView(btn.dataset.view, { fromNavTab: true }));
    });

    $("btn-mark-sip").addEventListener("click", handleMarkSipClick);
    $("btn-undo-sip").addEventListener("click", undoLastSip);

    $("btn-sip-cancel").addEventListener("click", () => {
      const dlg = $("sip-confirm-dialog");
      if (dlg.open) dlg.close();
    });

    $("btn-sip-confirm").addEventListener("click", () => {
      const dlg = $("sip-confirm-dialog");
      if (dlg.open) dlg.close();
      commitMarkSip();
    });

    $("atlas-search").addEventListener("input", (ev) => {
      state.atlasQuery = ev.target.value || "";
      renderAtlas();
    });

    $("btn-clear-search").addEventListener("click", () => {
      state.atlasQuery = "";
      $("atlas-search").value = "";
      renderAtlas();
      $("atlas-search").focus();
    });

    $("btn-reader-back").addEventListener("click", () => {
      setActiveView(state.returnView || "briefing", { restoreScrollY: state.returnScrollY });
    });

    $("btn-reader-open-atlas").addEventListener("click", () => setActiveView("atlas"));

    const creditsLinkEl = $("reader-credits-link");
    if (creditsLinkEl) {
      creditsLinkEl.addEventListener("click", (ev) => {
        ev.preventDefault();
        const drawer = $("reader-primary-credits");
        const summary = $("reader-primary-credits-summary");
        if (drawer && !drawer.hidden) {
          drawer.open = true;
          const depthBar = $("reader-depth-bar");
          const stickyH = depthBar ? Math.ceil(depthBar.getBoundingClientRect().height) : 0;
          const targetY = Math.max(0, Math.round(window.scrollY + drawer.getBoundingClientRect().top - stickyH - 12));
          window.scrollTo(0, targetY);
          if (summary) summary.focus({ preventScroll: true });
        }
      });
    }

    $("btn-layer-prev").addEventListener("click", () => {
      const ed = state.edition;
      const stack = ed && (ed.stacks || []).find((s) => s.id === state.readerStackId);
      if (!stack) return;
      const order = getActiveLayerOrder(stack, state.readerBranchId);
      const idx = order.indexOf(state.readerLayerKey);
      if (idx > 0) {
        state.readerLayerKey = order[idx - 1];
        renderReader();
        scrollReaderToTopIfScrolled();
      }
    });

    $("btn-layer-next").addEventListener("click", () => {
      const ed = state.edition;
      const stack = ed && (ed.stacks || []).find((s) => s.id === state.readerStackId);
      if (!stack) return;
      const order = getActiveLayerOrder(stack, state.readerBranchId);
      const idx = order.indexOf(state.readerLayerKey);
      if (idx >= 0 && idx < order.length - 1) {
        state.readerLayerKey = order[idx + 1];
        renderReader();
        scrollReaderToTopIfScrolled();
      }
    });

    // Strict LIFO Escape (zero edge-swipe handlers anywhere!)
    document.addEventListener("keydown", (ev) => {
      if (ev.key === "Escape") {
        const dlg = $("sip-confirm-dialog");
        if (dlg && dlg.open) {
          ev.preventDefault();
          dlg.close();
          return;
        }
        const quiet = $("quiet-unchanged-wrap");
        if (state.activeView === "briefing" && quiet && quiet.open) {
          const hadFocusInside = quiet.contains(document.activeElement);
          quiet.open = false;
          if (hadFocusInside) {
            const qSum = $("quiet-unchanged-summary");
            if (qSum) qSum.focus({ preventScroll: true });
          }
          return;
        }
        if (state.activeView === "reader") {
          const creditsDrawer = $("reader-primary-credits");
          if (creditsDrawer && creditsDrawer.open) {
            const hadFocusInside = creditsDrawer.contains(document.activeElement);
            creditsDrawer.open = false;
            if (hadFocusInside) {
              const summary = $("reader-primary-credits-summary");
              if (summary) summary.focus({ preventScroll: true });
            }
            return;
          }
          setActiveView(state.returnView || "briefing", { restoreScrollY: state.returnScrollY });
        }
      }
    });
  }

  function init() {
    initTheme();
    bindEvents();
    fetchEdition();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
