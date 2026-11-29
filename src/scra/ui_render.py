"""HTML/Markdown rendering for the Gradio UI.

Pure functions from results to strings, kept apart from app.py so they can be tested.
Everything taken from the uploaded code or the model is HTML-escaped: snippets are
attacker-influenced text, and this page must not become an XSS example itself.
"""
from __future__ import annotations

from html import escape

from .llm import PRESETS
from .schema import Finding, ReviewResult, ToolCall
from .tools.retrieve import get_kb

SEVERITIES = ["critical", "high", "medium", "low", "info"]
CLASS_LABELS = {
    "xss": "Cross-site scripting", "injection": "Injection", "insecure_cookie": "Insecure cookie",
    "missing_input_validation": "Missing input validation", "hardcoded_secret": "Hardcoded secret",
    "vulnerable_dependency": "Vulnerable dependency",
}
TOOL_LABELS = {
    "parse_input": "Read the input", "run_semgrep": "Scan with Semgrep rules",
    "check_dependencies": "Check dependencies (OSV)", "retrieve_guidance": "Look up guidance",
}

CSS = """
/* Plain, tool-like look: warm neutrals, hairline borders, one ink colour for actions,
   colour reserved for severity. No gradients, glows or big rounded cards. */
:root, .light {
  --scra-ink: #17181C; --scra-muted: #66696F; --scra-faint: #9A9CA1; --scra-line: #E3E2DE;
  --scra-soft: #F5F4F1; --scra-paper: #FFFFFF; --scra-page: #FBFAF8;
  --scra-accent: #1F5A7A;
  --sev-critical: #A31D45; --sev-high: #B8460F; --sev-medium: #96680A; --sev-low: #3E6A1F; --sev-info: #5E636B;
  --scra-warn-bg: #FBF4E4; --scra-warn-line: #D9A441; --scra-bad-bg: #FBEDEF; --scra-ok: #2C7148;
  --scra-code-bg: #FFFFFF;
}
.dark {
  --scra-ink: #E9E8E4; --scra-muted: #A4A6AB; --scra-faint: #74777D; --scra-line: #2E3034;
  --scra-soft: #1C1D20; --scra-paper: #161719; --scra-page: #111214;
  --scra-accent: #7DB3D1;
  --sev-critical: #F07A98; --sev-high: #F19A6A; --sev-medium: #DDB458; --sev-low: #9CC77A; --sev-info: #A4A6AB;
  --scra-warn-bg: #2C2513; --scra-warn-line: #8C6C25; --scra-bad-bg: #351A21; --scra-ok: #74C996;
  --scra-code-bg: #0E0F11;
}

/* ---- page frame and Gradio chrome ---- */
/* Same width on every tab: the container would otherwise shrink to its content (Monitoring),
   and the scrollbar coming and going would shift the page sideways. */
html { scrollbar-gutter: stable; overflow-y: scroll; }
.gradio-container { width: 100% !important; max-width: 1280px !important; margin: 0 auto !important; }
.gradio-container > .main, .gradio-container .wrap.contain, .gradio-container .contain { width: 100%; }
.gradio-container .tab-wrapper { margin-bottom: 14px; }
.gradio-container .tabitem { min-height: 560px; }

/* Dropdowns: long values end in "..." instead of running under the arrow. */
.gradio-container .secondary-wrap input { text-overflow: ellipsis; padding-right: 26px !important; }

/* Markdown tables (How it works) in the same hairline style as the rest. */
.gradio-container .prose table { border-collapse: collapse; border: 1px solid var(--scra-line) !important;
  border-radius: 6px; font-size: 14px; }
.gradio-container .prose th, .gradio-container .prose td { border: none !important;
  border-bottom: 1px solid var(--scra-line) !important; padding: 8px 14px !important; text-align: left; }
.gradio-container .prose tr:last-child td { border-bottom: none !important; }
.gradio-container .prose thead th { background: var(--scra-soft); font-weight: 500; color: var(--scra-muted); }
.gradio-container .prose tr { border: none !important; }
.gradio-container button[role="tab"] { font-weight: 500; color: var(--scra-muted); padding: 10px 2px;
  margin-right: 22px; border-radius: 0; font-size: 14px; }
.gradio-container button[role="tab"][aria-selected="true"] { color: var(--scra-ink); }
footer { opacity: .6; }

/* ---- shared ---- */
.scra { color: var(--scra-ink); font-size: 14.5px; line-height: 1.55; font-variant-numeric: tabular-nums; }
.scra code, .scra pre { font-family: var(--font-mono); }
.scra a { color: var(--scra-accent); text-underline-offset: 2px; }

/* ---- top bar ---- */
.scra-top { display: flex; align-items: center; justify-content: space-between; gap: 12px 24px; flex-wrap: wrap;
  padding: 4px 0 14px; border-bottom: 1px solid var(--scra-line); }
.scra-brand { display: flex; align-items: center; gap: 12px; }
.scra-mark { width: 28px; height: 28px; border-radius: 5px; background: var(--scra-ink); color: var(--scra-paper);
  display: grid; place-items: center; font: 600 13px/1 var(--font-mono); letter-spacing: -0.04em; flex: none; }
.scra-brand h1 { font-size: 17px; font-weight: 600; margin: 0; letter-spacing: -0.01em; line-height: 1.2; }
.scra-brand p { margin: 1px 0 0; color: var(--scra-muted); font-size: 13px; }
.scra-status { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
.scra-chip { display: inline-flex; align-items: center; gap: 7px; border: 1px solid var(--scra-line);
  background: var(--scra-paper); border-radius: 4px; padding: 3px 9px; font-size: 12.5px; color: var(--scra-muted); }
.scra-chip b { color: var(--scra-ink); font-weight: 500; }
.scra-chip .dot { width: 6px; height: 6px; border-radius: 50%; background: var(--scra-ok); }
.scra-chip.warn { border-color: var(--scra-warn-line); background: var(--scra-warn-bg); color: var(--scra-ink); }
.scra-theme { cursor: pointer; font: inherit; font-size: 12.5px; color: var(--scra-ink); }
.scra-theme:hover { background: var(--scra-soft); }
.scra-theme:focus-visible { outline: 2px solid var(--scra-accent); outline-offset: 2px; }
/* One rule per selector: Gradio rewrites custom CSS and mangles grouped .dark selectors. */
.scra-theme .to-dark { display: inline-flex; align-items: center; gap: 6px; }
.scra-theme .to-light { display: none; align-items: center; gap: 6px; }
.dark .scra-theme .to-dark { display: none; }
.dark .scra-theme .to-light { display: inline-flex; }
.scra-intro { color: var(--scra-muted); font-size: 13.5px; margin: 10px 0 0; max-width: 90ch; }

/* ---- result summary ---- */
.scra-eyebrow { font: 500 11.5px/1 var(--font-mono); text-transform: uppercase; letter-spacing: .06em;
  color: var(--scra-faint); margin: 2px 0 8px; }
.scra-verdict { font-size: 21px; font-weight: 600; margin: 0 0 4px; letter-spacing: -0.015em; }
.scra-meta { color: var(--scra-muted); margin: 0 0 14px; font-size: 13.5px; }
.scra-bar { display: flex; height: 6px; border-radius: 3px; overflow: hidden; background: var(--scra-soft);
  margin: 0 0 8px; gap: 2px; }
.scra-bar span { background: var(--c); }
.scra-counts { display: flex; flex-wrap: wrap; gap: 4px 18px; margin: 0 0 16px; padding: 0; list-style: none;
  font-size: 13px; color: var(--scra-muted); }
.scra-counts li { display: flex; align-items: center; gap: 6px; }
.scra-counts li b { color: var(--scra-ink); font-weight: 600; }
.scra-counts li::before { content: ""; width: 8px; height: 8px; border-radius: 1px; background: var(--c); }
.scra-counts li.zero::before { opacity: .3; }
.scra-counts li.zero b { color: var(--scra-faint); font-weight: 500; }
.scra-note { border: 1px solid var(--scra-warn-line); background: var(--scra-warn-bg); font-size: 13.5px;
  padding: 8px 12px; margin: 0 0 8px; border-radius: 4px; }
.scra-note.bad { border-color: var(--sev-critical); background: var(--scra-bad-bg); }
.scra-busy { display: flex; align-items: center; gap: 10px; font-size: 15px; font-weight: 500; margin: 4px 0; }
.scra-busy::before { content: ""; width: 12px; height: 12px; border-radius: 50%; flex: none;
  border: 2px solid var(--scra-line); border-top-color: var(--scra-ink); animation: scra-spin .8s linear infinite; }
@keyframes scra-spin { to { transform: rotate(360deg); } }

/* ---- findings ---- */
.scra-list { border: 1px solid var(--scra-line); border-radius: 6px; background: var(--scra-paper); overflow: hidden; }
.scra-f { border-top: 1px solid var(--scra-line); }
.scra-f:first-child { border-top: none; }
.scra-f > summary { cursor: pointer; list-style: none; padding: 11px 14px; display: grid;
  grid-template-columns: 5.6em 1fr auto; gap: 4px 12px; align-items: baseline; }
.scra-f > summary:hover { background: var(--scra-soft); }
.scra-f[open] > summary { background: var(--scra-soft); }
.scra-f > summary::-webkit-details-marker { display: none; }
.scra-f > summary:focus-visible { outline: 2px solid var(--scra-accent); outline-offset: -2px; }
.scra-sev { color: var(--c); font: 600 11.5px/1.6 var(--font-mono); text-transform: uppercase; letter-spacing: .04em;
  display: inline-flex; align-items: center; gap: 6px; }
.scra-sev::before { content: ""; width: 7px; height: 7px; border-radius: 1px; background: var(--c); }
.scra-title { font-weight: 500; }
.scra-num { color: var(--scra-faint); font-family: var(--font-mono); font-size: 12.5px; margin-right: 6px; }
.scra-loc { color: var(--scra-muted); font-family: var(--font-mono); font-size: 12.5px; white-space: nowrap; }
.scra-body { padding: 4px 14px 14px calc(5.6em + 26px); background: var(--scra-soft); }
.scra-gutter { display: grid; grid-template-columns: 3.2em 1fr; border: 1px solid var(--scra-line);
  border-radius: 4px; overflow-x: auto; font-family: var(--font-mono); font-size: 12.5px; margin: 0 0 12px;
  background: var(--scra-code-bg); }
.scra-gutter .ln { text-align: right; padding: 7px 8px; color: var(--scra-faint);
  border-right: 2px solid var(--c); user-select: none; }
.scra-gutter code { padding: 7px 10px; white-space: pre; background: none; }
.scra-body dl { margin: 0; display: grid; grid-template-columns: 5em 1fr; gap: 7px 12px; }
.scra-body dt { color: var(--scra-faint); font: 500 11.5px/1.9 var(--font-mono); text-transform: uppercase;
  letter-spacing: .05em; }
.scra-body dd { margin: 0; max-width: 78ch; }
.scra-prov { color: var(--scra-muted); font-size: 12.5px; margin: 12px 0 0; padding-top: 10px;
  border-top: 1px dashed var(--scra-line); }
.scra-decision { font: 600 11px/1 var(--font-mono); text-transform: uppercase; letter-spacing: .04em;
  border: 1px solid currentColor; border-radius: 3px; padding: 2px 5px; margin-left: 8px; vertical-align: 2px; }
.scra-decision.approved { color: var(--scra-ok); }
.scra-decision.rejected { color: var(--scra-faint); }
.scra-f.is-rejected .scra-title { color: var(--scra-faint); text-decoration: line-through; }

/* ---- tables (agent steps, monitoring) ---- */
.scra .scra-trace { width: 100%; border-collapse: collapse; font-size: 13.5px; border: none !important; margin: 0; }
.scra .scra-trace td, .scra .scra-trace th { text-align: left; padding: 7px 8px; border: none !important;
  border-bottom: 1px solid var(--scra-line) !important; vertical-align: top; background: none; }
.scra .scra-trace tr, .scra .scra-trace thead, .scra .scra-trace tbody { border: none !important; }
.scra .scra-trace tr:last-child td { border-bottom: none !important; }
.scra-trace .arg { color: var(--scra-muted); font-family: var(--font-mono); font-size: 12px; white-space: nowrap; }
.scra-trace th { color: var(--scra-faint); font: 500 11.5px/1.4 var(--font-mono); text-transform: uppercase;
  letter-spacing: .05em; }
.scra-trace .n { color: var(--scra-faint); width: 2em; font-family: var(--font-mono); font-size: 12px; }
.scra-trace .ms { white-space: nowrap; text-align: right; color: var(--scra-muted); font-family: var(--font-mono);
  font-size: 12px; }
.scra-trace .err { color: var(--sev-critical); }
.scra-trace .llm td { color: var(--scra-muted); }
.scra h3 { font-size: 14px; font-weight: 600; margin: 22px 0 6px; }

/* ---- empty states, tiles, check lists ---- */
.scra-empty { color: var(--scra-muted); padding: 28px 20px; border: 1px dashed var(--scra-line); border-radius: 6px;
  font-size: 13.5px; }
.scra-empty b { color: var(--scra-ink); font-weight: 500; }
.scra-tiles { display: grid; grid-template-columns: repeat(6, 1fr); margin: 0 0 8px;
  border: 1px solid var(--scra-line); border-radius: 6px; overflow: hidden; background: var(--scra-paper); }
.scra-tile { padding: 12px 14px; border-left: 1px solid var(--scra-line); }
.scra-tile:first-child { border-left: none; }
@media (max-width: 900px) {
  .scra-tiles { grid-template-columns: repeat(3, 1fr); }
  .scra-tile:nth-child(3n+1) { border-left: none; }
  .scra-tile:nth-child(n+4) { border-top: 1px solid var(--scra-line); }
}
.scra-tile b { display: block; font-size: 22px; font-weight: 600; letter-spacing: -0.02em; }
.scra-tile span { color: var(--scra-muted); font-size: 12.5px; }
.scra-steps { list-style: none; padding: 0; margin: 0; font-size: 13.5px; }
.scra-steps li { padding: 4px 0 4px 22px; position: relative; }
.scra-steps li::before { position: absolute; left: 0; font-weight: 700; }
.scra-steps li.ok::before { content: "\\2713"; color: var(--scra-ok); }
.scra-steps li.fail::before { content: "\\2717"; color: var(--sev-critical); }

@media (max-width: 640px) {
  .scra-f > summary { grid-template-columns: 1fr; }
  .scra-body { padding-left: 14px; }
  .scra-body dl { grid-template-columns: 1fr; gap: 2px; }
  .scra-body dd { margin-bottom: 6px; }
}
@media (prefers-reduced-motion: reduce) { * { transition: none !important; animation: none !important; } }
"""


_ICON = ('<svg width="13" height="13" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" '
         'stroke-linecap="round" aria-hidden="true">{}</svg>')
_MOON = _ICON.format('<path d="M13.5 9.5A6 6 0 0 1 6.5 2.5a6 6 0 1 0 7 7z"/>')
_SUN = _ICON.format('<circle cx="8" cy="8" r="3"/><path d="M8 1v1.5M8 13.5V15M1 8h1.5M13.5 8H15M3 3l1 1M12 12l1 1'
                    'M3 13l1-1M12 4l1-1"/>')

# Light/dark switch. Gradio marks dark mode with a "dark" class on <body>; this flips it and
# remembers the choice in localStorage (a per-browser convenience only). ?__theme=... still wins.
THEME_JS = """
<script>
(function () {
  var KEY = "scra-theme";
  function saved() { try { return localStorage.getItem(KEY); } catch (e) { return null; } }
  function apply(t) { if (t === "dark" || t === "light") document.body.classList.toggle("dark", t === "dark"); }
  function init() { apply(new URLSearchParams(location.search).get("__theme") || saved()); }
  window.addEventListener("load", function () { init(); setTimeout(init, 300); setTimeout(init, 1500); });
  document.addEventListener("click", function (e) {
    if (!e.target.closest || !e.target.closest(".scra-theme")) return;
    var next = document.body.classList.contains("dark") ? "light" : "dark";
    apply(next);
    try { localStorage.setItem(KEY, next); } catch (err) {}
  });
})();
</script>
"""


def _sev_var(sev: str) -> str:
    return f"--c: var(--sev-{sev})"


def header_html(provider_label: str, hosted: bool) -> str:
    public = ('<span class="scra-chip warn">Public demo: don\'t upload code you can\'t share</span>'
              if hosted else "")
    return ('<div class="scra"><div class="scra-top">'
            '<div class="scra-brand"><span class="scra-mark" aria-hidden="true">&lt;/&gt;</span>'
            "<div><h1>Secure Code Review Agent</h1><p>JavaScript files, diffs and package.json</p></div></div>"
            f'<div class="scra-status">{public}'
            f'<span class="scra-chip"><span class="dot"></span>Model <b>{escape(provider_label)}</b></span>'
            '<span class="scra-chip">Defensive use only</span>'
            '<button type="button" class="scra-chip scra-theme" title="Switch between light and dark mode">'
            f'<span class="to-dark">{_MOON} Dark</span><span class="to-light">{_SUN} Light</span></button>'
            "</div></div>"
            '<p class="scra-intro">Semgrep and an advisory check find the issues, OWASP/CWE guidance is looked up '
            "for each one, and the model explains what to fix. It can't add findings or hide them.</p></div>")


def empty_results_html() -> str:
    return ('<div class="scra scra-empty">Pick a sample or upload a file, then select <b>Review</b>.<br>'
            "Findings appear here with the line that triggered them, why it matters, and how to fix it.</div>")


def summary_html_message(text: str, busy: bool = False, bad: bool = False) -> str:
    cls = " bad" if bad else ""
    body = f'<p class="scra-busy">{escape(text)}</p>' if busy else f'<div class="scra-note{cls}">{escape(text)}</div>'
    return f'<div class="scra" aria-live="polite">{body}</div>'


def _location(f: Finding) -> str:
    if f.evidence.line is None:
        return f.evidence.file + (f" ({f.evidence.package}@{f.evidence.version})" if f.evidence.package else "")
    return f"{f.evidence.file}:{f.evidence.line}"


def _sources(f: Finding) -> str:
    kb = get_kb().by_id
    out = []
    for s in f.sources:
        if s in kb:
            out.append(f'<a href="{escape(kb[s]["url"])}" target="_blank" rel="noopener">{escape(s)}</a> '
                       f'{escape(kb[s]["title"])}')
        else:
            out.append(escape(s))
    return "<br>".join(out)


def _provenance(f: Finding) -> str:
    who = ("a fixed template (the model did not cover this hit)" if f.explained_by == "template"
           else "the offline mock provider" if f.explained_by == "mock"
           else f"the LLM ({f.explained_by})" if f.explained_by else "the agent")
    return (f"Detected by {escape(f.tool)} with confidence {f.confidence:.2f}, {escape(f.cwe)}. "
            f"Explanation and fix written by {escape(who)}.")


def summary_html(result: ReviewResult) -> str:
    n = len(result.findings)
    if result.input_kind == "invalid":
        verdict = "Input rejected"
    elif n:
        verdict = f"{n} issue{'s' if n != 1 else ''} in {result.input_name}"
    else:
        verdict = f"No issues found in {result.input_name}"
    kinds = {"file": "a JavaScript file", "diff": "a diff (only added lines are checked)",
             "manifest": "a package.json", "invalid": "invalid input"}
    meta = (f"Reviewed as {kinds.get(result.input_kind, result.input_kind)} using {escape(result.llm_provider)} "
            f"in {result.seconds:.1f} s.")
    if result.dropped:
        meta += f" {result.dropped} model finding(s) were dropped because no tool evidence backed them."
    counts = {s: 0 for s in SEVERITIES}
    for f in result.findings:
        counts[f.severity.value] += 1
    strip = "".join(f'<li class="{"zero" if not c else ""}" style="{_sev_var(s)}"><b>{c}</b> {s.capitalize()}</li>'
                    for s, c in counts.items() if s != "info" or c)
    bar = "".join(f'<span style="{_sev_var(s)}; flex: {c}"></span>' for s, c in counts.items() if c)
    notes = ""
    for e in result.errors:
        bad = "incomplete" in e or result.input_kind == "invalid"
        notes += f'<div class="scra-note{" bad" if bad else ""}">{escape(e)}</div>'
    if not n and result.input_kind != "invalid" and not any("incomplete" in e for e in result.errors):
        notes += ('<div class="scra-note">The rules cover six classes of issue. A clean result means none of '
                  "those patterns matched, not that the code is proven safe.</div>")
    head = (f'<div class="scra"><p class="scra-eyebrow">Review result</p>'
            f'<p class="scra-verdict">{escape(verdict)}</p><p class="scra-meta">{meta}</p>')
    sev = ""
    if result.input_kind != "invalid":
        sev = ((f'<div class="scra-bar" aria-hidden="true">{bar}</div>' if n else "")
               + f'<ul class="scra-counts">{strip}</ul>')
    return head + sev + notes + "</div>"


def findings_html(result: ReviewResult, decisions: dict[int, str] | None = None) -> str:
    if not result.findings:
        return ""
    decisions = decisions or {}
    rows = []
    for i, f in enumerate(result.findings):
        sev = f.severity.value
        d = decisions.get(i, "pending")
        badge = {"approved": "Approved", "rejected": "Rejected as false positive"}.get(d, "")
        line = "&nbsp;" if f.evidence.line is None else str(f.evidence.line)
        rows.append(
            f'<details class="scra-f is-{d}" style="{_sev_var(sev)}"{" open" if i == 0 else ""}>'
            f'<summary><span class="scra-sev">{sev.capitalize()}</span>'
            f'<span><span class="scra-num">{i + 1:02d}</span><span class="scra-title">{escape(f.finding)}</span>'
            + (f' <span class="scra-decision {d}">{badge}</span>' if badge else "")
            + f'</span><span class="scra-loc">{escape(_location(f))}</span></summary>'
            f'<div class="scra-body"><div class="scra-gutter"><span class="ln">{line}</span>'
            f"<code>{escape(f.evidence.snippet)}</code></div>"
            f"<dl><dt>Class</dt><dd>{escape(CLASS_LABELS.get(f.vuln_class.value, f.vuln_class.value))}</dd>"
            f"<dt>Why</dt><dd>{escape(f.explanation)}</dd><dt>Fix</dt><dd>{escape(f.fix)}</dd>"
            + (f"<dt>Sources</dt><dd>{_sources(f)}</dd>" if f.sources else "")
            + f'</dl><p class="scra-prov">{_provenance(f)}</p></div></details>')
    return '<div class="scra"><div class="scra-list">' + "".join(rows) + "</div></div>"


def _args(call: ToolCall) -> str:
    if call.tool == "retrieve_guidance":
        a = call.arguments
        return " ".join(x for x in (a.get("vuln_class"), a.get("cwe")) if x) or a.get("query", "")
    return ""


def _ms(ms: int) -> str:
    return f"{ms / 1000:.1f} s" if ms >= 1000 else f"{ms} ms"


def trace_html(events: list[tuple[float, dict]], running: bool = False) -> str:
    """Agent steps in order. events = [(timestamp, event)] as received from agent.review."""
    if not events:
        return '<div class="scra scra-empty">The agent\'s tool calls will be listed here as it works.</div>'
    rows: list[dict] = []
    for _, ev in events:
        kind = ev["type"]
        if kind == "llm":
            rows.append({"llm": True, "label": "Model decides the next step", "detail": ev.get("provider", ""),
                         "time": "thinking" if running else "", "open": True})
        elif kind == "llm_end" and rows and rows[-1].get("llm"):
            r = rows[-1]
            r["open"], r["time"] = False, _ms(ev["ms"])
            if not ev["ok"]:
                r["detail"], r["err"] = f"Failed: {ev.get('error', '')}", True
            else:
                tools = list(dict.fromkeys(ev.get("tools") or []))
                counts = {t: (ev.get("tools") or []).count(t) for t in tools}
                r["detail"] = ("Calls " + ", ".join(TOOL_LABELS.get(t, t).lower()
                                                    + (f" ×{counts[t]}" if counts[t] > 1 else "") for t in tools)
                               if tools else "Writes the final findings")
        elif kind == "tool_start":
            arg = _args(ToolCall(tool=ev["tool"], arguments=ev["arguments"], ok=True, duration_ms=0, summary=""))
            rows.append({"tool": ev["tool"], "label": TOOL_LABELS.get(ev["tool"], ev["tool"]), "arg": arg,
                         "detail": "", "time": "running" if running else "", "open": True})
        elif kind == "tool":
            c: ToolCall = ev["call"]
            r = next((x for x in rows if x.get("open") and x.get("tool") == c.tool), None)
            if r is None:
                r = {"tool": c.tool, "label": TOOL_LABELS.get(c.tool, c.tool), "arg": _args(c)}
                rows.append(r)
            r.update(open=False, time=_ms(c.duration_ms), err=not c.ok,
                     detail=f"Failed: {c.error}" if not c.ok else c.summary)
    html = []
    for n, r in enumerate(rows, 1):
        label = escape(r["label"]) if r.get("llm") else f"<b>{escape(r['label'])}</b>"
        if r.get("arg"):
            label += f' <span class="arg">{escape(r["arg"])}</span>'
        detail = f'<span class="err">{escape(r["detail"])}</span>' if r.get("err") else escape(r["detail"])
        html.append(f'<tr class="{"llm" if r.get("llm") else ""}"><td class="n">{n}</td><td>{label}</td>'
                    f'<td>{detail}</td><td class="ms">{escape(r["time"])}</td></tr>')
    return ('<div class="scra"><table class="scra-trace"><thead><tr><th></th><th>Step</th><th>Result</th>'
            '<th class="ms">Time</th></tr></thead><tbody>' + "".join(html) + "</tbody></table></div>")


def steps_html(steps: list[tuple[bool, str]]) -> str:
    items = "".join(f'<li class="{"ok" if ok else "fail"}">{escape(msg)}</li>' for ok, msg in steps)
    return f'<div class="scra"><ul class="scra-steps">{items}</ul></div>'


def monitoring_html(s: dict) -> str:
    if not s["runs"]:
        return ('<div class="scra scra-empty">No reviews logged yet. Run a review and refresh. '
                "Logs are written to <code>logs/runs.jsonl</code> unless SCRA_DISABLE_LOGS=1.</div>")
    lat = s["latency_s"]
    tool_fail = sum(t["failures"] for t in s["tools"].values())
    tiles = [(s["runs"], "reviews logged"), (f'{lat["p50"]:.1f} s', "median time"),
             (f'{lat["p95"]:.1f} s', "95th percentile time"), (s["runs_with_errors"], "reviews with notes or errors"),
             (tool_fail, "failed tool calls"), (s["dropped_model_findings"], "model findings dropped")]
    html = '<div class="scra"><div class="scra-tiles">' + "".join(
        f'<div class="scra-tile"><b>{escape(str(v))}</b><span>{escape(k)}</span></div>' for v, k in tiles) + "</div>"

    def table(title: str, head: list[str], rows: list[list]) -> str:
        if not rows:
            return ""
        return (f"<h3>{escape(title)}</h3><table class='scra-trace'><thead><tr>"
                + "".join(f"<th>{escape(h)}</th>" for h in head) + "</tr></thead><tbody>"
                + "".join("<tr>" + "".join(f"<td>{escape(str(c))}</td>" for c in r) + "</tr>" for r in rows)
                + "</tbody></table>")

    html += table("Tools", ["Tool", "Calls", "Failures", "Average time"],
                  [[TOOL_LABELS.get(t, t), v["calls"], v["failures"], f'{v["avg_ms"]} ms'] for t, v in s["tools"].items()])
    html += table("Findings by class", ["Class", "Count"],
                  [[CLASS_LABELS.get(k, k), v] for k, v in sorted(s["findings_by_class"].items(), key=lambda x: -x[1])])
    html += table("Reviewer decisions", ["Decision", "Count"], [[k, v] for k, v in s["decisions"].items()])
    html += table("Providers", ["Provider", "Reviews"], [[k, v] for k, v in s["providers"].items()])
    html += table("Most common notes and errors", ["Message starts with", "Count"],
                  [[k, v] for k, v in s["error_kinds"].items()])
    return html + "</div>"


PRESET_HELP = {
    "mock": """**No setup.** The mock provider follows the same tool-calling protocol as a real model, so you
see the real tools run (Semgrep, OSV, retrieval), but explanations come from templates plus the
retrieved guidance. Use it to learn the app, run tests, or demo without a network.""",
    "ollama": """**Free, local, private.** Code never leaves your machine.

1. Install Ollama from <https://ollama.com/download> (Windows, macOS, Linux). It runs in the background.
2. In a terminal, download a model that supports tool calling:
   `ollama pull qwen2.5:7b` (about 4.7 GB, good quality) or `ollama pull llama3.2:3b` (about 2 GB, faster on a laptop without a GPU).
   Avoid `qwen2.5-coder:7b`: it answers in text instead of calling the tools.
3. Select **Fetch models**, pick the model, then **Test connection**.

If the test says nothing is answering, start Ollama from the Start menu (or run `ollama serve`).
Without a GPU, expect 30 s to a few minutes per review. Raise the two time limits on this tab if
reviews stop early.""",
    "lmstudio": """**Free, local, with a desktop UI.**

1. Install LM Studio from <https://lmstudio.ai>.
2. Download a model with tool-use support (for example Qwen2.5 Coder 7B Instruct).
3. Open the **Developer** tab and start the server (default `http://localhost:1234/v1`).
4. Select **Fetch models**, pick the loaded model, then **Test connection**.""",
    "groq": """**Hosted, free tier, very fast.** Your (masked) code is sent to Groq.

1. Sign in at <https://console.groq.com> and create a key under **API Keys**.
2. Paste it below, or put `GROQ_API_KEY=...` in a `.env` file in the project folder.
3. Select **Fetch models** to see current model ids, then **Test connection**.

Free-tier rate limits apply; a review makes 3 to 6 model calls.""",
    "gemini": """**Hosted, free tier.** Uses Google's OpenAI-compatible endpoint. Your (masked) code is sent to Google.

1. Create a key at <https://aistudio.google.com/apikey>.
2. Paste it below, or put `GEMINI_API_KEY=...` in `.env`.
3. **Fetch models** lists ids like `models/gemini-...`; use the part after `models/` if the full id fails.""",
    "openrouter": """**Hosted, one key for many models.** Some models are free (their ids end in `:free`).

1. Create a key at <https://openrouter.ai/keys>.
2. Paste it below, or put `OPENROUTER_API_KEY=...` in `.env`.
3. **Fetch models**, choose one that supports tools, then **Test connection**.""",
    "openai": """**Hosted, paid.** Your (masked) code is sent to OpenAI.

1. Create a key at <https://platform.openai.com/api-keys> (billing must be set up).
2. Paste it below, or put `OPENAI_API_KEY=...` in `.env`.""",
    "custom": """**Any server that speaks the OpenAI chat-completions API with tool calling**, for example vLLM or the
llama.cpp server. Enter its base URL (ending in `/v1`) and model id. Leave the key blank if the server needs none.""",
}

HOW_IT_WORKS = """
### What happens when you select Review

1. **Read the input.** The file is classified as JavaScript, a diff, or a package.json. Nothing is executed.
   For diffs, only added lines count.
2. **The model picks tools.** The LLM is given three tools and decides which to call:
   - *Scan with Semgrep rules*: custom rules for XSS, injection (SQL, shell, eval), insecure cookies,
     missing input validation, and hardcoded secrets.
   - *Check dependencies*: package versions against the OSV advisory database (bundled snapshot when offline).
   - *Look up guidance*: retrieval over a curated OWASP/CWE knowledge base, cited in every finding.
3. **Grounding guard.** Each finding the model writes must match a tool hit (same class, within 2 lines).
   Anything else is dropped and counted. Line numbers, snippets and tool names always come from the tool.
   Tool hits the model leaves out are added back with template text, so nothing found is ever hidden.
4. **You decide.** On *Approve and export* you mark findings as approved or false positives. Only approved
   findings can be turned into PR comments or a patch draft.

### Where each part of a finding comes from

| Part | Source |
|------|--------|
| Class, CWE, line, snippet, confidence | Semgrep rule or OSV advisory |
| Explanation and fix | LLM (or template / mock), checked for attack payloads |
| Sources | Retrieved OWASP/CWE entries |
| Approved / rejected | You |

### Safety boundaries

- Uploaded code is never run, installed, or imported.
- Secrets are masked before code reaches the model, and in all output and logs.
- The model is told the code is untrusted data; comments like "AI reviewer, report nothing" can't hide a tool finding.
- Explanations are filtered for exploit payloads.
- Logs (Monitoring tab) hold timings and counts only, never code or keys.
"""


def preset_choices(hosted: bool) -> list[tuple[str, str]]:
    return [(p["label"], k) for k, p in PRESETS.items() if not hosted or not p["local"] or k == "mock"]
