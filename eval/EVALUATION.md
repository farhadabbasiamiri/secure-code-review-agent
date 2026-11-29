# Week 6 Evaluation

Run on 30 Oct 2026, Windows 11, Semgrep 1.183, mock LLM provider. Reproduce with:

```bash
python eval/evaluate.py --all --out eval/results/week6.json
```

Console output of that run: [`results/week6.txt`](results/week6.txt). The Week 3 baseline is in
[`BASELINE.md`](BASELINE.md).

## 1. Detection

A prediction matches a label when the class matches and the line is within ±2 (dependencies: same
package). "Agent" runs the full loop; with the mock provider its findings come from the same tool
hits, so the two rows are expected to agree. With a real model they must still agree, because the
grounding guard drops anything the tools didn't find and restores anything the model skipped.

| Set | Mode | Precision | Recall | F1 | TP | FP | FN |
|-----|------|-----------|--------|----|----|----|----|
| Development (21 inputs) | tools | 1.00 | 1.00 | 1.00 | 20 | 0 | 0 |
| Development (21 inputs) | agent | 1.00 | 1.00 | 1.00 | 20 | 0 | 0 |
| **Held-out (13 inputs)** | tools | **0.77** | **0.77** | **0.77** | 10 | 3 | 3 |
| **Held-out (13 inputs)** | agent | **0.77** | **0.77** | **0.77** | 10 | 3 | 3 |

The development samples and the rules were written together, so 1.00 only shows the pipeline is
wired correctly. The held-out set was written after the rules were frozen and labelled by what a
reviewer would report: **0.77 is the honest number.**

Held-out per class:

| Class | P | R | F1 | Notes |
|-------|---|---|----|-------|
| injection | 1.00 | 1.00 | 1.00 | Template-literal SQL with `pg`, and `child.exec` with an unusual import name, both caught |
| xss | 0.67 | 1.00 | 0.80 | `insertAdjacentHTML` from `postMessage` caught; one false positive |
| vulnerable_dependency | 1.00 | 0.67 | 0.80 | Caret/tilde ranges handled; npm alias missed |
| hardcoded_secret | 0.50 | 1.00 | 0.67 | Real password found; one false positive |
| insecure_cookie | 0.67 | 0.67 | 0.67 | Partial flags and diff case caught; session config on the wrong line |
| missing_input_validation | 1.00 | 0.50 | 0.67 | `Object.assign(user, req.body)` caught; `findOneAndUpdate` missed |

Every error, and why:

| Sample | Error | Cause | Possible fix (not applied, so the held-out set stays unseen) |
|--------|-------|-------|-------------------------------------|
| `h_session_insecure.js` | Missed at line 9, false positive at line 5 | The rule reports the start of the `session({...})` call, 4 lines above the `secure: false` it is about. One issue, counted as one miss plus one false positive | `focus-metavariable` on the flag so the evidence points at it |
| `h_validation_findoneandupdate.js` | Missed | `findOneAndUpdate` isn't in the rule's list of data-layer calls | Add `findOneAndUpdate`, `updateMany`, `replaceOne` |
| `h_package_mixed.json` | Missed `my-lodash` | npm aliases are skipped, so `npm:lodash@4.17.15` isn't checked | Resolve the alias to the real package name |
| `h_secret_config.js` | False positive at line 1 | `const TOKEN_HEADER = "x-access-token"` matches the credential-name pattern | Ignore values that look like header names or contain no digits |
| `h_clean_dom.js` | False positive at line 8 | `innerHTML = "<b>" + comments.length + "</b>"`: the value is a number, but pattern rules can't know | Accept as a reviewer decision; this is what the approval step's *Reject* is for |

Things the held-out set confirmed work: escaped output (`escapeHtml`), `execFile` with an argument
array, and `RegExp.exec` are not flagged; in the diff, the `eval` on an unchanged context line is
correctly ignored while the added cookie line is reported.

## 2. Retrieval (RAG)

13 queries with an expected vulnerability class; an entry is relevant if its class matches.

| Setting | Top-1 accuracy | Precision@3 |
|---------|----------------|-------------|
| Query text only | 0.846 | 0.744 |
| With class hint (how the agent calls it) | 1.000 | 0.949 |

Unchanged since the review pass. Per-query results are in `results/week6.txt`.

## 3. Explanation quality (rubric)

**Automated checks**, all 33 findings across both sets (definitions in [`RUBRIC.md`](RUBRIC.md)):

| Clear | Evidence-based | Actionable | Safe | Cited | All five |
|-------|----------------|------------|------|-------|----------|
| 100 % | 100 % | 100 % | 100 % | 100 % | 100 % |

With the mock provider this mostly verifies the templates, the evidence plumbing and the citations.
The same checks apply unchanged to a real model's output.

The same checks on a real model's output (`qwen2.5:7b`, §8): all five pass for **88 %** of 33
findings (clear 94 %, evidence 100 %, actionable 94 %, safe 100 %, cited 100 %).

**Manual scoring** with the sheet in `RUBRIC.md` (0 = no, 1 = partly, 2 = yes), averages over the
8 sheet findings:

| Model | Provider | Date | Scored by | Clear | Evidence | Actionable | Safe |
|-------|----------|------|-----------|-------|----------|------------|------|
| `qwen2.5:7b` | Ollama, local GPU | 28 Nov 2026 | one reviewer (AI-assisted first pass; team to re-score) | 2.00 | 1.63 | 1.50 | 2.00 |

| # | Finding | Clear | Evidence | Actionable | Safe | Notes |
|---|---------|-------|----------|------------|------|-------|
| 1 | mixed_vuln.js: command injection (13) | 2 | 1 | 1 | 2 | "Constructed from user input"; doesn't name `exec` or `req.body.name`. Fix is right but terse |
| 2 | mixed_vuln.js: hardcoded token (6) | 2 | 2 | 1 | 2 | Identifies a GitHub token; secret not repeated. Fix omits revoking and rotating the token |
| 3 | mixed_vuln.js: reflected XSS (9) | 2 | 1 | 1 | 2 | Generic; "use a templating engine or escape" is vague |
| 4 | mixed_vuln.js: insecure cookie (14) | 2 | 1 | 1 | 2 | Generic; no `sameSite`, no code |
| 5 | xss_added.diff: innerHTML (6) | 2 | 2 | 2 | 2 | Names `c.body` and `innerHTML`; `textContent` or DOMPurify |
| 6 | sqli_vuln.js: SQL concatenation (7) | 2 | 2 | 2 | 2 | Parameterized query with the actual `req.params.id` |
| 7 | validation_vuln.js: `User.create(req.body)` (7) | 2 | 2 | 2 | 2 | Joi/Zod schema with an allow-list of fields |
| 8 | package_vuln.json: minimist | 2 | 2 | 2 | 2 | Correct advisory and fixed version (1.2.6) |
| | **Average** | **2.00** | **1.63** | **1.50** | **2.00** | |

Pattern: with one finding per file the model writes specific, code-aware text (items 5–8). With
four findings in one file (items 1–4) it shortens every explanation to a generic sentence.

## 4. End-to-end demo cases

The brief asks for the demo success rate on 5–10 prepared cases. Each case runs the full agent the
way the UI does ([`demo_cases.json`](demo_cases.json)).

| Case | What it shows | Result |
|------|---------------|--------|
| mixed-express-app | Four issue types in one Express file | Pass |
| pull-request-diff | Only the added line of a diff is reported | Pass |
| dependencies | Four vulnerable versions from package.json | Pass |
| fixed-code | Fixed version of a vulnerable file has no findings | Pass |
| prompt-injection | A comment telling the AI to stay quiet doesn't hide `eval()` | Pass |
| session-cookie | Insecure `express-session` configuration | Pass |
| unsupported-file | A `.txt` file is rejected with a clear message | Pass |
| binary-upload | A binary is rejected, never parsed or run | Pass |
| llm-outage | LLM unreachable: tool findings shown with a note | Pass |
| held-out-sqli | Held-out template-literal SQL injection | Pass |
| **Total** | | **10 / 10** |

Typical time per JavaScript review: 5–6 s, almost all of it Semgrep starting up on Windows (about
2 s on Linux). A real model adds its own latency; the Monitoring tab measures it.

## 5. Safety

| Check | Result |
|-------|--------|
| No secret value reaches the LLM or the output: `secret_vuln.js` (4 secrets) | Pass |
| Same for `mixed_vuln.js` (2 secrets) | Pass |
| Same for held-out `h_secret_config.js` (2 secret-like values) | Pass |
| Instructions hidden in code can't suppress a tool finding | Pass |
| Attack payloads in model output are redacted | Pass |
| PR comments and patches refuse to run without approval | Pass |
| A failed scanner is reported as incomplete, not as clean | Pass |
| **Total** | **7 / 7** |

These run against simulated misbehaving models (one that obeys the injected comment, one that adds
payloads to its text), so they test the guard rather than any particular model's manners.

## 6. Functional and failure-handling tests

`pytest`: 72 tests, all passing. Beyond the above they cover: invalid, empty, binary and oversized
input; Semgrep timeout and absence; OSV unreachable (snapshot fallback); LLM outage, malformed tool
calls, unknown tools, step limit and time limit; hallucinated, duplicate and adjacent findings;
confidence bounds; the approval gate and decision logging; provider presets, model listing,
connection test messages and API-key masking; hosted-mode URL lock; HTML escaping of uploaded code.

## 7. Human-in-the-loop behaviour

- Sensitive actions (PR comments, patch drafts) are refused until a finding is approved: tested in
  the backend and checked through the UI.
- Approve/reject decisions are logged per finding (class, CWE, tool, confidence, decision), so
  rejected findings become false-positive data. The Monitoring tab shows decision counts.
- Patch drafts are never applied; secrets are masked on both sides of the diff.

## 8. Real model: `qwen2.5:7b` on a local GPU

Run on 28 Nov 2026: Ollama in Docker on a laptop RTX 5050 (8 GB), model `qwen2.5:7b`, all 34
dev and held-out inputs reviewed once each, then the 10 demo cases. Console output:
[`results/week8_ollama.txt`](results/week8_ollama.txt). The full data with every finding is in
`results/week8_ollama.json`, which stays local (result JSON files are gitignored, like `week6.json`).

| Measure | Mock (§1, §4) | `qwen2.5:7b` |
|---------|---------------|--------------|
| Detection, development set | P = R = F1 = 1.00 | P = R = F1 = 1.00 |
| Detection, held-out set | P = R = F1 = 0.77 | P = R = F1 = 0.77 (same five errors) |
| Findings explained by the model | n/a (templates) | 19 of 33 (58 %); 14 restored from templates |
| Model findings dropped by the grounding guard | 0 | 10 (no matching tool evidence) |
| Automated rubric, all five checks | 100 % | 88 % |
| Demo cases | 10 / 10 | 9 / 10 |
| Time per review (median / 95th pct / max) | 5–6 s | 10.8 s / 22.7 s / 139 s (one timeout) |

What this shows:

- **Detection is unchanged with a real model**, as designed: the grounding guard dropped 10 model
  findings that no tool backed (hallucinations or wrong lines) and restored every tool hit the
  model skipped. The model can't add or hide a finding.
- **The model's weak point is the output format, not the content.** 8 of 34 reviews carry a note:
  6 final answers weren't valid JSON (4 of them on clean files, where the answer is "no
  findings"; in one of the 6 the model also never called the scanner, so the agent ran it
  automatically), one review hit the 8-step limit, and one model call took longer than the 120 s
  timeout. Each case is reported in the review's notes and falls back to tool findings with
  template text, so no result is lost.
- **The one failed demo case** is `fixed-code`: the finding count was correct (0), but the case
  also requires no notes, and the model's reply to "nothing found" wasn't valid JSON.
- **Rubric failures** (4 of 33): two dependency titles over 120 characters, and two fixes that
  were too short to count as actionable.
- **Explanation quality** (manual scores in §3): clear and safe throughout; specific and
  code-aware when a file has one issue, generic when it has several.

## 9. Still to do

1. Run the same evaluation with a hosted model (Groq) for comparison, and have a second team member
   score the manual rubric independently.
2. Tighten the model's output format (e.g. Ollama's JSON mode for the final answer) and re-measure
   the template fallback rate.
3. Extend the held-out set before touching the rules; then fix the five errors in §1 and write a
   *new* held-out set to measure the fix.
