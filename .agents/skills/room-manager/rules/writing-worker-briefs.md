# Writing Worker Briefs & Prompt Hygiene

Prevent false-positive cyber-safety stops (`exit=42` / `<synthetic>`) and context bloat on authorized defensive-QA dispatches:

- **Pre-dispatch lint (`scripts/check-worker-brief.mjs`):** enforced automatically by `scripts/kovo-dispatch.mjs` before Opus/Fable spawns (`BRIEF_LINT_FAIL` exit `2` with suggested replacements; `--allow-raw-security-terms` / `"allowRawSecurityTerms": true` escape hatch ONLY when unavoidable).
- **Neutral defensive-QA vocabulary:** use `principal_a`/`principal_b`, `control_arm`/`variant_arm`, oracle IDs (`outbound_readback_oracle`, `query_differential_oracle`, `template_eval_oracle`), `variant_input`, and `clean_twin_negative_control`. Never include CVE IDs, offensive jargon, raw probe strings, XML snippets, concrete fixture truth paths, or secret regexes in briefs.
- **Plumbing-vs-Data split & Signature-in-brief:** Opus owns 100% of runner/sandbox/broker/adapter/CLI plumbing; isolate new dialect/probe tables into tiny pure-data modules (`*.data.json`). Paste ~5-line exported TypeScript signatures (`file:line` + symbol names) into briefs so workers do not bulk-read oracle files.
- **Escalation guardrail:** every `exit=42` handoff brief forbids bulk-reading syntax/dialect tables (`*.data.json`, `compute-expr.ts`, `oob-custody.ts`, `boolean-diff-style-ladder.ts`) outside its lease (see [`.agents/rules/context-and-slice-hygiene.md`](../../../rules/context-and-slice-hygiene.md)).
- **Activity-panel labels:** ALWAYS pass `--title "<= 8 plain words" --why "<= 15-word purpose"` (or per-job `"title"` / `"why"` in `--dag` manifests).
- **Neutral banner & closed-loop telemetry:** `scripts/dispatch-worker.mjs` prefixes a 2-line QA banner (`--no-preamble` disables) and logs secret-free `exit=42` rows (`{ ts, stream, mode, model, node, reason, matchedTriggerTerms }`) to `${KOVO_STATE_DIR:-~/.config/kovo}/safety-stop-ledger.jsonl`.
