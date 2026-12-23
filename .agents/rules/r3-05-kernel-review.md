---
trigger: glob
globs:
  - 'src/server/kernel/**'
  - 'src/server/proof-kernel/**'
  - 'src/server/core/graphql/**'
  - 'src/server/core/http/auth-custody-facts.ts'
  - 'src/server/core/http/credential-headers.ts'
  - 'src/server/core/http/decoded-param-plane.ts'
  - 'src/server/core/http/flight-framing.ts'
  - 'src/server/core/http/header-read.ts'
  - 'src/server/core/http/html-wire-codec.ts'
  - 'src/server/core/http/method-semantics.ts'
  - 'src/server/core/http/next-flight.ts'
  - 'src/server/core/http/xml-wire-codec.ts'
  - 'src/server/core/ids/custody-ids.ts'
  - 'src/server/core/json/wire-json.ts'
  - 'src/server/core/ports/kernel-host-ports.ts'
  - 'src/server/core/text/unicode-tokens.ts'
  - 'src/server/core/url/path-shape.ts'
  - 'src/server/protocol/codecs/**'
  - 'src/server/protocol/graphql-document-ops.ts'
  - 'src/server/protocol/operation-args.ts'
  - 'src/server/protocol/operation-ir.ts'
  - 'src/server/protocol/operation-key-serializer.ts'
  - 'src/server/protocol/operation-stamp.ts'
  - 'src/server/protocol/operation-types.ts'
  - 'src/server/protocol/query-filter-term.ts'
  - 'src/server/composite-receipt.ts'
  - 'src/server/composite-terminal.ts'
  - 'src/server/evidence-provenance.ts'
  - 'src/server/host-fact-evidence-view.ts'
  - 'src/server/host-fact-log.ts'
  - 'src/server/nonce-ledger.ts'
  - 'src/server/oracle-invariants.ts'
  - 'src/server/oracle-spec.ts'
  - 'src/server/proof-receipt.ts'
  - 'src/server/retry-governor.ts'
  - 'src/server/safe-regex.ts'
  - 'src/server/terminal-oracle-registry.ts'
  - 'src/server/v8-oracle-families.ts'
  - 'src/server/v8-oracle-hydrate.ts'
  - 'src/server/verify-claims.ts'
  - 'tests/parity/corpus/**'
  - 'scripts/gen-kernel-manifest.ts'
  - 'scripts/kernel-manifest.json'
description: 'Independent confirmation-kernel review lane (R3-05): fresh-session Opus review, negative-control corpus pins, format-equivalence auto-skip, cosmetic AST exemption, optimistic post-review, and review/verdict trailers.'
---

# Independent kernel review lane (R3-05)

> **Scope:** general non-kernel Opus diff review is a separate async post-merge lane (`<state>/post-merge-reviews.jsonl`, `scripts/check-post-merge-review.mts`); this lane's default post-merge flow is rule 6.

- **Kernel severity floor:** new confirmation-kernel oracles and kernel extensions must target Critical or High security-boundary impact, or a clearly justified Medium security boundary backed by a clean structural or cryptographic zero-false-positive witness (no heuristic response normalizers). Low and Informational classes (for example, `CWE-204` `account_enumeration`, verbose error messages, or header/cookie trivia) are out of scope for the confirmation kernel and stay advisory leads only; existing working kernel oracles are untouched.

1. **`ACTION MERGE NOW` does NOT apply to confirmation-kernel branches.** Any branch touching `scripts/kernel-manifest.json` or any kernel file listed in `scripts/kernel-manifest.json` must clear `scripts/check-kernel-review.ts` (enforced by `scripts/merge-stream.sh`, synchronously or via rule 6). Keep kernel PRs micro-scoped (`<= 250–300` LOC pure core) separate from wiring PRs, declare `"kernelReview": true` up front (unmarked `implement` jobs fail fast with `KERNEL_MANIFEST_VIOLATION`; `"allowKernel": true` alone fails `KERNEL_REVIEW_REQUIRED` unless `--hold`), pre-include the oracle's `src/server/verify/leads/reject-codes/<oracle>.ts` (or `reject-lattice.ts`) in kernel leases (never `scripts/kernel-manifest.json`: the merge train regenerates it and dispatch refuses a lease that names it) (canonical `oxfmt` auto-formats kernel files before R3-05 review), and queue kernel feature streams behind an open security batch on the same oracle family.
2. **Independent fresh-session reviewer (`claude-opus-5-5` default) with raw diff + oracle spec.** Behavioral kernel diffs require review by an independent fresh Claude Opus session (`claude-opus-5-5`, `--mode review`, defaulting to regular `--model opus` for its 10× larger quota and falling back to `--model opus-cyber` only on `genuine-safety-stop` `exit=42` or a typed Opus outage; `--review-model opus` (DAG `reviewModel`) is the only choice; when both Opus tiers are unavailable the review waits; Gemini, Codex and OpenCode never review kernel diffs) that did not author the diff; same-family review is allowed; placeholders (`self`, `tbd`, bare `claude`/`opus`, `<reviewer-model-id>`) fail closed. For this lane only, the reviewer reads the raw diff plus the oracle's binding spec (still zero secrets and zero raw probe strings), authors `>= 1` rejecting counterexample case (`tests/parity/corpus/*.json`, `"expected": { "confirmed": false }`, `"side": "fp"`), and the merge range carries `Reviewed-by: <reviewer-model-id> <case-id>` (optional `Author-model: <author-model-id>`).
3. **Fail-closed format-equivalence auto-skip & compiler-verified cosmetic exemption (`Kernel-cosmetic: <reason>`).** Purely auto-formatted kernel files skip Opus R3-05 review automatically without `Kernel-cosmetic:` or `Reviewed-by:` (and without spawning an Opus reviewer) when `scripts/lib/kernel-format-equivalence.ts` proves BOTH (a) head bytes are byte-identical to `main`'s pinned `oxfmt` (`main:.oxfmtrc.json`) applied to base and (b) strict paren-tolerant AST identity (`verifyFormatEquivalentTsAst`, rejecting optional-chain extent changes, `('use strict')` directive conversion, and control-flow body `;` removals) across `check-kernel-review.ts` and `check-contract-change.ts`; any doubt (added/deleted/renamed files, manifest or `.oxfmtrc.json` edits in range, formatter drift/errors) fails closed and keeps behavioral files gated. For hand-edited pure cosmetic kernel edits (comments, JSDoc, formatting, type-only changes), use `Kernel-cosmetic: <reason>` instead of review, counterexample case, parity edit, or `Fixes:` ID. The trailer only asserts a no-op; `scripts/check-kernel-review.ts` proves it fail-closed by format-equivalence or emit-equivalence (`scripts/lib/kernel-emit-equivalence.ts`: emitted JS token-identical, or a proven dead-export deletion). Any edit to an emitted string, number, operator, regex or control flow fails and needs the review lane. `DEFAULT_*`/`MAX_*` rules in `check-contract-change.ts` still apply.
4. **Verdict-flip and gate-repair guards (`scripts/check-verdict-flip.ts`).** Any `true <-> false` verdict flip or edit to an existing TP/FP kernel fixture (`@kernel`, `KERNEL_TEST_RE`, `tests/parity/corpus/*.json`) requires `Verdict-flip: <case> <reason>`. Gate-repair commits (`fix(worker-gate)`, `test(worker-gate)`, `fix(gate)`) may edit `tests/` only unless carrying both `Kernel-change:` and `Reviewed-by:`.
5. **Urgent critical security hotfix override.** Operator-signed `Expedited-kernel-fix: <operator-id> <reason>` may defer synchronous review; logged for audit and must complete independent fresh-session review + negative-control corpus authoring within **24 hours**.
6. **Default async post-merge review (`Post-review: pending <review-id>`).** A `--kernel-review` job (DAG `"kernelReview": true`) first runs `check-kernel-review.ts --base main`; if that does not already pass, the <5s clean-twin fuzz pre-check (`scripts/lib/kernel-clean-twin-precheck.mts`) must pass, then the host stamps one trailer-only `Post-review: pending <review-id>` commit (placeholders fail closed) and enqueues. Every deterministic gate still blocks admission: pre-enqueue kernel guard suites incl. `tests/kernel-parity-pin.test.ts`, kernel purity, evidence/lossless-binding firewalls, `check-contract-change.ts`, and the full merge gate (incl. `tests/kernel-prop/kernel-soundness-fuzz.test.ts`, `tests/kernel-mutation-fuzzer.test.ts` and `tests/kernel-property-fn-fp-fuzzer.test.ts`). On landing, `scripts/post-land-orchestrator.mts` dispatches one fresh-session `claude-opus-5-5` `scripts/kernel-review-loop.mjs` round (`scripts/lib/kernel-post-merge-review.mts`) that lands `Closes-post-review: <review-id>` + `Reviewed-by:` + a rejecting FP pin; a rejection records open P0s plus one P0 fix-forward backlog row per reviewed SHA. Outage safety net (`scripts/lib/post-merge-review-health.mts`): the first reviewer auth failure raises one `REVIEWER_AUTH_OUTAGE` alert and only a single probe review runs until recovery drains the backlog. Until it closes, `node scripts/check-kernel-review.ts --fail-on-pending` and `node scripts/check-post-merge-review.mts --fail-on-open` block release cuts only (`release-kovo`; never flips, Canary or certification; `--list-pending` inspects the backlog). Every review starts at once (no run slot) and pending IDs never hold a kernel landing. `--sync-kernel-review --sync-kernel-review-reason <why>` (DAG `"syncKernelReview": true` + `"syncKernelReviewReason"`; a missing reason fails `SYNC_KERNEL_REVIEW_REQUIRES_REASON`) opts a job back into the pre-merge rule 2 review.
7. **Fast guard & `pass=delta` re-review.** Kernel-lane branches run impacted kernel/path-parity suites plus ~3s fast guards (`KERNEL_GUARD_SUITES` in `scripts/lib/pre-enqueue-static-ratchets.mts`) before enqueue; the reviewer runs them before exit, and the host before/after review. First review is `pass=full`. A retry after new commits may run `pass=delta` only when chained to the branch's newest host-recorded `pass=full` session (head ancestor of `HEAD`) with `<= 50` kernel-lane lines in `prior..HEAD` (`MAX_KERNEL_REVIEW_DELTA_KERNEL_LINES`). Host verifies the record with `check-kernel-review.ts --delta-session` before recording (`scripts/lib/kernel-reviewer-sessions.mts`): files must cover every delta kernel file, and full ∪ delta all branch kernel files. Deltas never anchor deltas; reviewers may reply `ESCALATE_FULL_REVIEW`; any gap fails closed to `pass=full`.
8. **Closed-loop P0 fixes.** Every `fix-p0-kernel-*` stream (the fix for an R3-05 kernel-review P0) pins its rejecting FP counterexample and also either tightens an existing clean-twin mutator family or registers a new parameterized one that reproduces the P0 (`scripts/lib/clean-twin-mutator.mts` and its `clean-twin-mutators-*.mts` families), so the <5s pre-check (`scripts/lib/kernel-clean-twin-precheck.mts`) blocks the whole bypass class before later enqueues.
