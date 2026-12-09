---
trigger: glob
globs:
  - 'src/server/kernel/**'
  - 'src/server/proof-receipt.ts'
  - 'src/server/oracle-invariants.ts'
  - 'tests/parity/corpus/**'
  - 'scripts/kernel-manifest.json'
description: 'Independent confirmation-kernel review lane (R3-05): fresh-session Opus review, bypass corpus pins, cosmetic AST exemption, and review/verdict trailers.'
---

# Independent kernel review lane (R3-05)

1. **`ACTION MERGE NOW` does NOT apply to confirmation-kernel branches.** Any branch touching `scripts/kernel-manifest.json` / `CONFIRMATION_KERNEL_FILE_RE` must clear `scripts/check-kernel-review.ts` (enforced by `scripts/merge-stream.sh`, synchronously or via rule 7). Kernel feature streams queue behind an open security batch on the same oracle family.
2. **Independent fresh-session reviewer (`claude-opus-5-5` default) with raw diff + oracle spec.** Behavioral kernel diffs require review by an independent fresh Claude Opus session (`claude-opus-5-5`) that did not author the diff; same-family review is allowed (cross-family optional); placeholders (`self`, `tbd`, bare `claude`/`opus`, `<reviewer-model-id>`) fail closed. For this lane only, the reviewer reads the raw diff plus the oracle's binding spec (still zero secrets and zero raw probe strings), authors `>= 1` rejecting bypass-variant case (`tests/parity/corpus/*.json`, `"expected": { "confirmed": false }`, `"side": "fp"`), and the merge range carries `Reviewed-by: <reviewer-model-id> <bypass-case-id>` (optional `Author-model: <author-model-id>`).
3. **AST-verified cosmetic exemption (`Kernel-cosmetic: <reason>`).** Pure cosmetic kernel edits (comments, JSDoc, formatting, human-facing copy) may use `Kernel-cosmetic: <reason>` instead of review, bypass case, parity edit, or `Fixes:` ID — enforced fail-closed by `scripts/lib/kernel-cosmetic-ast.ts` (`check-kernel-review.ts`, `check-contract-change.ts`, `check-fix-provenance.ts`): any executable AST, operator, control-flow, regex, numeric/enum, or logic/route/header/key literal change fails. `DEFAULT_*`/`MAX_*` rules in `check-contract-change.ts` still apply.
4. **Verdict-flip and gate-repair guards (`scripts/check-verdict-flip.ts`).** Any `true <-> false` verdict flip or edit to an existing TP/FP kernel fixture (`@kernel`, `KERNEL_TEST_RE`, `tests/parity/corpus/*.json`) requires `Verdict-flip: <case> <reason>`. Gate-repair commits (`fix(worker-gate)`, `test(worker-gate)`, `fix(gate)`) may edit `tests/` only unless carrying both `Kernel-change:` and `Reviewed-by:`.
5. **Hourly consult reporting.** Every hourly consult summary lists all confirmation-kernel diffs merged since the previous check-in.
6. **Urgent critical security hotfix override.** Operator-signed `Expedited-kernel-fix: <operator-id> <reason>` may bypass synchronous review; logged for audit and must complete independent fresh-session review + bypass corpus authoring within **24 hours**.
7. **Optimistic post-merge review (`Post-review: pending <review-id>`).** With green `worker-gate`, `0` parity corpus regressions, and green `tests/kernel-adversarial-fuzz.test.ts`, a kernel diff may merge on a concrete `Post-review: pending <review-id>` (placeholders fail closed). Async Red-Blue hardening starts immediately and must land `Closes-post-review: <review-id>` + `Reviewed-by:` + rejecting FP pin within **24h**; `node scripts/check-kernel-review.ts --fail-on-pending` hard-blocks every default-ON flip (`verify-flip-gates.sh`) and `release-kovo` cut while any is open.
