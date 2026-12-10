/**
 * Monotone baseline ceilings for the test-shape ratchet lint (`scripts/check-test-shape.ts`).
 * Every count here may ONLY decrease; regenerate (downward only) with
 * `node scripts/check-test-shape.ts --print-baseline`.
 */

/**
 * Monotone per-file baseline of `assert.match` / `assert.doesNotMatch` calls in test files that
 * read `src/**` source text (`readFileSync`/`readFile`). Counts may ONLY decrease over time.
 */
export const BASELINE_SOURCE_TEXT_REGEX_ASSERTS: Readonly<Record<string, number>> = Object.freeze({
  'tests/arch-u2-control-plane.test.ts': 26,
  'tests/dedupe-veto.test.ts': 4,
  'tests/findings-view-conformance.test.ts': 2,
  'tests/fix-signed-url-oracle.test.ts': 2,
  'tests/movea-oracle-invar.test.ts': 1,
  'tests/movea-waveb-v8.test.ts': 3,
  'tests/path-parity.test.ts': 3,
  'tests/r2-22-dedup-perms.test.ts': 3,
  'tests/r3-browser-session.test.ts': 5,
  'tests/r3-chromium-sandbox.test.ts': 6,
  'tests/r3-node-hardening.test.ts': 15,
  'tests/r3-scope-ranking.test.ts': 4,
  'tests/r3-ui-curl.test.ts': 2,
  'tests/r4-gate6-retest.test.ts': 4,
  'tests/r4-host-compute.test.ts': 3,
  'tests/r4-repo-isolation.test.ts': 2,
  'tests/step-status-agreement.test.ts': 2,
  'tests/suite-arch-engine-and-runtime.test.ts': 2,
  'tests/suite-arch-platform-and-boundaries.test.ts': 5,
  'tests/suite-arch-sdk-prompts-and-closeout.test.ts': 8,
  'tests/suite-fix-m2-budgets-and-prompts.test.ts': 11,
  'tests/suite-r2-provider-policy-verify-and-worker.test.ts': 4,
  'tests/suite-v5-security-lab-and-repo.test.ts': 9,
  'tests/sys-contract-canary.test.ts': 6,
  'tests/sys-q2-repo-tools.test.ts': 6,
  'tests/sys-q7-ui-reports.test.ts': 21,
  'tests/sys-q8-patch-retest.test.ts': 3,
  'tests/t1-killswitch-nav.test.ts': 8,
  'tests/t2-composite-hydrate.test.ts': 2,
  'tests/tw4-foundation.test.ts': 30,
  'tests/universal-browser-auth.test.ts': 10,
  'tests/ux-consent-sticky.test.ts': 4,
  'tests/ux-edit-sources-repos.test.ts': 11,
  'tests/ux-round0-stepper.test.ts': 17,
  'tests/ux-run-leases-rename.test.ts': 19,
  'tests/ux-wave-run-controls.test.ts': 17,
  'tests/ux-wave-settings-auth.test.ts': 11,
  'tests/ux-zero-persona-warn.test.ts': 2,
  'tests/v4-e2e-tiers.test.ts': 40,
  'tests/v4-m3-worker-sast-templates.test.ts': 7,
  'tests/v5-m1-wiring-correctness.test.ts': 14,
  'tests/v6-coordinator.test.ts': 1,
  'tests/v7-confirm-consistency.test.ts': 2,
  'tests/v7-proofreceipt.test.ts': 8,
  'tests/v8-composite-receipt.test.ts': 2,
  'tests/v8-invariant-synthesizer.test.ts': 1,
  'tests/v8-m2-soundness-fixes.test.ts': 3,
  'tests/v8-patch-retest.test.ts': 9,
  'tests/v8-q26-provenance-soundness.test.ts': 6,
  'tests/v8-q27-fix-binding.test.ts': 13,
  'tests/v8-q27-fix-sdk-ergo.test.ts': 3,
  'tests/v8-q34-verify-binding.test.ts': 2,
  'tests/v8-sdk-adoption.test.ts': 1,
  'tests/v8-sdk-strict-camel.test.ts': 4,
  'tests/wavea-route-template.test.ts': 3,
})

export const BASELINE_TOTAL_SOURCE_TEXT_REGEX_ASSERTS: number = Object.values(
  BASELINE_SOURCE_TEXT_REGEX_ASSERTS,
).reduce((sum, n) => sum + n, 0)

export const BASELINE_FILES_WITH_SOURCE_TEXT_REGEX_ASSERTS: number = Object.keys(
  BASELINE_SOURCE_TEXT_REGEX_ASSERTS,
).length

/**
 * Monotone per-file baseline of raw string/regex probes (`.includes()`, `.indexOf()`, `.match()`,
 * `/re/.test()`, ...) on `src/**` source text read by test files. Counts may ONLY decrease over time.
 * Regenerate (only ever downward) with `node scripts/check-test-shape.ts --print-baseline`.
 */
export const BASELINE_SOURCE_TEXT_PROBES: Readonly<Record<string, number>> = Object.freeze({
  'tests/arch-c1-verify-kernel.test.ts': 3,
  'tests/arch-u1u4-ui-scale.test.ts': 10,
  'tests/arch-u2-control-plane.test.ts': 2,
  'tests/arch-w0b-kernel-gov.test.ts': 4,
  'tests/arch-w4a1-floor-replay-demotion.test.ts': 1,
  'tests/contract-wiring.test.ts': 14,
  'tests/findings-view-conformance.test.ts': 2,
  'tests/movea-oracle-invar.test.ts': 2,
  'tests/movea-waveb-v8.test.ts': 3,
  'tests/path-parity.test.ts': 1,
  'tests/r2-22-dedup-perms.test.ts': 7,
  'tests/r3-browser-session.test.ts': 2,
  'tests/r3-oracle-invariants.test.ts': 2,
  'tests/r3-scope-ranking.test.ts': 2,
  'tests/r3-ui-curl.test.ts': 5,
  'tests/r4-gate6-retest.test.ts': 2,
  'tests/r4-host-compute.test.ts': 3,
  'tests/r4-oracle-invariants.test.ts': 1,
  'tests/suite-arch-engine-and-runtime.test.ts': 15,
  'tests/suite-arch-platform-and-boundaries.test.ts': 18,
  'tests/suite-arch-sdk-prompts-and-closeout.test.ts': 2,
  'tests/suite-fix-m2-budgets-and-prompts.test.ts': 4,
  'tests/suite-gate-scoping-and-reachability.test.ts': 1,
  'tests/suite-persona-identity-and-approvals.test.ts': 1,
  'tests/suite-r2-provider-policy-verify-and-worker.test.ts': 10,
  'tests/sys-q2-repo-tools.test.ts': 1,
  'tests/sys-q7-ui-reports.test.ts': 3,
  'tests/sys-q8-patch-retest.test.ts': 4,
  'tests/t1-killswitch-nav.test.ts': 2,
  'tests/taxonomy-exhaustiveness.test.ts': 3,
  'tests/ux-consent-sticky.test.ts': 4,
  'tests/ux-persona-error-row.test.ts': 1,
  'tests/ux-rail-opt1.test.ts': 5,
  'tests/ux-run-leases-rename.test.ts': 1,
  'tests/ux-wave-project-forms.test.ts': 3,
  'tests/ux-wave-run-stream.test.ts': 29,
  'tests/ux-wave-settings-auth.test.ts': 1,
  'tests/ux-zero-persona-warn.test.ts': 2,
  'tests/v4-e2e-tiers.test.ts': 1,
  'tests/v5-m1-wiring-correctness.test.ts': 10,
  'tests/v6-coordinator-wire.test.ts': 6,
  'tests/v6-coordinator.test.ts': 5,
  'tests/v7-confirm-consistency.test.ts': 1,
  'tests/v7-proofreceipt.test.ts': 11,
  'tests/v7-subdomain-discovery.test.ts': 1,
  'tests/v8-capability-ledger.test.ts': 1,
  'tests/v8-composite-receipt.test.ts': 1,
  'tests/v8-derived-custody.test.ts': 2,
  'tests/v8-frontier-scheduler.test.ts': 1,
  'tests/v8-invariant-synthesizer.test.ts': 1,
  'tests/v8-patch-retest.test.ts': 1,
  'tests/v8-q27-fix-sdk-ergo.test.ts': 2,
  'tests/v8-sdk-adoption.test.ts': 1,
  'tests/v8-sdk-strict-camel.test.ts': 3,
  'tests/v8-wire-graph.test.ts': 3,
  'tests/v9-shared-worker-rpc.test.ts': 1,
  'tests/wavea-route-template.test.ts': 8,
  'tests/wavea-skills-kovo.test.ts': 4,
})

/**
 * Monotone per-prefix ceiling of sprint-ticket-prefixed test filenames (`<letters><digits>-*`).
 * Counts may ONLY decrease (consolidate ticket suites into domain suites); a prefix absent here is 0.
 */
export const BASELINE_TICKET_PREFIX_FILES: Readonly<Record<string, number>> = Object.freeze({
  a2: 1,
  a3: 1,
  c1: 1,
  c2: 1,
  d1: 1,
  e1: 1,
  m2: 2,
  move2: 1,
  move3: 1,
  p0: 2,
  p1: 1,
  r2: 7,
  r3: 23,
  r4: 14,
  r9: 1,
  t1: 3,
  tw4: 1,
  v2: 1,
  v3: 2,
  v4: 7,
  v5: 4,
  v6: 3,
  v7: 10,
  v8: 29,
  v9: 7,
})

/**
 * In-flight wave prefixes exempt from the ticket-prefix ceiling: the Test-Suite v2 wave (`t2-*`) and
 * the live v10 feature wave (`v10-*`) still land suites under these prefixes until the consolidation
 * wave renames them. Remove an entry once its wave merges; its files then fall under
 * `BASELINE_TICKET_PREFIX_FILES` (regenerate with `--print-baseline`).
 */
export const ACTIVE_WAVE_TICKET_PREFIXES: readonly string[] = Object.freeze(['t2', 'v10', 'v11'])

/**
 * Monotone ceiling on total LOC pins (`src.split('\n').length` over `src/**` text) across test files.
 * May ONLY decrease; regenerate with `--print-baseline`.
 */
export const BASELINE_TOTAL_LOC_PINS: number = 45
