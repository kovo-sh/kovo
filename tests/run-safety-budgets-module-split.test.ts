/**
 * `run-safety-budgets.ts` module split contract.
 *
 * The facade keeps its full public surface; each `src/server/core/budgets/run-safety-budgets-*.ts` sub-module owns its
 * tables and resolvers (no `*With(tables, ...)` injection layer) and reads the live process env when the caller passes
 * no `env`. These tests pin the surface, the single-source re-exports, and the env default behaviorally.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import {
  DEFAULT_MAX_TUNNEL_LIFETIME_MS as boundsTunnelLifetimeMs,
  resolveBoundedBudgetCap as resolveCapPrimitive,
} from '../src/server/core/budgets/run-safety-budgets-bounds.ts'
import * as runScaleBudgets from '../src/server/core/budgets/run-safety-budgets-run-scale.ts'
import * as whiteBoxBudgets from '../src/server/core/budgets/run-safety-budgets-whitebox.ts'
import * as workloadBudgets from '../src/server/core/budgets/run-safety-budgets-workload.ts'
import { TARGET_LOAD_ENV_KEYS } from '../src/server/core/config/schema.ts'
import * as policyGrammarBudgets from '../src/server/core/budgets/run-safety-budgets-policy-grammar.ts'
import * as budgets from '../src/server/run-safety-budgets.ts'
import { withEnv } from './helpers/with-env.ts'

const FACADE_RUNTIME_EXPORTS = [
  'ASSISTANT_TURN_TEXT_MAX_CHARS',
  'ASSISTANT_TURN_THINKING_MAX_CHARS',
  'DATA_ACCESS_OBLIGATION_SCAN_DEFAULTS',
  'DATA_ACCESS_OBLIGATION_SCAN_ENV_KEYS',
  'DATA_ACCESS_OBLIGATION_SCAN_HARD_CEILINGS',
  'DISCOVERY_PARSE_CEILINGS',
  'DEFAULT_MAX_SEAL_ATTEMPTS',
  'DEFAULT_MAX_TUNNEL_LIFETIME_MS',
  'DEFAULT_MAX_VAULT_ENTRIES',
  'HARD_MAX_SEAL_ATTEMPTS',
  'HARD_MAX_VAULT_ENTRIES',
  'LLM_TURN_TIMEOUT_BOUNDS',
  'MAX_PLAN_EXCHANGES',
  'MAX_ZIP_EOCD_SCAN_BYTES',
  'ORIGIN_DOWN_HTTP_STATUSES',
  'PATCH_RETEST_SLOT_WALK_BUDGETS',
  'PHASE0_ROOT_PROBE_BUDGETS',
  'POLICY_MODEL_SCAN_DEFAULTS',
  'POLICY_MODEL_SCAN_ENV_KEYS',
  'POLICY_MODEL_SCAN_HARD_CEILINGS',
  'POLICY_ROLE_KEY_SCAN_BUDGETS',
  'POLYGLOT_LOWER_BUDGETS',
  'POLYGLOT_PARSE_BUDGETS',
  'PREPASS_REQUEST_SHARE_DEFAULTS',
  'PROBE_COVERAGE_PLANE_MAX_BYTES',
  'PROBE_INDUCED_EXEMPT_HTTP_STATUSES',
  'REVIEW_LEAD_RUN_BUDGET_DEFAULTS',
  'REVIEW_LEAD_RUN_BUDGET_ENV_KEYS',
  'REVIEW_LEAD_RUN_BUDGET_HARD_CEILINGS',
  'RUN_SAFETY_BUDGET_DEFAULTS',
  'RUN_SAFETY_BUDGET_ENV_KEYS',
  'RUN_SAFETY_BUDGET_HARD_CEILINGS',
  'RUN_WALL_CLOCK_BUDGET_DEFAULTS',
  'RUN_WALL_CLOCK_BUDGET_ENV_KEYS',
  'RUN_WALL_CLOCK_BUDGET_HARD_CEILINGS',
  'RUN_WORKER_CONCURRENCY_DEFAULTS',
  'RUN_WORKER_CONCURRENCY_ENV_KEYS',
  'RUN_WORKER_CONCURRENCY_HARD_CEILINGS',
  'STARTUP_CONCURRENCY_DEFAULTS',
  'STARTUP_CONCURRENCY_ENV_KEYS',
  'STARTUP_CONCURRENCY_HARD_CEILINGS',
  'TARGET_LOAD_POLICY_DEFAULTS',
  'TARGET_LOAD_POLICY_ENV_KEYS',
  'TARGET_LOAD_POLICY_HARD_CEILINGS',
  'THROTTLED_HTTP_STATUSES',
  'TURN_ERROR_REASON_MAX_CHARS',
  'TOOL_ARGUMENTS_ERROR_MAX_CHARS',
  // provider-stall deadline credit ceiling (live turn driver failover credit)
  'MAX_PROVIDER_STALL_CREDIT_MS',
  'resolveProviderStallCreditCeilingMs',
  'V9_GLOBAL_TURN_BUDGET_DEFAULTS',
  'V9_GLOBAL_TURN_BUDGET_HARD_CEILINGS',
  'VERIFY_PAYLOAD_MAX_LEAF_DEPTH',
  'WITNESS_RESPONSE_MAX_JSON_LEAVES',
  'WITNESS_FLIGHT_MAX_STRUCTURAL_NODES',
  'SECONDARY_FK_SCAN_BUDGETS',
  'classifyTargetClass',
  'classifyTargetLoadStatus',
  'isLoopbackOrigin',
  'normalizeIpBucketKey',
  'parseBoundedBudgetEnv',
  'resolveAssignmentLeaseBudget',
  'resolveBoundedBudgetCap',
  'resolveBrokerPerOriginConcurrencyCap',
  'resolveBrokerPerOriginRpsCap',
  'resolveDataAccessObligationScanBudgets',
  'resolveExternalApexBucketKey',
  'resolveExternalApexRpsCap',
  'resolveExternalIpConcurrencyCap',
  'resolveExternalIpRpsCap',
  'resolveLlmTurnTimeoutBudgets',
  // C24 Autorize: Plane-1 vault & harvest navigation ceilings
  'CAPTURED_WIRE_VAULT_MAX_BYTES',
  'BROKER_RESPONSE_BODY_HARD_MAX_BYTES',
  'resolvePolicyModelScanBudget',
  'resolvePrepassRequestCeiling',
  'resolveReviewLeadRunBudget',
  'resolveRunSafetyBudgets',
  'resolveRunWallClockBudget',
  'resolveRunWorkerConcurrency',
  'resolveStartupConcurrency',
  'resolveSwarmTurnWindow',
  'resolveTargetLoadPolicy',
  'resolveV9GlobalTurnBudget',
  'runBoundedParallel',
  'runKeyedExclusive',
  'settledValuesOrThrow',
  // C47-MWPI W0-S1: multi-worker origin isolation physical ceilings
  'ORIGIN_QUIESCE_HOLD_MAX_MS',
  'ORIGIN_QUIESCE_WAIT_MAX_MS',
  'WORKER_TELEMETRY_MAX_BUCKETS',
  'resolveMaxActiveJarsPerRun',
  // C50-W0: Tier-3 Safety Judge prompt preview ceilings
  'APPROVAL_JUDGE_BODY_PREVIEW_MAX_CHARS',
  'APPROVAL_JUDGE_HEADER_MAX_ENTRIES',
  'APPROVAL_JUDGE_HEADER_VALUE_MAX_CHARS',
  'APPROVAL_JUDGE_PATH_PREVIEW_MAX_CHARS',
  // DA R2 L01 P0-1: durable approval-lease body walk ceilings (fail closed as `unscannable`)
  'LEASE_BODY_SCAN_MAX_CHARS',
  'LEASE_BODY_SCAN_MAX_DEPTH',
  'LEASE_BODY_SCAN_MAX_STEPS',
  // Target-origin restart grace (anonymous recovery probe + origin-liveness grace window)
  'ORIGIN_RECOVERY_PROBE_BUDGETS',
  'resolveOriginRestartGraceMs',
  // C55 W0-POLL: OOB custody grace + `kovo.settle` host poll interval
  'OOB_CUSTODY_GRACE_DEFAULT_MS',
  'OOB_CUSTODY_GRACE_MAX_MS',
  'PROVE_SETTLE_POLL_INTERVAL_MS',
  // C57 W0: persona canary marker byte ceiling (defined in the shared `src/domain/persona.ts` leaf)
  'PERSONA_CANARY_MARKERS_MAX_BYTES',
  'enforcePersonaCanaryByteCeiling',
  // C58 W0: compose-lab boot wire / memory / disk ceilings (`core/budgets/run-safety-budgets-lab.ts`)
  'LAB_BOOT_SPEC_MAX_BYTES',
  'LAB_CACHE_MAX_BYTES',
  'MAX_LAB_CONTAINER_MEMORY_BYTES',
  'MAX_LAB_CONTAINER_NANO_CPUS',
  'MAX_LAB_CONTAINER_PIDS',
  // C57 Rung-3: lab cold-boot HTTP discovery wait + boot-failure log tail
  'LAB_BOOT_LOG_TAIL_LINES',
  'LAB_COLD_BOOT_DISCOVERY_MAX_MS',
  'resolveLabColdBootDiscoveryMs',
  // C57 Rung-3: lab primary default memory + declared-memory default ceiling
  'LAB_PRIMARY_DEFAULT_MEMORY_BYTES',
  'LAB_SERVICE_MEMORY_DEFAULT_CEILING_BYTES',
]

function withLiveEnv<T>(vars: Record<string, string>, fn: () => T): T {
  using _env = withEnv(vars)
  return fn()
}

test('facade keeps the exact pre-split runtime export surface', () => {
  assert.deepEqual(Object.keys(budgets).sort(), [...FACADE_RUNTIME_EXPORTS].sort())
})

test('facade re-exports the egress tunnel lifetime ceiling as a finite DoS bound', () => {
  assert.equal(budgets.DEFAULT_MAX_TUNNEL_LIFETIME_MS, boundsTunnelLifetimeMs)
  assert.ok(Number.isSafeInteger(budgets.DEFAULT_MAX_TUNNEL_LIFETIME_MS))
  assert.ok(budgets.DEFAULT_MAX_TUNNEL_LIFETIME_MS > 0)
})

test('sub-modules own their tables and resolvers; the facade re-exports the same bindings (no DI layer)', () => {
  const owners: ReadonlyArray<Record<string, unknown>> = [
    runScaleBudgets,
    whiteBoxBudgets,
    workloadBudgets,
  ]
  const facade: Record<string, unknown> = budgets
  for (const owner of owners)
    for (const [name, value] of Object.entries(owner)) {
      assert.doesNotMatch(name, /With$/, `${name}: no table-injected resolver variant survives`)
      if (name in facade)
        assert.equal(facade[name], value, `${name} is re-exported, not re-declared`)
    }
  for (const name of [
    'resolveRunSafetyBudgets',
    'resolvePolicyModelScanBudget',
    'resolveRunWorkerConcurrency',
    'resolvePrepassRequestCeiling',
  ])
    assert.ok(
      owners.some(o => o[name] === facade[name]),
      `${name} resolves from its owning sub-module`,
    )
  assert.equal(
    budgets.MAX_PLAN_EXCHANGES,
    64,
    'the one live C11 plan-exchange ceiling keeps its value',
  )
  for (const retired of [
    'resolveBranchEconomyBudgets',
    'resolveBranchMaxTurns',
    'BRANCH_ECONOMY_DEFAULTS',
    'withPrepassRequestCeiling',
    'resolveMatrixSweepConfirmReserveMs',
    'DEFAULT_MAX_SEALS_PER_RUN',
    'HARD_MAX_COMPOSITE_VERIFIES_PER_RUN',
  ])
    assert.ok(!(retired in budgets), `${retired}: dead surface stays deleted`)
  assert.equal(
    budgets.DEFAULT_MAX_SEAL_ATTEMPTS,
    budgets.RUN_SAFETY_BUDGET_DEFAULTS.maxSealAttempts,
  )
  assert.equal(
    budgets.HARD_MAX_SEAL_ATTEMPTS,
    budgets.RUN_SAFETY_BUDGET_HARD_CEILINGS.maxSealAttempts,
  )
})

test('KOVO_WORKER_CONCURRENCY has one env-name source shared by budgets and target-load parsing', () => {
  assert.equal(
    budgets.RUN_WORKER_CONCURRENCY_ENV_KEYS.workerConcurrency,
    TARGET_LOAD_ENV_KEYS.workerConcurrency,
  )
  const env = { [TARGET_LOAD_ENV_KEYS.workerConcurrency]: '3' }
  assert.deepEqual(
    [
      budgets.resolveRunWorkerConcurrency({ env }).concurrency,
      budgets.resolveRunWorkerConcurrency({ env }).source,
    ],
    [3, 'env'],
  )
})

test('moved resolvers default to the live process env when no env is passed', () => {
  const sealsKey = budgets.RUN_SAFETY_BUDGET_ENV_KEYS.maxSealsPerRun
  withLiveEnv({ [sealsKey]: '77' }, () => {
    assert.equal(budgets.resolveRunSafetyBudgets().maxSealsPerRun, 77)
    assert.equal(resolveCapPrimitive(undefined, sealsKey, 1, 1_000), 77)
    assert.equal(
      budgets.resolveRunSafetyBudgets({ env: {} }).maxSealsPerRun,
      budgets.RUN_SAFETY_BUDGET_DEFAULTS.maxSealsPerRun,
    )
  })
})

test('review-lead escrow budget scales with workload, honors explicit/env overrides, and stays finite', () => {
  const d = budgets.REVIEW_LEAD_RUN_BUDGET_DEFAULTS,
    h = budgets.REVIEW_LEAD_RUN_BUDGET_HARD_CEILINGS
  const key = budgets.REVIEW_LEAD_RUN_BUDGET_ENV_KEYS.maxLeads
  assert.equal(budgets.resolveReviewLeadRunBudget({}, {}).maxLeads, d.maxLeads)
  assert.equal(
    budgets.resolveReviewLeadRunBudget({ runWorkload: 20 }, {}).maxLeads,
    20 * d.perWorkload,
  )
  assert.equal(budgets.resolveReviewLeadRunBudget({ runWorkload: 1e9 }, {}).maxLeads, h.maxLeads)
  assert.equal(
    budgets.resolveReviewLeadRunBudget({ runWorkload: Number.NaN }, {}).maxLeads,
    d.maxLeads,
  )
  assert.equal(budgets.resolveReviewLeadRunBudget({}, { [key]: '5' }).maxLeads, 5)
  assert.equal(budgets.resolveReviewLeadRunBudget({ explicit: 3 }, { [key]: '5' }).maxLeads, 3)
  assert.equal(budgets.resolveReviewLeadRunBudget({ explicit: 1e9 }, {}).maxLeads, h.maxLeads)
  const top = budgets.resolveReviewLeadRunBudget({ explicit: h.maxLeads }, {})
  assert.ok(top.maxObserved <= h.maxObserved && top.maxObserved >= d.maxObserved)
  assert.equal(
    withLiveEnv({ [key]: '7' }, () => budgets.resolveReviewLeadRunBudget().maxLeads),
    7,
  )
})

test('policy role-key call-opener lookback lives in the policy-grammar budgets module and rides the facade', () => {
  assert.equal(
    budgets.POLICY_ROLE_KEY_SCAN_BUDGETS,
    policyGrammarBudgets.POLICY_ROLE_KEY_SCAN_BUDGETS,
  )
  const n = budgets.POLICY_ROLE_KEY_SCAN_BUDGETS.maxCallOpenerLookbackLines
  assert.ok(
    Number.isInteger(n) && n > 2 && n <= 256,
    'finite bound beyond the 2-line default lead-in',
  )
  assert.ok(Object.isFrozen(budgets.POLICY_ROLE_KEY_SCAN_BUDGETS))
})
