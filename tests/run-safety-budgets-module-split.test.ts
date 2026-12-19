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
  'ASSISTANT_TURN_THINKING_MAX_CHARS',
  'AUTO_MATRIX_ROUND_MAX_REQUESTS',
  'DATA_ACCESS_OBLIGATION_SCAN_DEFAULTS',
  'DATA_ACCESS_OBLIGATION_SCAN_ENV_KEYS',
  'DATA_ACCESS_OBLIGATION_SCAN_HARD_CEILINGS',
  'DISCOVERY_PARSE_CEILINGS',
  'DEFAULT_MAX_SEAL_ATTEMPTS',
  'DEFAULT_MAX_TUNNEL_LIFETIME_MS',
  'DEFAULT_MAX_VAULT_ENTRIES',
  'HARD_MAX_SEAL_ATTEMPTS',
  'HARD_MAX_VAULT_ENTRIES',
  'KIS_RUN_STORAGE_CEILING_BYTES',
  'KIS_SNAPSHOT_JSON_CEILING',
  'TYPED_STATE_DELTA_ENTROPY_BAR_BITS',
  'LLM_TURN_TIMEOUT_BOUNDS',
  'MAX_JARS_PER_ASSIGNMENT',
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
  'PROBE_INDUCED_EXEMPT_HTTP_STATUSES',
  'RUN_SAFETY_BUDGET_DEFAULTS',
  'TIER2_JUDGED_BUDGET_DEFAULTS',
  'TIER2_JUDGED_BUDGET_ENV_KEYS',
  'TIER2_JUDGED_BUDGET_HARD_CEILINGS',
  'TIER2_JUDGED_WALL_DEFAULTS',
  'TIER2_JUDGED_WALL_HARD_CEILINGS',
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
  // provider-stall deadline credit ceiling (live turn driver failover credit)
  'MAX_PROVIDER_STALL_CREDIT_MS',
  'resolveProviderStallCreditCeilingMs',
  // merge-gate hang ceilings (remote-gate wall clock)
  'MERGE_GATE_HANG_BUDGETS',
  'resolveMergeGateHangBudget',
  // progress-aware sliding worker deadline (run-batch wall-clock jobs)
  'WORKER_PROGRESS_DEADLINE_BUDGETS',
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
  'BROKER_SECRET_BODY_KV_SCAN_MAX_CHARS',
  'BROKER_SECRET_HEADER_VALUE_SCAN_MAX_CHARS',
  'resolvePolicyModelScanBudget',
  'resolvePrepassRequestCeiling',
  'resolveRunSafetyBudgets',
  'resolveRunWallClockBudget',
  'resolveRunWorkerConcurrency',
  'resolveStartupConcurrency',
  'resolveSwarmTurnWindow',
  'resolveTargetLoadPolicy',
  'resolveTier2JudgedBudget',
  'resolveTier2JudgedWallMs',
  'resolveV9GlobalTurnBudget',
  'runBoundedParallel',
  'runKeyedExclusive',
  'settledValuesOrThrow',
  // C47-MWPI W0-S1: multi-worker origin isolation physical ceilings
  'ORIGIN_QUIESCE_HOLD_MAX_MS',
  'ORIGIN_QUIESCE_WAIT_MAX_MS',
  'WORKER_TELEMETRY_MAX_BUCKETS',
  // c111 W0-A: origin-dispatch ledger abandoned-span ceiling
  'ORIGIN_DISPATCH_ABANDONED_MAX_ENTRIES',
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
  // lab DB plant read ceilings (engine compound-SELECT terms, one argv string's bytes)
  'DB_PLANT_READ_MAX_COMPOUND_TERMS',
  'DB_PLANT_READ_SQL_MAX_BYTES',
  // C57 Rung-3: lab cold-boot HTTP discovery wait + boot-failure log tail
  'LAB_BOOT_LOG_TAIL_LINES',
  'LAB_COLD_BOOT_DISCOVERY_MAX_MS',
  'resolveLabColdBootDiscoveryMs',
  // C57 Rung-3: lab primary default memory + declared-memory default ceiling
  'LAB_PRIMARY_DEFAULT_MEMORY_BYTES',
  'LAB_SERVICE_MEMORY_DEFAULT_CEILING_BYTES',
  // Prove realm crypto.subtle bridge OOM/DoS ceilings
  'SANDBOX_SUBTLE_MAX_PBKDF2_ITERATIONS',
  'SANDBOX_SUBTLE_MAX_DERIVE_BITS',
  'SANDBOX_SUBTLE_MAX_INPUT_BYTES',
  // ABN-H1: timing-dose schedule deadline ceiling ratio
  'TIMING_DOSE_DEADLINE_CEILING_RATIO',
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

test('Tier 2 judged budget scales with workload, honors explicit/env overrides, and stays finite', () => {
  const d = budgets.TIER2_JUDGED_BUDGET_DEFAULTS,
    h = budgets.TIER2_JUDGED_BUDGET_HARD_CEILINGS,
    k = budgets.TIER2_JUDGED_BUDGET_ENV_KEYS
  assert.deepEqual(budgets.resolveTier2JudgedBudget({}, {}), { maxCalls: d.maxCalls })
  assert.equal(
    budgets.resolveTier2JudgedBudget({ runWorkload: 20 }, {}).maxCalls,
    20 * d.perWorkload,
  )
  assert.equal(budgets.resolveTier2JudgedBudget({ runWorkload: 1e9 }, {}).maxCalls, h.maxCalls)
  assert.equal(
    budgets.resolveTier2JudgedBudget({ runWorkload: Number.NaN }, {}).maxCalls,
    d.maxCalls,
  )
  assert.equal(budgets.resolveTier2JudgedBudget({}, { [k.maxCalls]: '5' }).maxCalls, 5)
  assert.equal(budgets.resolveTier2JudgedBudget({ explicit: 3 }, { [k.maxCalls]: '5' }).maxCalls, 3)
  assert.equal(budgets.resolveTier2JudgedBudget({ explicit: 1e9 }, {}).maxCalls, h.maxCalls)
  // pmr-5987b4f2f25c: no hollow Judged wall-clock knob — the budget exposes only the enforced `maxCalls`.
  assert.deepEqual(Object.keys(k), ['maxCalls'])
  assert.deepEqual(Object.keys(h), ['maxCalls'])
  assert.deepEqual(
    Object.keys(budgets.resolveTier2JudgedBudget({}, { KOVO_TIER2_JUDGED_MAX_WALL_MS: '60000' })),
    ['maxCalls'],
  )
  assert.equal(
    withLiveEnv({ [k.maxCalls]: '7' }, () => budgets.resolveTier2JudgedBudget().maxCalls),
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
