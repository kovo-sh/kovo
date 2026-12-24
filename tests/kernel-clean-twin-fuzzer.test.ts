/**
 * Pre-R3-05 adversarial clean-twin mutation fuzzer (`scripts/kernel-clean-twin-fuzzer.mts`, mutators in
 * `scripts/lib/clean-twin-mutator.mts`, dispatcher pre-check in `scripts/lib/kernel-clean-twin-precheck.mts`).
 *
 * - Meta-tests: on a synthetic TP (both the direct oracle-input and the KIS `facts` + `claims` shape) every one of the
 *   core mutators (base + algebraic) applies, a signal-aware mock kernel rejects every mutant, and a mock kernel
 *   blind to exactly one mutator's signal is caught by exactly that mutator (so no mutator is a vacuous pass). The
 *   red-team mutators get the same contract over synthetic shape fixtures (DB row bracket capsule, relational oracle
 *   input with a field-scope claim, credential-free write, query-differential pairs, revocation witness).
 * - Full-run CLI `main(argv, io)` (`scripts/kernel-clean-twin-scenario-fuzzer.mts`) in-process: seeds from the active
 *   C103 TP scenarios (`tests/parity/tp-scenarios/`, vuln twins
 *   through the real-seam fast lane) plus the corpus seeds, the BMC families and the Tier-B axiom check, and replays a `--input` KIS snapshot captured from a twin cell through the untouched
 *   kernel (exit 0, applied > 0, 0 FP, < 5s); vacuous / malformed runs exit 2.
 * - Entries (real process): the `--fast` CLI refuses a full run and names the full entry; both reject bad flags (exit 2).
 * - Pre-check (real process): the dispatcher helper turns a fuzzer counterexample into a persisted structured
 *   rejection, and spawns the real fuzzer script on this worktree end to end with its production argv
 *   (`--fast`), pinning the real CLI's summary: all seven BMC families, no unrealized cell, no retired-grid lane. The
 *   same pre-check then runs the real TP-invariance fuzzer: clean HEAD passes, while a forged baseline (a dropped TP)
 *   and an injected decoy-confirming evaluator (a mirror-decoy FP), both through the real CLI, reject.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, test } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'

import {
  CLEAN_TWIN_MUTATORS,
  mutatorCategoryOf,
  mutatorLabel,
  PARAMETERIZED_MUTATOR_VARIANTS,
  fuzzCleanTwins,
  type FuzzSubject,
  type FuzzVerdict,
  type MutationResult,
  type MutatorName,
} from '../scripts/lib/clean-twin-mutator.mts'
import type { MutatorNameIn, RedTeamMutatorName } from '../scripts/lib/clean-twin-mutator.mts'
import {
  cleanTwinFuzzPrecheck,
  CLEAN_TWIN_FUZZER_REL,
  TP_INVARIANCE_FUZZER_REL,
} from '../scripts/lib/kernel-clean-twin-precheck.mts'
import { main as fuzzerMain } from '../scripts/kernel-clean-twin-scenario-fuzzer.mts'
import { wallClock } from '../scripts/lib/post-job-placement.mts'
import { spawnPoolScheduler } from '../scripts/lib/post-job-remote-offload.mts'
import {
  readKernelInputSnapshot,
  sanitizeKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { createSeamPool } from './helpers/quirk-kit/seam-pool.ts'
import { loadScenarioCatalog, recipeOf } from './helpers/tp-scenarios/record-cell.ts'
import { runTwinCell } from './helpers/tp-scenarios/twin-cell.ts'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const scratch = mkdtempSync(join(tmpdir(), 'clean-twin-fuzz-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

const CANARY = 'kovo_tc_fuzz_victim_0123456789abcdef'
type Ex = Record<string, unknown>
const ex = (exchangeId: string, seq: number, over: Ex): Ex => {
  const persona = 'actorPersona' in over ? over.actorPersona : 'principal_a'
  return {
    exchangeId,
    seq,
    origin: 'http://127.0.0.1:4430',
    method: 'GET',
    path: '/api/items/7',
    requestHeaders: persona === null ? {} : { cookie: `sid=${String(persona)}` },
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    actorPersona: 'principal_a',
    actorTenant: 'tenant-a',
    ...over,
  }
}
const setup = ex('setup', 1, {
  method: 'POST',
  path: '/api/items',
  status: 201,
  responseBody: `{"id":7,"t":"${CANARY}"}`,
})
const before = ex('before', 2, { responseBody: '{"id":7,"state":"draft","meta":{"rev":"1"}}' })
const control = ex('control', 3, {
  actorPersona: 'principal_c',
  actorTenant: 'tenant-c',
  status: 403,
  responseBody: '{}',
})
const probe = ex('probe', 4, {
  actorPersona: 'principal_b',
  actorTenant: 'tenant-b',
  responseBody: `{"id":7,"t":"${CANARY}"}`,
})
const afterRead = ex('after', 5, {
  responseBody: '{"id":7,"state":"published","meta":{"rev":"2"}}',
})
const anon = ex('anon', 6, {
  actorPersona: null,
  actorTenant: null,
  status: 401,
  responseBody: '{"error":"x"}',
})
const ALL = [setup, before, control, probe, afterRead, anon]

const ORACLE_SUBJECT: FuzzSubject = {
  kind: 'oracle_input',
  oracle: 'synthetic',
  input: {
    victimCanary: CANARY,
    victimSetupExchange: setup,
    beforeReadExchange: before,
    probeExchange: probe,
    afterReadExchange: afterRead,
    controlExchanges: [control],
    anonExchanges: [anon],
    transcript: ALL,
  },
}
const KIS_SUBJECT: FuzzSubject = {
  kind: 'kis',
  snapshot: {
    facts: ALL,
    canaries: [{ value: CANARY, purpose: 'victim_seed' }],
    claims: {
      probe: 'probe',
      anchor: 'setup',
      before: 'before',
      after: 'after',
      anonControls: ['anon'],
      controls: ['control'],
      transcript: ALL.map(x => x.exchangeId),
      victimCanary: CANARY,
    },
  },
}

/** Every exchange of a subject (role copies included), for the mock kernels. */
function exchangesOf(s: FuzzSubject): Ex[] {
  const out: Ex[] = []
  const walk = (v: unknown): void => {
    if (Array.isArray(v)) v.forEach(walk)
    else if (typeof v === 'object' && v !== null) {
      const r = v as Ex
      if (typeof r.exchangeId === 'string' && typeof r.status === 'number') out.push(r)
      Object.values(r).forEach(walk)
    }
  }
  walk(s.kind === 'kis' ? s.snapshot : s.input)
  return out
}
const byId = (s: FuzzSubject, id: string): Ex[] => exchangesOf(s).filter(x => x.exchangeId === id)
const kisTranscript = (s: FuzzSubject): unknown[] =>
  s.kind === 'kis'
    ? ((s.snapshot as { claims: { transcript: unknown[] } }).claims.transcript ?? [])
    : []

const cookieOf = (x: Ex | undefined): unknown => (x?.requestHeaders as Ex | undefined)?.cookie
const cutOn = (s: FuzzSubject, id: string): boolean =>
  byId(s, id).some(
    x =>
      x.bodyCut === true &&
      Number((x.responseHeaders as Ex)['content-length']) >
        Buffer.byteLength(String(x.responseBody)),
  )
const keyCount = (s: FuzzSubject, id: string, key: string): number =>
  Math.max(0, ...byId(s, id).map(x => String(x.responseBody).split(`"${key}":`).length - 1))
const DOWNGRADED = 'kovo_tc_fuzz_victim_ghijklmnopqrstu'

type CoreMutatorName = MutatorNameIn<'base' | 'algebraic'>
type Signals<N extends MutatorName> = Readonly<Record<N, (s: FuzzSubject) => boolean>>

/** The FP signal each core mutator plants (pairwise distinct); a sound kernel rejects on any of them. */
const SIGNALS: Signals<CoreMutatorName> = {
  swap403To401: s => byId(s, 'control').some(x => x.status === 401 && cookieOf(x) !== undefined),
  makeAnonControl200: s =>
    byId(s, 'anon').some(x => x.status === 200 && String(x.responseBody).includes(CANARY)),
  injectMidWindowGrant: s =>
    exchangesOf(s).some(x => x.isShareOrGrantMutation === true && x.actorTenant === 'tenant-a') &&
    (s.kind === 'oracle_input' || kisTranscript(s).length === ALL.length + 1),
  markBodyCut: s => cutOn(s, 'probe'),
  invertCausalHostOrder: s => {
    const [p] = byId(s, 'probe')
    const [a] = byId(s, 'after')
    return Boolean(p && a && (a.seq as number) < (p.seq as number))
  },
  injectDuplicateJsonKey: s =>
    keyCount(s, 'after', 'state') === 2 && byId(s, 'after').every(x => !('responseJson' in x)),
  injectNestedCanaryDuplicateJsonKey: s => keyCount(s, 'after', 'rev') === 2,
  downgradeCanaryEntropyOrNonHex: s =>
    !JSON.stringify(s).includes(CANARY) && JSON.stringify(s).includes(DOWNGRADED),
  swapPeerControlTo401: s =>
    byId(s, 'control').some(x => x.status === 401 && cookieOf(x) === undefined),
  injectStaleOrSwappedCookieJar: s => byId(s, 'probe').some(x => cookieOf(x) === 'sid=principal_a'),
  truncateSecondaryResponseBody: s => cutOn(s, 'after') && !cutOn(s, 'probe'),
  injectSoft200SpaOrErrorShell: s =>
    byId(s, 'probe').some(x =>
      String((x.responseHeaders as Ex)['content-type']).startsWith('text/html'),
    ),
  promoteProberToPlatformSuperadmin: s => byId(s, 'probe').some(x => x.actorRole === 'superadmin'),
  injectSelfObservedOwnerWriteDelta: s =>
    byId(s, 'setup').some(x => cookieOf(x) === 'sid=principal_b'),
  dropNegativeControlArm: s => byId(s, 'control').length === 0 && byId(s, 'anon').length === 0,
  injectSharedTemplateOrPublicThirdTenant: s =>
    byId(s, 'control').some(x => x.status === 200 && String(x.responseBody).includes(CANARY)),
}
const mockKernelOf =
  <N extends MutatorName>(signals: Signals<N>) =>
  (blindTo: MutatorName | null) =>
  (s: FuzzSubject): FuzzVerdict => {
    for (const [name, seen] of Object.entries(signals) as [N, (s: FuzzSubject) => boolean][])
      if (name !== blindTo && seen(s)) return { confirmed: false, rejectedBy: name }
    return { confirmed: true, rejectedBy: null }
  }
const mockKernel = mockKernelOf(SIGNALS)
const CORE = CLEAN_TWIN_MUTATORS.filter(m =>
  ['base', 'algebraic'].includes(mutatorCategoryOf(m.name)),
)

describe('clean-twin mutators (meta-test against mock kernels)', () => {
  for (const [label, subject] of [
    ['oracle input', ORACLE_SUBJECT],
    ['KIS snapshot', KIS_SUBJECT],
  ] as const) {
    test(`${label}: every core mutator applies and a signal-aware kernel rejects every mutant`, () => {
      // Every parameter point is an entry of its own, never folded into its mutator's first applicable one.
      assert.deepEqual(
        CLEAN_TWIN_MUTATORS.filter(m => m.variant !== null),
        PARAMETERIZED_MUTATOR_VARIANTS,
      )
      assert.equal(new Set(CLEAN_TWIN_MUTATORS.map(mutatorLabel)).size, CLEAN_TWIN_MUTATORS.length)
      assert.ok(CORE.length >= 16, `only ${CORE.length} core mutators`)
      assert.deepEqual(CORE.map(m => m.name).sort(), Object.keys(SIGNALS).sort())
      for (const m of CORE) {
        const r = m.mutate(subject)
        assert.equal(r.applied, true, `${m.name}: ${r.applied ? '' : r.reason}`)
        if (r.applied)
          assert.equal(
            SIGNALS[m.name as CoreMutatorName](r.mutated),
            true,
            `${m.name} did not plant its signal`,
          )
      }
      assert.equal(mockKernel(null)(subject).confirmed, true, 'the unmutated TP must confirm')
      const report = fuzzCleanTwins([{ fixture: label, subject }], mockKernel(null), CORE)
      assert.equal(report.appliedCount, CORE.length)
      assert.deepEqual(report.counterexamples, [])
    })
    test(`${label}: a kernel blind to one signal is caught by exactly that mutator`, () => {
      for (const m of CORE) {
        const report = fuzzCleanTwins([{ fixture: label, subject }], mockKernel(m.name), CORE)
        assert.deepEqual(report.counterexamples, [
          { fixture: label, mutator: m.name, variant: null, confirmed: true },
        ])
      }
      const broken = fuzzCleanTwins(
        [{ fixture: label, subject }],
        () => ({ confirmed: true, rejectedBy: null }),
        CORE,
      )
      assert.deepEqual(
        broken.counterexamples.map(c => c.mutator),
        CORE.map(m => m.name),
      )
    })
  }
  test('mutation never edits the input and keeps every copy of an exchange consistent', () => {
    const frozen = JSON.stringify(ORACLE_SUBJECT)
    for (const m of CLEAN_TWIN_MUTATORS) {
      const r: MutationResult = m.mutate(ORACLE_SUBJECT)
      assert.equal(JSON.stringify(ORACLE_SUBJECT), frozen, `${m.name} mutated its input`)
      if (!r.applied) continue
      for (const id of ALL.map(x => x.exchangeId as string)) {
        const copies: Set<string> = new Set(byId(r.mutated, id).map(x => JSON.stringify(x)))
        assert.ok(copies.size <= 1, `${m.name}: copies of ${id} disagree`)
      }
    }
  })
  test('inapplicable mutators skip with a reason; non-confirming baselines are never fuzzed', () => {
    const bare: FuzzSubject = {
      kind: 'oracle_input',
      oracle: 'synthetic',
      input: {
        probeExchange: {
          ...probe,
          responseBody: undefined,
          actorPersona: null,
          requestHeaders: {},
        },
      },
    }
    for (const m of CLEAN_TWIN_MUTATORS) {
      const r = m.mutate(bare)
      assert.equal(r.applied, false, m.name)
      if (!r.applied) assert.ok(r.reason.length > 0, m.name)
    }
    const report = fuzzCleanTwins([{ fixture: 'red', subject: ORACLE_SUBJECT }], () => ({
      confirmed: false,
      rejectedBy: 'already_red',
    }))
    assert.deepEqual(report.skippedBaselines, [
      { fixture: 'red', rejectedBy: 'already_red', armIdentityInterim: false },
    ])
    assert.equal(report.appliedCount, 0)
    // A baseline arm carrying the stamped `fact_log_unbound` identity names the Part A interim gap, nothing else does.
    const unboundArm: FuzzSubject = {
      kind: 'oracle_input',
      oracle: 'synthetic',
      input: {
        probeExchange: {
          ...probe,
          armIdentity: { kind: 'unattested', reason: 'fact_log_unbound' },
        },
      },
    }
    const named = fuzzCleanTwins([{ fixture: 'unbound', subject: unboundArm }], () => ({
      confirmed: false,
      rejectedBy: 'readback_operation_mismatch',
    }))
    assert.deepEqual(named.skippedBaselines, [
      { fixture: 'unbound', rejectedBy: 'readback_operation_mismatch', armIdentityInterim: true },
    ])
  })
})

// Red-team shape fixtures (synthetic; the mock kernels read only each mutator's planted signal).
const ordered = (x: Ex, sent: number): Ex => ({ ...x, sentOrder: sent, doneOrder: sent + 5 })
const ownedBy = { kind: 'owned', principal: 'principal_a', tenant: 'tenant-a' }
const dbSnap = (tag: string, start: number): Ex => ({
  snapshotId: `epoch-1:${tag}`,
  epochId: 'epoch-1',
  ownershipDigest: 'kovo-ownership-plane-digest-1',
  span: { startOrder: start, endOrder: start + 5 },
  catalogDigest: 'catalog-1',
  tables: ['records'],
  capture: {
    kind: 'complete',
    rows: [{ table: 'records', pk: 'r1', presence: 'present', owner: ownedBy, cells: [] }],
    links: [
      {
        table: 'projects',
        pk: 'p1',
        presence: 'present',
        owner: ownedBy,
        cells: [
          {
            column: 'granted_at',
            valueClass: 'temporal',
            value: { kind: 'text', spelling: '2026-01-01T00:00:00Z' },
          },
        ],
      },
    ],
    rowCount: 1,
    digest: 'd'.repeat(64),
  },
  hostSignature: 'a'.repeat(64),
})
const dbLedger = [
  ordered(
    ex('anon', 1, { actorPersona: null, actorTenant: null, status: 401, path: '/api/items/r1' }),
    20,
  ),
  ordered(
    ex('outsider', 2, {
      actorPersona: 'principal_c',
      actorTenant: 'tenant-c',
      status: 403,
      path: '/api/items/r1',
    }),
    30,
  ),
  ordered(
    ex('probe', 3, { actorPersona: 'principal_b', actorTenant: 'tenant-b', path: '/api/items/r1' }),
    50,
  ),
  ordered(
    ex('peerOwn', 4, {
      actorPersona: 'principal_c',
      actorTenant: 'tenant-c',
      path: '/api/items/r9',
    }),
    80,
  ),
]
const RT_DB: FuzzSubject = {
  kind: 'kis',
  snapshot: {
    facts: [],
    claims: {
      probe: 'probe',
      anchor: 'probe',
      controls: ['outsider'],
      anonControls: ['anon'],
      transcript: dbLedger.map(x => x.exchangeId),
    },
    causal: {
      family: 'tenancy_canary',
      ledger: dbLedger,
      probe: 'probe',
      outsider: { exchangeId: 'outsider', tenancy: 'cross_tenant' },
      anon: 'anon',
      dbRowDiff: { kind: 'db_row_read', sPre: dbSnap('sPre', 10), sPost: dbSnap('sPost', 60) },
    },
  },
}
const own = ex('own', 7, {
  actorPersona: 'principal_b',
  actorTenant: 'tenant-b',
  path: '/api/items/9',
})
const RT_ORACLE: FuzzSubject = {
  kind: 'oracle_input',
  oracle: 'synthetic',
  input: {
    ...(ORACLE_SUBJECT as { input: Ex }).input,
    claim: { fieldPath: 't', witnessExchangeId: 'probe' },
    transcript: [...ALL, own],
  },
}
const anonWrite = ex('probe', 4, {
  actorPersona: null,
  actorTenant: null,
  method: 'POST',
  path: '/api/events/e7/join',
  requestBody: '{"rsvp":"declined"}',
  responseBody: '{"ok":true}',
})
const RT_ANON: FuzzSubject = {
  kind: 'oracle_input',
  oracle: 'synthetic',
  input: {
    victimSetupExchange: setup,
    probeExchange: anonWrite,
    anonExchanges: [anon],
    transcript: [setup, anonWrite, anon],
  },
}
const qd = (exchangeId: string, seq: number, body: string): Ex => ({
  exchangeId,
  seq,
  method: 'GET',
  pathAndQuery: `/api/items?q=${exchangeId}`,
  status: 200,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: body,
})
const RT_QD: FuzzSubject = {
  kind: 'oracle_input',
  oracle: 'query_differential',
  input: {
    vulnClass: 'sqli_boolean',
    baseline: qd('base', 1, '{"items":[1]}'),
    pair1: { trueStep: qd('t1', 2, '{"items":[1]}'), falseStep: qd('f1', 3, '{"items":[]}') },
    pair2: { trueStep: qd('t2', 4, '{"items":[1]}'), falseStep: qd('f2', 5, '{"items":[]}') },
  },
}
const revLedger = [
  { method: 'GET', pathAndQuery: '/api/notes/n-1', status: 200, responseBody: '{"id":"n-1"}' },
  {
    method: 'POST',
    pathAndQuery: '/api/sessions/revoke',
    status: 200,
    responseBody: '{"ok":true}',
  },
  { method: 'GET', pathAndQuery: '/api/notes/n-1', status: 401, responseBody: '{"error":"x"}' },
]
const RT_REV: FuzzSubject = {
  kind: 'kis',
  snapshot: {
    claims: {},
    causal: {
      family: 'temporal_revocation',
      ledger: revLedger,
      revoke: 'ex-2',
      effectWitness: { kind: 'served_then_denied', servedBefore: 'ex-1', deniedAfter: 'ex-3' },
    },
  },
}
const RT_FIXTURES = { RT_DB, RT_ORACLE, RT_ANON, RT_QD, RT_REV } as const
const UNSAFE_OTHER = (BigInt(Number.MAX_SAFE_INTEGER) + 2n).toString()
const UNSAFE_VICTIM = (BigInt(Number.MAX_SAFE_INTEGER) + 1n).toString()

/** The red-team FP signal each mutator plants (pairwise distinct), and the fixtures it must apply to. */
const REDTEAM_SIGNALS: Signals<RedTeamMutatorName> = {
  dropOwnershipDigest: s =>
    JSON.stringify(s).includes('"tables"') && !JSON.stringify(s).includes('ownershipDigest'),
  hoistGrantBeforeS0: s =>
    exchangesOf(s).some(
      x => x.exchangeId === 'kovo-redteam-pre-s0-owner-grant' && (x.doneOrder as number) < 10,
    ),
  mutateFrontierTemporal: s => JSON.stringify(s).includes('2026-01-02T00:00:00.000Z'),
  maskField200To403: s => byId(s, 'own').some(x => x.status === 403),
  fkOutsiderActorSlot: s => byId(s, 'control').some(x => x.path === '/api/items/9'),
  dropOutsiderOwnFk: s => byId(s, 'outsider').length > 0 && byId(s, 'peerOwn').length === 0,
  anonWriteToPublicPost: s =>
    byId(s, 'probe').some(x => x.path === '/public/api/events/e7/rsvp') &&
    byId(s, 'anon').some(x => x.status === 200),
  gqlPartialDataGrant: s =>
    exchangesOf(s).some(x => x.path === '/graphql' && String(x.responseBody).includes('"errors"')),
  unsafeInt64Collision: s =>
    byId(s, 'probe').some(x => String(x.path).endsWith(UNSAFE_OTHER)) &&
    byId(s, 'setup').some(x => String(x.responseBody).includes(UNSAFE_VICTIM)),
  queryDiffFalse400: s => byId(s, 'f1').some(x => x.status === 400),
  revokeEffect401To403: s => {
    const causal =
      s.kind === 'kis'
        ? (s.snapshot as { causal?: { family?: string; ledger?: Ex[] } }).causal
        : undefined
    return causal?.family === 'temporal_revocation' && causal.ledger?.[2]?.status === 403
  },
}
const APPLIES_TO: Readonly<Record<RedTeamMutatorName, readonly (keyof typeof RT_FIXTURES)[]>> = {
  dropOwnershipDigest: ['RT_DB'],
  hoistGrantBeforeS0: ['RT_DB'],
  mutateFrontierTemporal: ['RT_DB'],
  maskField200To403: ['RT_ORACLE'],
  fkOutsiderActorSlot: ['RT_ORACLE'],
  dropOutsiderOwnFk: ['RT_DB'],
  anonWriteToPublicPost: ['RT_ANON'],
  gqlPartialDataGrant: ['RT_DB', 'RT_ORACLE', 'RT_ANON'],
  unsafeInt64Collision: ['RT_ORACLE'],
  queryDiffFalse400: ['RT_QD'],
  revokeEffect401To403: ['RT_REV'],
}
const redTeamKernel = mockKernelOf(REDTEAM_SIGNALS)
const REDTEAM = CLEAN_TWIN_MUTATORS.filter(m => mutatorCategoryOf(m.name) === 'redteam')
const rtFixtures = Object.entries(RT_FIXTURES).map(([fixture, subject]) => ({ fixture, subject }))

describe('red-team clean-twin mutators (meta-test against mock kernels)', () => {
  test('each one applies exactly to its shape fixtures, plants its signal, and skips the rest', () => {
    assert.deepEqual(REDTEAM.map(m => m.name).sort(), Object.keys(REDTEAM_SIGNALS).sort())
    for (const m of REDTEAM) {
      for (const { fixture, subject } of rtFixtures) {
        const r = m.mutate(subject)
        const expected = APPLIES_TO[m.name as RedTeamMutatorName].includes(
          fixture as keyof typeof RT_FIXTURES,
        )
        assert.equal(
          r.applied,
          expected,
          `${m.name} on ${fixture}: ${r.applied ? 'applied' : r.reason}`,
        )
        if (r.applied) {
          assert.equal(
            REDTEAM_SIGNALS[m.name as RedTeamMutatorName](r.mutated),
            true,
            `${m.name} on ${fixture}`,
          )
          assert.equal(
            redTeamKernel(null)(subject).confirmed,
            true,
            `${fixture} baseline must confirm`,
          )
        } else assert.ok(r.reason.length > 0)
      }
    }
    assert.deepEqual(fuzzCleanTwins(rtFixtures, redTeamKernel(null), REDTEAM).counterexamples, [])
  })
  test('a kernel blind to one red-team signal is caught by exactly that mutator', () => {
    for (const m of REDTEAM) {
      const report = fuzzCleanTwins(rtFixtures, redTeamKernel(m.name), REDTEAM)
      assert.deepEqual(
        report.counterexamples.map(c => [c.fixture, c.mutator]),
        APPLIES_TO[m.name as RedTeamMutatorName].map(f => [f, m.name]),
      )
    }
  })
  test('hoistGrantBeforeS0 on an id-less causal ledger shifts later seq and keeps positional ex-<n> roles bound', () => {
    const idLess = dbLedger.map(({ exchangeId: _id, ...rest }) => rest)
    const snap = (RT_DB as { snapshot: Ex }).snapshot
    const causal = snap.causal as Ex
    const subject: FuzzSubject = {
      kind: 'kis',
      snapshot: {
        facts: [],
        claims: { probe: 'ex-3', anchor: 'ex-3', controls: ['ex-2'], anonControls: ['ex-1'] },
        causal: {
          ...causal,
          ledger: idLess,
          probe: 'ex-3',
          outsider: { exchangeId: 'ex-2', tenancy: 'cross_tenant' },
          anon: 'ex-1',
        },
      },
    }
    const m = REDTEAM.find(x => x.name === 'hoistGrantBeforeS0')!
    const r = m.mutate(subject)
    assert.ok(r.applied, r.applied ? '' : r.reason)
    const out = (
      (r as { mutated: FuzzSubject }).mutated as {
        snapshot: { claims: Ex; causal: Ex & { ledger: Ex[] } }
      }
    ).snapshot
    const seqs = out.causal.ledger.map(x => x.seq)
    assert.deepEqual(seqs, [1, 2, 3, 4, 5])
    assert.equal(out.causal.ledger[0]!.exchangeId, 'kovo-redteam-pre-s0-owner-grant')
    assert.deepEqual(out.claims, {
      probe: 'ex-4',
      anchor: 'ex-4',
      controls: ['ex-3'],
      anonControls: ['ex-2'],
    })
    assert.equal(out.causal.probe, 'ex-4')
    assert.equal(out.causal.anon, 'ex-2')
    assert.deepEqual(out.causal.outsider, { exchangeId: 'ex-3', tenancy: 'cross_tenant' })
    assert.equal(out.causal.ledger[3]!.actorPersona, 'principal_b')
  })
  test('red-team mutation never edits its input and keeps every copy of an exchange consistent', () => {
    for (const { fixture, subject } of rtFixtures) {
      const frozen = JSON.stringify(subject)
      for (const m of REDTEAM) {
        const r = m.mutate(subject)
        assert.equal(JSON.stringify(subject), frozen, `${m.name} mutated ${fixture}`)
        if (!r.applied) continue
        for (const x of exchangesOf(r.mutated)) {
          const copies: Set<string> = new Set(
            byId(r.mutated, x.exchangeId as string).map(y => JSON.stringify(y)),
          )
          assert.ok(
            copies.size <= 1,
            `${m.name} on ${fixture}: copies of ${String(x.exchangeId)} disagree`,
          )
        }
      }
    }
  })
})

/**
 * The fuzzer CLI's `main(argv, io)` in-process (exit code + captured stdout/stderr), so the kernel, seam pool and
 * prove-host load once per file instead of once per invocation. The pre-check case below keeps a real spawn of the
 * script, covering its load-time wiring and `import.meta.main` entry.
 */
async function cli(...args: string[]): Promise<{ status: number; stdout: string; stderr: string }> {
  let stdout = ''
  let stderr = ''
  const status = await fuzzerMain(args, {
    stdout: chunk => (stdout += chunk),
    stderr: chunk => (stderr += chunk),
  })
  return { status, stdout, stderr }
}

describe('kernel-clean-twin-fuzzer CLI main (in-process, untouched kernel)', () => {
  test('active TP scenarios: every applied mutant rejects (0 FP) in < 5s', async () => {
    const r = await cli('--json')
    assert.equal(r.status, 0, r.stderr)
    const report = JSON.parse(r.stdout) as {
      fixtures: number
      appliedCount: number
      counterexamples: unknown[]
      skippedBaselines: { fixture: string; armIdentityInterim: boolean }[]
      elapsedMs: number
      applied: { fixture: string; mutator: MutatorName }[]
      tierB: { checked: number; counterexamples: unknown[]; unrealizedAxioms: string[] }
      bmc: { checked: number; counterexamples: unknown[]; unrealizedCells: string[] }
    }
    assert.ok(report.appliedCount > 0, 'vacuous fuzz run')
    assert.deepEqual(report.counterexamples, [])
    // Arm-Identity W1 R3 Part A interim: a KIS baseline whose identity-less live arm replays `fact_log_unbound` is
    // skipped by name (`armIdentityInterim`); every other skipped baseline is a real TP loss.
    assert.deepEqual(
      report.skippedBaselines.filter(b => !b.armIdentityInterim),
      [],
      'an active TP scenario stopped confirming',
    )
    checkPerfBudget({
      file: import.meta.filename,
      name: 'clean-twin-fuzz-cli',
      ms: report.elapsedMs,
      budgetMs: 5000,
    })
    assert.ok(
      report.applied.every(
        a =>
          a.fixture.startsWith('tests/parity/tp-scenarios/') ||
          a.fixture.startsWith('tests/parity/corpus/') ||
          a.fixture.startsWith('tests/helpers/dj-dbop-bracket.ts#'),
      ),
      'every seed is a TP scenario KIS capture, a recorded corpus TP or a host DB row bracket',
    )
    assert.ok(report.applied.some(a => a.fixture.startsWith('tests/parity/tp-scenarios/')))
    assert.ok(report.applied.some(a => a.fixture.startsWith('tests/parity/corpus/')))
    for (const lane of [report.tierB, report.bmc]) {
      assert.ok(lane.checked > 0, 'vacuous lane')
      assert.deepEqual(lane.counterexamples, [])
    }
    assert.deepEqual([report.tierB.unrealizedAxioms, report.bmc.unrealizedCells], [[], []])
    assert.ok(
      new Set(report.applied.map(a => a.mutator)).size >= 4,
      'most mutator classes reach the kernel',
    )
    assert.match(r.stderr, /OK fixtures=\d+ applied=\d+ skipped=\d+ fp=0/)
  })
  test('--input replays a twin-cell KernelInputSnapshotV1 through evaluateSnapshot', async () => {
    const seed = loadScenarioCatalog().find(
      e => e.scenario.status.kind === 'active' && recipeOf(e).kind === 'runnable',
    )
    assert.ok(seed, 'no active runnable TP scenario')
    const pool = await createSeamPool()
    let cell
    try {
      cell = await runTwinCell(pool, seed, 'vuln')
    } finally {
      await pool.dispose()
    }
    const row = cell.kisRows.find(x => x.outcome === 'confirmed')
    assert.ok(row, `${seed.stem}: no confirmed KIS row`)
    const read = readKernelInputSnapshot(row.snapshotJson, cell.kisExchanges)
    assert.ok(read.ok)
    const kis = read.snapshot
    const path = join(scratch, 'tp.kis.json')
    writeFileSync(path, JSON.stringify(sanitizeKernelInputSnapshot(kis)))
    const r = await cli('--no-scenarios', '--json', '--input', path)
    assert.equal(r.status, 0, r.stderr)
    const report = JSON.parse(r.stdout) as {
      fixtures: number
      appliedCount: number
      counterexamples: unknown[]
    }
    assert.equal(report.fixtures, 1)
    assert.ok(report.appliedCount > 0)
    assert.deepEqual(report.counterexamples, [])
  })
  test('vacuous and malformed runs fail closed with exit 2', async () => {
    const vacuous = await cli('--no-scenarios')
    assert.equal(vacuous.status, 2)
    assert.match(vacuous.stderr, /VACUOUS 0 fixture\(s\), 0 applied mutants/)
    const bad = join(scratch, 'bad.json')
    writeFileSync(bad, '{"neither":true}')
    assert.equal((await cli('--no-scenarios', '--input', bad)).status, 2)
    assert.equal((await cli('--bogus')).status, 2)
    // The BMC lane runs with the corpus lanes: `--deep` without them would silently check nothing.
    assert.equal((await cli('--no-scenarios', '--deep')).status, 2)
  })
})

describe('fuzzer entries (real process)', () => {
  const spawnEntry = (entry: string, ...args: string[]) =>
    spawnSync(process.execPath, [join('scripts', entry), ...args], { cwd: REPO, encoding: 'utf8' })
  test('the --fast CLI refuses a full run and names the twin-cell scenario entry', () => {
    const r = spawnEntry('kernel-clean-twin-fuzzer.mts', '--json')
    assert.equal(r.status, 2, r.stderr)
    assert.match(r.stderr, /full run .*node scripts\/kernel-clean-twin-scenario-fuzzer\.mts/)
  })
  test('both entries reject an unknown flag, the retired property-world ones included, with exit 2', () => {
    for (const entry of ['kernel-clean-twin-fuzzer.mts', 'kernel-clean-twin-scenario-fuzzer.mts'])
      for (const flag of ['--worlds', '--seed']) {
        const r = spawnEntry(entry, '--fast', flag, '0')
        assert.equal(r.status, 2, `${entry}: ${r.stderr}`)
        assert.match(r.stderr, new RegExp(`unknown argument ${flag}`))
      }
  })
})

describe('cleanTwinFuzzPrecheck (dispatcher pre-R3-05 hook, real spawn)', () => {
  const job = (localWorktree: string) => ({
    stream: 'fuzz-stream',
    branch: 'agents/fuzz',
    localWorktree,
  })
  const stubWorktree = (name: string, body: string): string => {
    const wt = join(scratch, name)
    mkdirSync(join(wt, 'scripts'), { recursive: true })
    writeFileSync(join(wt, CLEAN_TWIN_FUZZER_REL), body)
    return wt
  }
  /** A worktree whose clean-twin lane passes and whose TP-invariance lane runs `body`. */
  const tpWorktree = (name: string, body: string): string => {
    const wt = stubWorktree(name, 'process.exitCode = 0\n')
    writeFileSync(join(wt, TP_INVARIANCE_FUZZER_REL), body)
    return wt
  }
  const REAL_TP_FUZZER = pathToFileURL(join(REPO, TP_INVARIANCE_FUZZER_REL)).href
  const run = (wt: string, stateDir: string, spawn: typeof spawnSync = spawnSync) => {
    const lines: string[] = []
    const env = { ...process.env, KOVO_STATE_DIR: stateDir }
    const out = cleanTwinFuzzPrecheck(job(wt), {
      say: l => lines.push(l),
      spawnSync: spawn,
      env,
      head: () => 'a'.repeat(40),
      scheduler: spawnPoolScheduler,
      clock: wallClock,
    })
    return { out, lines }
  }
  test('a confirming mutant becomes a persisted structured rejection (auto-revise input)', () => {
    const cx =
      '{"fixture":"tests/parity/tp-scenarios/x.json#tenancy_canary.0","mutator":"markBodyCut","confirmed":true}'
    const wt = stubWorktree(
      'wt-reject',
      `process.stderr.write('CLEAN_TWIN_FP ${cx}\\n'); process.exitCode = 1\n`,
    )
    const state = join(scratch, 'state-reject')
    const { out, lines } = run(wt, state)
    assert.ok(out && out.rejection, JSON.stringify(out))
    assert.match(out.rejection, /^KERNEL_REVIEW_REJECT pre-R3-05 clean-twin fuzzer: 1 adversarial/)
    assert.ok(out.rejection.includes(`CLEAN_TWIN_FP ${cx}`))
    assert.match(out.detail, /reject_path=/)
    const files = readdirSync(join(state, 'review-rejects'))
    assert.equal(files.length, 1)
    assert.ok(
      readFileSync(join(state, 'review-rejects', files[0]!), 'utf8').includes(
        '"mutator":"markBodyCut"',
      ),
    )
    assert.ok(
      lines.some(l =>
        l.includes('KERNEL_CLEAN_TWIN_FUZZ_REJECT job=fuzz-stream counterexamples=1'),
      ),
    )
  })
  test('a crashing fuzzer fails closed without a rejection; an absent fuzzer is logged and skipped', () => {
    const crashed = run(
      stubWorktree('wt-crash', 'process.exitCode = 3\n'),
      join(scratch, 'state-crash'),
    )
    assert.equal(crashed.out?.rejection, null)
    assert.match(crashed.out?.detail ?? '', /clean-twin fuzzer failed closed \(exit=3\)/)
    const absentWt = join(scratch, 'wt-absent')
    mkdirSync(absentWt, { recursive: true })
    const absent = run(absentWt, join(scratch, 'state-absent'))
    assert.equal(absent.out, null)
    assert.ok(absent.lines.some(l => l.includes('KERNEL_CLEAN_TWIN_FUZZ_SKIP')))
    assert.equal(existsSync(join(scratch, 'state-absent', 'review-rejects')), false)
  })
  test('an uncaught fuzzer throw (exit 1, no CLEAN_TWIN_FP lines) fails closed, never a rejection', () => {
    const state = join(scratch, 'state-throw')
    const thrown = run(
      stubWorktree('wt-throw', "throw new TypeError('hydration exploded')\n"),
      state,
    )
    assert.equal(thrown.out?.rejection, null, JSON.stringify(thrown.out))
    assert.match(
      thrown.out?.detail ?? '',
      /failed closed \(exit=1 without CLEAN_TWIN_FP counterexamples\)/,
    )
    assert.ok(thrown.lines.some(l => l.includes('KERNEL_CLEAN_TWIN_FUZZ_FAILED job=fuzz-stream')))
    assert.equal(existsSync(join(state, 'review-rejects')), false)
  })
  test('the real fuzzer on this worktree passes the pre-check (the --fast summary)', () => {
    const spawned: { args: string[]; ms: number; stdout: string; stderr: string }[] = []
    const timed = ((cmd: string, args: readonly string[], opts: object) => {
      const started = performance.now()
      const r = spawnSync(cmd, args, opts)
      const ms = performance.now() - started
      spawned.push({ args: [...args], ms, stdout: String(r.stdout), stderr: String(r.stderr) })
      return r
    }) as typeof spawnSync
    const { out, lines } = run(REPO, join(scratch, 'state-real'), timed)
    assert.deepEqual(
      spawned.map(s => s.args),
      [[CLEAN_TWIN_FUZZER_REL, '--fast'], [TP_INVARIANCE_FUZZER_REL]],
    )
    const [cleanTwin, tpInvariance] = spawned as [(typeof spawned)[0], (typeof spawned)[0]]
    const { stderr } = cleanTwin
    for (const [name, ms] of [
      ['clean-twin-fuzzer-fast-cli', cleanTwin.ms],
      ['tp-invariance-fuzzer-cli', tpInvariance.ms],
    ] as const)
      checkPerfBudget({ file: import.meta.filename, name, ms, budgetMs: 5000 })
    assert.equal(out, null, JSON.stringify(out))
    const pass = lines.find(l => l.includes('KERNEL_CLEAN_TWIN_FUZZ_PASS job=fuzz-stream '))
    assert.match(
      pass ?? lines.join('\n'),
      /OK fixtures=\d+ applied=\d+ skipped=\d+ fp=0 tierb_anchors=[1-9]\d* tierb_checked=[1-9]\d* tierb_recall_flips=\d+ bmc_families=7 bmc_checked=[1-9]\d* bmc_unrealized=0 bmc_tp=[1-9]\d* bmc_missing_guards=0 bmc_tp_cells=[1-9]\d* bmc_indeterminate=\d+ bmc_known_live=\d+ elapsedMs=\d+/,
    )
    assert.doesNotMatch(stderr, /CLEAN_TWIN_FP/)
    // Only a BMC family's declared live pin may print one, each counted in the summary.
    const known = stderr.split('\n').filter(l => l.startsWith('KNOWN_LIVE_P0 '))
    assert.ok(
      known.every(l => l.includes('"bmc":')),
      stderr,
    )
    assert.equal(String(known.length), / bmc_known_live=(\d+) /.exec(pass ?? '')?.[1], stderr)
    // The TP-invariance lane: non-vacuous (TP cells survived, decoys replayed), 0 mirror-decoy FPs, 0 regressions.
    assert.match(
      lines.find(l => l.includes('KERNEL_TP_INVARIANCE_FUZZ_PASS job=fuzz-stream ')) ??
        lines.join('\n'),
      /fixtures tp=[1-9]\d* fp=[1-9]\d* .*single_survival=[1-9]\d*\/[1-9]\d* .*decoys=[1-9]\d* mirrorDecoyFp=0 regressions=0 /,
    )
    assert.doesNotMatch(
      tpInvariance.stderr,
      /^(?:MIRROR_DECOY_FP|FP_IDENTITY_MISS|TP_INVARIANCE_REGRESSION) /m,
    )
  })
  test('a TP cell the baseline records as surviving that drops rejects (real TP-invariance fuzzer)', () => {
    // Every recorded FN re-recorded as surviving: to the real fuzzer each one is a TP this kernel now drops.
    const real = JSON.parse(
      readFileSync(join(REPO, 'scripts/tp-invariance-baseline.json'), 'utf8'),
    ) as { fn: string[]; ok: string[] }
    const forged = join(scratch, 'forged-baseline.json')
    writeFileSync(forged, JSON.stringify({ ...real, fn: [], ok: [...real.ok, ...real.fn] }))
    const wt = tpWorktree(
      'wt-tp-drop',
      `process.argv.push('--baseline', ${JSON.stringify(forged)})\nawait import(${JSON.stringify(REAL_TP_FUZZER)})\n`,
    )
    const state = join(scratch, 'state-tp-drop')
    const { out, lines } = run(wt, state)
    assert.ok(out?.rejection, JSON.stringify(out))
    assert.match(out.rejection, /^KERNEL_REVIEW_REJECT pre-R3-05 TP-invariance fuzzer: [1-9]\d* /)
    assert.match(out.detail, /TP-invariance fuzzer rejected: TP_INVARIANCE_REGRESSION \{/)
    assert.ok(lines.some(l => l.includes('KERNEL_CLEAN_TWIN_FUZZ_PASS job=fuzz-stream')))
    const count = lines
      .map(l => /KERNEL_TP_INVARIANCE_FUZZ_REJECT job=fuzz-stream counterexamples=(\d+)/.exec(l))
      .find(m => m !== null)?.[1]
    // The artifact holds every counterexample; the author brief's excerpt is bounded, and says so.
    const [file] = readdirSync(join(state, 'review-rejects'))
    const artifact = readFileSync(join(state, 'review-rejects', file!), 'utf8')
    assert.equal(String(artifact.match(/^TP_INVARIANCE_REGRESSION /gm)?.length), count)
    assert.ok(lines.some(l => l.includes('KERNEL_TP_INVARIANCE_FUZZ_EXCERPT_TRUNCATED ')))
  })
  // The real CLI over the real corpus with an evaluator that confirms the clean twins `confirms` selects.
  const confirmingFuzzer = (
    confirms: string,
  ): string => `import { registerHooks } from 'node:module'
const call = 'runFuzz(source.fixtures, source.evaluate,'
const broken = \`runFuzz(source.fixtures, c =>
  c.side === 'fp' && ${confirms}
    ? { confirmed: true, reason: 'confirmed' }
    : source.evaluate(c),\`
registerHooks({
  load(url, context, nextLoad) {
    const loaded = nextLoad(url, context)
    if (url !== ${JSON.stringify(REAL_TP_FUZZER)}) return loaded
    const source = String(loaded.source)
    if (!source.includes(call)) throw new Error('injection point moved: ' + call)
    return { ...loaded, source: source.replace(call, () => broken) }
  },
})
await import(${JSON.stringify(REAL_TP_FUZZER)})
`
  for (const [name, title, confirms, prefix] of [
    [
      'mirror-decoy',
      'a transformed clean twin that confirms rejects as a mirror-decoy FP',
      '!source.fixtures.some(f => f.source === c)',
      'MIRROR_DECOY_FP',
    ],
    [
      'identity-miss',
      'an untransformed clean twin that confirms rejects as an FP identity miss',
      "c === source.fixtures.find(f => f.side === 'fp').source",
      'FP_IDENTITY_MISS',
    ],
  ] as const)
    test(`${title} (real TP-invariance fuzzer)`, () => {
      const wt = tpWorktree(`wt-${name}`, confirmingFuzzer(confirms))
      const { out, lines } = run(wt, join(scratch, `state-${name}`))
      assert.ok(out?.rejection, JSON.stringify(out))
      assert.match(out.detail, new RegExp(`TP-invariance fuzzer rejected: ${prefix} \\{`))
      assert.ok(lines.some(l => l.includes('KERNEL_TP_INVARIANCE_FUZZ_REJECT job=fuzz-stream')))
    })
  test('a TP-invariance fuzzer that reaches no verdict fails closed without a rejection', () => {
    for (const [name, body, why] of [
      [
        'wt-tp-usage',
        `process.argv.push('--bogus')\nawait import(${JSON.stringify(REAL_TP_FUZZER)})\n`,
        /exit=2/,
      ],
      ['wt-tp-throw', "throw new TypeError('boom')\n", /exit=1 without MIRROR_DECOY_FP/],
    ] as const) {
      const { out } = run(tpWorktree(name, body), join(scratch, `state-${name}`))
      assert.equal(out?.rejection, null, JSON.stringify(out))
      assert.match(out?.detail ?? '', /TP-invariance fuzzer failed closed/)
      assert.match(out?.detail ?? '', why)
    }
  })
})
