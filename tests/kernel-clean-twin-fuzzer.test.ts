/**
 * Pre-R3-05 adversarial clean-twin mutation fuzzer (`scripts/kernel-clean-twin-fuzzer.mts`, mutators in
 * `scripts/lib/clean-twin-mutator.mts`).
 *
 * - Meta-tests: on a synthetic TP (both the direct oracle-input and the KIS `facts` + `claims` shape) every one of the
 *   core mutators (base + algebraic) applies, a signal-aware mock kernel rejects every mutant, and a mock kernel
 *   blind to exactly one mutator's signal is caught by exactly that mutator (so no mutator is a vacuous pass). The
 *   red-team mutators get the same contract over synthetic shape fixtures (DB row bracket capsule, relational oracle
 *   input with a field-scope claim, credential-free write, query-differential pairs, revocation witness).
 * - Full-run CLI `main(argv, io)` (`scripts/kernel-clean-twin-scenario-fuzzer.mts`): in a child process, every confirmed
 *   vuln twin cell of the active C103 TP scenarios (`tests/parity/tp-scenarios/`, the real-seam fast lane) under every
 *   mutator, beside a small corpus (0 FP, applied > 0 on both, < 5s); in-process, it replays a `--input` KIS snapshot
 *   captured from a twin cell through the untouched kernel, and vacuous / malformed runs exit 2.
 * - Persisted replay and `--polarity both`: a clean twin only the stored bytes confirm, a lost true positive and a noise
 *   regression each fail the run; no drift is allowlisted.
 * The whole corpus through the real `--fast --polarity both` CLI is `tests/pre-enqueue-clean-twin-fuzz.test.ts`.
 * The real-process entry and dispatcher pre-check cases are in `tests/kernel-clean-twin-fuzzer-precheck.test.ts` and
 * `tests/kernel-clean-twin-fuzzer-tp-precheck.test.ts`.
 */
import assert from 'node:assert/strict'
import {
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test, type TestContext } from 'node:test'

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
import { main as fuzzerMain } from '../scripts/kernel-clean-twin-scenario-fuzzer.mts'
import {
  readKernelInputSnapshot,
  sanitizeKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { settleFuzzerRun, type FuzzerRun } from '../scripts/kernel-clean-twin-fuzzer.mts'
import { classifySoak } from '../scripts/post-merge-kernel-fp-fuzz.mts'
import {
  CORPUS_REL,
  type CorpusPin,
  loadAllCorpusSeeds,
} from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { capsuleVerdict } from '../scripts/lib/clean-twin-obligation.mts'
import { noiseSeedOf } from '../scripts/lib/clean-twin-noise-lane.mts'
import {
  drawsPersisted,
  KNOWN_PERSISTED_DRIFT,
  persistedPins,
  recordPersisted,
} from '../scripts/lib/clean-twin-persisted-lane.mts'
import { smallCorpusFiles } from './helpers/clean-twin-small-corpus.ts'
import { spawnAsync } from './helpers/spawn-async.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { createSeamPool } from './helpers/quirk-kit/seam-pool.ts'
import { loadScenarioCatalog, recipeOf } from './helpers/tp-scenarios/record-cell.ts'
import { runTwinCell } from './helpers/tp-scenarios/twin-cell.ts'

const REPO = join(import.meta.dirname, '..')
const scratch = mkdtempSync(join(tmpdir(), 'clean-twin-fuzz-'))
after(() => rmSync(scratch, { recursive: true, force: true }))
const corpus = loadAllCorpusSeeds()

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
 * prove-host load once per file instead of once per invocation. `tests/kernel-clean-twin-fuzzer-precheck.test.ts`
 * keeps a real spawn of the script, covering its load-time wiring and `import.meta.main` entry.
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

/**
 * The full entry's `main` over every active twin cell and a small corpus, in a child process. The tree is this checkout
 * by symlink; the two entries and the `clean-twin-*` modules are copies, because the corpus is found from their own URL.
 */
function scenarioRun(t: TestContext, ...args: string[]) {
  const tree = join(scratch, 'scenario-tree')
  const lib = join('scripts', 'lib')
  mkdirSync(join(tree, lib), { recursive: true })
  for (const dir of ['scripts', lib])
    for (const name of readdirSync(join(REPO, dir))) {
      const at = join(dir, name)
      if (at === lib) continue
      if (/^(?:kernel-)?clean-twin-/.test(name)) copyFileSync(join(REPO, at), join(tree, at))
      else symlinkSync(join(REPO, at), join(tree, at))
    }
  mkdirSync(join(tree, CORPUS_REL), { recursive: true })
  for (const file of smallCorpusFiles(corpus)) copyFileSync(join(REPO, file), join(tree, file))
  for (const dir of ['src', 'node_modules', 'tests/helpers', 'tests/parity/tp-scenarios'])
    symlinkSync(join(REPO, dir), join(tree, dir))
  // Not the entry itself: run directly it exits 75 on a host that parks heavy work, and this run is a light one.
  const entry = join(tree, 'run.mts')
  writeFileSync(
    entry,
    `import { main } from './scripts/kernel-clean-twin-scenario-fuzzer.mts'
process.exitCode = await main(process.argv.slice(2), {
  stdout: chunk => process.stdout.write(chunk),
  stderr: chunk => process.stderr.write(chunk),
})
`,
  )
  const { NODE_TEST_CONTEXT: _parent, ...env } = process.env
  return spawnAsync(t, process.execPath, [entry, ...args], { cwd: REPO, env, signal: t.signal })
}

describe('kernel-clean-twin-fuzzer CLI main (untouched kernel)', () => {
  test('active TP scenarios: every applied mutant rejects (0 FP) in < 5s', async t => {
    // The twin cells are what only this entry fuzzes: every one of them, under every mutator, over a small corpus.
    const r = await scenarioRun(t, '--json')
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
    for (const flags of [['--soak'], ['--polarity', 'both']])
      assert.equal((await cli('--no-scenarios', ...flags)).status, 2)
    for (const flags of [['--polarity', 'neither'], ['--seed', '0xzz'], ['--seed']])
      assert.equal((await cli('--fast', ...flags)).status, 2)
    // The BMC lane runs with the corpus lanes: `--deep` without them would silently check nothing.
    assert.equal((await cli('--no-scenarios', '--deep')).status, 2)
  })
})

describe('persisted replay and the two polarities', () => {
  const FULL = { kind: 'full' } as const

  test('no persisted drift is allowlisted', () => assert.equal(KNOWN_PERSISTED_DRIFT.size, 0))

  /**
   * Injected drift: a recorded pin with one fault, `key` made non-enumerable on every object `at` picks. The live kernel
   * still reads the field by name and the production writer never copies it, as if the store had dropped it.
   */
  const storeDrops = (
    fixture: string,
    key: string,
    at: (request: CorpusPin['pin']['request']) => readonly object[],
  ): CorpusPin => {
    const recorded = corpus.sealerPins.find(p => p.fixture === fixture)
    assert.ok(recorded, fixture)
    const request = structuredClone(recorded.pin.request)
    const holders = at(request)
    assert.ok(holders.length > 0 && holders.every(o => key in o), `${fixture}: no ${key} to drop`)
    for (const o of holders) Object.defineProperty(o, key, { enumerable: false })
    return { ...recorded, pin: { ...recorded.pin, request } }
  }
  // A clean twin whose planted row an earlier run already showed: without that exchange the stored copy confirms.
  const storedOnly = storeDrops(
    'tests/parity/corpus/r305-a3v2-planted-row-pre-anchor-poison-fp.json#fp-pre-anchor-body-pk-share-in-prior-run',
    'method',
    r => ('runWide' in r ? (r.runWide?.priorRunExchanges ?? []) : []),
  )
  // A true positive whose stored copy lost the auth custody of its arms.
  const liveOnly = storeDrops(
    'tests/parity/corpus/fn6-k7b-jwt-query-body-carriers-fp.json#query-tp',
    'custody',
    r =>
      r.ledger.flatMap(e => (e.wireAuthCustody?.kind === 'projected' ? [e.wireAuthCustody] : [])),
  )

  test('an injected store fault is reported as a drift of its own polarity', () => {
    const injected = [storedOnly, liveOnly]
    const recorded = corpus.sealerPins.filter(p => injected.some(i => i.fixture === p.fixture))
    assert.equal(recorded.length, 2)
    assert.deepEqual(persistedPins(recorded).drift, [], 'without the fault neither pin drifts')
    const { capsules, drift, uncapturable } = persistedPins(injected)
    assert.deepEqual([capsules, uncapturable], [2, []])
    assert.deepEqual(
      drift.map(d => [d.fixture, d.breach, d.live === 'confirmed', d.stored === 'confirmed']),
      [
        [storedOnly.fixture, 'false_positive', false, true],
        [liveOnly.fixture, 'lost_confirmation', true, false],
      ],
    )
  })

  const seed = corpus.causal[0]!
  const mutator = CLEAN_TWIN_MUTATORS[0]!
  const fuzzOne = (mutated: FuzzSubject) => {
    const recorder = recordPersisted(FULL, capsuleVerdict)
    const mutate = () => ({ applied: true, mutated }) as const
    const report = fuzzCleanTwins([seed], recorder.evaluate, [{ ...mutator, mutate }])
    return { report, persisted: recorder.report() }
  }

  test('a mutant only its stored copy confirms is a counterexample the in-memory lane misses', () => {
    const { report, persisted } = fuzzOne(noiseSeedOf(storedOnly.caseId, storedOnly.pin).capture())
    assert.deepEqual(report.counterexamples, [])
    assert.deepEqual([persisted.capsules, persisted.mutants], [1, 1])
    assert.deepEqual(persisted.counterexamples, [
      { fixture: seed.fixture, mutator: mutator.name, evaluator: 'persisted', confirmed: true },
    ])
  })

  test('a mutant the store cannot give a verdict on raises, naming the case', () => {
    const recorder = recordPersisted(FULL, () => ({ confirmed: false, rejectedBy: 'guard' }))
    const { snapshot } = seed.subject as { snapshot: Ex }
    const causal = { ...(snapshot.causal as Ex), family: 'unregistered' }
    assert.throws(
      () =>
        recorder.evaluate(
          { kind: 'kis', snapshot: { ...snapshot, causal } },
          { fixture: 'case', mutator: 'm' },
        ),
      /^Error: case under m \(persisted\): no kernel verdict/,
    )
  })

  test('the sampled draw is a stable share of the cases, reshuffled by the seed', () => {
    const ids = Array.from({ length: 2_000 }, (_, i) => `case-${i}|m`)
    const drawn = (n: number) => ids.filter(id => drawsPersisted({ kind: 'sampled', seed: n }, id))
    assert.deepEqual(drawn(1), drawn(1))
    assert.notDeepEqual(drawn(1), drawn(2))
    assert.ok(drawn(1).length > 150 && drawn(1).length < 350, String(drawn(1).length))
    assert.ok(ids.every(id => drawsPersisted(FULL, id)))
  })

  test('a stored false positive exits 1; a lost true positive or a noise regression exits 2, with a repro', () => {
    const empty = { capsules: 1, mutants: 1, uncapturable: [], drift: [], counterexamples: [] }
    const at = { fixture: 'f', mutator: mutator.name, variant: null }
    const run: FuzzerRun = {
      report: {
        fixtures: 1,
        skippedBaselines: [],
        appliedCount: 1,
        applied: [{ ...at, rejectedBy: 'guard' }],
        skipped: [],
        counterexamples: [],
      },
      tierB: null,
      bmc: null,
      persisted: empty,
      noise: null,
      repro: ['--fast', '--seed', '0x2f0a1505'],
      allowSealedKnownLive: false,
      scenarioSeeds: null,
      elapsedMs: 1,
      json: false,
    }
    const settle = (over: Partial<FuzzerRun>) => {
      let stderr = ''
      const status = settleFuzzerRun(
        { ...run, ...over },
        { stdout: () => undefined, stderr: c => (stderr += c) },
      )
      return { status, stderr }
    }
    const drift = (fixture: string, breach: 'false_positive' | 'lost_confirmation') => ({
      persisted: { ...empty, drift: [{ fixture, breach, live: 'a', stored: 'b' }] },
    })
    assert.equal(settle({}).status, 0)
    const fp = settle(drift('new', 'false_positive'))
    assert.equal(fp.status, 1)
    assert.match(fp.stderr, /^CLEAN_TWIN_FP .*"fixture":"new"/m)
    assert.match(fp.stderr, /repro: rerun this entry with --fast --seed 0x2f0a1505$/m)
    const fn = settle(drift('new', 'lost_confirmation'))
    assert.equal(fn.status, 2)
    assert.match(fn.stderr, /^PERSISTED_DRIFT /m)
    // What the detector reports of an injected store fault settles the same way: nothing is allowlisted.
    for (const [pin, status, line] of [
      [storedOnly, 1, /^CLEAN_TWIN_FP /m],
      [liveOnly, 2, /^PERSISTED_DRIFT /m],
    ] as const) {
      const injected = settle({ persisted: { ...empty, drift: persistedPins([pin]).drift } })
      assert.equal(injected.status, status)
      assert.match(injected.stderr, line)
      assert.ok(injected.stderr.includes(JSON.stringify(pin.fixture)))
      assert.match(injected.stderr, /repro: rerun this entry with --fast --seed 0x2f0a1505$/m)
      assert.doesNotMatch(injected.stderr, /KNOWN_PERSISTED_DRIFT/)
    }

    const cell = (side: 'tp' | 'fp', confirmed: boolean) => ({
      cell: `noise.m::${side}`,
      kind: 'noise' as const,
      transformKey: 'noise.m',
      fixtureId: side,
      side,
      family: 'f',
      confirmed,
      reason: 'r',
    })
    const lane = {
      cells: [cell('tp', true)],
      identityMisses: [],
      unreadable: [],
      unjudged: [],
      idle: [],
    }
    const diff = { regressions: [], healed: [], unbaselined: [], lost: [] }
    assert.equal(settle({ noise: { lane, diff } }).status, 0)
    const lost = cell('tp', false)
    const regressed = { lane: { ...lane, cells: [lost] }, diff: { ...diff, regressions: [lost] } }
    assert.equal(settle({ noise: regressed }).status, 2)
    // A drop outside the baseline (a soak or redrawn cell) is a lost true positive like any other, named by its line.
    const unrecorded = settle({
      noise: { lane: { ...lane, cells: [lost] }, diff: { ...diff, unbaselined: [lost] } },
    })
    assert.equal(unrecorded.status, 2)
    assert.match(unrecorded.stderr, /^NOISE_RECALL_REGRESSION \{"cell":"noise\.m::tp".*\}$/m)
    const soak = classifySoak({ kind: 'exited', code: unrecorded.status }, unrecorded.stderr)
    assert.equal(soak.verdict, 'fail')
    assert.equal(soak.failedNames.length, 1)
    assert.equal(
      settle({ noise: { lane: { ...lane, cells: [cell('fp', true)] }, diff } }).status,
      1,
    )
    const split = [{ id: 's', side: 'tp' as const, cause: 'split' as const, why: 'split:a,b' }]
    assert.equal(settle({ noise: { lane: { ...lane, unreadable: split }, diff } }).status, 2)
  })
})
