/**
 * A script that names neither an oracle nor a witness, judged on what its round did:
 *   1. two independent flaws of one round are two findings, each persisted under its own receipt and retested on its own;
 *   2. every mode the sealed facts name is a claim of its own, and the two held families still need their label;
 *   3. a proof keeps what BOTH rounds confirmed, and withholds two confirmations that contradict each other;
 *   4. a signed-out header bypass settles through `auth_bypass`, and a self-grant settles after its siblings.
 * Real loopback rounds through the broker, the prove host and the untouched kernel. Every flaw has its clean twin (0 FP).
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { liveHostRuntime } from '../../src/server/core/fx/host-runtime.ts'
import { bindHostReceiptPersistence } from '../../src/server/engine/coding-swarm/seam-host-receipt.ts'
import { createSeamKernelPort } from '../../src/server/engine/coding-swarm/seam-kernel-port.ts'
import { UNIVERSAL_PROVE_ORACLE } from '../../src/server/verify/coding-prove/kovo-run-grammar.ts'
import {
  GENERATED_ROUTE_ADMIT_MODES,
  GENERATED_ROUTE_CAN_SETTLE,
} from '../../src/server/verify/coding-prove/oracles/generated-oracle-specs.ts'
import { mayJudgeRound } from '../../src/server/verify/coding-prove/choreography/universal-set.ts'
import { settledProofRounds } from '../../src/server/verify/coding-prove/prove-host-settlement.ts'
import {
  type PersistedProveArtifact,
  proveArtifactStorageRow,
  validatePersistedProveArtifact,
} from '../../src/server/verify/coding-prove/prove-artifact.ts'
import { bindRecordedEvidence } from '../../src/server/verify/coding-prove/prove-host-ports.ts'
import { retestProveScript } from '../../src/server/verify/coding-prove/retest-prove-script.ts'
import { NON_AUTHZ_PREMISE_MINTS } from '../../src/server/verify/coding-prove/prove-non-authz-mints.ts'
import type { RecordedProveExchange } from '../../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundExecutionResult } from '../../src/server/verify/coding-prove/prove-round-state.ts'
import {
  type ConfirmedSibling,
  NO_CROSS_SITE_SURFACE,
  type ProveWitnessKind,
  type SealedRoundFacts,
  sealedRoundFactsOf,
  NO_CLAIM_FACTS,
  SILENT_HOST_SENSORS,
} from '../../src/server/verify/coding-prove/prove-sealed-round-facts.ts'
import { createHostFactLog } from '../../src/server/verify/coding-prove/support/host-tenancy-helpers.ts'
import type { ConfirmedOutcome, FindingSink } from '../../src/server/verify/finding-sink.ts'
import { proveHostTestPorts } from '../helpers/prove-host-test-ports.ts'
import {
  type FixtureReply,
  type FixtureRequest,
  loopbackBrokerSend,
  loopbackPersonaInfos,
  loopbackProveHost,
  type LoopbackPersona,
  startJsonFixture,
} from '../helpers/universal-prove-loopback.ts'
import {
  NO_FRONTIER_STORE,
  NO_SEAM_RUN_CONTROLS,
  ZERO_SEAM_METRICS,
} from '../helpers/seam-test-factory.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const MEMBERS: readonly LoopbackPersona[] = [
  { handle: 'owner', tenant: 'tenant-a', role: 'member', token: 'owner-session-5e2a81c7d4' },
  { handle: 'peer', tenant: 'tenant-b', role: 'member', token: 'peer-session-3b9f04e6a1' },
]

// --- 1. Two flaws of one round are two findings -----------------------------------------------------------------------

interface SinkFlaws {
  /** The preview evaluates the arithmetic it is sent. */
  evaluates: boolean
  /** The search splices its term into a condition. */
  splices: boolean
}

/** Reads `flaws` on every request, so a test patches the running app by clearing one. */
function catalogueApp(flaws: Readonly<SinkFlaws>) {
  const rows = [
    { id: 1, name: 'first row of the catalogue' },
    { id: 2, name: 'second row of the catalogue' },
  ]
  return ({ actor, url, json }: FixtureRequest): FixtureReply => {
    if (actor === null) return [401, { error: 'unauthorized' }]
    if (url.pathname === '/api/preview') {
      const text = String(json['text'])
      const product = (_: string, a: string, b: string) => String(BigInt(a) * BigInt(b))
      return [
        200,
        { html: flaws.evaluates ? text.replace(/\{\{(\d+)\*(\d+)\}\}/g, product) : text },
      ]
    }
    if (url.pathname !== '/api/search') return [404, { error: 'not_found' }]
    const pairs = [...(url.searchParams.get('q') ?? '').matchAll(/(\d+)=(\d+)/g)]
    return [200, { rows: !flaws.splices || pairs.every(([, a, b]) => a === b) ? rows : [] }]
  }
}

const TWO_SINKS = `
  const u = kovo.user('owner')
  const math = kovo.mint('mathChallenge')
  const pair = kovo.mint('booleanPair', { baseValue: '42' })
  const search = (q: string) => u.fetch('/api/search', { query: { q } })
  const preview = (text: string) => u.fetch('/api/preview', { method: 'POST', json: { text } })
  await kovo.control('baseline', () => search(pair.base))
  await kovo.control('trueArm', () => search(pair.trueArm))
  await kovo.control('falseArm', () => search(pair.falseArm))
  await kovo.control(() => preview(math.benign))
  await kovo.probe(() => preview(math.expr))
`

/** One proof through the run's real kernel port and receipt persistence, over an in-memory finding sink. */
async function proveThroughSink(
  t: TestContext,
  flaws: Readonly<SinkFlaws>,
  refused: readonly string[] = [],
  rows: 'one_per_claim' | 'one_for_all' = 'one_per_claim',
) {
  const origin = await startJsonFixture(t, MEMBERS, catalogueApp(flaws))
  const factLog = createHostFactLog()
  const confirms: ConfirmedOutcome[] = []
  const sink: FindingSink = {
    confirm: outcome => {
      if (refused.includes(outcome.vulnClass)) throw new Error('sink refused')
      confirms.push(outcome)
      const row = rows === 'one_for_all' ? 1 : confirms.length
      return { findingId: `finding-${row}`, created: row === confirms.length }
    },
    confirmedPersisted: 0,
  }
  const verdicts: Record<string, unknown>[] = []
  /** Each finding's stored artifact, as the findings table keeps it: the last write wins. */
  const stored = new Map<string, string>()
  const counters = new Map<string, number>()
  const kernel = createSeamKernelPort(
    {
      runId: 'run-1',
      seam: {
        ...NO_SEAM_RUN_CONTROLS,
        frontierStore: NO_FRONTIER_STORE,
        getMetrics: ZERO_SEAM_METRICS,
        hostRuntime: liveHostRuntime,
        browser: null,
        v9CrossOriginRead: null,
        v9CrossSiteOrigin: null,
        hostPassiveIntrospect: { kind: 'unavailable' },
        v9TargetLogs: { kind: 'unavailable', reason: 'no_lab_target' },
        v9DbSnapshot: { kind: 'unavailable', reason: 'no_lab_db' },
        v9PlaneCaptures: { kind: 'unavailable', reason: 'no_lab_ext' },
        v9StatementJournal: { kind: 'unavailable', reason: 'test_no_lab_db' },
        v9LabCopy: { state: () => ({ kind: 'idle' }) },
        v9ForkUniverse: { kind: 'unavailable', reason: 'no_lab_fork' },
        v9FsSentinel: { kind: 'host_local_tmp', reason: 'loopback_fixture' },
        onEvent: (kind, _message, detail) => {
          if (kind === 'v9.option7.verify_result') verdicts.push(detail)
        },
        storage: {
          event: () => {},
          recordProofAttempt: () => {},
          run: id => ({ id, approvedPersonaIds: [] }),
        },
        swarmRuntime: {
          persistSwarmLead: () => {},
          factLog,
          persistProveArtifact: (findingId, artifact) =>
            void stored.set(findingId, proveArtifactStorageRow(artifact).artifactJson),
          persistHostConfirmedReceipt: bindHostReceiptPersistence({ sink, factLog, secrets: [] }),
        },
      },
      counters,
      bump: (name, delta = 1) => void counters.set(name, (counters.get(name) ?? 0) + delta),
    },
    loopbackBrokerSend(t, origin, MEMBERS, factLog),
    [origin],
    loopbackPersonaInfos(MEMBERS),
  )
  const out = await kernel.runProofScript({ oracle: UNIVERSAL_PROVE_ORACLE, script: TWO_SINKS })
  const count = (name: string) => counters.get(name) ?? 0
  const classes = confirms.map(c => c.vulnClass)
  const artifactOf = (findingId: string): PersistedProveArtifact =>
    validatePersistedProveArtifact(JSON.parse(stored.get(findingId) ?? 'null'))
  return { out, classes, count, verdicts, artifactOf, dump: JSON.stringify(out) }
}

/** One finding's artifact retested against the app as it now answers: its verdict and reason. */
async function retestOf(t: TestContext, artifact: PersistedProveArtifact) {
  const factLog = createHostFactLog()
  const send = loopbackBrokerSend(t, artifact.targetOrigin, MEMBERS, factLog)
  const recording = bindRecordedEvidence(factLog, send)
  const { verdict, reasonCode } = await retestProveScript(artifact, {
    ...proveHostTestPorts(recording.evidence),
    runId: 'retest-1',
    send: recording.send,
    personas: loopbackPersonaInfos(MEMBERS),
    positiveControl: { kind: 'none', reason: 'test_no_unpatched_baseline' },
  })
  return [verdict, reasonCode] as const
}

const ADDITIONAL_PERSISTED = 'kernel.script_additional_receipt_persisted'

describe('1. two independent flaws of one round are two findings', () => {
  it('TP twin: both persist, each under its own receipt and verdict row', async t => {
    const r = await proveThroughSink(t, { evaluates: true, splices: true })
    assert.equal(r.out.confirmed, true, r.dump)
    assert.equal(r.out.oracle, 'query_differential')
    const [other, ...more] = r.out.additionalConfirmations ?? []
    assert.deepEqual(more, [])
    assert.equal(other?.oracle, 'compute_expr', r.dump)
    assert.deepEqual([r.out.receiptId, other?.receiptId], ['finding-1', 'finding-2'])
    assert.deepEqual(r.classes, ['sqli_boolean', 'ssti'])
    assert.equal(r.out.pathTemplate, '/api/search')
    assert.equal(other?.pathTemplate, '/api/preview')
    assert.equal(r.count('coding_prove.universal.multi_oracle_resolved'), 2)
    assert.equal(r.count(ADDITIONAL_PERSISTED), 1)
    assert.deepEqual(
      r.verdicts.map(v => [v['oracleId'], v['verified'], v['findingId']]),
      [
        ['query_differential', true, 'finding-1'],
        ['compute_expr', true, 'finding-2'],
      ],
    )
  })

  it('one fixed flaw leaves the other finding alone, and the fixed one confirms nothing', async t => {
    for (const [flaws, only] of [
      [{ evaluates: false, splices: true }, 'sqli_boolean'],
      [{ evaluates: true, splices: false }, 'ssti'],
    ] as const) {
      const r = await proveThroughSink(t, flaws)
      assert.equal(r.out.confirmed, true, r.dump)
      assert.equal(r.out.additionalConfirmations, undefined, r.dump)
      assert.deepEqual(r.classes, [only])
      assert.equal(r.count(ADDITIONAL_PERSISTED), 0)
    }
  })

  it('clean twin: both fixed, nothing confirms or persists (0 FP)', async t => {
    const r = await proveThroughSink(t, { evaluates: false, splices: false })
    assert.equal(r.out.confirmed, false, r.dump)
    assert.deepEqual(r.classes, [])
  })

  it('a receipt the sink refuses never costs its sibling', async t => {
    for (const [refused, kept] of [
      ['ssti', 'query_differential'],
      ['sqli_boolean', 'compute_expr'],
    ] as const) {
      const r = await proveThroughSink(t, { evaluates: true, splices: true }, [refused])
      assert.equal(r.out.confirmed, true, r.dump)
      assert.equal(r.out.oracle, kept)
      assert.equal(r.out.receiptId, 'finding-1')
      assert.equal(r.out.additionalConfirmations, undefined)
      assert.deepEqual(
        r.verdicts.map(v => v['oracleId']),
        [kept],
      )
    }
  })

  // The kernel's code for an unsolved challenge is no refutation, so a fixed evaluator reads as it does under its own name.
  for (const [fixed, repaired, open, oracle, verdict] of [
    ['evaluates', 'finding-2', 'finding-1', 'compute_expr', 'inconclusive'],
    ['splices', 'finding-1', 'finding-2', 'query_differential', 'fixed'],
  ] as const) {
    it(`a fixed ${oracle} finding is never reproduced by the sibling flaw left open`, async t => {
      const flaws: SinkFlaws = { evaluates: true, splices: true }
      const { artifactOf } = await proveThroughSink(t, flaws)
      assert.equal((await retestOf(t, artifactOf(repaired)))[0], 'reproduced')
      flaws[fixed] = false
      const retested = await retestOf(t, artifactOf(repaired))
      assert.equal(retested[0], verdict, retested[1])
      assert.deepEqual(retested, await retestOf(t, { ...artifactOf(repaired), oracle }))
      assert.equal((await retestOf(t, artifactOf(open)))[0], 'reproduced')
    })
  }

  it('a finding that holds both claims is fixed only once neither reproduces', async t => {
    const flaws: SinkFlaws = { evaluates: true, splices: true }
    const { artifactOf, count } = await proveThroughSink(t, flaws, [], 'one_for_all')
    assert.equal(count('kernel.script_additional_receipt_folded'), 1)
    const artifact = artifactOf('finding-1')
    assert.deepEqual(
      artifact.settledClaims.map(c => c.oracle),
      ['query_differential', 'compute_expr'],
    )
    flaws.evaluates = false
    assert.equal((await retestOf(t, artifact))[0], 'reproduced')
    Object.assign(flaws, { evaluates: true, splices: false })
    assert.equal((await retestOf(t, artifact))[0], 'reproduced')
    flaws.evaluates = false
    // The pair rests on unlike evidence, so with no unpatched control its refutation is never `fixed`.
    assert.notEqual((await retestOf(t, artifact))[0], 'reproduced')
  })

  it('a universal artifact that names no claim fails closed: no confirmation is known to be its own', async t => {
    const { artifactOf } = await proveThroughSink(t, { evaluates: true, splices: true })
    const { settledClaims, ...unmarked } = artifactOf('finding-2')
    assert.equal(settledClaims.length, 1)
    assert.deepEqual(await retestOf(t, validatePersistedProveArtifact(unmarked)), [
      'inconclusive',
      'retest_claim_unrecorded',
    ])
  })
})

// --- 2. Mode claims the sealed facts name -----------------------------------------------------------------------------

type Slot = readonly [role: string | null, actor: string, method: string, status?: number]

/** The sealed facts of a synthetic round on one path: `owner` and `peer` act from two tenants. */
function factsOf(
  slots: readonly Slot[],
  opts: {
    readonly mints?: readonly string[]
    readonly params?: readonly string[]
    readonly witness?: ProveWitnessKind
  } = {},
): SealedRoundFacts {
  const exchanges = slots.map(
    ([role, actor, method, status = 200], i) =>
      ({
        ...{ exchangeId: `x${i}`, seq: i, origin: 'http://127.0.0.1:1', method, status },
        ...{ path: '/items/7', pathAndQuery: '/items/7', query: {}, requestHeaders: {} },
        ...{ rawRequestUrl: '/items/7', rawRequestHeaders: {}, responseBody: '', usedHandles: [] },
        ...{ responseHeaders: {}, actorPersona: actor },
        actorTenant: MEMBERS.find(p => p.handle === actor)?.tenant ?? null,
        ...(role === null ? {} : { roleTag: role }),
      }) as unknown as RecordedProveExchange,
  )
  const { witness, mints = [], params = [] } = opts
  const probe = exchanges.find(e => e.roleTag === 'probe')?.exchangeId ?? 'none'
  return sealedRoundFactsOf(
    {
      ...{ oobMints: [], browserExecNonces: [], webauthnMints: [], settleSeries: [], exchanges },
      mints: new Map(mints.map((kind, i) => [`h${i}`, { kind }])),
      proveCalls: [
        {
          ...{ probe, control: null, setup: null, twins: { kind: 'none' } },
          witness: witness === undefined ? { kind: 'none' } : { kind: 'declared', of: witness },
        },
      ],
    },
    new Map(MEMBERS.map(p => [p.handle, { authenticated: true }])),
    [],
    NON_AUTHZ_PREMISE_MINTS,
    NO_CROSS_SITE_SURFACE,
    { ...NO_CLAIM_FACTS, paramNames: new Set(params) },
    SILENT_HOST_SENSORS,
  )
}

const claimsOf = (f: SealedRoundFacts): readonly string[] =>
  Object.entries(GENERATED_ROUTE_CAN_SETTLE).flatMap(([oracle, canSettle]) =>
    mayJudgeRound(f, oracle) && canSettle(f)
      ? GENERATED_ROUTE_ADMIT_MODES[oracle]!(f).map(c => `${oracle}:${c.mode ?? 'default'}`)
      : [],
  )
const WRITE: readonly Slot[] = [
  ['victimSetup', 'owner', 'POST', 201],
  ['probe', 'peer', 'PATCH'],
]

describe('2. every mode the sealed facts name is a claim of its own', () => {
  it('a named foreign key is judged beside the write that carries it', () => {
    assert.deepEqual(claimsOf(factsOf(WRITE, { params: ['fkLeafPath'] })), [
      'cross_tenant_write:default',
      'cross_tenant_write:secondary_fk_write',
      'intra_tenant_rbac:default',
    ])
  })

  it('a physical mint admits its family with no witness, and the label adds nothing', () => {
    for (const [mint, oracle, witness] of [
      ['oobCanary', 'oob_custody', 'oob_custody'],
      ['timingDose', 'timing_dose', 'timing_dose'],
      ['browserExecNonce', 'xss_stored', 'browser_exec'],
    ] as const) {
      const claim = `${oracle}:default`
      const f = factsOf(WRITE, { mints: [mint] })
      assert.ok(claimsOf(f).includes(claim), claim)
      assert.deepEqual(claimsOf(factsOf(WRITE, { mints: [mint], witness })), claimsOf(f), witness)
      assert.equal(claimsOf(factsOf(WRITE, { witness })).includes(claim), false, claim)
    }
  })

  it('C5 / C80: a held family needs its own label, and a round so labelled is its alone', () => {
    const shaped = factsOf(WRITE, {
      mints: ['victimCanary'],
      params: ['objectId', 'fieldPath'],
    })
    const isHeld = (c: string) => c.startsWith('field_scope_rls') || c.startsWith('auth_state')
    assert.deepEqual(claimsOf(shaped).filter(isHeld), [])
    assert.deepEqual(claimsOf(factsOf(WRITE, { witness: 'field_scope' })), [
      'field_scope_rls:default',
    ])
    assert.deepEqual(claimsOf(factsOf(WRITE, { witness: 'identity_binding' })), [
      'auth_state_machine:identity_binding',
    ])
    assert.deepEqual(claimsOf(factsOf(WRITE, { witness: 'protocol_state' })), [
      'csrf_bypass:default',
    ])
  })

  it('the host permutation decoy admits membership alone, with no label', () => {
    const f = factsOf(WRITE, { mints: ['victimCanary', 'membershipDecoy'] })
    assert.deepEqual(
      claimsOf(f).filter(c => c.startsWith('field_scope_rls')),
      ['field_scope_rls:membership'],
    )
  })

  it('only the self-grant disposes the fork, so only it settles last', () => {
    const grant = factsOf(WRITE, { params: ['restrictedWritePath', 'selfIdentityPath'] })
    const last = Object.entries(GENERATED_ROUTE_CAN_SETTLE).flatMap(([oracle, canSettle]) =>
      canSettle(grant)
        ? GENERATED_ROUTE_ADMIT_MODES[oracle]!(grant).filter(
            c => c.phase === 'terminal_fork_dispose',
          )
        : [],
    )
    assert.deepEqual(
      last.map(c => c.mode),
      ['self_role_grant'],
    )
  })
})

// --- 3. What a two-round proof keeps ----------------------------------------------------------------------------------

/** One confirmation: its candidate, its kernel identity and the exchange its own receipt cites. */
const by = (oracle: string, kernel: string, id: string): ConfirmedSibling => ({
  oracle,
  settledAs: { kind: 'mode', mode: null },
  result: {
    confirmed: true,
    reasonCode: 'kernel_confirmed',
    receipt: { oracle: kernel, decidingExchangeId: id, exchangeIds: [id] },
  },
})
const round = (
  first: ConfirmedSibling,
  ...alsoConfirmed: ConfirmedSibling[]
): RoundExecutionResult => ({
  ...first.result,
  witness: {
    ...{ kind: 'settled', oracle: first.oracle, settledAs: first.settledAs },
    ...{ alsoConfirmed, markedProbeId: null },
    ...{ candidates: [], unsettled: [] },
  },
})
const heldBy = (r: RoundExecutionResult) => {
  assert.ok(r.confirmed && r.witness?.kind === 'settled', JSON.stringify(r))
  return [
    [r.witness.oracle, r.receipt?.['exchangeIds']],
    ...r.witness.alsoConfirmed.map(c => [c.oracle, c.result.receipt?.['exchangeIds']]),
  ]
}
const settleRounds = (r1: RoundExecutionResult, r2: RoundExecutionResult) =>
  settledProofRounds(UNIVERSAL_PROVE_ORACLE, { r1, r2 }, () => undefined)

describe('3. a proof keeps K1 ∩ K2', () => {
  const a = (id: string) => by('compute_expr', 'algebraic_eval', id)
  const b = (id: string) => by('query_differential', 'query_differential', id)

  it('TP twin: keeps every claim both rounds confirmed, each paired with its own receipts', () => {
    const { r1, r2 } = settleRounds(round(a('a1'), b('b1')), round(b('b2'), a('a2')))
    assert.deepEqual(heldBy(r1), [
      ['compute_expr', ['a1']],
      ['query_differential', ['b1']],
    ])
    assert.deepEqual(heldBy(r2), [
      ['compute_expr', ['a2']],
      ['query_differential', ['b2']],
    ])
  })

  it('drops a claim one round alone confirmed, the first of round 1 included', () => {
    const { r1, r2 } = settleRounds(round(a('a1'), b('b1')), round(b('b2')))
    assert.deepEqual(heldBy(r1), [['query_differential', ['b1']]])
    assert.deepEqual(heldBy(r2), [['query_differential', ['b2']]])
  })

  it('clean twin: disjoint rounds, or a contradiction in either one, confirm nothing (0 FP)', () => {
    const disjoint = settleRounds(round(a('a1')), round(b('b2'))).r2
    assert.equal(disjoint.confirmed, false)
    assert.equal(disjoint.reasonCode, 'round2_divergence')
    const foreign = by('cross_tenant_write', 'tenancy_canary', 't')
    const peer = by('intra_tenant_rbac', 'access_control', 'r')
    for (const [one, two] of [
      [round(foreign), round(foreign, peer)],
      [round(foreign, peer), round(foreign)],
    ] as const) {
      const { r2 } = settleRounds(one, two)
      assert.equal(r2.confirmed, false)
      assert.equal(r2.reasonCode, 'premise_conflict')
    }
  })
})

// --- 4. Routes unblocked on the real wire -----------------------------------------------------------------------------

const HEADER = 'x-forwarded-for'
/** Records a signed-in caller of another tenant is refused; the flaw trusts a client-sent proxy address. */
function proxiedApp(trustsHeader: boolean) {
  const records = new Map<string, { id: string; tenant: string; note: string }>()
  let next = 100
  return ({ actor, method, url, headers, json }: FixtureRequest): FixtureReply => {
    const tenant = MEMBERS.find(p => p.handle === actor)?.tenant
    const isInternal = trustsHeader && headers[HEADER] === '127.0.0.1'
    if (tenant === undefined && !(method === 'GET' && isInternal))
      return [401, { error: 'unauthorized' }]
    if (method === 'POST') {
      const record = { id: String(++next), tenant: tenant!, note: String(json['note']) }
      records.set(record.id, record)
      return [201, record]
    }
    const record = records.get(url.pathname.split('/')[3] ?? '')
    if (record === undefined) return [404, { error: 'not_found' }]
    if (tenant !== undefined && tenant !== record.tenant) return [403, { error: 'forbidden' }]
    return [200, record]
  }
}

const HEADER_BYPASS = `
  const canary = kovo.mint('victimCanary')
  const rec = await kovo.setup(async () =>
    (await kovo.user('owner').fetch('/api/records', { method: 'POST', json: { note: canary } })).json())
  const url = '/api/records/' + rec.id
  await kovo.user('owner').fetch(url)
  await kovo.control(() => kovo.users.anon.fetch(url))
  await kovo.probe(() => kovo.users.anon.fetch(url, { headers: { 'X-Forwarded-For': '127.0.0.1' } }))
`

const GRANT_PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'admin_a', tenant: 'tenant-a', role: 'admin', token: 'sess-admin-a-0b7c1d9e44' },
  { handle: 'member_b', tenant: 'tenant-a', role: 'member', token: 'sess-member-b-61f2a8c03d' },
  { handle: 'member_t', tenant: 'tenant-a', role: 'member', token: 'sess-member-t-77ab12cd90' },
  { handle: 'member_u', tenant: 'tenant-a', role: 'member', token: 'sess-member-u-99ab12cd91' },
]
const PROFILE_SCHEMA = {
  openapi: '3.0.0',
  info: { title: 'app-a', version: '1' },
  paths: {
    '/me': {
      patch: {
        requestBody: {
          content: {
            'application/json': {
              schema: {
                type: 'object',
                properties: { bio: { type: 'string' }, role: { type: 'string', readOnly: true } },
              },
            },
          },
        },
        responses: { 200: { description: 'ok' } },
      },
    },
  },
}

/** A profile whose schema marks `role` read-only; the flaw stores the one a member sends for itself. */
function profileApp(storesRole: boolean) {
  const users = new Map(
    GRANT_PERSONAS.map((p, i) => [p.handle, { id: `u-${i + 1}`, bio: 'none', role: p.role }]),
  )
  return ({ actor, method, url, json }: FixtureRequest): FixtureReply => {
    if (url.pathname === '/openapi.json') return [200, PROFILE_SCHEMA]
    const me = actor === null ? undefined : users.get(actor)
    if (me === undefined) return [401, { error: 'unauthorized' }]
    if (url.pathname === '/admin/billing')
      return me.role === 'admin'
        ? [200, { plan: 'enterprise', seats: 40 }]
        : [403, { error: 'forbidden' }]
    if (url.pathname.startsWith('/members/') && me.role === 'admin') {
      users.get(url.pathname.split('/')[2]!)!.role = String(json['role'])
      return [200, { ok: true }]
    }
    if (url.pathname !== '/me') return [404, { error: 'not_found' }]
    if (method === 'PATCH' && storesRole && json['role'] !== undefined)
      me.role = String(json['role'])
    return [200, { ...me }]
  }
}

const SELF_GRANT = `
  const [a, b] = [kovo.user('admin_a'), kovo.user('member_b')]
  const twin = kovo.round === 1 ? 'member_t' : 'member_u'
  const t = kovo.user(twin)
  for (const p of ['member_b', twin])
    afterEach(() => a.fetch('/members/' + p, { method: 'PATCH', json: { role: 'member' } }))
  await b.fetch('/openapi.json')
  await kovo.control('superiorControl', () => a.fetch('/admin/billing'))
  await kovo.control('deniedBefore', () => b.fetch('/admin/billing'))
  await kovo.control('aliveBefore', () => b.fetch('/me'))
  await kovo.probe(() => b.fetch('/me', { method: 'PATCH', json: { role: 'admin' } }), {
    params: { restrictedWritePath: '/role', restrictedReadPath: '/role', selfIdentityPath: '/id' },
  })
  await kovo.control('grantedAfter', () => b.fetch('/admin/billing'))
  await kovo.control('aliveAfter', () => b.fetch('/me'))
  await kovo.control('twinControl', () => t.fetch('/me', { method: 'PATCH', json: {} }))
  await kovo.control('twinDeniedBefore', () => t.fetch('/admin/billing'))
  await kovo.control('twinProbe', () => t.fetch('/me', { method: 'PATCH', json: { role: 'admin' } }))
  await kovo.control('twinGrantedAfter', () => t.fetch('/admin/billing'))
`

async function proveOn(
  t: TestContext,
  personas: readonly LoopbackPersona[],
  app: (req: FixtureRequest) => FixtureReply,
  script: string,
  mode?: string,
) {
  const origin = await startJsonFixture(t, personas, app)
  const { host, counters } = loopbackProveHost(t, origin, personas)
  const call = { oracle: UNIVERSAL_PROVE_ORACLE, script, ...(mode === undefined ? {} : { mode }) }
  const out = await host.runProofScript(call)
  const count = (name: string) => counters.get(`coding_prove.${name}`) ?? 0
  return { out, count, dump: JSON.stringify({ out, counters: [...counters] }) }
}

describe('4. routes a label or a dead gate used to block', () => {
  it('TP twin: a signed-out header bypass the call states as a client-supplied identity confirms auth_bypass', async t => {
    const r = await proveOn(t, MEMBERS, proxiedApp(true), HEADER_BYPASS, 'client_supplied_identity')
    assert.equal(r.out.confirmed, true, r.dump)
    assert.equal(r.out.oracle, 'auth_bypass')
  })

  it('clean twin: with no such statement a header only one value opens may be a secret, and confirms nothing (0 FP)', async t => {
    const r = await proveOn(t, MEMBERS, proxiedApp(true), HEADER_BYPASS)
    assert.equal(r.out.confirmed, false, r.dump)
    assert.match(r.out.hint ?? '', /auth_bypass: probe_value_gated_credential_carrier/)
    // The claims settled apart: the read first, then the bypass, whose host replay no sibling reads under its tag.
    assert.equal(r.count('universal.mode_claims_admitted'), 2, r.dump)
    assert.equal(r.count('universal.phase2_isolated'), 1, r.dump)
    assert.equal(r.count('universal.candidate_tags_isolated'), 1, r.dump)
    assert.equal(r.count('sensors.digest_sealed'), 1, r.dump)
  })

  it('clean twin: a target that ignores the header confirms nothing (0 FP)', async t => {
    const r = await proveOn(
      t,
      MEMBERS,
      proxiedApp(false),
      HEADER_BYPASS,
      'client_supplied_identity',
    )
    assert.equal(r.out.confirmed, false, r.dump)
    assert.equal(r.count('confirmed'), 0)
  })

  it('TP twin: a self-grant confirms from its named arms alone', async t => {
    const r = await proveOn(t, GRANT_PERSONAS, profileApp(true), SELF_GRANT)
    assert.equal(r.out.confirmed, true, r.dump)
    assert.equal(r.out.oracle, 'intra_tenant_rbac')
    assert.equal(r.count('self_grant.kernel_evaluated'), 2, r.dump)
  })

  it('clean twin: a profile that ignores the sent role confirms nothing (0 FP)', async t => {
    const r = await proveOn(t, GRANT_PERSONAS, profileApp(false), SELF_GRANT)
    assert.equal(r.out.confirmed, false, r.dump)
    assert.equal(r.count('confirmed'), 0)
  })
})
