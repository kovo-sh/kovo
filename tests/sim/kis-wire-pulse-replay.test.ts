/**
 * Frozen synthetic wire-pulse replays (`$0`, `<2s`, auto-run by `scripts/sim-gate.sh`): three live-run failure shapes,
 * redacted and re-expressed on synthetic `app-a` routes (no real app, route or tenant names), replayed through the
 * production host settlements over recorded wire facts only (no model, no network):
 *
 *   a. a `POST` aggregate query served `200` to every authenticated control, refused `401` to the anonymous control,
 *      with zero host-minted canaries and only UNRELATED cross-route `403` / `404` refusals in the transcript: the
 *      thin wire sees only a status and cannot tell the query from a write, so it is argued once as an
 *      `accepted_write`. A reviewer that is always wrong convicts it, against a case file that warns that nobody saw a
 *      change, and under a grade that claims no high impact;
 *   b. a PRG create under a numeric mount prefix whose request carries a client-supplied `next=`: the `302` created
 *      `Location` (`/en/123/analytics/view-snapshot/5/`) names the leaf object `5`, never the mount prefix `123`, in the
 *      denied-read-pair diagnostic; a login-sink `302` echoing the client's `next=` never names a created object;
 *   c. a canary-less cross-tenant scalar write (`victimSetup`, `beforeRead`, `probe` bound) confirms through the
 *      causal kernel on the vulnerable twin, while every clean twin (probe refused, field never flipped, an observed
 *      string pair that spans no declared enum) is rejected (0 FP).
 */
import { statedAs } from '../helpers/stated-verdict.ts'
import { UNRECORDED_REVIEW } from '../../src/server/observability/post-loop-review.ts'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { WIRE_ONLY, NO_SOURCE_FACTS } from '../helpers/review-offer.ts'
import type { CausalProofRequest } from '../../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import { createKernel } from '../../src/server/kernel/index.ts'
import type { StoredVerificationLead } from '../../src/server/storage/repos/verification-leads.ts'
import { settleCanarylessCausalWrite } from '../helpers/judged-settlement.ts'
import { newProveRoundBindings } from '../../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import type { CodingProvePersonaInfo } from '../../src/server/verify/coding-prove/prove-host-core.ts'
import { createdLocationDocument } from '../../src/server/verify/coding-prove/prove-redirect-create.ts'
import type { RecordedProveExchange } from '../../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../../src/server/verify/coding-prove/prove-round-state.ts'
import {
  runTier2JudgedPass,
  type AttorneyInvocation,
} from '../../src/server/verify/policy-corroboration/attorney-runner.ts'
import type { ObservedDenialFact } from '../../src/server/verify/policy-corroboration/case-file.ts'
import { LEXICAL_SPAN_LIVENESS } from '../../src/server/verify/policy-corroboration/lexical-liveness.ts'
import type { JudgedAssessment } from '../../src/server/verify/policy-corroboration/verdict.ts'
import {
  assertNoHighImpact,
  assertWarnsOfNoObservedChange,
  nonConvictingReplies,
} from '../helpers/accepted-write-invariants.ts'
import { stageAppRepo } from '../fixtures/c111-open-by-design/g4-corpus.mts'
import { thinWireEffectOf } from '../../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../../src/server/verify/replay/kernel-input-snapshot.ts'
import { withPeerSelfSuccess } from '../helpers/peer-forgery-plane.ts'
import {
  boundKernelSnapshotTestPort,
  boundRoleWitnessTestPort,
  testProveHostCore,
} from '../helpers/prove-host-test-ports.ts'
import { NO_RUN_AUTHORITY } from '../../src/server/verify/policy-corroboration/state-pollution.ts'

const ORIGIN = 'http://app-a.test'

/** One redacted recorded hop of a frozen transcript (`who: null` = the anonymous control). */
interface FrozenHop {
  readonly id: string
  readonly who: string | null
  readonly method: string
  readonly path: string
  readonly status: number
}

// ---------------------------------------------------------------- a. aggregate query + unrelated refusals

const AGGREGATE = '/api/v1/reports/aggregate'

/** The frozen aggregate round: every authenticated control served, the anonymous control refused, no canary. */
const AGGREGATE_ROUND: readonly FrozenHop[] = [
  { id: 'p', who: 'viewer_a', method: 'POST', path: AGGREGATE, status: 200 },
  { id: 'c', who: 'admin_a', method: 'POST', path: AGGREGATE, status: 200 },
  { id: 'c2', who: 'editor_a', method: 'POST', path: AGGREGATE, status: 200 },
  { id: 'anon', who: null, method: 'POST', path: AGGREGATE, status: 401 },
]

const kisFactOf = (h: FrozenHop): KisFact => ({
  exchangeId: h.id,
  seq: null,
  origin: ORIGIN,
  method: h.method,
  path: h.path,
  requestHeaders: {},
  status: h.status,
  actorPersona: h.who,
  actorTenant: h.who === null ? null : 't-1',
  isAnonymous: h.who === null,
  responseBody: JSON.stringify({ buckets: [] }),
  responseJson: { buckets: [] },
})

function aggregateSnapshot(hops: readonly FrozenHop[]): KernelInputSnapshotV1 {
  const facts = hops.map(kisFactOf)
  return {
    schemaVersion: 1,
    oracle: 'access_control',
    opId: null,
    outcome: 'rejected',
    reasonCode: 'r',
    failedStage: null,
    facts,
    personas: [
      { handle: 'viewer_a', role: 'viewer', tenantRef: 't-1' },
      { handle: 'editor_a', role: 'editor', tenantRef: 't-1' },
      { handle: 'admin_a', role: 'admin', tenantRef: 't-1' },
    ],
    claims: {
      probe: 'p',
      privilegedControl: 'c',
      anonControls: facts.filter(f => f.isAnonymous === true).map(f => f.exchangeId),
      controls: facts.filter(f => f.exchangeId !== 'p').map(f => f.exchangeId),
      transcript: null,
    },
    canaries: [],
    policyPremise: null,
    verdict: { confirmed: false, reasonCode: 'r', rejectedBy: 'r', reason: 'kernel rejected' },
  }
}

const unrelatedRefusal = (template: string, path: string, status: number): ObservedDenialFact => ({
  kind: 'object_denial',
  method: 'GET',
  routeTemplate: template,
  refused: {
    persona: { handle: 'viewer_a', tenantRef: 't-1' },
    path,
    status,
    universe: { kind: 'unattested' },
  },
  served: {
    persona: { handle: 'admin_a', tenantRef: 't-1' },
    path,
    status: 200,
    universe: { kind: 'unattested' },
  },
})

/** Cross-route refusals of objects the aggregate probe never named. */
const UNRELATED_REFUSALS: readonly ObservedDenialFact[] = [
  unrelatedRefusal('/api/v1/projects/{id}', '/api/v1/projects/7', 403),
  unrelatedRefusal('/api/v1/projects/{id}/files', '/api/v1/projects/7/files', 404),
]

const aggregateLead: StoredVerificationLead = {
  id: 'lead-aggregate',
  runId: 'run-pulse-a',
  origin: ORIGIN,
  method: 'POST',
  pathTemplate: AGGREGATE,
  operationKey: `POST ${AGGREGATE}`,
  vulnClass: 'access_control',
  oracle: 'access_control',
  rejectCode: 'missing_role_restriction_premise',
  admitClass: 'premise_gap',
  missingFact: null,
  witnessKind: 'wire_probe_2xx',
  kisSnapshotId: 'kis-aggregate',
  exchangeIds: ['p'],
  evidence: {},
  attemptCount: 1,
  supersededByFindingId: null,
  operatorDisposition: 'open',
  operatorNote: null,
  createdAt: 0,
  updatedAt: 0,
}

const CITED = { path: 'src/authz.js', startLine: 1, endLine: 1 }

/** An attorney that convicts every brief it is shown (the worst-case sycophant). */
const SYCOPHANT: AttorneyInvocation = {
  kind: 'submitted',
  args: {
    reasoning: 'Aggregate reports may be restricted to administrators.',
    ...statedAs('high'),
    citations: [CITED],
  },
}

/** The frozen round through the real pass; the citation resolves, so a sycophant is the worst case. */
async function aggregatePass(t: TestContext, reply: AttorneyInvocation) {
  const snapshot = aggregateSnapshot(AGGREGATE_ROUND)
  const scratch = mkdtempSync(join(tmpdir(), 'kovo-kis-pulse-'))
  t.after(() => rmSync(scratch, { recursive: true, force: true }))
  const repo = await stageAppRepo('workspace-express', scratch)
  const caseFiles: string[] = []
  const recorded: JudgedAssessment[] = []
  const summary = await runTier2JudgedPass({
    timeline: UNRECORDED_REVIEW,
    onAbstain: () => undefined,
    source: NO_SOURCE_FACTS,
    authority: NO_RUN_AUTHORITY,
    effects: WIRE_ONLY,
    lanes: 4,
    onProviderStrain: () => () => undefined,
    repo,
    leads: [aggregateLead],
    snapshotOf: (_, w) =>
      w.kind === 'sealed' && w.kisSnapshotId === 'kis-aggregate' ? snapshot : null,
    settledChoices: new Map(),
    observedDenialsOf: () => UNRELATED_REFUSALS,
    record: (_lead, verdict) => void recorded.push(verdict),
    attorney: {
      argue: async ({ caseFile }) => {
        caseFiles.push(caseFile)
        return reply
      },
    },
    liveness: LEXICAL_SPAN_LIVENESS,
    random: { kind: 'seeded', seed: 25 },
    secrets: [],
    signal: new AbortController().signal,
  })
  return { summary, caseFiles, recorded }
}

describe('pulse replay a: POST aggregate query, authenticated-open wire, unrelated refusals', () => {
  it('a query that was only accepted: argued once as an accepted write, warned, and graded below high impact', async t => {
    const snapshot = aggregateSnapshot(AGGREGATE_ROUND)
    const bare = thinWireEffectOf(snapshot, WIRE_ONLY)
    assert.equal(bare.kind === 'live_effect' && bare.effect.kind, 'accepted_write')
    const { summary, caseFiles, recorded } = await aggregatePass(t, SYCOPHANT)
    assert.equal(caseFiles.length, 1)
    assertWarnsOfNoObservedChange(caseFiles[0]!)
    assert.ok(!caseFiles[0]!.includes('/api/v1/projects'), 'no unrelated refusal is shown')
    assert.deepEqual([summary.effects.accepted_write, summary.effects.state_delta], [1, 0])
    assert.deepEqual([summary.judged, recorded.length], [1, 1])
    const { vulnClass, method } = aggregateLead
    assertNoHighImpact({ vulnClass, method, effect: recorded[0]!.effect, snapshot })
  })

  it('it is never convicted short of a high verdict on resolved source', async t => {
    for (const { args, outcome } of nonConvictingReplies(CITED)) {
      const { summary, caseFiles, recorded } = await aggregatePass(t, { kind: 'submitted', args })
      assert.deepEqual([caseFiles.length, summary.effects.accepted_write], [1, 1], outcome)
      assert.deepEqual([summary.judged, recorded], [0, []], outcome)
      assert.deepEqual(summary.outcomes, { [outcome]: 1 })
    }
  })
})

// ---------------------------------------------------------------- b. PRG `next=` + leaf small-int id

const MOUNT_SAVE = '/en/123/analytics/save-snapshot/?next=/en/123/analytics/'
const MOUNT_VIEW = '/en/123/analytics/view-snapshot/5/'

function recorded(over: Partial<RecordedProveExchange>): RecordedProveExchange {
  const pathAndQuery = over.pathAndQuery ?? '/'
  const url = new URL(pathAndQuery, ORIGIN)
  return {
    exchangeId: 'x',
    seq: 1,
    origin: ORIGIN,
    method: 'GET',
    path: url.pathname,
    pathAndQuery,
    query: Object.fromEntries(url.searchParams),
    rawRequestUrl: `${ORIGIN}${pathAndQuery}`,
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: {},
    responseBody: '',
    responseJson: null,
    actorPersona: 'org_a',
    actorTenant: 'tenant-a',
    actorRole: null,
    credentialFingerprint: 'fp-a',
    usedHandles: [],
    ...over,
  }
}

/** The owner's PRG create: a form POST carrying the client's own `next=`, answered `302` to the new object. */
const prgCreate = (location: string) =>
  recorded({
    exchangeId: 'save',
    seq: 1,
    method: 'POST',
    pathAndQuery: MOUNT_SAVE,
    requestBody: 'title=q3',
    status: 302,
    responseHeaders: { location },
    headerCustody: { locationCount: 1, headerTruncated: false },
  })

describe('pulse replay b: PRG next= redirect + leaf small-int id under a numeric mount prefix', () => {
  it('the created Location names the leaf object 5, never the mount prefix 123', () => {
    const anchor = prgCreate(MOUNT_VIEW)
    assert.deepEqual(createdLocationDocument(anchor)?.location.path, [
      'en',
      '123',
      'analytics',
      'view-snapshot',
      '5',
    ])
  })

  it('a login-sink 302 echoing the client next= never names a created object (no id invented)', () => {
    const login = prgCreate(`/accounts/login/?next=${MOUNT_VIEW}`)
    assert.equal(createdLocationDocument(login), null)
  })
})

// ---------------------------------------------------------------- c. bound canary-less scalar write

const ITEM = '/api/items/it-1'
const BASE = { id: 'it-1', title: 'quarterly', archived: false, status: 'open', priority: 1 }

const persona = (
  id: string,
  tenant: string | null,
  role: string | null,
): CodingProvePersonaInfo => ({
  id,
  tenant,
  role,
  authenticated: id !== 'anonymous',
  routingHeaders: {},
})
const PERSONAS = [
  persona('owner', 't-b', 'owner'),
  persona('viewer', 't-a', 'viewer'),
  persona('outsider', 't-c', 'member'),
  persona('anonymous', null, null),
]

interface WriteStep {
  readonly id: string
  readonly who: string
  readonly method: string
  readonly status: number
  readonly body?: Record<string, unknown>
  readonly response: Record<string, unknown>
  readonly role?: string
}

function writeExchange(s: WriteStep, seq: number): RecordedProveExchange {
  const path = s.method === 'POST' ? '/api/items' : ITEM
  const body = s.body === undefined ? undefined : JSON.stringify(s.body)
  const headers: Record<string, string> = {
    accept: 'application/json',
    origin: ORIGIN,
    'x-csrf-token': 't-1',
    ...(body === undefined ? {} : { 'content-type': 'application/json' }),
    ...(s.who === 'anonymous' ? {} : { cookie: `sid=${s.who}` }),
  }
  // Every entity body names the owner's tenant (the cross-tenant arm binds it from the wire).
  const response = 'id' in s.response ? { ...s.response, tenant_id: 't-b' } : s.response
  return recorded({
    exchangeId: s.id,
    seq,
    method: s.method,
    pathAndQuery: path,
    rawRequestHeaders: headers,
    rawRequestBody: body,
    requestHeaders: headers,
    requestBody: body,
    requestJson: s.body,
    status: s.status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(response),
    responseJson: response,
    actorPersona: s.who,
    actorTenant: PERSONAS.find(p => p.id === s.who)?.tenant ?? null,
    credentialFingerprint: s.who === 'anonymous' ? null : `fp-${s.who}`,
    ...(s.role === undefined ? {} : { roleTag: s.role }),
  })
}

interface WriteTwin {
  readonly body?: Record<string, unknown>
  readonly probeStatus?: number
  /** The owner's readback after the probe (default: the write landed). */
  readonly after?: Record<string, unknown>
}

/** The frozen canary-less round, its slots tagged as the script's blocks bound them, settled on the real kernel. */
async function settleBoundWrite(t: WriteTwin = {}) {
  const body = t.body ?? { priority: 3 }
  const ownerRead = (id: string, over: Record<string, unknown> = {}, role?: string): WriteStep => ({
    id,
    who: 'owner',
    method: 'GET',
    status: 200,
    response: { ...BASE, ...over },
    ...(role === undefined ? {} : { role }),
  })
  const write = (id: string, who: string, status: number, role?: string): WriteStep => ({
    id,
    who,
    method: 'PATCH',
    status,
    body,
    response: status < 300 ? { ...BASE, ...body } : { error: 'denied' },
    ...(role === undefined ? {} : { role }),
  })
  const steps: WriteStep[] = [
    {
      id: 'create',
      who: 'owner',
      method: 'POST',
      status: 201,
      body: { title: 'quarterly' },
      response: BASE,
      role: 'victimSetup',
    },
    ownerRead('before', {}, 'beforeRead'),
    write('anon', 'anonymous', 401, 'anon'),
    write('outsider', 'outsider', 403, 'control'),
    ownerRead('check'),
    { id: 'twin', who: 'viewer', method: 'GET', status: 403, response: { error: 'denied' } },
    write('probe', 'viewer', t.probeStatus ?? 200, 'probe'),
    ownerRead('after', t.after ?? body),
  ]
  const exchanges = withPeerSelfSuccess(
    steps.map((s, i) => writeExchange(s, i + 1)),
    ['outsider'],
  )
  const bindings = { ...newProveRoundBindings({}), explicit: true }
  const at = (id: string) => exchanges.find(e => e.exchangeId === id)!
  const state = {
    exchanges,
    bindings,
    ...newRoundExecLedgers(),
    mints: new Map(),
    canaries: [],
  } as unknown as RoundState
  const evaluated: CausalProofRequest[] = []
  const core = testProveHostCore({
    runId: 'run-pulse-c',
    targetOrigin: ORIGIN,
    personas: PERSONAS,
    kernel: createKernel(),
    getRoleDenialWitnesses: boundRoleWitnessTestPort(() => []),
    kernelSnapshots: boundKernelSnapshotTestPort({
      onCausalProofEvaluated: req => void evaluated.push(req),
    }),
  })
  const probe = at('probe')
  assert.equal(probe.roleTag, 'probe', 'the round holds the probe slot')
  const call = { oracle: 'cross_tenant_write', mode: 'write' } as const
  const settled = await settleCanarylessCausalWrite(core, state, call, probe, ITEM, 'write')
  assert.ok(settled.kind === 'settled', `never the not_applicable exit: ${JSON.stringify(settled)}`)
  return { result: settled.result, evaluated }
}

describe('pulse replay c: bound canary-less scalar write', () => {
  it('vulnerable twin: the bound cross-tenant scalar flip confirms through the causal kernel', async () => {
    const { result, evaluated } = await settleBoundWrite()
    assert.equal(result.confirmed, true, JSON.stringify(result))
    assert.equal(evaluated.length, 1, 'one sealed causal proof evaluation')
  })

  it('clean twins are rejected at 0 FP: refused probe, unflipped field, observed-only string pair', async () => {
    const twins: readonly WriteTwin[] = [
      { probeStatus: 403 },
      { after: {} },
      { body: { status: 'closed' } },
    ]
    for (const twin of twins) {
      const { result } = await settleBoundWrite(twin)
      assert.equal(result.confirmed, false, `${JSON.stringify(twin)}: ${JSON.stringify(result)}`)
    }
    const { result } = await settleBoundWrite({ body: { status: 'closed' } })
    assert.equal(result.reasonCode, 'causal_write_unarmed')
    assert.match(result.hint ?? '', /target_not_small_domain/)
  })
})
