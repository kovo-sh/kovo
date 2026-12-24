/**
 * PULSE16-2STRIKE S1 (<5s, `$0`): three zero-kernel recall seals, each with its fail-closed twin.
 *
 * 1. `settleOpenGroups`: the settlement phase ending (`ProveSettlementPhaseEndedError`) after a group confirmed keeps
 *    that confirmation (before any confirmation it still propagates); a `commit_first_adoptable` sweep stops at its
 *    first adoptable confirmation, and over a real loopback prove host a same-endpoint confirmation commits before the
 *    prober ever reads a second endpoint's planted row.
 * 2. `sweptVerdictOf`: a host-authored owner-readback round whose own setup the app refused (`setup_rejected_non2xx`
 *    on `/api/records/undefined`) adopts the sweep's kernel-confirmed receipt under the receipt's OWN `pathTemplate`;
 *    two confirmed endpoints, an untemplated confirmation, an agent round or a non-anchor rejection adopt nothing.
 * 3. `spanClaimProbeOf`: the span-claim check sees every host-recorded timeline step (`GET /api/records/7 -> 404`, a
 *    list body `totalCount: 0`) and the probed-object denials the attorney's case file showed, while an
 *    other-object refusal stays apart in `unrelatedObjectDenials` and no unrecorded step is ever invented.
 *
 * Synthetic app (`app-a` style records / notes API), synthetic personas and tokens only.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { after, describe, it, type TestContext } from 'node:test'
import type { HttpMethod } from '../src/domain.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  type AutoMatrixCommit,
  type AutoMatrixSweep,
  type RootCauseGroup,
  type SweepCell,
  settleOpenGroups,
} from '../src/server/verify/coding-prove/prove-auto-matrix.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundExecutionResult } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { ProveSettlementPhaseEndedError } from '../src/server/verify/coding-prove/prove-settlement-clock.ts'
import { sweptVerdictOf } from '../src/server/verify/coding-prove/support/auto-matrix-adoption.ts'
import type {
  CaseParty,
  DefenseCaseDoc,
} from '../src/server/verify/policy-corroboration/case-file.ts'
import {
  SPAN_CLAIM_SYSTEM_PROMPT,
  spanClaimProbeOf,
  spanClaimUserMessageOf,
} from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { custodySeedsOf } from './helpers/planted-seed-custody.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

// ---------------------------------------------------------------------------------------------------------------
// 1. settleOpenGroups: phase end keeps confirmed groups; an adoptable confirmation commits the sweep
// ---------------------------------------------------------------------------------------------------------------

const confirmedAt = (pathTemplate: string): RoundExecutionResult => ({
  confirmed: true,
  pathTemplate,
  reasonCode: 'confirmed',
  receipt: { oracle: 'tenancy_canary', mode: 'read' },
})
const rejectedAt = (
  pathTemplate: string | undefined,
  reasonCode: string,
): RoundExecutionResult => ({
  confirmed: false,
  pathTemplate,
  reasonCode,
})

const cellOn = (rowUrl: string): SweepCell => ({
  persona: 'member_a',
  rowUrl,
  outcome: 'leaked',
  owner: {} as RecordedProveExchange,
  probe: {} as RecordedProveExchange,
  control: null,
})

function openGroups(...urls: string[]): Map<string, RootCauseGroup> {
  return new Map(
    urls.map(url => [
      url,
      { key: url, relation: 'non_outranking', cells: [cellOn(url)], verdict: { kind: 'open' } },
    ]),
  )
}

function counterCore() {
  const counters = new Map<string, number>()
  const core = {
    onCounter: (name: string, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
  } as unknown as ProveHostCore
  return { core, counters }
}

const phaseEnded = () =>
  new ProveSettlementPhaseEndedError('deadline', { kind: 'operator_timeout', budgetMs: 25 })

function settlementOf(
  core: ProveHostCore,
  commit: AutoMatrixCommit,
  outcomes: Map<string, () => RoundExecutionResult>,
) {
  const settledUrls: string[] = []
  return {
    settledUrls,
    settlement: {
      core,
      signal: new AbortController().signal,
      sent: () => 0,
      commit,
      settleOne: async (cell: SweepCell) => {
        settledUrls.push(cell.rowUrl)
        return { kind: 'settled', result: outcomes.get(cell.rowUrl)!() } as const
      },
    },
  }
}

const SETTLE_ALL: AutoMatrixCommit = { kind: 'settle_every_group' }

describe('1a: settleOpenGroups keeps an already-confirmed group when the settlement phase ends', () => {
  it('group A confirmed, group B hits ProveSettlementPhaseEndedError: A stays confirmed, the sweep halts typed', async () => {
    const { core, counters } = counterCore()
    const groups = openGroups('/api/records/7', '/api/notes/9')
    const { settlement } = settlementOf(
      core,
      SETTLE_ALL,
      new Map([
        ['/api/records/7', () => confirmedAt('/api/records/:id')],
        [
          '/api/notes/9',
          () => {
            throw phaseEnded()
          },
        ],
      ]),
    )
    const confirmed: RoundExecutionResult[] = []
    const halt = await settleOpenGroups(settlement, groups, confirmed)
    assert.deepEqual(halt, { kind: 'send_failed', code: 'settlement_clock_deadline' })
    assert.deepEqual(confirmed, [confirmedAt('/api/records/:id')])
    assert.equal(groups.get('/api/records/7')!.verdict.kind, 'settled')
    assert.equal(groups.get('/api/notes/9')!.verdict.kind, 'open', 'closed later as unsettled')
    assert.equal(counters.get('coding_prove.auto_matrix.phase_ended_after_confirmation'), 1)
  })

  it('a phase end before any confirmation propagates (the round keeps its one settlement mapping)', async () => {
    const { core } = counterCore()
    const groups = openGroups('/api/records/7', '/api/notes/9')
    const { settlement } = settlementOf(
      core,
      SETTLE_ALL,
      new Map([
        ['/api/records/7', () => rejectedAt('/api/records/:id', 'probe_denied')],
        [
          '/api/notes/9',
          () => {
            throw phaseEnded()
          },
        ],
      ]),
    )
    await assert.rejects(settleOpenGroups(settlement, groups, []), ProveSettlementPhaseEndedError)
  })

  it('any other error escaping a settlement still propagates even after a confirmation', async () => {
    const { core } = counterCore()
    const groups = openGroups('/api/records/7', '/api/notes/9')
    const { settlement } = settlementOf(
      core,
      SETTLE_ALL,
      new Map([
        ['/api/records/7', () => confirmedAt('/api/records/:id')],
        [
          '/api/notes/9',
          () => {
            throw new Error('host defect')
          },
        ],
      ]),
    )
    await assert.rejects(settleOpenGroups(settlement, groups, []), /host defect/u)
  })
})

describe('1b: commit_first_adoptable short-circuits at the first adoptable confirmation', () => {
  const outcomes = () =>
    new Map([
      ['/api/notes/9', () => confirmedAt('/api/notes/:id')],
      ['/api/records/7', () => confirmedAt('/api/records/:id')],
      ['/api/records/8', () => confirmedAt('/api/records/:id')],
    ])

  it('a non-adoptable confirmation keeps settling; the same-endpoint one commits; later groups stay unsettled', async () => {
    const { core } = counterCore()
    const groups = openGroups('/api/notes/9', '/api/records/7', '/api/records/8')
    const commit: AutoMatrixCommit = {
      kind: 'commit_first_adoptable',
      adoptable: r => r.pathTemplate === '/api/records/:id',
    }
    const { settlement, settledUrls } = settlementOf(core, commit, outcomes())
    const confirmed: RoundExecutionResult[] = []
    const halt = await settleOpenGroups(settlement, groups, confirmed)
    assert.deepEqual(halt, { kind: 'adoption_committed' })
    assert.deepEqual(settledUrls, ['/api/notes/9', '/api/records/7'])
    assert.equal(confirmed.length, 2)
    assert.equal(groups.get('/api/records/8')!.verdict.kind, 'open')
  })

  it('settle_every_group settles every open group', async () => {
    const { core } = counterCore()
    const groups = openGroups('/api/notes/9', '/api/records/7', '/api/records/8')
    const { settlement, settledUrls } = settlementOf(core, SETTLE_ALL, outcomes())
    assert.equal(await settleOpenGroups(settlement, groups, []), null)
    assert.equal(settledUrls.length, 3)
  })
})

// Over a real loopback prove host: the same-endpoint confirmation commits before the second endpoint is swept.

interface Persona {
  readonly tenant: string
  readonly role: string
  readonly token: string
}
interface Row {
  readonly owner: string
  readonly path: string
  readonly marker: string
}
const markerOf = (i: number) => `kovo_tc_P16s1CoMmIt${String(i).padStart(2, '0')}Qw7e2Rt9Yu4Io`

async function startApp(
  t: Pick<TestContext, 'after'>,
  personas: Record<string, Persona>,
  rows: readonly Row[],
  seen: string[],
) {
  const byPath = new Map(rows.map(r => [r.path, r]))
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const session = String(req.headers['x-custom-session'] ?? '')
    const actor = Object.entries(personas).find(([, p]) => p.token === session)
    const url = new URL(req.url ?? '/', 'http://loopback')
    seen.push(`${actor?.[0] ?? 'anonymous'} ${url.pathname}`)
    const json = (status: number, val: unknown) => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(val))
    }
    if (actor === undefined) return json(401, { error: 'unauthorized' })
    const row = byPath.get(url.pathname)
    if (row === undefined) return json(404, { error: 'not_found' })
    // No tenant check at all: every signed-in persona reads every row.
    return json(200, { id: url.pathname.split('/').at(-1), note: row.marker })
  })
  return listener.origin
}

function proveHost(origin: string, personas: Record<string, Persona>, rows: readonly Row[]) {
  const ids = Object.keys(personas)
  const markersOf = (id: string) => rows.filter(r => r.owner === id).map(r => r.marker)
  const resolved = (id: string): ResolvedPersona =>
    ({
      id: `persona-${id}`,
      handle: id,
      roleLabel: `${personas[id]!.role}:${personas[id]!.tenant}`,
      tenantRef: personas[id]!.tenant,
      originAllowlist: [origin],
      authKind: 'header',
      headerName: 'X-Custom-Session',
      secret: personas[id]!.token,
      canaryMarkers: markersOf(id),
      session: { headerType: 'header', value: personas[id]!.token, adapterUsed: 'static' },
    }) as ResolvedPersona
  const grant: Grant = {
    origin,
    tier: 2,
    allowLocalLab: true,
    maxRpsPerOrigin: 1000,
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas: new Map(ids.map(id => [id, resolved(id)])),
    secrets: ids.map(id => ({ value: personas[id]!.token, placeholder: `[redacted:${id}]` })),
  }
  const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  disposers.push(() => broker.closeTransport())
  const factLog = new HostFactLog()
  const recordedIds = new Set<string>()
  const counters = new Map<string, number>()
  let seq = 0
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    runId: 'run-pulse16-s1-commit',
    targetOrigin: origin,
    send: async (actor, req, signal) => {
      const url = new URL(req.url)
      const brokerReq: BrokerHttpRequest = {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        origin: url.origin,
        method: req.method.toUpperCase() as HttpMethod,
        pathAndQuery: `${url.pathname}${url.search}`,
        headers: { ...(req.headers ?? {}) },
        ...(req.body !== undefined ? { body: req.body } : {}),
        ...(actor === 'anonymous' ? {} : { persona: actor }),
      }
      const ex = await broker.executeHttp(brokerReq, grant, signal)
      const exchangeId = `p16-s1:x${++seq}`
      factLog.recordBrokerExchange(exchangeId, brokerReq, ex)
      recordedIds.add(exchangeId)
      return {
        status: ex.status,
        headers: { ...ex.respHeaders, 'x-kovo-exchange-id': exchangeId },
        body: ex.body,
      }
    },
    personas: attestedPersonas(
      ids.map(id => ({
        id,
        tenant: personas[id]!.tenant,
        role: personas[id]!.role,
        authenticated: true,
        ...custodySeedsOf(markersOf(id)),
        routingHeaders: {},
      })),
    ),
    onCounter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
  })
  return { host, counters }
}

describe('1c: loopback: a same-endpoint confirmation commits the auto-matrix before another endpoint is swept', () => {
  it('member_a misses /api/records/8; the /api/records/7 group confirms and /api/notes/9 is never probed', async t => {
    const personas = {
      member_a: { tenant: 'team-a', role: 'member', token: 'sess-member-a-3f9c0e12' },
      member_b: { tenant: 'team-b', role: 'member', token: 'sess-member-b-7a41d6b5' },
    }
    const rows: Row[] = [
      { owner: 'member_b', path: '/api/records/7', marker: markerOf(0) },
      { owner: 'member_b', path: '/api/notes/9', marker: markerOf(1) },
    ]
    const seen: string[] = []
    const origin = await startApp(t, personas, rows, seen)
    const { host, counters } = proveHost(origin, personas, rows)
    const script = [
      `kovo.bind({ victimSetup: await kovo.http('member_b', { url: '/api/records/7' }) })`,
      `await kovo.http('member_b', { url: '/api/notes/9' })`,
      `await kovo.diff({ probe: () => kovo.http('member_a', { url: '/api/records/8' }) })`,
    ].join('\n')
    const out = await host.runProofScript({ oracle: 'tenancy_canary', mode: 'read', script })
    const counter = (name: string) => counters.get(`coding_prove.auto_matrix.${name}`) ?? 0
    const detail = `${JSON.stringify(out.hint ?? '')} ${JSON.stringify([...counters])}`
    assert.ok(counter('triggered') >= 1, detail)
    assert.ok(counter('adopted') >= 1, detail)
    assert.ok(counter('truncated.adoption_committed') >= 1, detail)
    assert.ok(seen.includes('member_a /api/records/7'), detail)
    assert.ok(!seen.includes('member_a /api/notes/9'), `the second endpoint was swept: ${detail}`)
    assert.equal(out.confirmed, true, detail)
  })
})

// ---------------------------------------------------------------------------------------------------------------
// 2. sweptVerdictOf: an owner-anchor-unbound host-authored round adopts its sweep's one-endpoint confirmation
// ---------------------------------------------------------------------------------------------------------------

function sweptOf(
  confirmed: readonly RoundExecutionResult[],
  rejected: readonly RoundExecutionResult[] = [],
): Extract<AutoMatrixSweep, { kind: 'swept' }> {
  return {
    kind: 'swept',
    confirmed,
    rejected,
    reading: { wire: 'wire_leak', summary: '', leakCells: [] },
  }
}

describe('2: sweptVerdictOf adopts a kernel-confirmed receipt under its own pathTemplate', () => {
  const setupRefused = rejectedAt('/api/records/:id', 'setup_rejected_non2xx')
  const notes = confirmedAt('/api/notes/:id')

  it('explore_auto_matrix + setup_rejected_non2xx on /api/records/undefined: the /api/notes/:id receipt stands verbatim', () => {
    const { core, counters } = counterCore()
    const out = sweptVerdictOf(
      core,
      setupRefused,
      sweptOf([notes]),
      'adopt_same_endpoint_read',
      true,
    )
    assert.equal(out, notes, 'the representative verbatim (its own template + kernel receipt)')
    assert.equal(out.pathTemplate, '/api/notes/:id', 'never re-labelled onto /api/records/:id')
    assert.deepEqual(out.receipt, { oracle: 'tenancy_canary', mode: 'read' })
    assert.equal(
      counters.get('coding_prove.auto_matrix.own_endpoint_adopted.setup_rejected_non2xx'),
      1,
    )
  })

  it('a same-endpoint confirmation still wins over any other endpoint', () => {
    const { core } = counterCore()
    const records = confirmedAt('/api/records/:id')
    const out = sweptVerdictOf(
      core,
      setupRefused,
      sweptOf([notes, records]),
      'adopt_same_endpoint_read',
      true,
    )
    assert.equal(out, records)
  })

  it('fails closed: two confirmed endpoints, an untemplated confirmation, an agent round, a non-anchor rejection', () => {
    const { core, counters } = counterCore()
    const two = sweptOf([notes, confirmedAt('/api/files/:id')])
    assert.equal(
      sweptVerdictOf(core, setupRefused, two, 'adopt_same_endpoint_read', true),
      setupRefused,
    )
    const untemplated = sweptOf([notes, { ...notes, pathTemplate: undefined }])
    assert.equal(
      sweptVerdictOf(core, setupRefused, untemplated, 'adopt_same_endpoint_read', true),
      setupRefused,
    )
    assert.equal(counters.get('coding_prove.auto_matrix.own_endpoint_adoption_ambiguous'), 2)
    // An agent's own round (no host-authored provenance) never adopts another route's confirmation.
    const one = sweptOf([notes])
    assert.equal(
      sweptVerdictOf(core, setupRefused, one, 'adopt_same_endpoint_read', false),
      setupRefused,
    )
    // A round whose own settlement judged a claim (a real kernel rejection) keeps it.
    const judged = rejectedAt('/api/records/:id', 'control_also_served')
    assert.equal(sweptVerdictOf(core, judged, one, 'adopt_same_endpoint_read', true), judged)
    // A summary-only (write) round never adopts anything.
    assert.equal(sweptVerdictOf(core, setupRefused, one, 'summary_only', true), setupRefused)
  })
})

// ---------------------------------------------------------------------------------------------------------------
// 3. spanClaimProbeOf: the host-recorded timeline and probed-object denials the attorney saw
// ---------------------------------------------------------------------------------------------------------------

const party = (persona: string, tenant: string): CaseParty => ({
  persona,
  tenant,
  role: 'member',
  rank: 'member',
  roleLabel: null,
})
const P1 = party('P1', 'T1')
const P2 = party('P2', 'T2')

const leadDoc: DefenseCaseDoc = {
  contract: 'tenancy_canary read',
  operation: 'GET /api/records/:id',
  actor: P1,
  counterparty: P2,
  timeline: [
    {
      step: 1,
      exchangeId: 'x1',
      method: 'GET',
      path: '/api/records/5',
      status: 200,
      diverged: null,
    },
    {
      step: 2,
      exchangeId: 'x2',
      method: 'GET',
      path: '/api/records/7',
      status: 404,
      diverged: null,
    },
    { step: 3, exchangeId: 'x3', method: 'GET', path: '/api/records', status: 200, diverged: null },
    {
      step: 4,
      exchangeId: 'x4',
      method: 'GET',
      path: '/api/records/5',
      status: 200,
      diverged: null,
    },
  ],
  exchanges: [
    { step: 4, slot: 'probe', party: P1, status: 200, body: { kind: 'full', text: '{"id":5}' } },
    { step: 2, slot: 'other', party: P1, status: 404, body: { kind: 'full', text: '{"error":1}' } },
    { step: 1, slot: 'setup', party: P2, status: 200, body: { kind: 'full', text: '{"id":5}' } },
    {
      step: 3,
      slot: 'baseline',
      party: P1,
      status: 200,
      body: { kind: 'full', text: '{"items":[],"totalCount":0}' },
    },
  ],
  observedDenials: [
    {
      outcome: 'refused',
      objectRelation: 'unrelated_object',
      refusedRank: 'self',
      operation: 'GET /api/teams/:id/roster',
      refused: { party: P1, path: '/api/teams/3/roster', status: 403 },
      served: { party: P2, path: '/api/teams/3/roster', status: 200 },
    },
    {
      outcome: 'refused',
      objectRelation: 'probed_object',
      refusedRank: 'self',
      operation: 'PATCH /api/records/:id',
      refused: { party: P1, path: '/api/records/5', status: 403 },
      served: { party: P2, path: '/api/records/5', status: 200 },
    },
  ],
}

describe('3: spanClaimProbeOf carries the host-recorded timeline and probed-object denials', () => {
  it('the cited GET /api/records/7 -> 404 and totalCount: 0 exchanges are on the probe, in step order', () => {
    const probe = spanClaimProbeOf(leadDoc)!
    assert.equal(probe.path, '/api/records/5')
    assert.deepEqual(
      probe.timeline.map(s => `${s.step} ${s.slot} ${s.method} ${s.path} -> ${s.status}`),
      [
        '1 setup GET /api/records/5 -> 200',
        '2 other GET /api/records/7 -> 404',
        '3 baseline GET /api/records -> 200',
        '4 probe GET /api/records/5 -> 200',
      ],
    )
    assert.deepEqual(probe.timeline[2]!.body, {
      kind: 'full',
      text: '{"items":[],"totalCount":0}',
    })
    assert.deepEqual(
      probe.probedObjectDenials.map(d => d.operation),
      ['PATCH /api/records/:id'],
    )
    // The check's one user message carries those exact recorded facts.
    const message = spanClaimUserMessageOf({
      review: { kind: 'sealed_effect' },
      scope: 'access_control',
      violationCase: 'GET /api/records/7 -> 404 for the actor, and the list shows totalCount: 0',
      steelmanDefense: '',
      platformGlobalAuthority: 'none' as const,
      executedBranchData: 'tenant_private_or_state_change' as const,
      executedBranchPolicy: 'restricted_or_bypassed',
      restrictionBasis: 'same_entity_read_restricted',
      requirementBasis: 'executable_production_code',
      citedSpans: [],
      probe,
      postRunExchanges: [],
    })
    assert.ok(message.includes('"path": "/api/records/7"') && message.includes('"status": 404'))
    assert.ok(message.includes('totalCount'))
    assert.match(SPAN_CLAIM_SYSTEM_PROMPT, /timeline/u)
    assert.match(SPAN_CLAIM_SYSTEM_PROMPT, /probedObjectDenials/u)
  })

  it('an other-object refusal stays in unrelatedObjectDenials only; the conflation rule stays in the prompt', () => {
    const probe = spanClaimProbeOf(leadDoc)!
    assert.deepEqual(
      probe.unrelatedObjectDenials.map(d => d.refused.path),
      ['/api/teams/3/roster'],
    )
    assert.ok(!probe.probedObjectDenials.some(d => d.objectRelation === 'unrelated_object'))
    assert.ok(!probe.timeline.some(s => s.path.includes('/api/teams')))
    assert.match(
      SPAN_CLAIM_SYSTEM_PROMPT,
      /treats a refusal in unrelatedObjectDenials as a denial on the probed object/u,
    )
    assert.match(SPAN_CLAIM_SYSTEM_PROMPT, /cites an exchange the PROBE\s+does not record/u)
  })

  it('never invents a step: a timeline row without its exchange row is dropped; no probe row -> null', () => {
    const extra = {
      ...leadDoc,
      timeline: [
        ...leadDoc.timeline,
        {
          step: 9,
          exchangeId: 'x9',
          method: 'GET',
          path: '/api/records/9',
          status: 404,
          diverged: null,
        },
      ],
    }
    assert.ok(!spanClaimProbeOf(extra)!.timeline.some(s => s.step === 9))
    const noProbe = { ...leadDoc, exchanges: leadDoc.exchanges.filter(r => r.slot !== 'probe') }
    assert.equal(spanClaimProbeOf(noProbe), null)
  })
})
