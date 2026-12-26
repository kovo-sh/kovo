/**
 * Rung-1 (<3s, no network): an `explore_unproved` lead (a live authenticated 2xx no prove round sealed) reaches the
 * Tier 2 Judged pass over an in-memory capsule built strictly from the raw broker rows it cites, and the `$0` thin
 * wire admits it ONLY when the probe body decodes to non-empty leaves AND a 401/403 of a DISTINCT same-tenant
 * principal of equal or higher rank is recorded on the very object the probe read (fail closed otherwise, before any
 * attorney call; advisory `ciExitPolicy: 0`).
 */
import { SCRIPTED_SPAN_CLAIMS } from '../scripts/lib/scripted-span-claims.mts'
import { brandPhase1AbortSignal } from '../src/server/core/lifecycle/phase-signals.ts'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { createSeamTrace } from '../src/server/core/ports/run-graph.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { type Tier2AttorneyBinder } from '../src/server/orchestration/run-session-judged.ts'
import { runJudgedPass, type JudgedPassSession } from './helpers/judged-pass.ts'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import { Store } from '../src/server/store.ts'
import type { AttorneyPort } from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import { pinRepoIntake } from '../src/server/verify/policy-corroboration/span-attestor.ts'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { WIRE_ONLY } from './helpers/review-offer.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { rankedAbove } from './helpers/wire-dominance.ts'

const ORIGIN = 'http://app-a.test'

const fact = (over: Partial<KisFact> & Pick<KisFact, 'exchangeId'>): KisFact => ({
  seq: null,
  origin: ORIGIN,
  method: 'GET',
  path: '/api/orgs/o1/invoices/7',
  status: 200,
  actorPersona: 'member',
  actorRole: 'member',
  actorTenant: 'tenant-a',
  isAnonymous: false,
  ...over,
})

const PROBE = fact({ exchangeId: 'x-probe', responseBody: '{"id":7,"total":42}' })
const DENIED = fact({
  exchangeId: 'x-deny',
  status: 403,
  actorPersona: 'member_2',
})

/** The run's reads that rank `member_2` above `member` on the wire. */
const RANKING = rankedAbove(DENIED, PROBE)

const capsule = (
  round: readonly KisFact[],
  controls: readonly string[],
  ranking: readonly KisFact[] = RANKING,
): KernelInputSnapshotV1 => ({
  schemaVersion: 1,
  oracle: 'explore_unproved',
  opId: null,
  outcome: 'rejected',
  reasonCode: null,
  failedStage: null,
  facts: [...round, ...ranking],
  personas: [],
  claims: { probe: 'x-probe', anchor: null, anonControls: [], controls, transcript: null },
  canaries: [],
  policyPremise: null,
  verdict: { confirmed: false, reasonCode: null, rejectedBy: null, reason: 'explore' },
})

describe('thin wire: explore_unproved reads', () => {
  test('admits a decodable 2xx read beside the same-object 403 of a same-tenant peer the wire ranks higher', () => {
    const settled = thinWireEffectOf(capsule([PROBE, DENIED], ['x-deny']), WIRE_ONLY)
    assert.equal(settled.kind, 'live_effect')
    for (const actorRole of ['owner', 'viewer', 'supervisor', null])
      assert.deepEqual(
        thinWireEffectOf(capsule([PROBE, { ...DENIED, actorRole }], ['x-deny']), WIRE_ONLY),
        settled,
        `a config role (${actorRole}) decides nothing`,
      )
  })

  const refusals: Array<[string, KernelInputSnapshotV1]> = [
    ['no denial fact', capsule([PROBE], [])],
    [
      'denial by the probe actor itself',
      capsule([PROBE, { ...DENIED, actorPersona: 'member' }], ['x-deny']),
    ],
    [
      'anonymous denial only',
      capsule([PROBE, { ...DENIED, actorPersona: null, isAnonymous: true }], ['x-deny']),
    ],
    [
      'denial on another object of the operation',
      capsule([PROBE, { ...DENIED, path: '/api/orgs/o1/invoices/8' }], ['x-deny']),
    ],
    [
      'denial of a peer the wire does not rank, whatever its config role',
      capsule([PROBE, { ...DENIED, actorRole: 'owner' }], ['x-deny'], []),
    ],
    ['a 401, a lapsed session', capsule([PROBE, { ...DENIED, status: 401 }], ['x-deny'])],
    [
      'denial in another tenant',
      capsule([PROBE, { ...DENIED, actorTenant: 'tenant-b' }], ['x-deny']),
    ],
    ['a 404, not a 403', capsule([PROBE, { ...DENIED, status: 404 }], ['x-deny'])],
    [
      'denial on another operation',
      capsule([PROBE, { ...DENIED, path: '/api/admin/keys' }], ['x-deny']),
    ],
    ['denial on another method', capsule([PROBE, { ...DENIED, method: 'DELETE' }], ['x-deny'])],
    ['denial not cited as a control', capsule([PROBE, DENIED], [])],
    [
      'probe JSON without leaves',
      capsule([{ ...PROBE, responseBody: '{}', responseJson: {} }, DENIED], ['x-deny']),
    ],
    ['bodyless probe', capsule([{ ...PROBE, responseBody: undefined }, DENIED], ['x-deny'])],
    [
      'cut-marked probe',
      capsule([{ ...PROBE, responseHeaders: { 'x-kovo-truncated': '1' } }, DENIED], ['x-deny']),
    ],
    ['non-2xx probe', capsule([{ ...PROBE, status: 302 }, DENIED], ['x-deny'])],
    [
      'write probe',
      capsule(
        [
          { ...PROBE, method: 'POST' },
          { ...DENIED, method: 'POST' },
        ],
        ['x-deny'],
      ),
    ],
  ]
  for (const [name, snapshot] of refusals)
    test(`fails closed: ${name}`, () => {
      const settled = thinWireEffectOf(snapshot, WIRE_ONLY)
      const expected =
        name === 'non-2xx probe' ? 'probe_not_served' : 'wire_read_lacks_counterparty_data'
      assert.equal(settled.kind === 'refused' && settled.reason, expected)
    })

  test('fails closed: an anonymous probe that was served data makes the object public', () => {
    const anonymous = { ...PROBE, actorPersona: null, isAnonymous: true }
    const settled = thinWireEffectOf(capsule([anonymous, DENIED], ['x-deny']), WIRE_ONLY)
    assert.equal(settled.kind === 'refused' && settled.reason, 'anonymous_public_object')
  })
})

/** One stored broker row as `getExchange` returns it (hash-verified body already resolved). */
interface Row {
  readonly id: string
  readonly path: string
  readonly persona: string | null
  readonly status: number
  readonly body: string
}

const persona = (privilege: 'member') => ({
  roleLabel: privilege,
  privilege,
  tenantRef: 'tenant-a',
  secret: `secret-${privilege}`,
})
const PERSONAS = new Map([
  ['member', persona('member')],
  ['member_2', persona('member')],
]) as unknown as JudgedPassSession['personas']

/** Recorded elsewhere in the run, cited by no lead: `member_2` is served what refuses `member`. */
const RANKING_ROWS: readonly Row[] = [
  { id: 'x-rank-served', path: '/api/audit', persona: 'member_2', status: 200, body: '{"n":3}' },
  { id: 'x-rank-refused', path: '/api/audit', persona: 'member', status: 403, body: '' },
]

async function fixture(
  t: TestContext,
  cited: readonly Row[],
  operatorDisposition: StoredVerificationLead['operatorDisposition'] = 'open',
) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-explore-handoff-'))
  const repo = join(dir, 'repo')
  mkdirSync(join(repo, 'src'), { recursive: true })
  writeFileSync(
    join(repo, 'src/invoices.js'),
    'export const show = (req, res) => res.json(load(req.params.id))\n',
  )
  const git = (...args: string[]) =>
    execFileSync(
      'git',
      ['-C', repo, '-c', 'user.email=qa@kovo.test', '-c', 'user.name=qa', ...args],
      {
        stdio: 'ignore',
      },
    )
  git('init', '-q')
  git('add', '.')
  git('commit', '-qm', 'fixture')
  const storage = new Store(join(dir, 'store'))
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
    env[Symbol.dispose]()
  })
  const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN] })
  const lead: StoredVerificationLead = {
    id: 'lead-explore',
    runId: run.id,
    origin: ORIGIN,
    method: 'GET',
    pathTemplate: '/api/orgs/{id}/invoices/{id}',
    operationKey: 'GET /api/orgs/{id}/invoices/{id}',
    vulnClass: 'explore_unproved',
    oracle: 'explore_unproved',
    rejectCode: null,
    admitClass: 'explore_unproved',
    missingFact: null,
    witnessKind: 'explore_served_2xx',
    kisSnapshotId: null,
    exchangeIds: cited.map(r => r.id),
    evidence: {},
    attemptCount: 1,
    supersededByFindingId: null,
    operatorDisposition,
    operatorNote: null,
    createdAt: 0,
    updatedAt: 0,
  }
  const rows = [...cited, ...RANKING_ROWS]
  const byId = new Map(rows.map(r => [r.id, r]))
  const exchangeOf = (_runId: string, id: string) => {
    const r = byId.get(id)
    if (r === undefined) throw new Error('Broker exchange not found.')
    return {
      id: r.id,
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: r.path,
      personaHandle: r.persona,
      status: r.status,
      reqHeaders: {},
      respHeaders: { 'content-type': 'application/json' },
      sealedBody: { kind: 'complete', text: r.body },
    } as unknown as ReturnType<Store['getExchange']>
  }
  const findingsRepo = new Proxy(storage.findingsRepo, {
    get(target, prop) {
      if (prop === 'listRunBrokerOriginRows')
        return () =>
          rows.map(r => ({
            id: r.id,
            origin: ORIGIN,
            method: 'GET',
            pathAndQuery: r.path,
            personaHandle: r.persona,
            status: r.status,
          }))
      const value: unknown = Reflect.get(target, prop, target)
      return typeof value === 'function'
        ? (value as (...a: unknown[]) => unknown).bind(target)
        : value
    },
  })
  const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
  const recording = new Proxy(storage, {
    get(target, prop) {
      if (prop === 'listVerificationLeadsForRun')
        return (_runId: string, o: { disposition?: string } = {}) =>
          o.disposition === undefined || o.disposition === lead.operatorDisposition ? [lead] : []
      if (prop === 'getExchange') return exchangeOf
      if (prop === 'findingsRepo') return findingsRepo
      if (prop === 'event')
        return (id: string, kind: string, message: string, detail?: Record<string, unknown>) => {
          events.push({ kind, detail: detail ?? {} })
          return target.event(id, kind, message, detail)
        }
      const value: unknown = Reflect.get(target, prop, target)
      return typeof value === 'function'
        ? (value as (...a: unknown[]) => unknown).bind(target)
        : value
    },
  })
  const session: JudgedPassSession = {
    run: storage.run(run.id),
    assignment: { id: 'w-explore' } as JudgedPassSession['assignment'],
    repoDir: repo,
    intakeSnapshotParent: join(dir, 'intake-pins'),
    secrets: [],
    turnSource: 'llm',
    routes: [],
    personas: PERSONAS,
    maxDurationMs: 60_000,
    graph: {
      runtime: liveHostRuntime,
      trace: createSeamTrace(),
      storage: recording,
      signal: brandPhase1AbortSignal(new AbortController().signal),
      backend: null,
      profiles: [],
    },
  }
  return { session, events }
}

const abstainingAttorney = (cases: string[]): Tier2AttorneyBinder => {
  const port: AttorneyPort = {
    spanClaims: SCRIPTED_SPAN_CLAIMS,
    argue: async brief => {
      cases.push(brief.caseFile)
      return { kind: 'no_verdict', detail: 'test attorney declines' }
    },
  }
  return () => ({
    kind: 'bound',
    model: 'scripted',
    port,
    close: async () => undefined,
    spendUsd: () => 0,
  })
}

const SERVED: Row = {
  id: 'x-probe',
  path: '/api/orgs/o1/invoices/7',
  persona: 'member',
  status: 200,
  body: '{"id":7,"total":42}',
}
const REFUSED: Row = {
  id: 'x-deny',
  path: SERVED.path,
  persona: 'member_2',
  status: 403,
  body: '',
}

describe('Judged pass: explore_unproved handoff', () => {
  test('an explore_unproved lead is a Judged slot and its wire capsule reaches the attorney', async t => {
    const { session, events } = await fixture(t, [SERVED, REFUSED])
    const cases: string[] = []
    const pass = runJudgedPass(session, abstainingAttorney(cases))
    assert.ok(pass !== null, 'never skipped as no_open_leads')
    await pass
    assert.equal(
      events.find(e => e.kind === 'policy.tier2_judged.skipped'),
      undefined,
    )
    assert.equal(events.find(e => e.kind === 'policy.tier2_judged.started')?.detail.leads, 1)
    assert.equal(cases.length, 1, 'the gate admitted the capsule to one attorney call')
    assert.doesNotMatch(
      cases[0]!,
      /explore_unproved|no prove round/,
      'the host history stays blind',
    )
  })

  test('an operator Re-verify keeps the lead a Judged slot; a dismissed lead is never argued', async t => {
    const reverify = await fixture(t, [SERVED, REFUSED], 'reverify_requested')
    const cases: string[] = []
    const pass = runJudgedPass(reverify.session, abstainingAttorney(cases))
    assert.ok(pass !== null, 'a reverify_requested lead is never starved as no_open_leads')
    await pass
    assert.equal(
      reverify.events.find(e => e.kind === 'policy.tier2_judged.started')?.detail.leads,
      1,
    )
    assert.equal(cases.length, 1)

    const dismissed = await fixture(t, [SERVED, REFUSED], 'dismissed')
    const none: string[] = []
    assert.equal(runJudgedPass(dismissed.session, abstainingAttorney(none)), null)
    assert.equal(
      dismissed.events.find(e => e.kind === 'policy.tier2_judged.skipped')?.detail.reason,
      'no_open_leads',
    )
    assert.equal(none.length, 0)
  })

  test('fails closed before any attorney call when no distinct-peer 403 is recorded', async t => {
    const { session, events } = await fixture(t, [SERVED, { ...REFUSED, persona: 'member' }])
    const cases: string[] = []
    await runJudgedPass(session, abstainingAttorney(cases))
    assert.equal(cases.length, 0)
    const abstained = events.find(e => e.kind === 'policy.tier2_judged.lead_abstained')!
    assert.equal(abstained.detail.ciExitPolicy, 0)
    assert.match(
      String(abstained.detail.detail),
      /without a policy refusal, on the probed object, of a same-tenant peer/,
    )
  })

  test('fails closed before any attorney call when the probe body has no leaves', async t => {
    const { session } = await fixture(t, [{ ...SERVED, body: '{}' }, REFUSED])
    const cases: string[] = []
    await runJudgedPass(session, abstainingAttorney(cases))
    assert.equal(cases.length, 0)
  })

  test('a cited exchange the run never recorded keeps the lead Tier 3 (no attorney call)', async t => {
    const { session, events } = await fixture(t, [SERVED, REFUSED])
    const missing = { ...session }
    const lead = session.graph.storage.listVerificationLeadsForRun(session.run.id, {
      disposition: 'open',
    })[0]!
    const storage = new Proxy(session.graph.storage, {
      get(target, prop) {
        if (prop === 'listVerificationLeadsForRun')
          return () => [{ ...lead, exchangeIds: [...lead.exchangeIds, 'x-unrecorded'] }]
        const value: unknown = Reflect.get(target, prop, target)
        return typeof value === 'function'
          ? (value as (...a: unknown[]) => unknown).bind(target)
          : value
      },
    })
    const cases: string[] = []
    await runJudgedPass(
      { ...missing, graph: { ...session.graph, storage } },
      abstainingAttorney(cases),
    )
    assert.equal(cases.length, 0)
    assert.equal(
      events.find(e => e.kind === 'policy.tier2_judged.failed'),
      undefined,
    )
  })
})
