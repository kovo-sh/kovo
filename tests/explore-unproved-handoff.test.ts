/**
 * Rung-1 (<3s, no network): an `explore_unproved` lead (a live authenticated 2xx no prove round sealed) reaches the
 * Tier 2 Judged pass over an in-memory capsule built strictly from the raw broker rows it cites, and the `$0` host wire
 * gate admits it ONLY when the probe body decodes to non-empty leaves AND a same-operation 401/403 of a DISTINCT
 * authenticated principal is recorded (fail closed otherwise, before any attorney call; advisory `ciExitPolicy: 0`).
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import {
  startTier2JudgedPass,
  type Tier2AttorneyBinder,
  type Tier2JudgedSession,
} from '../src/server/orchestration/run-session-judged.ts'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import { Store } from '../src/server/store.ts'
import type { AttorneyPort } from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import { pinRepoIntake } from '../src/server/verify/policy-corroboration/span-attestor.ts'
import { checkTier2WireGate } from '../src/server/verify/policy-corroboration/wire-gate.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'http://app-a.test'

const fact = (over: Partial<KisFact> & Pick<KisFact, 'exchangeId'>): KisFact => ({
  seq: null,
  origin: ORIGIN,
  method: 'GET',
  path: '/api/orgs/o1/invoices/7',
  status: 200,
  actorPersona: 'member',
  actorTenant: null,
  isAnonymous: false,
  ...over,
})

const PROBE = fact({ exchangeId: 'x-probe', responseBody: '{"id":7,"total":42}' })
const DENIED = fact({
  exchangeId: 'x-deny',
  path: '/api/orgs/o1/invoices/8',
  status: 403,
  actorPersona: 'viewer',
})

const capsule = (
  facts: readonly KisFact[],
  controls: readonly string[],
): KernelInputSnapshotV1 => ({
  schemaVersion: 1,
  oracle: 'explore_unproved',
  opId: null,
  outcome: 'rejected',
  reasonCode: null,
  failedStage: null,
  facts,
  personas: [],
  claims: { probe: 'x-probe', anchor: null, anonControls: [], controls, transcript: null },
  canaries: [],
  policyPremise: null,
  verdict: { confirmed: false, reasonCode: null, rejectedBy: null, reason: 'explore' },
})

describe('wire gate: explore_unproved reads', () => {
  test('admits a decodable 2xx read with a same-operation distinct-principal 403', () => {
    assert.deepEqual(checkTier2WireGate(capsule([PROBE, DENIED], ['x-deny']), 'not_observed'), {
      ok: true,
    })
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
    ['a 404, not 401/403', capsule([PROBE, { ...DENIED, status: 404 }], ['x-deny'])],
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
      'anonymous probe',
      capsule([{ ...PROBE, actorPersona: null, isAnonymous: true }, DENIED], ['x-deny']),
    ],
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
      const gate = checkTier2WireGate(snapshot, 'not_observed')
      assert.equal(gate.ok, false)
      assert.equal(!gate.ok && gate.reason, 'wire_read_lacks_counterparty_data')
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

async function fixture(t: TestContext, rows: readonly Row[]) {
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
    exchangeIds: rows.map(r => r.id),
    evidence: {},
    attemptCount: 1,
    supersededByFindingId: null,
    operatorDisposition: 'open',
    operatorNote: null,
    createdAt: 0,
    updatedAt: 0,
  }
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
      if (prop === 'listVerificationLeadsForRun') return () => [lead]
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
  const session: Tier2JudgedSession = {
    run: storage.run(run.id),
    assignment: { id: 'w-explore' } as Tier2JudgedSession['assignment'],
    repoDir: repo,
    repoIntake: pinRepoIntake(repo, join(dir, 'intake-pins')),
    secrets: [],
    turnSource: 'llm',
    routes: [],
    personas: new Map(),
    maxDurationMs: 60_000,
    graph: {
      storage: recording,
      signal: new AbortController().signal,
      backend: null,
      profiles: [],
    },
  }
  return { session, events }
}

const abstainingAttorney = (cases: string[]): Tier2AttorneyBinder => {
  const port: AttorneyPort = {
    spanClaims: { kind: 'unwired', reason: 'offline_replay' },
    argue: async brief => {
      cases.push(brief.caseFile)
      return { kind: 'failed', detail: 'test attorney declines' }
    },
  }
  return () => ({
    kind: 'bound',
    network: { kind: 'offline' },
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
  path: '/api/orgs/o1/invoices/8',
  persona: 'viewer',
  status: 403,
  body: '',
}

describe('Judged pass: explore_unproved handoff', () => {
  test('an explore_unproved lead is a Judged slot and its wire capsule reaches the attorney', async t => {
    const { session, events } = await fixture(t, [SERVED, REFUSED])
    const cases: string[] = []
    const pass = startTier2JudgedPass(session, abstainingAttorney(cases))
    assert.ok(pass !== null, 'never skipped as no_open_leads')
    await pass
    assert.equal(
      events.find(e => e.kind === 'policy.tier2_judged.skipped'),
      undefined,
    )
    assert.equal(events.find(e => e.kind === 'policy.tier2_judged.started')?.detail.leads, 1)
    assert.equal(cases.length, 1, 'the gate admitted the capsule to one attorney call')
    assert.ok(
      !cases[0]!.includes('explore_unproved: no prove round'),
      'the host verdict text stays blind',
    )
  })

  test('fails closed before any attorney call when no distinct-principal 401/403 is recorded', async t => {
    const { session, events } = await fixture(t, [SERVED, { ...REFUSED, persona: 'member' }])
    const cases: string[] = []
    await startTier2JudgedPass(session, abstainingAttorney(cases))
    assert.equal(cases.length, 0)
    const abstained = events.find(e => e.kind === 'policy.tier2_judged.lead_abstained')!
    assert.equal(abstained.detail.ciExitPolicy, 0)
    assert.match(String(abstained.detail.detail), /distinct-principal 401\/403/)
  })

  test('fails closed before any attorney call when the probe body has no leaves', async t => {
    const { session } = await fixture(t, [{ ...SERVED, body: '{}' }, REFUSED])
    const cases: string[] = []
    await startTier2JudgedPass(session, abstainingAttorney(cases))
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
    await startTier2JudgedPass(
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
