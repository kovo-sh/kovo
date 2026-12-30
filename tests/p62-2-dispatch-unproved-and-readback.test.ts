/**
 * Recorded host facts name the next prove (< 10s, `$0`, no internal mocks):
 *   (a) the Root's footer names every unproved item `DELETE` whose collection answered `403`; `anchored_dirs` stays a
 *       number and `finish_scan` is never held for either;
 *   (b) a refused `intra_tenant_rbac` probe names the other personas the host saw answered `2xx` on the operation;
 *   (c) a served same-tenant write nobody else read around carries the SDK script that witnesses it, and that script,
 *       run as printed, seals the `state_delta` the Tier 2 review admits.
 */
import assert from 'node:assert/strict'
import { describe, it, test, type TestContext } from 'node:test'
import { legacyDialectsIn } from '../scripts/static-invariants/no-legacy-sdk-dialect-in-docs.mts'
import { classifyProveOutcome } from '../src/server/core/coverage/prove-outcome-classifier.ts'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import {
  RootOrchestrator,
  type RootOrchestrationHost,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import { createRoleWitnessPort } from '../src/server/engine/coding-swarm/seam-role-witness-port.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { WorkerTurnShape } from '../src/server/engine/coding-swarm/worker-turn-shape.ts'
import { LiveRoleDenialLedger } from '../src/server/engine/live-role-denial-ledger.ts'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import { ONE_WORKSPACE, proveOnForks, useAuthzLoopbackHost } from './helpers/authz-core-loopback.ts'
import { emptySurfaceHost } from './helpers/root-surface-host.ts'
import {
  loopbackProveHost,
  startJsonFixture,
  type FixtureReply,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'
import { moneyLeft } from './helpers/main-part-money.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
useAuthzLoopbackHost()

const A = 'http://app-a.test'
const B = 'http://app-b.test'
const NOW = 1_000_000

/** A Root over the real surface ledger and adapter, on a checkout with `dirs` no anchor names. */
function rootOver(dirs: readonly string[]) {
  const ledger = new RunSurfaceLedger()
  const adapter = new RunSurfaceAdapter({
    target: A,
    ledger,
    counter: () => {},
    personas: ['alice', 'bob'].map(id => ({ id, authenticated: true })),
    onAnomaly: () => {},
  })
  let n = 0
  const refuse = (path: string, origin = A, method = 'GET'): void => {
    const id = `ex-${++n}`
    const by = { exchangeId: id, persona: 'bob', authenticated: true, status: 403 }
    const round = {
      workerId: 'w1',
      roundId: id,
      liveExemplar: null,
      locationTemplate: null,
      wireObservedServedIdParams: [],
      attestedOwners: [],
    }
    const universe = { kind: 'canonical' } as const
    const sent = ledger.recordExchange({ origin, method, path, ...by, ...round, universe })
    assert.equal(sent.kind, 'recorded')
  }
  const host: RootOrchestrationHost = {
    launch: () => {},
    isRunning: () => false,
    stopWorker: () => 'not_running',
    activeChildren: () => 0,
    uncollectedReports: () => 0,
    provesRun: () => ({ authz: 0, nonAuthz: 0 }),
    confirmed: () => ({ authz: 0, nonAuthz: 0 }),
    unresolvedTransportErrorProves: () => 0,
    repeatedRejectClasses: () => [],
    proveRejects: () => ({
      split: { notApplicable: 0, noRound: 0, hostUnarmed: 0, kernelOpen: 0, transient: 0 },
    }),
    forbiddenShare: () => ({ forbidden: 0, sends: 0 }),
    authenticatedPersonaSends: () => [],
    personaExchanges: () => [],
    ...emptySurfaceHost(),
    liveSourceDirs: () => ({ kind: 'listed', dirs: new Set(dirs) }),
    surfaceTally: () => adapter.tally(),
    spendUsd: () => 4,
    mainPartMoney: () => moneyLeft(10, 4),
    elapsedSec: () => 60,
    counter: () => {},
  }
  const root = new RootOrchestrator({
    cfg: {
      budgetUsd: 10,
      deadlineMs: NOW + 1_260_000,
      concurrencyTopology: { explicitOverride: 2 },
    },
    board: new SwarmBoard(() => {}),
    host,
    rootId: 'root',
    hostMemory: { memAvailableBytes: 64 * 1024 ** 3, standbyReserveBytes: 0 },
    leadPacket: () => null,
    now: () => NOW,
  })
  return { adapter, refuse, root }
}

describe('(a) the Root footer names each unproved DELETE beside a refused collection', () => {
  const KEY = 'unproved_delete_beside_collection_403'

  it('lists every operation, however many, beside a scalar anchored_dirs', () => {
    const dirs = Array.from({ length: 30 }, (_, i) => `src/area${'x'.repeat(i)}/`)
    const { adapter, refuse, root } = rootOver(dirs)
    assert.ok(!root.hostFacts().includes(KEY), root.hostFacts())
    const sets = Array.from({ length: 40 }, (_, i) => `/set${'x'.repeat(i)}`)
    adapter.declareSource(sets.map(s => ({ method: 'DELETE', pathTemplate: `${s}/{id}` })))
    for (const set of sets) refuse(set)
    const footer = root.hostFacts()
    const ops = sets.map(s => `DELETE ${s}/:id`).join('; ')
    assert.ok(footer.includes(` ${KEY}=40 [${ops}] `), footer)
    assert.match(footer, / anchored_dirs=0\/30 /)
    assert.ok(!footer.includes('src/area'), footer)
  })

  it('tells one operation on two origins apart', () => {
    const { refuse, root } = rootOver([])
    for (const origin of [A, B]) {
      refuse('/keys/7', origin, 'DELETE')
      refuse('/keys', origin)
    }
    const named = `DELETE /keys/:id @${A}; DELETE /keys/:id @${B}`
    assert.ok(root.hostFacts().includes(` ${KEY}=2 [${named}] `), root.hostFacts())
  })

  it('finish_scan is accepted on call #1 with such a row open', async () => {
    const { adapter, refuse, root } = rootOver(['src/'])
    adapter.declareSource([{ method: 'DELETE', pathTemplate: '/keys/{id}' }])
    refuse('/keys')
    assert.ok(root.hostFacts().includes(`${KEY}=1 [DELETE /keys/:id]`), root.hostFacts())
    const args = { disposition: 'inconclusive', summary: 'done' }
    const call = { name: 'finish_scan', arguments: JSON.stringify(args) }
    const answered = await root.dispatch({ id: 'f', type: 'function', function: call })
    assert.deepEqual(answered, { kind: 'finished', ...args })
  })
})

const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'owner', tenant: 'org-a', role: 'owner', token: 'tok-owner-p62-4be1' },
  { handle: 'mia', tenant: 'org-a', role: 'member', token: 'tok-mia-p62-97cd' },
  { handle: 'eve', tenant: 'org-a', role: 'viewer', token: 'tok-eve-p62-51ab' },
]
const SETTINGS = '/api/workspace/settings'

/** Mia's refused settings write behind the owner's control; `earlier` runs first, `run` is what the ledger holds. */
async function refusedRound(
  t: TestContext,
  earlier: string,
  run: readonly { readonly persona: string; readonly path: string; readonly status: number }[],
  transcript: 'complete' | 'truncated' = 'complete',
) {
  const origin = await startJsonFixture(t, PERSONAS, ({ actor, url }): FixtureReply => {
    if (actor === null) return [401, { error: 'unauthenticated' }]
    if (url.pathname !== SETTINGS) return [404, { error: 'not_found' }]
    return actor === 'mia' ? [403, { error: 'forbidden' }] : [200, { id: 'ws_1', title: 'draft' }]
  })
  const ledger = new LiveRoleDenialLedger({})
  run.forEach(({ persona, path, status }, i) =>
    ledger.recordExchange({
      exchangeId: `run-${i}`,
      ...{ origin, method: 'PUT', pathAndQuery: path, status, credKey: persona, tenant: 'org-a' },
      dispatchedAfter: 0,
      responseBody: '{"id":"ws_1"}',
      session: { kind: 'unattested' },
      hostOrder: { kind: 'unsequenced' },
    }),
  )
  if (transcript === 'truncated') ledger.markOriginTruncated(origin)
  const { host } = loopbackProveHost(t, origin, PERSONAS, {
    getRoleDenialWitnesses: createRoleWitnessPort(ledger),
  })
  const script = `
  const put = who => kovo.user(who).fetch('${SETTINGS}', { method: 'PUT', json: { title: 'x' } })
  ${earlier}
  await kovo.control('privilegedControl', () => put('owner'))
  await kovo.probe(() => put('mia'))
`
  const out = await host.runProofScript({ oracle: 'intra_tenant_rbac', script })
  const dump = JSON.stringify(out)
  assert.equal(out.reasonCode, 'probe_not_ok_or_empty_data', dump)
  assert.equal(classifyProveOutcome(out), 'enforced_control', dump)
  return out.hint ?? ''
}

describe('(b) an enforced control names the other personas observed served', () => {
  const OWNER = "owner role=owner tenant=org-a (this round's control)"
  const EVE = 'eve role=viewer tenant=org-a'
  const NEXT = 'probe this operation as eve next, not as mia again'

  test('a persona the run answered 2xx on the operation', async t => {
    const hint = await refusedRound(t, '', [{ persona: 'eve', path: SETTINGS, status: 200 }])
    assert.ok(hint.includes(`observed_2xx_on_operation=[${OWNER}; ${EVE}]`), hint)
    assert.ok(hint.includes(NEXT), hint)
    assert.deepEqual(legacyDialectsIn(hint), [])
  })

  test('a persona the round itself served', async t => {
    const hint = await refusedRound(t, `await put('eve')`, [])
    assert.ok(hint.includes(NEXT), hint)
  })

  test('a persona served beside a recorded denial, though the run transcript was cut', async t => {
    const pair = [
      { persona: 'eve', path: SETTINGS, status: 200 },
      { persona: 'mia', path: SETTINGS, status: 403 },
    ]
    const hint = await refusedRound(t, '', pair, 'truncated')
    assert.ok(hint.includes(NEXT), hint)
  })

  test('a refused persona, or one served elsewhere, is never named', async t => {
    const hint = await refusedRound(t, '', [
      { persona: 'eve', path: SETTINGS, status: 403 },
      { persona: 'eve', path: '/api/other', status: 200 },
    ])
    assert.ok(hint.includes(`observed_2xx_on_operation=[${OWNER}]`), hint)
    assert.ok(!hint.includes('eve'), hint)
  })
})

const REPORT = '/api/reports/rep_plan'
const PLANT = `await kovo.setup(() => kovo.user('olga').fetch('/api/reports', { method: 'POST', json: { note: 'plan', slug: 'rep_plan' } }))`
const RECIPE = 'missing_superior_readback'

/** One same-tenant write of the member, which the app serves to everybody, and the review's reading of its capsule. */
async function memberWrite(script: string) {
  const { out, rows, why } = await proveOnForks({
    ...{ oracle: 'intra_tenant_rbac', tenants: ONE_WORKSPACE, guard: 'none', script },
  })
  assert.equal(out.confirmed, false, why)
  assert.equal(out.reasonCode, 'effect_policy_open', why)
  const capsule = rows.at(-1)?.snapshot
  assert.ok(capsule, why)
  const scope = { runId: 'stored', port: { kind: 'wire_only' } } as const
  return { hint: out.hint ?? '', read: thinWireEffectOf(capsule, scope), why }
}

describe('(c) a served same-tenant write names the superior readback that witnesses it', () => {
  test('the printed script, run with its URL and body filled in, seals a state_delta', async () => {
    const blind = await memberWrite(`${PLANT}
await kovo.probe(() => kovo.user('mia').fetch('${REPORT}', { method: 'PATCH', json: { note: 'edited' } }))`)
    assert.notEqual(blind.read.kind, 'live_effect', blind.why)
    assert.ok(blind.hint.includes(RECIPE), blind.why)
    const recipe = blind.hint.slice(blind.hint.indexOf(RECIPE))
    assert.deepEqual(legacyDialectsIn(recipe), [])
    const code = recipe.split('\n').filter(l => /^(const|await) /.test(l))
    assert.equal(code.length, 4, recipe)
    const filled = code
      .join('\n')
      .replace("'...'", `'${REPORT}'`)
      .replace('{ method: "PATCH" }', `{ method: "PATCH", json: { note: 'rewritten-by-mia' } }`)
    const seen = await memberWrite(`${PLANT}\n${filled}`)
    assert.ok(seen.read.kind === 'live_effect', seen.why)
    assert.equal(seen.read.effect.kind, 'state_delta', seen.why)
    assert.ok(!seen.hint.includes(RECIPE), seen.hint)
  })

  test('a served read names no readback', async () => {
    const { hint } = await memberWrite(`${PLANT}
await kovo.probe(() => kovo.user('mia').fetch('${REPORT}'))`)
    assert.ok(!hint.includes(RECIPE), hint)
  })
})

test('the text-only end notice stays', () => {
  const notice = new WorkerTurnShape().endWarning(() => null) ?? ''
  assert.match(
    notice,
    /^\[host notice\] Text-only reply .* your next text-only reply ends this session\./,
  )
})
