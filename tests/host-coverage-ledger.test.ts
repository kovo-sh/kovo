import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import {
  HostCoverageLedger,
  paramShapeHash,
  type CoverageActor,
  type HostCoverageLedgerPorts,
} from '../src/server/core/coverage/host-coverage-ledger.ts'
import { indexSourceModules } from '../src/server/core/coverage/source-map-frontier.ts'
import type { CoverageObligationSignature } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  discoveryEdge,
  registerRoutes,
  settledRow,
  type RegisteredRoute,
} from './helpers/coverage-ledger-seed.ts'

const ORIGIN = 'https://app.test'
const ANON: CoverageActor = { role: 'anonymous', authenticated: false }
const MEMBER: CoverageActor = { role: 'member', authenticated: true }
const OWNER: CoverageActor = { role: 'owner', authenticated: true }

function ports(
  actors: readonly CoverageActor[],
  extra: Partial<HostCoverageLedgerPorts> = {},
): HostCoverageLedgerPorts {
  return { actors, oracleFamiliesFor: () => ['authz'], ...extra }
}

function newLedger(
  actors: readonly CoverageActor[],
  opts: { whiteBox?: boolean; dynamicDiscovery?: boolean } & Partial<HostCoverageLedgerPorts> = {},
): HostCoverageLedger {
  const { whiteBox = true, dynamicDiscovery = false, ...rest } = opts
  return new HostCoverageLedger({ ...ports(actors, rest), whiteBox, dynamicDiscovery })
}

const route = (
  method: string,
  pathTemplate: string,
  extra: Partial<RegisteredRoute> = {},
): RegisteredRoute => ({ method, pathTemplate, guarded: false, paramSlots: [], ...extra })

const seed = (
  ledger: HostCoverageLedger,
  actors: readonly CoverageActor[],
  routes: readonly RegisteredRoute[],
): number => registerRoutes(ledger, { origin: ORIGIN, actors, families: ['authz'] }, routes)

const discover = (ledger: HostCoverageLedger, ...routes: [string | null, string][]): number =>
  ledger.observeDiscoveryEdges(routes.map(([method, path]) => discoveryEdge(ORIGIN, method, path)))

const sig = (
  method: string,
  pathTemplate: string,
  actorRole: string,
  paramOrBodyShapeHash: string,
  oracleFamily = 'authz',
): CoverageObligationSignature => ({
  origin: ORIGIN,
  method,
  pathTemplate,
  actorRole,
  oracleFamily,
  paramOrBodyShapeHash,
})

/** Settle every claimable obligation until none is claimable; returns the ledger's yield decision. */
function drain(ledger: HostCoverageLedger) {
  for (let w = ledger.openWork()[0]; w?.kind === 'obligation'; w = ledger.openWork()[0])
    ledger.settle(w.obligation.key, 'enforced_control', 'control_blocked_cleanly', null)
  return ledger.yieldDecision()
}

describe('impact tiers and frontier ordering', () => {
  test('state-changing and anonymous-vs-guarded attempts rank Tier 0 ahead of CRUD and static reads', () => {
    const ledger = newLedger([ANON, MEMBER])
    seed(
      ledger,
      [ANON, MEMBER],
      [
        route('GET', '/static/about'),
        route('GET', '/items/:id', {
          guarded: true,
          paramSlots: [{ name: 'id', location: 'path' }],
        }),
        route('POST', '/items', { paramSlots: [{ name: 'title', location: 'body' }] }),
      ],
    )
    const tierOf = (method: string, path: string, role: string) =>
      ledger
        .frontier()
        .pending.find(o => o.method === method && o.pathTemplate === path && o.actorRole === role)
        ?.tier
    assert.equal(tierOf('GET', '/static/about', 'member'), 2)
    assert.equal(tierOf('GET', '/static/about', 'anonymous'), 2)
    assert.equal(tierOf('GET', '/items/:id', 'anonymous'), 0)
    assert.equal(tierOf('GET', '/items/:id', 'member'), 1)
    assert.equal(tierOf('POST', '/items', 'member'), 0)

    const tiers = ledger.openWork().map(w => (w.kind === 'obligation' ? w.obligation.tier : -1))
    assert.deepEqual(
      tiers,
      [...tiers].sort((a, b) => a - b),
      'open work is handed out best tier first',
    )
    const summary = ledger.exportSummary()
    assert.equal(summary.seedsRejected, 0)
    assert.equal(summary.byTier[0].open, 3)
    assert.equal(summary.byTier[2].open, 2)
  })
})

describe('framework-blind-spot falsifier: 0 AST routes on a white-box scan', () => {
  const files = [
    {
      rel: 'src/server/dispatch.ts',
      ext: '.ts',
      text: 'table.add("/billing/:id", charge)\nrouter.on("/a", b)',
    },
    { rel: 'src/server/handlers/admin.ts', ext: '.ts', text: 'post("/admin/users", createUser)' },
    { rel: 'docs/readme-gen.ts', ext: '.ts', text: 'export const x = 1' },
  ]
  const index = indexSourceModules('/repo', () => ({ files, truncated: false, oversizeSkipped: 0 }))

  test('uninspected handler modules block a premature exit; passive inspection earns convergence', () => {
    const ledger = newLedger([MEMBER])
    ledger.seedSourceModules(index.modules)

    assert.deepEqual(
      ledger.openWork().map(w => (w.kind === 'source_module' ? w.module.rel : w.kind)),
      ['src/server/handlers/admin.ts', 'src/server/dispatch.ts'],
      'handler modules are the claimable work, best tier first',
    )
    assert.equal(ledger.yieldDecision(), 'continue', 'unread handler modules never converge')

    assert.equal(ledger.recordSourceInspection('/abs/checkout/src/server/handlers/admin.ts'), true)
    assert.equal(ledger.recordSourceInspection('./src/server/dispatch.ts'), true)
    assert.equal(
      ledger.recordSourceInspection('src/server/dispatch.ts'),
      false,
      'already inspected',
    )
    const summary = ledger.exportSummary()
    assert.equal(summary.yieldDecision, 'coverage_converged')
    assert.equal(summary.sourceModules.gatesCompletion, true)
    assert.deepEqual(
      summary.sourceModules.uninspected.map(m => m.rel),
      ['docs/readme-gen.ts'],
      'non-handler modules are listed but never gate completion',
    )
  })

  test('known routes never stand in for unread handler modules; black-box scans are not gated', () => {
    const ledger = newLedger([MEMBER])
    discover(ledger, ['GET', '/health'])
    ledger.seedSourceModules(index.modules)
    assert.equal(
      drain(ledger),
      'continue',
      'route obligations settled, handler modules still unread',
    )
    assert.equal(ledger.openWork()[0]?.kind, 'source_module')
    assert.equal(ledger.exportSummary().sourceModules.gatesCompletion, true)

    const blackBox = newLedger([MEMBER], { whiteBox: false })
    discover(blackBox, ['GET', '/health'])
    blackBox.seedSourceModules(index.modules)
    assert.equal(drain(blackBox), 'coverage_converged')
    assert.equal(blackBox.exportSummary().sourceModules.gatesCompletion, false)
  })

  test('no static route-table seeding API or route-count state survives (no hollow seed path)', () => {
    const ledger = newLedger([MEMBER])
    assert.equal('seedRouteIr' in ledger, false, 'static Route-IR rows have no live producer')
    discover(ledger, ['GET', '/health'])
    const wire = JSON.parse(JSON.stringify(ledger.exportSnapshot()))
    assert.equal('routeIrRecords' in wire, false, 'snapshots carry no route-count gate input')
    assert.ok(
      ledger.frontier().pending.every(o => o.kind === 'blackbox_frontier'),
      'discovery seeds stay black-box frontier rows',
    )
    const legacy = structuredClone(wire)
    legacy.obligations[0].kind = 'route_ir'
    assert.throws(
      () => HostCoverageLedger.hydrateFromSnapshot(legacy, ports([MEMBER])),
      /unknown obligation kind/,
      'a producer-less obligation kind fails closed on resume',
    )
  })
})

describe('multi-step anti-over-closure falsifier: exact-signature $0 witness cache', () => {
  const getShape = paramShapeHash([{ name: 'id', location: 'path' }])
  const putShape = paramShapeHash([
    { name: 'id', location: 'path' },
    { name: 'ownerId', location: 'body' },
  ])

  test('a GET 403 never short-circuits a PUT body-field or a different-role attempt on the same route', () => {
    const ledger = newLedger([MEMBER, OWNER])
    seed(
      ledger,
      [MEMBER, OWNER],
      [
        route('GET', '/docs/:id', {
          guarded: true,
          paramSlots: [{ name: 'id', location: 'path' }],
        }),
      ],
    )
    const settled = ledger.recordProveAttempt(sig('get', '/docs/:id', 'member', getShape), {
      confirmed: false,
      reasonCode: 'control_blocked_cleanly',
    })
    assert.equal(settled?.outcome, 'enforced_control')
    assert.equal(
      settledRow(ledger, sig('GET', '/docs/:id', 'member', getShape))?.outcome,
      'enforced_control',
    )

    assert.equal(settledRow(ledger, sig('PUT', '/docs/:id', 'member', putShape)), null)
    assert.equal(settledRow(ledger, sig('GET', '/docs/:id', 'owner', getShape)), null)
    assert.equal(settledRow(ledger, sig('GET', '/docs/:id', 'member', putShape)), null)
    assert.equal(
      settledRow(ledger, sig('GET', '/docs/:id', 'member', getShape, 'other_family')),
      null,
    )

    const pendingRoles = ledger.frontier().pending.map(o => `${o.method} ${o.actorRole}`)
    assert.deepEqual(pendingRoles, ['GET owner'], 'the other role on the same GET stays owed')

    const put = ledger.recordProveAttempt(sig('PUT', '/docs/:id', 'member', putShape), {
      confirmed: true,
      receiptId: 'rcpt-1',
    })
    assert.equal(put?.outcome, 'confirmed')
    assert.equal(put?.kind, 'attempt')
    assert.equal(put?.tier, 0, 'an unseeded state-changing attempt is Tier 0')
  })

  test('terminal witnesses are sticky except for an upgrade to confirmed; unknown evidence stays open', () => {
    const ledger = newLedger([MEMBER])
    const s = sig('GET', '/a', 'member', getShape)
    const o = ledger.register(s, 1)
    assert.equal(ledger.register(s, 2).tier, 1, 'register is idempotent and never demotes impact')
    assert.equal(
      ledger.recordProveAttempt(s, { confirmed: false, reasonCode: 'never_heard_of_it' })?.outcome,
      'open',
    )
    ledger.settle(o.key, 'not_applicable', 'oracle_not_routable', null)
    assert.equal(ledger.settle(o.key, 'transient_error', 'timeout', null).outcome, 'not_applicable')
    assert.equal(
      ledger.settle(o.key, 'enforced_control', 'decoy_guard_verified', null).outcome,
      'not_applicable',
    )
    const up = ledger.settle(o.key, 'confirmed', 'ok', 'rcpt-9')
    assert.equal(up.outcome, 'confirmed')
    assert.equal(up.receiptId, 'rcpt-9')
    assert.equal(up.attempts, 5)
  })

  test('fails closed on unkeyable signatures, unknown keys, and receipt-less confirmations', () => {
    const ledger = newLedger([MEMBER])
    assert.throws(() =>
      ledger.register({ ...sig('GET', '/a', 'member', getShape), origin: 'not a url' }, 0),
    )
    assert.equal(
      ledger.recordProveAttempt(
        { ...sig('GET', '/a', 'member', getShape), actorRole: ' ' },
        {
          confirmed: false,
          reasonCode: 'control_blocked_cleanly',
        },
      ),
      null,
    )
    assert.throws(
      () => ledger.settle('cov1:["nope"]', 'enforced_control', null, null),
      /unregistered/,
    )
    const o = ledger.register(sig('GET', '/a', 'member', getShape), 0)
    assert.throws(() => ledger.settle(o.key, 'confirmed', 'ok', null), /receipt/)
    assert.equal(
      ledger.recordProveAttempt(sig('GET', '/a', 'member', getShape), { confirmed: true })?.outcome,
      'open',
      'a bare confirmed flag without a host receipt never confirms',
    )
  })
})

describe('post-confirm expansion and progress-driven yield decisions', () => {
  test('a confirm spawns only same-route VARIANT_SWEEP rows and advances the epoch', () => {
    const ledger = newLedger([MEMBER, OWNER], {
      oracleFamiliesFor: s => (s.pathTemplate === '/tokens' ? ['credential_exposure'] : ['authz']),
    })
    discover(ledger, ['GET', '/tokens'], ['GET', '/admin/settings'])
    for (const o of ledger.frontier().pending) ledger.settle(o.key, 'enforced_control', null, null)
    const bodyShape = paramShapeHash([{ name: 'scope', location: 'body' }])
    const before = ledger.epoch
    const confirmed = ledger.recordProveAttempt(
      sig('PUT', '/tokens', 'member', bodyShape, 'credential_exposure'),
      { confirmed: true, receiptId: 'rcpt-tok' },
    )
    assert.equal(confirmed?.outcome, 'confirmed')
    assert.ok(ledger.epoch > before, 'a confirmation expansion is progress')

    const summary = ledger.exportSummary()
    assert.ok(summary.expansions.variantSweep > 0, 'confirm spawns same-route variant sweeps')
    const spawned = ledger.frontier().pending
    assert.ok(spawned.every(o => o.tier === 0 && o.parentKey === confirmed?.key))
    assert.deepEqual(
      spawned.map(o => `${o.kind} ${o.method} ${o.pathTemplate} ${o.actorRole} ${o.oracleFamily}`),
      ['variant_sweep PUT /tokens owner credential_exposure'],
      'variant sweeps stay on the confirmed route and family, across every actor; settled siblings are not re-opened',
    )
    assert.equal(drain(ledger), 'coverage_converged')
    ledger.dispose()
  })

  test('a newly discovered dynamic endpoint becomes claimable Tier-0 work', () => {
    const ledger = newLedger([MEMBER], { whiteBox: false, dynamicDiscovery: true })
    ledger.observeDiscoveryEdges([
      { species: 'endpoint|/a', source: 'GET /', origin: ORIGIN, pathTemplate: '/a', method: null },
    ])
    const a = ledger.openWork()[0]
    assert.equal(a?.kind === 'obligation' && a.obligation.kind, 'blackbox_frontier')
    assert.equal(
      ledger.openWork().at(-1)?.kind,
      'discovery_frontier',
      'unsaturated discovery is work',
    )
    ledger.observeDiscoveryEdges([
      {
        species: 'endpoint|/b',
        source: 'GET /a',
        origin: ORIGIN,
        pathTemplate: '/b',
        method: 'post',
      },
    ])
    const b = ledger
      .openWork()
      .find(w => w.kind === 'obligation' && w.obligation.pathTemplate === '/b')
    assert.equal(b?.kind === 'obligation' && b.obligation.method, 'POST')
    assert.equal(b?.kind === 'obligation' && b.obligation.tier, 0)
    ledger.dispose()
  })

  test('black-box convergence requires saturation; replays never fake it', () => {
    const ledger = newLedger([MEMBER], { whiteBox: false, dynamicDiscovery: true })
    const edge = {
      species: 'endpoint|/a',
      source: 'GET /',
      origin: ORIGIN,
      pathTemplate: '/a',
      method: null,
    }
    ledger.observeDiscoveryEdges([edge, edge, edge])
    assert.equal(drain(ledger), 'continue')
    assert.equal(ledger.openWork()[0]?.kind, 'discovery_frontier')
    ledger.observeDiscoveryEdges([{ ...edge, source: 'GET /home' }])
    assert.equal(drain(ledger), 'coverage_converged')
  })

  test('only blocked prerequisites with zero progress is a blocked fixed point; progress re-opens them', () => {
    const ledger = newLedger([MEMBER])
    discover(ledger, ['GET', '/a'], ['GET', '/b'])
    const [a, b] = ledger.frontier().pending
    ledger.settle(b!.key, 'enforced_control', null, null)
    ledger.settle(a!.key, 'blocked_missing_prereq', 'no_attacker_tenant', null)
    assert.equal(ledger.yieldDecision(), 'blocked_fixed_point')
    assert.equal(ledger.exportSummary().frontier.blocked.length, 1)
    ledger.observeDiscoveryEdges([
      { species: 'endpoint|/c', source: 'GET /', origin: ORIGIN, pathTemplate: '/c', method: null },
    ])
    assert.ok(
      ledger.openWork().some(w => w.kind === 'obligation' && w.obligation.key === a!.key),
      'progress retries blocked',
    )
  })
})

describe('a retired shapeless seed is not a witness', () => {
  const emptyShape = paramShapeHash([])
  const queryShape = paramShapeHash([{ name: 'q', location: 'query' }])
  const bare = sig('GET', '/items', 'member', emptyShape)

  /** Seed `GET /items`, then settle `GET /items?q=x`, which retires the never-attempted seed. */
  function retired(): HostCoverageLedger {
    const ledger = newLedger([MEMBER])
    discover(ledger, ['GET', '/items'])
    assert.equal(ledger.frontier().pending[0]?.paramOrBodyShapeHash, emptyShape)
    ledger.recordProveAttempt(sig('GET', '/items', 'member', queryShape), {
      confirmed: false,
      reasonCode: 'control_blocked_cleanly',
    })
    const seedRow = settledRow(ledger, bare)
    assert.equal(seedRow?.outcome, 'not_applicable')
    assert.equal(seedRow?.attempts, 0)
    assert.equal(ledger.yieldDecision(), 'coverage_converged')
    return ledger
  }

  test('a real parameterless blocked attempt re-owes the row and parks it', () => {
    const ledger = retired()
    const row = ledger.recordProveAttempt(bare, {
      confirmed: false,
      reasonCode: 'no_attacker_tenant',
    })
    assert.equal(row?.outcome, 'blocked_missing_prereq')
    assert.equal(row?.attempts, 1)
    assert.deepEqual(ledger.openWork(), [], 'parked at the current epoch, not re-dispatched')
    assert.equal(ledger.yieldDecision(), 'blocked_fixed_point')
    ledger.recordProveAttempt(sig('GET', '/items', 'member', queryShape), {
      confirmed: false,
      reasonCode: 'control_blocked_cleanly',
    })
    assert.equal(ledger.yieldDecision(), 'blocked_fixed_point', 'an attempted row never re-retires')
  })

  test('a real parameterless enforced control replaces the retirement and is then sticky', () => {
    const ledger = retired()
    const row = ledger.recordProveAttempt(bare, {
      confirmed: false,
      reasonCode: 'control_blocked_cleanly',
    })
    assert.equal(row?.outcome, 'enforced_control')
    assert.equal(row?.attempts, 1)
    assert.equal(ledger.yieldDecision(), 'coverage_converged')
    assert.equal(
      ledger.settle(row!.key, 'blocked_missing_prereq', 'no_attacker_tenant', null).outcome,
      'enforced_control',
    )
  })
})

describe('--resume-run snapshot falsifier', () => {
  const shape = paramShapeHash([{ name: 'id', location: 'path' }])

  function populated(): HostCoverageLedger {
    const ledger = newLedger([MEMBER, OWNER], { dynamicDiscovery: true })
    seed(
      ledger,
      [MEMBER, OWNER],
      [
        route('GET', '/docs/:id', {
          guarded: true,
          paramSlots: [{ name: 'id', location: 'path' }],
        }),
        route('DELETE', '/docs/:id', { paramSlots: [{ name: 'id', location: 'path' }] }),
      ],
    )
    ledger.seedSourceModules([
      {
        rel: 'src/a.ts',
        ext: '.ts',
        score: 6,
        routeRegistrations: 1,
        pathLiteralCalls: 1,
      },
    ])
    ledger.observeDiscoveryEdges([
      { species: 'endpoint|/x', source: 'GET /', origin: ORIGIN, pathTemplate: '/x', method: null },
      { species: 'endpoint|/x', source: 'GET /', origin: ORIGIN, pathTemplate: '/x', method: null },
    ])
    ledger.recordProveAttempt(sig('GET', '/docs/:id', 'member', shape), {
      confirmed: false,
      reasonCode: 'control_blocked_cleanly',
    })
    ledger.recordProveAttempt(sig('DELETE', '/docs/:id', 'owner', shape), {
      confirmed: false,
      reasonCode: 'no_attacker_tenant',
    })
    return ledger
  }

  test('JSON round-trip preserves the summary, the exact witness cache, and the open frontier', () => {
    const original = populated()
    const wire = JSON.parse(JSON.stringify(original.exportSnapshot()))
    const resumed = HostCoverageLedger.hydrateFromSnapshot(wire, ports([MEMBER, OWNER]))
    assert.deepEqual(resumed.exportSnapshot(), original.exportSnapshot())
    assert.deepEqual(resumed.exportSummary('continue'), original.exportSummary('continue'))
    assert.equal(resumed.exportSummary().blackBox?.replaysIgnored, 1)

    assert.equal(
      settledRow(resumed, sig('GET', '/docs/:id', 'member', shape))?.outcome,
      'enforced_control',
    )
    assert.equal(settledRow(resumed, sig('GET', '/docs/:id', 'owner', shape)), null)

    const handed = new Set<string>()
    // White-box: the uninspected handler module is claimable work too; hand out the obligations only.
    const nextObligation = () => resumed.openWork().find(w => w.kind === 'obligation')
    for (let w = nextObligation(); w?.kind === 'obligation'; w = nextObligation()) {
      handed.add(`${w.obligation.method} ${w.obligation.actorRole} ${w.obligation.outcome}`)
      resumed.settle(w.obligation.key, 'enforced_control', null, null)
    }
    assert.ok(
      handed.has('DELETE owner blocked_missing_prereq'),
      'blocked obligations get one retry after resume',
    )
    assert.ok(handed.has('GET owner open'))
    assert.ok(!handed.has('GET member enforced_control'), 'terminal witnesses are never re-handed')
    assert.equal(resumed.recordSourceInspection('src/a.ts'), true)
  })

  test('hydrate fails closed on version drift, forged keys, and receipt-less confirmations', () => {
    const wire = JSON.parse(JSON.stringify(populated().exportSnapshot()))
    const p = ports([MEMBER])
    assert.throws(
      () => HostCoverageLedger.hydrateFromSnapshot({ ...wire, version: 2 }, p),
      /version/,
    )
    assert.throws(() => HostCoverageLedger.hydrateFromSnapshot(null, p))
    const forged = structuredClone(wire)
    forged.obligations[0].method = 'PUT'
    assert.throws(() => HostCoverageLedger.hydrateFromSnapshot(forged, p), /exact signature/)
    const unreceipted = structuredClone(wire)
    unreceipted.obligations[0].outcome = 'confirmed'
    assert.throws(() => HostCoverageLedger.hydrateFromSnapshot(unreceipted, p), /receipt/)
    const dup = structuredClone(wire)
    dup.obligations.push(dup.obligations[0])
    assert.throws(() => HostCoverageLedger.hydrateFromSnapshot(dup, p), /duplicate/)
    const badSat = structuredClone(wire)
    badSat.saturation.species = [['endpoint|/x', []]]
    assert.throws(() => HostCoverageLedger.hydrateFromSnapshot(badSat, p), /saturation/)
  })
})
