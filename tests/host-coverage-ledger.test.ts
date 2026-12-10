import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import {
  HostCoverageLedger,
  paramShapeHash,
  type CoverageActor,
  type HostCoverageLedgerPorts,
  type RouteSurfaceSeed,
} from '../src/server/core/coverage/host-coverage-ledger.ts'
import { indexSourceModules } from '../src/server/core/coverage/source-map-frontier.ts'
import type { CoverageObligationSignature } from '../src/server/core/ports/kovo-scan-runtime.ts'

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
  extra: Partial<RouteSurfaceSeed> = {},
): RouteSurfaceSeed => ({
  method,
  pathTemplate,
  sourceFile: 'src/routes/items.ts',
  guardChain: [],
  paramSlots: [],
  ...extra,
})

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
  test('state-changing, sink-bound, and anonymous-vs-guarded attempts rank Tier 0 ahead of CRUD and static reads', () => {
    const ledger = newLedger([ANON, MEMBER])
    ledger.seedRouteIr(ORIGIN, [
      route('GET', '/static/about'),
      route('GET', '/items/:id', {
        guardChain: ['requireSession'],
        paramSlots: [{ name: 'id', location: 'path' }],
      }),
      route('POST', '/items', { paramSlots: [{ name: 'title', location: 'body' }] }),
    ])
    ledger.seedSinkHypotheses(ORIGIN, [
      {
        operationKey: 'http:GET /search',
        entrypointFile: 'src/routes/search.ts',
        suggestedOracle: 'query_injection',
        unboundParams: ['q'],
      },
      {
        operationKey: 'no-method-token',
        entrypointFile: 'x.ts',
        suggestedOracle: 'o',
        unboundParams: [],
      },
    ])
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
    assert.equal(tierOf('GET', '/search', 'member'), 0)

    const tiers = ledger.openWork().map(w => (w.kind === 'obligation' ? w.obligation.tier : -1))
    assert.deepEqual(
      tiers,
      [...tiers].sort((a, b) => a - b),
      'open work is handed out best tier first',
    )
    const summary = ledger.exportSummary()
    assert.equal(
      summary.seedsRejected,
      1,
      'an unparseable sink operation key is rejected, not wildcarded',
    )
    assert.equal(summary.byTier[0].open, 5)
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
  const index = indexSourceModules(
    '/repo',
    () => ({ files, truncated: false, oversizeSkipped: 0 }),
    name => (name === 'server' ? 0 : name === 'docs' ? 2 : 1),
  )

  test('uninspected handler modules block a premature exit; passive inspection earns convergence', () => {
    const ledger = newLedger([MEMBER])
    ledger.seedRouteIr(ORIGIN, [])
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

  test('the module gate does not apply once Route-IR found routes', () => {
    const ledger = newLedger([MEMBER])
    ledger.seedRouteIr(ORIGIN, [route('GET', '/health')])
    ledger.seedSourceModules(index.modules)
    assert.equal(drain(ledger), 'coverage_converged')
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
    ledger.seedRouteIr(ORIGIN, [
      route('GET', '/docs/:id', {
        guardChain: ['auth'],
        paramSlots: [{ name: 'id', location: 'path' }],
      }),
    ])
    const settled = ledger.recordProveAttempt(sig('get', '/docs/:id', 'member', getShape), {
      confirmed: false,
      reasonCode: 'control_blocked_cleanly',
    })
    assert.equal(settled?.outcome, 'enforced_control')
    assert.equal(
      ledger.witnessFor(sig('GET', '/docs/:id', 'member', getShape))?.outcome,
      'enforced_control',
    )

    assert.equal(ledger.witnessFor(sig('PUT', '/docs/:id', 'member', putShape)), null)
    assert.equal(ledger.witnessFor(sig('GET', '/docs/:id', 'owner', getShape)), null)
    assert.equal(ledger.witnessFor(sig('GET', '/docs/:id', 'member', putShape)), null)
    assert.equal(
      ledger.witnessFor(sig('GET', '/docs/:id', 'member', getShape, 'other_family')),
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
  test('a confirm spawns only same-handler VARIANT_SWEEP rows and advances the epoch', () => {
    const ledger = newLedger([MEMBER, OWNER], {
      oracleFamiliesFor: s => (s.pathTemplate === '/tokens' ? ['credential_exposure'] : ['authz']),
    })
    ledger.seedRouteIr(ORIGIN, [
      route('GET', '/tokens', { sourceFile: 'src/routes/tokens.ts', guardChain: ['auth'] }),
      route('GET', '/tokens/:id', {
        sourceFile: 'src/routes/tokens.ts',
        guardChain: ['auth'],
        paramSlots: [{ name: 'id', location: 'path' }],
      }),
      route('GET', '/admin/settings', { sourceFile: 'src/routes/admin.ts', guardChain: ['auth'] }),
    ])
    // Everything but the member's credential-exposure attempt on `/tokens` is already settled.
    for (const o of ledger.frontier().pending) {
      if (o.pathTemplate === '/tokens' && o.actorRole === 'member') continue
      ledger.settle(o.key, 'enforced_control', null, null)
    }
    const claimed = ledger.openWork()[0]
    assert.ok(claimed?.kind === 'obligation' && claimed.obligation.pathTemplate === '/tokens')
    const before = ledger.epoch
    const confirmedKey = claimed.obligation.key
    ledger.settle(confirmedKey, 'confirmed', 'ok', 'rcpt-tok')
    assert.ok(ledger.epoch > before, 'a confirmation expansion is progress')

    const summary = ledger.exportSummary()
    assert.ok(summary.expansions.variantSweep > 0, 'confirm spawns same-handler variant sweeps')
    const spawned = ledger.frontier().pending
    assert.ok(spawned.every(o => o.tier === 0 && o.parentKey === confirmedKey))
    assert.deepEqual(
      spawned.map(o => `${o.kind} ${o.pathTemplate} ${o.actorRole} ${o.oracleFamily}`),
      [
        'variant_sweep /tokens/:id member credential_exposure',
        'variant_sweep /tokens/:id owner credential_exposure',
      ],
      'variant sweeps stay on the confirmed handler and family, across every actor; nothing else is minted',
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
    ledger.seedRouteIr(ORIGIN, [route('GET', '/a'), route('GET', '/b')])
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

describe('--resume-run snapshot falsifier', () => {
  const shape = paramShapeHash([{ name: 'id', location: 'path' }])

  function populated(): HostCoverageLedger {
    const ledger = newLedger([MEMBER, OWNER], { dynamicDiscovery: true })
    ledger.seedRouteIr(ORIGIN, [
      route('GET', '/docs/:id', {
        guardChain: ['auth'],
        paramSlots: [{ name: 'id', location: 'path' }],
      }),
      route('DELETE', '/docs/:id', { paramSlots: [{ name: 'id', location: 'path' }] }),
    ])
    ledger.seedSourceModules([
      {
        rel: 'src/a.ts',
        ext: '.ts',
        score: 6,
        routeRegistrations: 1,
        pathLiteralCalls: 1,
        walkTier: 1,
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
      resumed.witnessFor(sig('GET', '/docs/:id', 'member', shape))?.outcome,
      'enforced_control',
    )
    assert.equal(resumed.witnessFor(sig('GET', '/docs/:id', 'owner', shape)), null)

    const handed = new Set<string>()
    for (let w = resumed.openWork()[0]; w?.kind === 'obligation'; w = resumed.openWork()[0]) {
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

describe('model route-family ranks are run-scoped ledger state', () => {
  test('ranks are copied on install, order the frontier, and stay out of snapshots', () => {
    const ledger = newLedger([MEMBER])
    ledger.seedRouteIr(ORIGIN, [route('POST', '/a'), route('POST', '/b'), route('POST', '/c')])
    const families = () => ledger.frontier().pending.map(o => o.pathTemplate)
    assert.deepEqual(families(), ['/a', '/b', '/c'])
    const ranks = new Map([
      ['/c', 0],
      ['/b', 1],
    ])
    ledger.setFamilyPriorityRanks(ranks)
    ranks.set('/a', -1) // the caller's map is not aliased
    assert.deepEqual(families(), ['/c', '/b', '/a'])
    const snap = JSON.stringify(ledger.exportSnapshot())
    assert.ok(
      !snap.includes('familyRanks'),
      'the model ranking is never persisted into --resume-run',
    )
    ledger.dispose()
  })
})
