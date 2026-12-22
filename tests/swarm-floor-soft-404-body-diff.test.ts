/**
 * Rung-1 guard for the deterministic swarm floor on HTTP-200 soft-404 / SPA catch-all targets: a credentialed 2xx
 * whose body repeats the anonymous 2xx byte-for-byte never reaches `rt.kernel.prove` (it can only come back as an
 * `oracle_disagreement` reject), while a credentialed body that differs from the anonymous one, or an anonymous
 * non-2xx, still goes to the kernel. Host spec-discovery probe locations that answered an HTML 200 shell are recorded
 * exchanges but never floor operations.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type {
  KovoScanRuntime,
  RuntimeProveInput,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  isRuntimeDeclaredSpecProbePath,
  runRuntimeDeclaredSpecDiscovery,
  type RuntimeSpecDiscoveryParams,
} from '../src/server/discovery/providers/runtime-spec-discovery.ts'
import {
  EXCHANGE_ID_HEADER,
  runSwarmDeterministicFloor,
  type SwarmFloorLedger,
  swarmFloorPersonasOf,
  type SwarmFloorPersona,
  type SwarmFloorPersonas,
} from '../src/server/engine/coding-swarm/swarm-floor.ts'

const TARGET = 'http://127.0.0.1:9/'
const SOFT_404 = '<!doctype html><html><body><div id="app">Page not found</div></body></html>'

const PERSONA_LIST: readonly SwarmFloorPersona[] = [
  ...['principal_a', 'principal_b', 'principal_c', 'principal_d', 'principal_e'].map(id => ({
    id,
    authenticated: true,
    tenant: id,
    role: null,
  })),
  { id: 'anonymous', authenticated: false, tenant: null, role: null },
]
const PERSONAS: SwarmFloorPersonas = swarmFloorPersonasOf(PERSONA_LIST)

type Reply = { status: number; body: string }

function floorRuntime(opts: {
  templates: readonly { method: string; pathTemplate: string }[]
  reply: (persona: string, url: string) => Reply
}) {
  const proves: RuntimeProveInput[] = []
  const sentUrls: string[] = []
  const counters = new Map<string, number>()
  let seq = 0
  const rt = {
    broker: {
      async send(persona: string, req: { url: string }) {
        sentUrls.push(req.url)
        seq += 1
        const { status, body } = opts.reply(persona, req.url)
        return { status, headers: { [EXCHANGE_ID_HEADER]: `x${seq}` }, body }
      },
    },
    kernel: {
      async prove(input: RuntimeProveInput) {
        proves.push(input)
        return { confirmed: false, oracle: input.oracle, reasonCode: 'oracle_disagreement' }
      },
    },
    vault: { listTemplates: () => opts.templates, listConcreteGets: () => [] },
    surface: { read: () => null },
    telemetry: {
      recordCounter: (n: string, d = 1) => counters.set(n, (counters.get(n) ?? 0) + d),
    },
  } as unknown as KovoScanRuntime
  return { rt, proves, sentUrls, counters }
}

const ledger = (): SwarmFloorLedger => ({
  sends: 0,
  sends2xx: 0,
  sends403: 0,
  sendsByPersona: new Map(),
  ok2xxOps: new Set(),
  confirmedByOracle: {},
})

const runFloor = (rt: KovoScanRuntime) =>
  runSwarmDeterministicFloor({
    rt,
    personas: PERSONAS,
    target: TARGET,
    ledger: ledger(),
    shouldStop: () => false,
    counterPrefix: 't',
  })

describe('swarm floor soft-404 body differential', () => {
  it('never proves when every persona and anonymous get the byte-identical HTTP 200 soft-404', async () => {
    const f = floorRuntime({
      templates: [
        { method: 'GET', pathTemplate: '/admin' },
        { method: 'GET', pathTemplate: '/settings' },
      ],
      reply: () => ({ status: 200, body: SOFT_404 }),
    })
    const r = await runFloor(f.rt)
    assert.equal(r.opsProbed, 2)
    assert.equal(r.proveCalls, 0)
    assert.equal(f.proves.length, 0)
    assert.equal(f.counters.get('t.floor.anon_body_identical_skipped'), 2)
  })

  it('proves when one credentialed body differs from the anonymous 200 body', async () => {
    const f = floorRuntime({
      templates: [{ method: 'GET', pathTemplate: '/admin' }],
      reply: persona =>
        persona === 'principal_b'
          ? { status: 200, body: '{"invoices":[{"id":7,"tenant":"principal_b"}]}' }
          : { status: 200, body: SOFT_404 },
    })
    const r = await runFloor(f.rt)
    assert.equal(r.proveCalls, 1)
    assert.ok(r.proveCalls > 0)
    assert.equal(f.proves[0]!.opId, 'GET /admin')
    assert.equal(f.proves[0]!.evidenceRefs.length, PERSONA_LIST.length)
    assert.equal(f.counters.get('t.floor.anon_body_identical_skipped'), undefined)
  })

  it('still proves identical credentialed bodies when anonymous is refused (401/403/404)', async () => {
    for (const anonStatus of [401, 403, 404]) {
      const f = floorRuntime({
        templates: [{ method: 'GET', pathTemplate: '/api/reports' }],
        reply: persona =>
          persona === 'anonymous'
            ? { status: anonStatus, body: SOFT_404 }
            : { status: 200, body: '{"reports":[1,2,3]}' },
      })
      const r = await runFloor(f.rt)
      assert.equal(r.proveCalls, 1, `anonymous ${anonStatus} leaves the differential to the kernel`)
      assert.equal(f.proves[0]!.evidenceRefs.length, PERSONA_LIST.length - 1)
    }
  })

  it('never feeds a failed spec-discovery probe (HTTP 200 HTML shell) into the floor operations', async () => {
    // Host spec discovery against an SPA catch-all origin: every conventional location answers the HTML shell.
    const probedPaths: string[] = []
    const events: string[] = []
    const params = {
      storage: { event: (_run: string, kind: string) => events.push(kind) },
      runId: 'run-soft-404',
      scopeRevision: 1,
      tier: 1,
      budgetRequests: 400,
      broker: {
        async executeHttp(req: { pathAndQuery: string }) {
          return {
            status: 200,
            body: SOFT_404,
            bodyBytes: SOFT_404.length,
            bodyTruncated: false,
            pathAndQuery: req.pathAndQuery,
          }
        },
      },
      grant: {},
      signal: AbortSignal.timeout(4_000),
      assignmentId: 'asg-soft-404',
      onExchange: (ex: { pathAndQuery: string }) => {
        probedPaths.push(ex.pathAndQuery)
        return `ex-${probedPaths.length}`
      },
      requestTimeoutMs: 1_000,
      handoff: {
        liveOrigins: [TARGET.slice(0, -1)],
        staticRowsByOrigin: {},
        prepassRequestsUsed: 0,
        observedPathsByOrigin: {
          [TARGET.slice(0, -1)]: [{ kind: 'root_redirect', path: '/ctx/' }],
        },
      },
    } as unknown as RuntimeSpecDiscoveryParams
    await runRuntimeDeclaredSpecDiscovery(params)
    assert.ok(probedPaths.includes('/openapi.json'), 'the probe exchanges are recorded')
    assert.deepEqual(events, ['discovery.static_coverage'])

    // Every recorded probe exchange reaches the run's wire templates beside one real app route.
    const f = floorRuntime({
      templates: [
        ...probedPaths.map(pathTemplate => ({ method: 'GET', pathTemplate })),
        { method: 'GET', pathTemplate: '/api/orders' },
      ],
      reply: (persona, url) =>
        new URL(url).pathname === '/api/orders'
          ? { status: 200, body: `{"persona":"${persona}"}` }
          : { status: 200, body: SOFT_404 },
    })
    const r = await runFloor(f.rt)
    // Only the exact conventional root spec locations are skipped up front; mounted / config probes are ordinary GETs
    // that the anonymous soft-404 body differential rejects before the kernel.
    const rootSpecProbes = probedPaths.filter(p => isRuntimeDeclaredSpecProbePath(p))
    assert.ok(rootSpecProbes.includes('/openapi.json'))
    assert.equal(f.counters.get('t.floor.spec_probe_path_skipped'), rootSpecProbes.length)
    assert.deepEqual(
      f.proves.map(p => p.opId),
      ['GET /api/orders'],
    )
    assert.equal(r.proveCalls, 1)
    assert.ok(
      probedPaths.includes('/ctx/swagger-ui/index.html'),
      'the root-redirect mount is probed',
    )
  })

  it('never drops a never-probed application GET that merely ends in a spec-like suffix', async () => {
    // No mount prefix: the host never probed `/api/docs` or `/reports/reports.json`, so both are application routes.
    const appRoutes = ['/api/docs', '/reports/reports.json', '/api/v3/api-docs']
    for (const p of appRoutes) assert.equal(isRuntimeDeclaredSpecProbePath(p), false, p)
    const f = floorRuntime({
      templates: appRoutes.map(pathTemplate => ({ method: 'GET', pathTemplate })),
      reply: (persona, url) =>
        persona === 'anonymous'
          ? { status: 403, body: SOFT_404 }
          : { status: 200, body: `{"path":"${new URL(url).pathname}"}` },
    })
    const r = await runFloor(f.rt)
    assert.equal(r.opsProbed, appRoutes.length)
    assert.equal(f.counters.get('t.floor.spec_probe_path_skipped'), undefined)
    assert.deepEqual(f.proves.map(p => p.opId).sort(), appRoutes.map(p => `GET ${p}`).sort())
  })
})
