/**
 * Phase-1 raw route-coverage matrix (Rung 1, hermetic, `$0`):
 *
 *   - `SwarmRouteLedger.unprovedLive2xxOps()` lists an operation two distinct attested `(tenant, role)` strata (or an
 *     anonymous persona) got a `2xx` on, until a settled prove names that EXACT `METHOD /template`;
 *   - `routeStrataGaps()` flags an operation tested only by a cross-tenant peer while the intra-tenant lower role and
 *     the intermediate cross-tenant role have `0` sightings, and a live `GET` whose discovered write siblings were
 *     never sent (one row per method; a read-only view with no discovered write method has none);
 *   - the Root spills `/kovo-shared/route-coverage.json` atomically and appends the raw counts + path to the
 *     `[host progress]` footer tail (elided at `0`), never gating `finish_scan`;
 *   - `seedDeclaredRoutes` seeds `probeCoverage().unprobedRoutes` from the plane's declared-spec `openapi-routes.jsonl`
 *     (`planeOpenapiRoutesOf`, file order) with zero `wire-index.jsonl` frames, and each route clears once explored or
 *     named by a settled prove;
 *   - a probe under a mounted context path (`/app-context/api/v1/items/:id`) clears the spec's prefix-stripped
 *     `/api/v1/items/:id`, while a prefix the spec spells itself (`/admin`) never reconciles.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, it } from 'node:test'

import type { ExploreScriptExchange } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  OPENAPI_ROUTES_DOC,
  type OpenapiRouteRow,
  planeOpenapiRoutesOf,
} from '../src/server/engine/coding-swarm/seam-surface.ts'
import { proveDispositionOf } from '../src/server/engine/coding-swarm/prove-rejection-disposition.ts'
import {
  ROUTE_COVERAGE_FILE,
  type RouteCoverageFacts,
} from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import {
  RootOrchestrator,
  type RootOrchestrationHost,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import {
  SwarmRouteLedger,
  type LedgerPersona,
} from '../src/server/engine/coding-swarm/swarm-route-ledger.ts'

const TARGET = 'http://127.0.0.1:9'
const NOW = 1_000_000
const dirs: string[] = []
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true })
})
const tmp = (): string => {
  const d = mkdtempSync(join(tmpdir(), 'route-cov-'))
  dirs.push(d)
  return d
}

/** Owner and peer in two tenants, a lower role in the owner's tenant, an intermediate role in the peer's tenant. */
const PERSONAS: readonly LedgerPersona[] = [
  { id: 'owner', authenticated: true, tenant: 't1', role: 'r-high' },
  { id: 'peer', authenticated: true, tenant: 't2', role: 'r-high' },
  { id: 'lower', authenticated: true, tenant: 't1', role: 'r-low' },
  { id: 'mid', authenticated: true, tenant: 't2', role: 'r-mid' },
  { id: 'anon', authenticated: false, tenant: null, role: null },
]

let seq = 0
const ex = (
  persona: string,
  method: string,
  path: string,
  status: number,
): ExploreScriptExchange => ({
  exchangeId: `e${(seq += 1)}`,
  persona,
  method,
  path,
  status,
  bytes: 2,
  preview: '{}',
  bodyDigest: `sha256:${seq}`,
  foreignCanaryHits: [],
})

function ledgerOf(): { ledger: SwarmRouteLedger; fold: (xs: ExploreScriptExchange[]) => void } {
  const ledger = new SwarmRouteLedger({
    target: TARGET,
    counter: () => {},
    personas: PERSONAS,
    onAnomaly: () => {},
  })
  const plane = tmp()
  const fold = (exchanges: ExploreScriptExchange[]): void =>
    void ledger.foldExplore({ workerId: 'w1', roundId: 'r1', exchanges, personaCount: 5, plane })
  return { ledger, fold }
}

const prove = (opId: string) =>
  proveDispositionOf(
    { oracle: 'cross_tenant_read', opId },
    { confirmed: false, reasonCode: 'not_applicable' }, // operation-scoped (an actor's `403` settles no peer)
  )

describe('SwarmRouteLedger route-coverage queries', () => {
  it('unprovedLive2xxOps lists a multi-stratum 2xx until a prove settles that exact METHOD /template', () => {
    const { ledger, fold } = ledgerOf()
    fold([
      ex('owner', 'GET', '/api/docs/1', 200),
      ex('lower', 'GET', '/api/docs/1', 200),
      ex('owner', 'PATCH', '/api/docs/1', 200),
      ex('lower', 'PATCH', '/api/docs/2', 200),
      ex('owner', 'GET', '/api/self', 200), // one stratum only: no differential
      ex('anon', 'GET', '/api/open', 200), // an anonymous 2xx alone is listed
    ])
    assert.deepEqual(
      ledger.unprovedLive2xxOps().map(r => r.op),
      ['GET /api/docs/:id', 'PATCH /api/docs/:id', 'GET /api/open'],
    )
    const [get] = ledger.unprovedLive2xxOps()
    assert.deepEqual(get?.strata2xx, ['tenant=t1,role=r-high', 'tenant=t1,role=r-low'])
    assert.equal(get?.sightings.length, 2)
    const settled = prove('PATCH /api/docs/9')
    assert.equal(settled.kind, 'not_applicable')
    ledger.settleProve(settled)
    assert.deepEqual(
      ledger.unprovedLive2xxOps().map(r => r.op),
      ['GET /api/docs/:id', 'GET /api/open'],
      'only the method-exact operation clears; GET on the same prefix stays unproved',
    )
  })

  it('a transient prove never clears an unproved 2xx', () => {
    const { ledger, fold } = ledgerOf()
    fold([ex('owner', 'GET', '/api/docs/1', 200), ex('peer', 'GET', '/api/docs/1', 200)])
    const opId = 'GET /api/docs/1'
    ledger.settleProve(
      proveDispositionOf(
        { oracle: 'cross_tenant_read', opId },
        { confirmed: false, errorClass: 'http_error' },
      ),
    )
    assert.deepEqual(
      ledger.unprovedLive2xxOps().map(r => r.op),
      ['GET /api/docs/:id'],
    )
  })

  it('routeStrataGaps flags untested strata and live GETs with an unsent discovered write sibling', () => {
    const { ledger, fold } = ledgerOf()
    ledger.seedDeclaredRoutes([
      specRow('POST', '/api/notes'),
      specRow('DELETE', '/api/tags/{tagId}'),
    ])
    fold([
      ex('owner', 'GET', '/api/notes/1', 200),
      ex('peer', 'GET', '/api/notes/1', 404), // cross-tenant peer only
      ex('owner', 'GET', '/api/notes', 200), // collection: discovered POST never sent
      ex('owner', 'GET', '/api/tags', 200),
      ex('owner', 'DELETE', '/api/tags/3', 204), // the discovered item-template DELETE was sent
      ex('owner', 'GET', '/api/about', 200), // read-only view: no discovered write method
    ])
    const gaps = ledger.routeStrataGaps()
    assert.deepEqual(
      gaps.find(g => g.op === 'GET /api/notes/:id'),
      {
        kind: 'missing_strata',
        op: 'GET /api/notes/:id',
        missing: ['tenant=t1,role=r-low', 'tenant=t2,role=r-mid'],
      },
    )
    assert.deepEqual(
      gaps.filter(g => g.kind === 'no_write_sibling'),
      [
        {
          kind: 'no_write_sibling',
          op: 'GET /api/notes',
          liveExemplar: null,
          unsentWriteSiblings: ['POST /api/notes'],
          sentAs: [],
        },
      ],
      'the sent DELETE covers /api/tags; /api/about and /api/notes/:id have no discovered write sibling',
    )
    assert.deepEqual(
      gaps.filter(g => g.kind === 'observed_read_only_id_route'),
      [{ kind: 'observed_read_only_id_route', op: 'GET /api/notes/:id' }],
      'a write discovered on another shape never silences the id route nobody wrote to',
    )
    fold([ex('lower', 'GET', '/api/notes/1', 403), ex('mid', 'GET', '/api/notes/1', 404)])
    fold([ex('owner', 'POST', '/api/notes', 201)])
    const after = ledger.routeStrataGaps()
    assert.equal(
      after.some(g => g.kind === 'missing_strata' && g.op === 'GET /api/notes/:id'),
      false,
      'every configured stratum tested',
    )
    assert.equal(
      after.some(g => g.op === 'GET /api/notes'),
      true,
      'still missing strata',
    )
    assert.equal(
      after.some(g => g.kind === 'no_write_sibling' && g.op === 'GET /api/notes'),
      false,
      'the discovered POST on the collection was sent',
    )
  })
})

const specRow = (method: string, pathTemplate: string): OpenapiRouteRow => ({
  opKey: `${method} ${pathTemplate}`,
  method,
  pathTemplate,
  sourceFile: 'openapi.yaml',
  line: 1,
  guardChain: [],
  paramSlots: [],
})

describe('SwarmRouteLedger declared-spec seeding', () => {
  it('seeds unprobedRoutes from the plane openapi-routes.jsonl with zero wire-index frames, clearing each once proved', () => {
    const counts = new Map<string, number>()
    const ledger = new SwarmRouteLedger({
      target: TARGET,
      counter: (n, d = 1) => void counts.set(n, (counts.get(n) ?? 0) + d),
      personas: PERSONAS,
      onAnomaly: () => assert.fail('a seeded declared route is raw telemetry, never a lead'),
    })
    const plane = tmp()
    // The browser never captured a frame: the run's wire-index.jsonl does not exist.
    ledger.foldRound({
      workerId: 'w1',
      roundId: 'r1',
      autoMatrix: [],
      wireIndexFile: join(plane, 'wire-index.jsonl'),
    })
    assert.deepEqual(ledger.probeCoverage().unprobedRoutes, [])
    assert.deepEqual(planeOpenapiRoutesOf(plane), [], 'no published doc: nothing to seed')
    const rows = [
      specRow('delete', '/api/docs/{docId}'),
      specRow('POST', '/api/docs/'),
      specRow('get', '/api/docs'),
      specRow('GET', '/api/docs/{docId}'),
    ]
    writeFileSync(join(plane, OPENAPI_ROUTES_DOC), rows.map(r => `${JSON.stringify(r)}\n`).join(''))
    assert.deepEqual(planeOpenapiRoutesOf(plane), rows, 'the published rows read back verbatim')
    ledger.seedDeclaredRoutes(planeOpenapiRoutesOf(plane))
    assert.deepEqual(ledger.probeCoverage().unprobedRoutes, [
      'DELETE /api/docs/{docId}',
      'POST /api/docs',
      'GET /api/docs',
      'GET /api/docs/{docId}',
    ])
    assert.equal(counts.get('route_ledger.declared_routes_seeded'), 4)
    ledger.settleProve(prove('DELETE /api/docs/7'))
    void ledger.foldExplore({
      workerId: 'w1',
      roundId: 'r2',
      exchanges: [ex('owner', 'GET', '/api/docs/3', 200)],
      personaCount: 5,
      plane,
    })
    assert.deepEqual(
      ledger.probeCoverage().unprobedRoutes,
      ['POST /api/docs', 'GET /api/docs'],
      'a settled prove and an explored exchange clear their route shapes (`{docId}` = `:id`)',
    )
    assert.deepEqual(ledger.coverage().unprobedRoutes, ['POST /api/docs', 'GET /api/docs'])
  })

  it('a probe under a mounted context path covers the prefix-stripped declared route, never a spec-spelled prefix', () => {
    const counts = new Map<string, number>()
    const ledger = new SwarmRouteLedger({
      target: TARGET,
      counter: (n, d = 1) => void counts.set(n, (counts.get(n) ?? 0) + d),
      personas: PERSONAS,
      onAnomaly: () => {},
    })
    ledger.seedDeclaredRoutes([
      specRow('GET', '/api/v1/items/:id'),
      specRow('GET', '/users/{userId}'),
      specRow('GET', '/admin/users/{userId}'),
      specRow('GET', '/{slug}'),
    ])
    void ledger.foldExplore({
      workerId: 'w1',
      roundId: 'r1',
      exchanges: [
        ex('owner', 'GET', '/app-context/api/v1/items/42', 200),
        ex('owner', 'GET', '/admin/users/7', 200),
        ex('owner', 'GET', '/app-context/9', 200),
      ],
      personaCount: 5,
      plane: tmp(),
    })
    assert.deepEqual(
      ledger.probeCoverage().unprobedRoutes,
      // `/admin` is a prefix the spec itself spells (a route segment, not a stripped mount) and a bare `/{id}` suffix
      // never matches: both stay unprobed.
      ['GET /users/{userId}', 'GET /{slug}'],
    )
    assert.equal(counts.get('route_ledger.mount_suffix_covered'), 1)
  })
})

function rootOf(routes: RouteCoverageFacts) {
  const counters: string[] = []
  const host: RootOrchestrationHost = {
    launch: () => {},
    isRunning: () => false,
    stopWorker: () => 'not_running',
    activeChildren: () => 0,
    activeModes: () => ({ finder: 0, prover: 0 }),
    uncollectedReports: () => 0,
    waitForWorkers: async () => ({ text: '{}', reports: 0, openLeads: 0 }),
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
    openFrontier: () => ({ tier0Open: [] }),
    sourceModulesProgress: () => ({ inspected: 1, total: 4, dirsTouched: 1, dirsTotal: 3 }),
    unprobedRouteFamilies: () => [],
    routeCoverage: () => routes,
    spendUsd: () => 0.25,
    elapsedSec: () => 30,
    counter: name => void counters.push(name),
  }
  const root = new RootOrchestrator({
    cfg: { budgetUsd: 2, deadlineMs: NOW + 600_000, concurrencyTopology: { explicitOverride: 3 } },
    board: new SwarmBoard(() => assert.fail('no truncation expected')),
    host,
    rootId: 'root',
    hostMemory: { memAvailableBytes: 64 * 1024 ** 3, standbyReserveBytes: 0 },
    leadPacket: () => null,
    now: () => NOW,
  })
  return { root, counters }
}

const FACTS: RouteCoverageFacts = {
  redirected_writes: [],
  unprovedLive2xxOps: [
    {
      op: 'GET /api/docs/:id',
      strata2xx: ['tenant=t1,role=r-high', 'tenant=t1,role=r-low'],
      sightings: [],
    },
  ],
  routeStrataGaps: [
    { kind: 'missing_strata', op: 'GET /api/notes', missing: ['tenant=t1,role=r-low'] },
    {
      kind: 'no_write_sibling',
      op: 'GET /api/notes',
      liveExemplar: null,
      unsentWriteSiblings: ['POST /api/notes'],
      sentAs: [],
    },
    {
      kind: 'no_write_sibling',
      op: 'GET /api/tags',
      liveExemplar: null,
      unsentWriteSiblings: ['DELETE /api/tags/:id'],
      sentAs: [],
    },
  ],
  untouchedDirs: ['lib', 'src/admin'],
  unprobedRoutes: [],
  notFoundOnlyRoutes: [],
  observedLivePrefixes: [],
  unprefixedNotFoundOnly: [],
  thrashRoutes: [],
}

describe('Root route-coverage spill and footer', () => {
  it('spills route-coverage.json atomically and appends the raw counts + path to the footer tail', () => {
    const { root, counters } = rootOf(FACTS)
    root.spillRouteCoverage()
    assert.equal(
      counters.at(-1),
      'root.route_coverage.plane_unbound',
      'an unbound plane is counted',
    )
    const before = root.hostFacts()
    assert.match(
      before,
      / unproved_2xx_ops=1 untested_strata_ops=1 redirected_writes=0 verbs_sent=unbound no_write_sibling=2$/,
      'no path cited before a spill',
    )
    const hostDir = tmp()
    root.bindSharedPlane({ hostDir, mountedAt: '/kovo-shared' })
    root.spillRouteCoverage()
    assert.deepEqual(JSON.parse(readFileSync(join(hostDir, ROUTE_COVERAGE_FILE), 'utf8')), FACTS)
    assert.deepEqual(
      readdirSync(hostDir),
      [ROUTE_COVERAGE_FILE],
      'atomic write leaves no temp file',
    )
    const footer = root.hostFacts()
    assert.ok(footer.startsWith(before), 'append-only footer tail')
    assert.equal(footer.slice(before.length), ' route_coverage=/kovo-shared/route-coverage.json')
  })

  it('elides every counted route-coverage segment at zero; untouched directories alone keep the spill pointer', () => {
    const { root } = rootOf({
      redirected_writes: [],
      unprovedLive2xxOps: [],
      routeStrataGaps: [],
      untouchedDirs: ['lib'],
      unprobedRoutes: [],
      notFoundOnlyRoutes: [],
      observedLivePrefixes: [],
      unprefixedNotFoundOnly: [],
      thrashRoutes: [],
    })
    root.bindSharedPlane({ hostDir: tmp(), mountedAt: '/kovo-shared' })
    root.spillRouteCoverage()
    const footer = root.hostFacts()
    assert.doesNotMatch(footer, /unproved_2xx_ops|untested_strata_ops|no_write_sibling/)
    assert.match(
      footer,
      / dirs_touched=1\/3 .* route_coverage=\/kovo-shared\/route-coverage\.json$/,
    )
  })

  it('finish_scan spills route-coverage.json and is never held by its facts', async () => {
    const { root } = rootOf(FACTS)
    const hostDir = tmp()
    root.bindSharedPlane({ hostDir, mountedAt: '/kovo-shared' })
    const out = await root.dispatch({
      id: 'c-finish',
      type: 'function',
      function: {
        name: 'finish_scan',
        arguments: JSON.stringify({ disposition: 'inconclusive', summary: 'covered' }),
      },
    })
    assert.equal(out.kind, 'finished')
    assert.deepEqual(JSON.parse(readFileSync(join(hostDir, ROUTE_COVERAGE_FILE), 'utf8')), FACTS)
    const finish = JSON.parse(readFileSync(join(hostDir, 'finish-facts.json'), 'utf8'))
    assert.equal(finish.footer.routeCoverageFile, '/kovo-shared/route-coverage.json')
  })

  it('GET-only collections render their own raw no_write_sibling count and never hold finish_scan', async () => {
    const { root } = rootOf({
      ...FACTS,
      redirected_writes: [],
      unprovedLive2xxOps: [],
      routeStrataGaps: FACTS.routeStrataGaps.filter(g => g.kind === 'no_write_sibling'),
    })
    assert.match(
      root.hostFacts(),
      / dirs_touched=1\/3 route_ledger=unbound redirected_writes=0 verbs_sent=unbound no_write_sibling=2$/,
    )
    assert.doesNotMatch(root.hostFacts(), /untested_strata_ops/)
    const hostDir = tmp()
    root.bindSharedPlane({ hostDir, mountedAt: '/kovo-shared' })
    root.spillRouteCoverage()
    assert.match(
      root.hostFacts(),
      / no_write_sibling=2 route_coverage=\/kovo-shared\/route-coverage\.json$/,
    )
    const out = await root.dispatch({
      id: 'c-finish-nws',
      type: 'function',
      function: {
        name: 'finish_scan',
        arguments: JSON.stringify({ disposition: 'inconclusive', summary: 'covered' }),
      },
    })
    assert.equal(out.kind, 'finished')
    const finish = JSON.parse(readFileSync(join(hostDir, 'finish-facts.json'), 'utf8'))
    assert.equal(finish.status, 'accepted')
    assert.equal(finish.footer.noWriteSiblingOps, 2)
    assert.equal(finish.footer.untestedStrataOps, 0)
  })
})
