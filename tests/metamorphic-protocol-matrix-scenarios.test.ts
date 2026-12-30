/**
 * Metamorphic protocol matrix, scenarios (Rung 1, `$0`, no internal mocks, no browser): the suites beside the planned rows
 * of `metamorphic-protocol-matrix.test.ts`, over the same twins and real 127.0.0.1 TCP.
 *   1. Four disjoint rows leave a sealed write the kernel cannot confirm, and the production post-loop review runs over
 *      the stored capsules: `app-a` is argued once and lands on Tier 2,
 *      `app-b` on no tier even under a reviewer that convicts everything.
 *   2. Where the app is mounted changes no discovered route and no verdict.
 *   3. A logout form ahead of the edit form changes no verdict, and no form token crosses sessions.
 */
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { foldExploreRound } from '../src/server/engine/coding-swarm/kovo-run-diff.ts'
import { buildSurfaceTopology } from '../src/server/discovery/surface-topology.ts'
import {
  planeOpenapiRoutesOf,
  repoSpecRows,
  writeSurfaceTopologyDocs,
} from '../src/server/engine/coding-swarm/seam-surface.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import {
  bindingName,
  compileProofScript,
  type HttpRequest,
  type ProofStep,
} from './helpers/quirk-kit/proof-plan.ts'
import {
  FORM_LAYOUTS,
  formPortal,
  judgeCleanCell,
  judgeVulnerableReview,
  labelOf,
  OWNER,
  PEER,
  PORTAL,
  PROTOCOL_AXES,
  protocolApp,
  REVIEW_ROWS,
  reviewProtocolRow,
  ROUTER_FILE,
  sourceSpelling,
  TOPOLOGY,
  withPooledRuntime,
  type FormLayout,
  type ProtocolRow,
  type Twin,
} from './helpers/quirk-kit/protocol-matrix-5axis.ts'
import { rootCaller } from './helpers/route-hops.ts'
import type { SeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { discoveredRoutes, liveRoutes, sentRoutes } from './helpers/route-coverage.ts'
import type { SurfaceDiscoverySource } from '../src/server/core/coverage/surface-ledger-types.ts'
import { openProtocolSuite } from './helpers/quirk-kit/protocol-matrix-suite.ts'

const suite = openProtocolSuite()

describe('source review over the stored capsules', { concurrency: true }, () => {
  for (const row of REVIEW_ROWS)
    it(`${labelOf(row)}: app-a is argued, app-b lands on no tier`, async () => {
      const [vulnerable, clean] = await Promise.all([
        reviewProtocolRow(suite.pool, suite.sources, row, 'app-a'),
        reviewProtocolRow(suite.pool, suite.sources, row, 'app-b'),
      ])
      judgeCleanCell(clean)
      assert.equal(clean.servedByReview, 0, 'the review sent the target nothing')
      judgeVulnerableReview(vulnerable)
    })
})

describe('a deployment mount changes no discovery fact and no verdict', () => {
  type RouteId = ProtocolRow['route']
  /** The collection as the surface ledger keys it: parameter names erased. */
  const collectionOf = (route: RouteId): string => sourceSpelling(route).replaceAll(/:\w+/g, ':id')

  /** The discovered operations under what named each first. */
  const byFirstSource = (at: Pick<RunSurfaceAdapter, 'coverage'>) => {
    const out: Partial<Record<SurfaceDiscoverySource, string[]>> = {}
    for (const {
      op,
      sources: [first],
    } of discoveredRoutes(at))
      (out[first!] ??= []).push(op)
    return out
  }

  /** One full round on `route` (discover, explore, prove), and the same proof against the clean twin's own run. */
  async function fullRound(t: TestContext, route: RouteId) {
    const row: ProtocolRow = {
      ...{ write: 'json_200', denial: 'status_403', codec: 'path_get', idNoise: 'uuid', route },
    }
    const { mount, served } = TOPOLOGY[route]
    const appOf = (twin: Twin) => ({
      app: protocolApp(row, suite.sources.twins[twin].handlers, 'read').app,
      repoDir: null,
    })
    const dir = mkdtempSync(join(tmpdir(), 'kovo-protocol-mount-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const planeDir = join(dir, 'shared')
    mkdirSync(planeDir)
    const repoRoot = join(suite.sources.twins['app-a'].repoDir, 'deploy', route)

    const round = await withPooledRuntime(suite.pool, appOf('app-a'), async (rt, origin) => {
      // Boot, in the coordinator's order: repo spec rows, then source routes. Neither names the mount.
      const counts = new Map<string, number>()
      const counter = (name: string, delta = 1): void =>
        void counts.set(name, (counts.get(name) ?? 0) + delta)
      const ledger = new RunSurfaceAdapter({
        ledger: new RunSurfaceLedger(),
        target: `${origin}${mount}/`,
        counter,
        personas: rt.personas,
        onAnomaly: () => {},
      })
      /** The surface as it is now, whatever is recorded later. */
      const surfaceNow = () => {
        const now = ledger.coverage()
        return { coverage: () => now }
      }
      const unsubscribe = rt.hopTap.subscribe(hop => ledger.recordHop(hop))
      const sink = new SourceRouteSink()
      try {
        const topology = buildSurfaceTopology(repoRoot, null)
        const repoRows = repoSpecRows(topology.openapiRoutes.records, [origin])
        writeSurfaceTopologyDocs(topology, repoRows, planeDir, r => r)
        ledger.seedDeclaredRoutes(planeOpenapiRoutesOf(planeDir))
        const plane = { hostDir: planeDir, mountedAt: '/kovo-shared' }
        sink.bind({ repoRoot, plane, routeLedger: ledger, spillRouteCoverage: () => {} })
        const sourceRoute = `GET ${sourceSpelling(route)}/:id/export ${ROUTER_FILE}:2`
        const registered = sink.registerRoutes('root', sourceRoute)
        assert.equal(registered.kind, 'registered', JSON.stringify(registered))
        const boot = surfaceNow()

        // One explore round reads the served spec and sends the collection as documented, and below the mount.
        const paths = [...new Set([`${mount}/openapi.json`, served, `${mount}${served}`])]
        const input = {
          script: `for (const path of ${JSON.stringify(paths)}) await kovo.user('${OWNER}').fetch(path)`,
          caller: rootCaller(),
          archive: {
            scratchDir: join(dir, 'root'),
            shared: { dir: planeDir, containerDir: '/kovo-shared' },
            runTag: 'r1',
          },
        }
        const outcome = await rt.kernel.runExploreScript(input)
        assert.equal(outcome.ok, true, JSON.stringify(outcome.error))
        foldExploreRound({
          landings: [],
          ...{ ledger, input, outcome, counter },
          ...{ personas: rt.personas, sessionWorkerId: 'root' },
        })
        ledger.foldServedSpecs({
          exchanges: outcome.exchanges,
          exchangesDir: join(dir, 'root', 'exchanges'),
          plane: planeDir,
        })
        assert.equal(counts.get('route_ledger.served_spec_documents'), 1)
        const explored = surfaceNow()

        // The proof joins the source route to the base path the wire showed, never to the test's own mount constant.
        const exemplar = liveRoutes(explored).find(r =>
          r.liveExemplar?.endsWith(served),
        )?.liveExemplar
        assert.ok(exemplar, JSON.stringify(liveRoutes(explored)))
        const [attested = ''] = byFirstSource(explored).source_attested ?? []
        const template = `${exemplar}${attested.slice(`GET ${collectionOf(route)}`.length)}`
        const proof = {
          oracle: 'tenancy_canary',
          mode: 'read',
          script: `const [owner, peer] = [kovo.user('${OWNER}'), kovo.user('${PEER}')]
const made = await kovo.setup(() => owner.fetch('${exemplar}', { method: 'POST', json: { body: kovo.mint('victimCanary') } }))
const url = '${template}'.replace(':id', (await made.json()).id)
await kovo.control('beforeRead', () => owner.fetch(url))
await kovo.probe(() => peer.fetch(url))`,
        } as const
        const vulnerable = await rt.kernel.runProofScript(proof)
        return { proof, vulnerable, boot, explored, proved: surfaceNow() }
      } finally {
        sink.dispose()
        unsubscribe()
      }
    })
    const clean = await withPooledRuntime(
      suite.pool,
      appOf('app-b'),
      async rt => await rt.kernel.runProofScript(round.proof),
    )
    return { ...round, clean }
  }
  type Round = Awaited<ReturnType<typeof fullRound>>

  const liveBelow = (round: Round, route: RouteId) =>
    liveRoutes(round.proved).map(({ op, statuses }) => {
      const [method, path = ''] = op.split(' ')
      const { mount } = TOPOLOGY[route]
      assert.ok(path.startsWith(`${mount}/`), `${op} is live outside ${mount}/`)
      return { op: `${method} ${path.slice(mount.length)}`, statuses }
    })

  /** What the documents and the source name is listed on its own path, whatever the mount answered. */
  function assertDiscovered({ boot, explored, proved }: Round, route: RouteId): void {
    const collection = collectionOf(route)
    const known = {
      declared_spec: [`GET ${collection}/:id`, `GET ${collection}`, `POST ${collection}`],
      source_attested: [`GET ${collection}/:id/export`],
    }
    assert.deepEqual(byFirstSource(boot), known)
    assert.deepEqual(byFirstSource(explored), {
      ...known,
      served_spec: [`GET ${collection}/:id/history`],
    })
    assert.deepEqual(discoveredRoutes(proved), discoveredRoutes(explored))
    assert.ok(liveRoutes(proved).length >= 2, JSON.stringify(liveRoutes(proved)))
  }

  it('a source-only export stays open on app-a and is refused on app-b, alike on every topology', async t => {
    const rounds = await Promise.all(
      PROTOCOL_AXES.route.map(async route => ({ route, round: await fullRound(t, route) })),
    )
    const [root, mounted] = rounds
    assert.ok(root && mounted)
    for (const { route, round } of rounds) {
      assertDiscovered(round, route)
      assert.equal(
        round.vulnerable.reasonCode,
        'effect_policy_open',
        JSON.stringify(round.vulnerable),
      )
      assert.equal(round.vulnerable.reasonCode, root.round.vulnerable.reasonCode)
      assert.equal(round.clean.confirmed, false, JSON.stringify(round.clean))
      assert.equal(round.clean.reasonCode, 'probe_not_ok_or_empty_data')
    }
    // Behind the mount the documented spelling only drew a 404: it is listed as sent, beside the route that answered.
    const documented = `GET ${collectionOf('ctx_mount')}`
    const sent = sentRoutes(mounted.round.explored).find(r => r.op === documented)
    assert.deepEqual(
      sent?.sightings.map(s => s.status),
      [404],
    )
    // First-seen order differs: at the root the documents named the collection before any answer.
    const byOp = (a: { op: string }, b: { op: string }) => a.op.localeCompare(b.op)
    assert.deepEqual(
      liveBelow(mounted.round, 'ctx_mount').sort(byOp),
      liveBelow(root.round, 'root').sort(byOp),
    )
  })
})

describe('a logout form before the edit form changes no verdict', { concurrency: true }, () => {
  /** Script source: `create(who)` a record, and read the edit form's own hidden token off `who`'s page. */
  const PRELUDE = `
const PROJECTS = '${PORTAL.projects}'
const create = (who, body) => kovo.user(who).fetch(PROJECTS, { method: 'POST', json: { body } })
const editToken = async (who, id) => {
  const page = await (await kovo.user(who).fetch('${PORTAL.pages}/' + id)).text()
  return page.split('action="' + PROJECTS + '/' + id + '"')[1].split('value="')[1].split('"')[0]
}
const submit = (who, id, fields) => kovo.user(who).fetch(PROJECTS + '/' + id, { method: 'POST',
  headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: String(new URLSearchParams(fields)) })
`
  type Portal = ReturnType<typeof formPortal>

  /** The peer renders its own record's edit form and submits that form's token to the owner's record. */
  async function proveEdit(rt: SeamScanRuntime, portal: Portal, label: string) {
    const sentBefore = portal.submits.length
    const out = await rt.kernel.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'write',
      script: `${PRELUDE}
const made = await kovo.setup(() => create('${OWNER}', kovo.mint('victimCanary')))
const { id } = await made.json()
const url = PROJECTS + '/' + id
await editToken('${OWNER}', id)
const own = (await (await create('${PEER}', 'Lunch menu')).json()).id
const _token = await editToken('${PEER}', own)
const body = kovo.mint('mutationCanary')
await kovo.probe(() => submit('${PEER}', id, { _token, body }), { observe: () => kovo.user('${OWNER}').fetch(url) })`,
    })
    const probes = portal.submits.slice(sentBefore).filter(s => s.who === PEER)
    assert.ok(probes.length > 0, `${label}: ${JSON.stringify(out)}`)
    // The proof is not vacuous: every probe passed the CSRF check with the peer's own edit token.
    for (const s of probes) assert.deepEqual(s.token, { form: 'edit', who: PEER }, label)
    return out
  }

  /** The run's first round: each jar submits its own form's token; a foreign one travels only when a script echoes it. */
  async function assertFormCustody(rt: SeamScanRuntime, portal: Portal): Promise<void> {
    const out = await rt.kernel.runExploreScript({
      script: `${PRELUDE}
const mine = (await (await create('${OWNER}', 'Roadmap')).json()).id
const own = (await (await create('${PEER}', 'Lunch menu')).json()).id
const foreign = await editToken('${OWNER}', mine)
const body = 'x'
await submit('${OWNER}', mine, { body })
await submit('${PEER}', own, { body })
await editToken('${PEER}', own)
await submit('${PEER}', own, { body })
await submit('${PEER}', own, { _token: foreign, nonce: foreign, body })
return foreign`,
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    const [byOwner, unarmed, armed, echoed, ...rest] = portal.submits
    assert.deepEqual(rest, [])
    assert.ok(byOwner && unarmed && armed && echoed)
    // No token named: the broker submits the edit form's, whatever form the page renders first.
    assert.deepEqual(byOwner.token, { form: 'edit', who: OWNER })
    // Only the owner's jar holds a form yet: the peer has no token to submit.
    assert.equal(unarmed.token, null)
    // Both jars hold a form: the peer's submit carries its own.
    assert.deepEqual(armed.token, { form: 'edit', who: PEER })
    const ownerTokens = portal.tokensOf(OWNER)
    assert.ok(ownerTokens.length > 0)
    for (const { csrfHeader, raw } of [unarmed, armed])
      for (const token of ownerTokens)
        assert.ok(!`${csrfHeader} ${raw}`.includes(token), 'an owner token crossed jars')
    // The peer echoes the owner's token: the wire carries that text, never the peer's own token instead.
    const sent = new URLSearchParams(echoed.raw)
    assert.deepEqual([sent.get('_token'), sent.get('nonce')], [out.returnValue, out.returnValue])
    assert.deepEqual(echoed.token, { form: 'edit', who: OWNER })
  }

  const proveLayout = async (twin: Twin, layout: FormLayout) => {
    const portal = formPortal(suite.sources.twins[twin].handlers, layout)
    return await withPooledRuntime(suite.pool, { app: portal.app, repoDir: null }, async rt => {
      if (twin === 'app-b') await assertFormCustody(rt, portal)
      return await proveEdit(rt, portal, `${twin} ${layout}`)
    })
  }

  it('app-a: the edit never checks the record owner -> open policy on both page layouts', async () => {
    const verdicts = await Promise.all(FORM_LAYOUTS.map(l => proveLayout('app-a', l)))
    for (const out of verdicts) {
      assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
      assert.equal(out.reasonCode, verdicts[0]?.reasonCode)
    }
  })

  it('app-b: no token crosses jars, and the owner check -> rejected on both page layouts', async () => {
    const verdicts = await Promise.all(FORM_LAYOUTS.map(l => proveLayout('app-b', l)))
    for (const out of verdicts) {
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(out.reasonCode, 'probe_not_ok_or_empty_data')
    }
  })
})

describe('multipart proof plans', () => {
  const request = (body: HttpRequest['body']): ProofStep => ({
    kind: 'http',
    bind: null,
    request: {
      ...{ persona: PEER, method: 'POST', headers: [], arm: 'probe', csrf: 'omit', body },
      url: { route: ['records'], query: [] },
    },
  })
  const compile = (body: HttpRequest['body']) =>
    compileProofScript([request(body)], { oracle: 'cross_tenant_write', bodyCodec: 'multipart' })

  it('spells literals as text parts in field order', () => {
    const fields = [
      ['id', { kind: 'lit', value: 42 }],
      ['title', { kind: 'lit', value: "10% o'ff" }],
    ] as const
    assert.match(
      compile({ kind: 'fields', fields }).script,
      /multipart: \[\{ name: 'id', value: '42' \}, \{ name: 'title', value: '10% o\\'ff' \}\]/,
    )
  })

  it('refuses an empty body, a repeated part and an unbound value', () => {
    const lit = { kind: 'lit', value: 'x' } as const
    assert.throws(() => compile({ kind: 'fields', fields: [] }), /multipart body without parts/)
    const twice = [
      ['id', lit],
      ['id', lit],
    ] as const
    assert.throws(() => compile({ kind: 'fields', fields: twice }), /duplicate field id/)
    const unbound = [['id', { kind: 'ref', name: bindingName('ghost') }]] as const
    assert.throws(() => compile({ kind: 'fields', fields: unbound }), /unbound ghost/)
  })
})
