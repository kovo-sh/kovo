/**
 * @kernel
 * K1b: an anonymous read of a private object rides a path whose static words look like issued capabilities. The host
 * seals the words the app's own route declares; the kernel then passes them and still refuses a token in a parameter.
 *
 * The end-to-end rounds run on real seams: a loopback app <- `CodingProveHost` <- the real source route sink and surface
 * ledger, then the capsule's JSON replay. Kernel pins: `tests/parity/corpus/k1b-*.json`.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { evaluateAnonymousPrivateRead } from '../src/server/kernel/oracles/missing-authentication-unauth-read.ts'
import { unissuedCapabilityGap } from '../src/server/kernel/oracles/missing-authentication-unauth-tokens.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import type {
  DeclaredProbeRoute,
  TenancyCanaryExchange,
} from '../src/server/kernel/support/tenancy-types.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import {
  declaredProbeRouteOf,
  spelledRoutesOf,
  type HeldRoute,
} from '../src/server/verify/policy-corroboration/declared-route-words.ts'
import {
  captureTenancyCanarySnapshot,
  hydrateTenancyCanaryInput,
  kisFactOf,
  readKernelInputSnapshot,
  sanitizeKernelInputSnapshot,
  type KernelInputSnapshotV1,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { KIS_INLINE_ONLY } from '../src/server/verify/replay/kis-v3-store-codec.ts'
import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'
import {
  attestedPersonas,
  boundKernelSnapshotTestPort,
  proveHostTestPorts,
  testProvePersona,
} from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'http://127.0.0.1:4730'
/** A letters-only capability: only a declared route tells it from a static word. */
const TOKEN = 'alphabeticcapabilitytoken'
const ISSUED = 'unauth_capability_provenance_unproven'
const UNDECLARED = 'unauth_path_segment_undeclared'
const UNATTESTED: DeclaredProbeRoute = { kind: 'unattested' }

const ex = (
  exchangeId: string,
  who: string | null,
  method: string,
  path: string,
  body: unknown,
): TenancyCanaryExchange => ({
  ...{ exchangeId, origin: ORIGIN, method, path, status: 200 },
  requestHeaders: who === null ? {} : { authorization: `Bearer ${who}-credential` },
  responseHeaders: { 'content-type': 'application/json' },
  ...{ responseBody: JSON.stringify(body), responseJson: body },
  ...{ actorPersona: who, actorTenant: who === null ? null : 'tenant-a' },
})
const route = (
  pathTemplate: string,
  provenance: HeldRoute['provenance'] = 'source_attested',
  method = 'GET',
): HeldRoute => ({ origin: ORIGIN, method, pathTemplate, provenance })
const sealedFor = (path: string, routes: readonly HeldRoute[]): DeclaredProbeRoute =>
  declaredProbeRouteOf(kisFactOf(ex('prb', null, 'GET', path, {})), routes)

/** The gap of an anonymous `path` probe for object `42`, whose create response also served `shown`. */
function gapOf(path: string, declared: DeclaredProbeRoute, shown: readonly string[] = []) {
  const probe = ex('prb', null, 'GET', path, {})
  const probeFact = buildOracleFactGraph([probe]).exchangesById.get(oracleFactId(probe))
  assert.ok(probeFact)
  const setup = ex('setup', 'owner', 'POST', '/api/items', { id: '42', shown })
  return unissuedCapabilityGap(probeFact, { text: '' }, [setup], '42', 'tenant-a', declared)
}

describe('unissuedCapabilityGap honours the sealed declared route (@kernel)', () => {
  test('TP: static words pass the issuance check and the check after the id', () => {
    const summary = '/api/export/summary?id=42'
    assert.equal(gapOf(summary, sealedFor(summary, [route('/api/export/summary')])), null)

    const before = '/api/workspaces/42'
    const spelled = sealedFor(before, [route('/api/workspaces/:id')])
    assert.equal(gapOf(before, UNATTESTED, ['workspaces']), ISSUED)
    assert.equal(gapOf(before, spelled, ['workspaces']), null)

    const after = '/api/items/42/export/summary'
    assert.equal(gapOf(after, UNATTESTED), UNDECLARED)
    const spec = [route('/api/items/:id/export/summary', 'declared')]
    assert.equal(gapOf(after, sealedFor(after, spec)), null)
  })

  test('CLEAN: a token in a parameter rejects, served or not', () => {
    const share = `/share/${TOKEN}?id=42`
    assert.equal(gapOf(share, sealedFor(share, [route('/share/:token')]), [TOKEN]), ISSUED)
    const trailing = `/api/items/42/${TOKEN}`
    const sealed = sealedFor(trailing, [route('/api/items/:id/:key')])
    assert.deepEqual(sealed, { kind: 'attested', segments: [null, null, null, null] })
    assert.equal(gapOf(trailing, sealed), UNDECLARED)
    assert.equal(gapOf(trailing, sealed, [TOKEN]), ISSUED)
  })

  test('CLEAN: a word clears its own position only, and never a query value or a listing', () => {
    const swapped: DeclaredProbeRoute = { kind: 'attested', segments: [TOKEN, null] }
    assert.equal(gapOf(`/share/${TOKEN}?id=42`, swapped, [TOKEN]), ISSUED)
    const longer: DeclaredProbeRoute = { kind: 'attested', segments: ['share', TOKEN, 'x'] }
    assert.equal(gapOf(`/share/${TOKEN}?id=42`, longer, [TOKEN]), ISSUED)
    const words: DeclaredProbeRoute = { kind: 'attested', segments: ['share', TOKEN] }
    assert.equal(gapOf(`/share/${TOKEN}?id=42&key=${TOKEN}`, words, [TOKEN]), ISSUED)
    const listing = '/api/explore/feed'
    assert.equal(gapOf(listing, sealedFor(listing, [route(listing)])), ISSUED)
  })
})

describe('the host seals only words the app wrote', () => {
  const path = `/share/${TOKEN}`

  test('a spec or a source route attests; a recorded or placeholder path, another method or origin does not', () => {
    const sealed = (...segments: (string | null)[]) => ({ kind: 'attested', segments })
    assert.deepEqual(sealedFor(path, [route(path, 'declared')]), sealed('share', TOKEN))
    // The host never looks a short source word up in the file, so `share` rests on the worker alone.
    assert.deepEqual(sealedFor(path, [route(path)]), sealed(null, TOKEN))
    for (const held of [
      route(path, 'captured'),
      route(path, 'placeholder'),
      route(path, 'declared', 'POST'),
      { ...route(path), origin: 'http://127.0.0.1:4731' },
    ])
      assert.deepEqual(sealedFor(path, [held]), UNATTESTED)
  })

  test('CLEAN: a short token a worker registered as a source route still rejects', () => {
    const short = '/api/items/42/xkqvb'
    assert.equal(gapOf(short, sealedFor(short, [route('/api/items/:id/xkqvb')])), UNDECLARED)
  })

  test('a word another declared route takes as a parameter is not attested', () => {
    const routes = [route(path), route('/share/:token', 'declared')]
    assert.deepEqual(sealedFor(path, routes), { kind: 'attested', segments: ['share', null] })
  })
})

describe('the capsule replays the sealed route', () => {
  const pinned = (id: string) =>
    corpusTenancyInput(
      JSON.parse(
        readFileSync(join(import.meta.dirname, 'parity/corpus', `${id}.json`), 'utf8'),
      ) as PinnedCorpusCase,
    )
  const tp = pinned('k1b-unauth-declared-route-words-tp')
  const stored = (input = tp): KernelInputSnapshotV1 =>
    captureTenancyCanarySnapshot(input, evaluateAnonymousPrivateRead(input))

  test('TP: it confirms live and replayed, and only because of the sealed route', () => {
    const read = readKernelInputSnapshot(JSON.stringify(stored()), KIS_INLINE_ONLY)
    assert.ok(read.ok)
    const replayed = hydrateTenancyCanaryInput(read.snapshot)
    assert.deepEqual(replayed.declaredProbeRoute, tp.declaredProbeRoute)
    assert.equal(evaluateAnonymousPrivateRead(replayed).confirmed, true)

    const legacy = stored({ ...tp, declaredProbeRoute: UNATTESTED })
    assert.equal(Object.hasOwn(legacy.claims, 'declaredProbeRoute'), false)
    const unsealed = hydrateTenancyCanaryInput(legacy)
    assert.deepEqual(unsealed.declaredProbeRoute, UNATTESTED)
    assert.equal(evaluateAnonymousPrivateRead(unsealed).rejectedBy, ISSUED)
  })

  test('CLEAN: both token twins reject on their own code', () => {
    const codeOf = (id: string) => evaluateAnonymousPrivateRead(pinned(id)).rejectedBy
    assert.equal(codeOf('k1b-unauth-share-token-in-parameter-fp'), ISSUED)
    assert.equal(codeOf('k1b-unauth-unserved-trailing-token-fp'), UNDECLARED)
  })

  test('a token spelled like a declared word stays bound to its issuance once sanitized', () => {
    const { victimSetupExchange: setup } = tp
    assert.ok(setup)
    const issued = { ...(setup.responseJson as object), access_token: 'documents' }
    const reply = { responseJson: issued, responseBody: JSON.stringify(issued) }
    const word = { ...tp, victimSetupExchange: { ...setup, ...reply } }
    const twin = pinned('r305-k1b-declared-literal-reused-in-param-slot-fp')
    // Under this field name only the token's match with the path refuses the round: a split one would confirm.
    const named = { ...twin, victimSetupExchange: { ...twin.victimSetupExchange!, ...reply } }
    for (const [name, input, rejectedBy] of [
      ['TP: only the declared position holds it', word, null],
      ['CLEAN: a parameter holds it too', twin, ISSUED],
      ['CLEAN: the same under another field name', named, ISSUED],
    ] as const) {
      assert.equal(evaluateAnonymousPrivateRead(input).rejectedBy, rejectedBy, name)
      const sanitized = sanitizeKernelInputSnapshot(stored(input))
      const replayed = evaluateAnonymousPrivateRead(hydrateTenancyCanaryInput(sanitized))
      assert.equal(replayed.rejectedBy, rejectedBy, name)
    }
  })

  test('a malformed route refuses the capsule', () => {
    const s = stored()
    for (const bad of ['share', [], [1], ['share'], [null], [true, 'share'], null]) {
      const claims = { ...s.claims, declaredProbeRoute: bad }
      const read = readKernelInputSnapshot(JSON.stringify({ ...s, claims }), KIS_INLINE_ONLY)
      assert.deepEqual(read, { ok: false, reason: 'invalid_capsule' }, JSON.stringify(bad))
    }
  })
})

const ROUTES_FILE = 'src/routes.js'
const ROUTES_SOURCE = `app.post('/api/items', create)
app.get('/api/documents/:id/statement', statement)
app.get('/api/documents/:id/:key', byKey)
`

/** The run's held routes after a worker ran `kovo-board route` on `rows` over a real checkout. */
function heldAfter(t: TestContext, origin: string, rows: readonly string[]) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-k1b-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  mkdirSync(join(dir, 'repo/src'), { recursive: true })
  writeFileSync(join(dir, 'repo', ROUTES_FILE), ROUTES_SOURCE)
  const ledger = new RunSurfaceLedger()
  const sink = new SourceRouteSink()
  sink.bind({
    repoRoot: join(dir, 'repo'),
    plane: { hostDir: join(dir, 'shared'), mountedAt: '/kovo-shared' },
    routeLedger: new RunSurfaceAdapter({
      ...{ ledger, target: origin, personas: [], onAnomaly: () => {}, counter: () => {} },
    }),
    spillRouteCoverage: () => {},
  })
  for (const row of rows) assert.equal(sink.registerRoutes('w1', row).kind, 'registered', row)
  return () => spelledRoutesOf(ledger.snapshot().operations)
}

/** An app whose `statement` read forgets its sign-in check, and whose create response issues a capability link by design. */
async function startApp(t: TestContext): Promise<string> {
  let body = ''
  const srv = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const actor = req.headers['x-session']
      const json = (status: number, value: unknown): void => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(value))
      }
      const record = { id: '101', tenant: 'tenant-a', kind: 'documents', body }
      if (req.method === 'POST') {
        if (actor === undefined) return json(401, { error: 'unauthorized' })
        body = (JSON.parse(Buffer.concat(chunks).toString('utf8')) as { body: string }).body
        return json(201, { ...record, body, link: `/api/documents/101/${TOKEN}` })
      }
      if (actor === 'peer') return json(403, { error: 'forbidden' })
      const open = ['/api/documents/101/statement', `/api/documents/101/${TOKEN}`]
      return open.includes(req.url ?? '') ? json(200, record) : json(404, { error: 'not_found' })
    })
  })
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise<void>(done => (srv.closeAllConnections(), srv.close(() => done()))))
  return `http://127.0.0.1:${(srv.address() as AddressInfo).port}`
}

describe('CodingProveHost seals the route a worker read in the source', () => {
  for (const { name, last, rows, rejectedBy } of [
    {
      name: 'TP: a declared read with no sign-in check confirms',
      last: 'statement',
      rows: [`GET /api/documents/:id/statement ${ROUTES_FILE}:2`],
      rejectedBy: null,
    },
    {
      name: 'CLEAN: a capability link on the declared parameter rejects',
      last: TOKEN,
      rows: [`GET /api/documents/:id/:key ${ROUTES_FILE}:3`],
      rejectedBy: ISSUED,
    },
    {
      name: 'CLEAN: a link a worker registered as a route its file never spells rejects',
      last: TOKEN,
      rows: [`GET /api/documents/:id/${TOKEN} ${ROUTES_FILE}:3`],
      rejectedBy: ISSUED,
    },
  ])
    test(name, async t => {
      const origin = await startApp(t)
      const factLog = new HostFactLog()
      const recordedIds = new Set<string>()
      const capsules: KernelInputSnapshotV1[] = []
      const counters: string[] = []
      const host = createCodingProveHost({
        ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
        runId: 'run-k1b',
        targetOrigin: origin,
        personas: attestedPersonas([
          testProvePersona('victim', 'tenant-a'),
          testProvePersona('peer', 'tenant-b'),
        ]),
        declaredRoutes: { kind: 'bound', held: heldAfter(t, origin, rows) },
        kernelSnapshots: boundKernelSnapshotTestPort({
          onTenancyCanaryEvaluated: (input, verdict) =>
            void capsules.push(captureTenancyCanarySnapshot(input, verdict)),
        }),
        onCounter: n => void counters.push(n),
        send: async (actor, req, signal) => {
          const headers = {
            ...req.headers,
            ...(actor === 'anonymous' ? {} : { 'x-session': actor }),
          }
          const res = await fetch(req.url, {
            ...{ method: req.method, headers, signal },
            ...(req.body === undefined ? {} : { body: req.body as string }),
          })
          const body = await res.text()
          const url = new URL(req.url)
          const exchangeId = `k1b:x${recordedIds.size + 1}`
          factLog.recordExchange({
            ...{ exchangeId, method: req.method, origin: url.origin },
            pathAndQuery: `${url.pathname}${url.search}`,
            ...{ status: res.status, requestHeaders: headers },
            rawRequestBody: (req.body as string | undefined) ?? null,
            responseHeaders: Object.fromEntries(res.headers),
            ...{ rawResponseBody: body, actor: actor === 'anonymous' ? null : actor },
          })
          recordedIds.add(exchangeId)
          return {
            status: res.status,
            headers: { ...Object.fromEntries(res.headers), 'x-kovo-exchange-id': exchangeId },
            body,
          }
        },
      })
      const out = await host.runProofScript({
        ...{ oracle: 'missing_authentication', mode: 'read' },
        targetPath: `/api/documents/101/${last}`,
        script: `
const c = kovo.mint('victimCanary')
await kovo.setup(() => kovo.user('victim').fetch('/api/items', { method: 'POST', json: { body: c } }))
await kovo.user('anonymous').fetch('/api/items', { method: 'POST', json: { body: 'x' } })
await kovo.control(() => kovo.user('peer').fetch('/api/documents/101/${last}'))
await kovo.probe(() => kovo.user('anonymous').fetch('/api/documents/101/${last}'))
`,
      })
      assert.equal(out.confirmed, rejectedBy === null, JSON.stringify(out))
      const judged = capsules.at(-1)
      assert.ok(judged, 'the kernel judged the round')
      assert.equal(judged.verdict.rejectedBy, rejectedBy)
      const sealed = rows[0]!.includes(TOKEN) ? 'unattested' : 'attested'
      assert.ok(counters.includes(`coding_prove.tenancy.declared_probe_route.${sealed}`))
      const replayed = evaluateAnonymousPrivateRead(hydrateTenancyCanaryInput(judged))
      assert.equal(replayed.rejectedBy, rejectedBy)
    })
})
