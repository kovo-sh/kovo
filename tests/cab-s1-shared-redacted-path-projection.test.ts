/**
 * One redacted spelling of a request path from the wire to the report (hermetic, loopback, < 5s). A signed path goes
 * through the real broker, exchange row, route ledger, coverage file, finding sink, SARIF log and coverage-gap report: no
 * sink shows a token, the gap report joins the exchange to its route, and ids and route words stay as they are.
 */
import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import type { ReportBody } from '../src/domain.ts'
import {
  buildCoverageGapReport,
  formatCoverageGapMarkdown,
} from '../src/server/app/export/coverage-gaps/coverage-gaps.ts'
import { filterCoverageGapsAsOfReport } from '../src/server/app/export/report-export-gaps.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { ExploreScriptExchange } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  projectRedactedPath,
  projectRedactedText,
} from '../src/server/core/redact/redact-path-projection.ts'
import { bindHostReceiptPersistence } from '../src/server/engine/coding-swarm/seam-host-receipt.ts'
import { RouteCoverageSpill } from '../src/server/engine/coding-swarm/route-coverage-spill.ts'
import {
  ROUTE_LEDGER_FILE,
  RunSurfaceAdapter,
} from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import type { TriagedFinding } from '../src/server/core/dedup/finding-codec.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { redact } from '../src/server/redact.ts'
import { buildSarifLog } from '../src/server/sarif-export.ts'
import { recordWireExchange } from '../src/server/verify/exchange-recorder.ts'
import { createRecordingFindingSink } from './helpers/finding-sink-fake.ts'
import { tappedHop } from './helpers/route-hops.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const b64 = (text: string): string => Buffer.from(text).toString('base64url')
const mac = (algorithm: string, encoding: 'base64url' | 'hex'): string =>
  createHmac(algorithm, 'synthetic').update('kovo-test').digest(encoding)

const PAYLOAD = b64('{"doc":7,"to":"Sam"}')
const TOKENS = {
  jwt: `${b64('{"alg":"HS256"}')}.${b64('{"sub":"kovo-test"}')}.${mac('sha256', 'base64url')}`,
  timed: `${PAYLOAD}.aBc12D.${mac('sha1', 'base64url')}`,
  verifier: `${PAYLOAD}--${mac('sha1', 'hex')}`,
  opaque: mac('sha256', 'base64url'),
} as const
const QUERY_SIGNATURE = mac('sha512', 'hex')
const signedPath = (token: string): string =>
  `/shared/${token}/notes?X-Amz-Signature=${QUERY_SIGNATURE}&page=2`

const ORDINARY = [
  '/orgs/42/items/3f2b8c1e-9a4d-4e6f-8b7a-1c2d3e4f5a6b',
  '/commits/9fceb02d0ae598e95dc970b74767f19372d61af8',
  `/blobs/${mac('sha256', 'hex')}`,
  '/assets/main.3f2a9c1b.js',
  '/posts/How-To-Deploy-Your-First-App-In-10-Minutes-Step-By-Step',
  '/rpc/exportHTTPAPIUsageReportForOAuth2ClientsV3Beta',
  '/rpc/getUserOrganizationMembershipSubscriptionByIdV2',
  '/orders/01HZX3K9QW7N8M5R2T6V4Y0ABC',
  '/users/password:reset',
  '/shared/{token}/notes',
  '/shared/[token]/notes?page=2&sort=name',
  '/graphql#gql:mutation:resetPassword',
  '/',
]

describe('the projection', () => {
  for (const [kind, token] of Object.entries(TOKENS))
    test(`${kind}: raw, percent-encoded and broker-recorded spellings are one key`, () => {
      const key = '/shared/:id/notes?X-Amz-Signature=[redacted]&page=2'
      const path = signedPath(token)
      assert.equal(projectRedactedPath(path), key)
      assert.equal(projectRedactedPath(redact(path)), key, 'as the broker records it')
      assert.equal(projectRedactedPath(key), key, 'idempotent')
      assert.equal(projectRedactedPath(path.replaceAll('.', '%2E')), key)
      assert.equal(projectRedactedPath(`https://app-a.test${path}`), `https://app-a.test${key}`)
      const prose = projectRedactedText(`Another member reads GET ${path}.`)
      assert.ok(!prose.includes(token) && !prose.includes(QUERY_SIGNATURE), prose)
      assert.ok(prose.startsWith('Another member reads GET /shared/[redacted]/notes?'), prose)
    })

  test('ids, digests, file names, slugs, route words, templates and protocol ops stay as they are', () => {
    for (const path of ORDINARY) {
      assert.equal(projectRedactedPath(path), path)
      assert.equal(projectRedactedText(`GET ${path}`), redact(`GET ${path}`))
    }
  })

  test('an exact run secret is found in one segment and across two', () => {
    const secrets = [{ value: 'plain/vault', placeholder: '[persona:alice:secret]' }]
    assert.equal(projectRedactedPath('/x/plain/vault/y', secrets), '/x/:id/y')
  })
})

/** A loopback app that serves every path, and the real broker in front of it. */
async function wire(t: TestContext) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const server = createServer((_req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' }).end('{"ok":true}')
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  const broker = new RequestBroker({
    resolve: async () => [{ address: '127.0.0.1', family: 4 }],
    transportConfig: { http2: false },
  })
  t.after(async () => {
    await broker.closeTransport()
    server.closeAllConnections()
    await new Promise<void>(resolve => server.close(() => resolve()))
    env[Symbol.dispose]()
  })
  const send = (pathAndQuery: string) =>
    broker.executeHttp(
      {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        ...{ origin, method: 'GET', pathAndQuery },
      },
      {
        ...{ origin, tier: 3, allowLocalLab: true, maxRpsPerOrigin: 100, personas: new Map() },
        isStateChangeApproved: () => ({ kind: 'approved' as const }),
        canRead: o => o === origin,
        audit: () => {},
      },
      AbortSignal.timeout(5_000),
    )
  return { origin, send }
}

function assertNoToken(surface: string, value: unknown): string {
  const text = typeof value === 'string' ? value : JSON.stringify(value)
  for (const secret of [...Object.values(TOKENS), QUERY_SIGNATURE])
    assert.ok(!text.includes(secret), `${surface} shows a raw token: ${text.slice(0, 400)}`)
  return text
}

describe('from the wire to the report', () => {
  for (const [kind, token] of Object.entries(TOKENS))
    test(`${kind}: no sink shows the token, and the exchange joins its route`, async t => {
      const { origin, send } = await wire(t)
      const dir = mkdtempSync(join(tmpdir(), 'kovo-path-projection-'))
      const storage = openPrimedStore(join(dir, 'store'))
      t.after(() => {
        storage.close()
        rmSync(dir, { recursive: true, force: true })
      })
      const { run } = await setupApprovedRun(storage, { seeds: [origin] })
      const assignment = storage.makeWorker(run, 'investigation', run.candidates[0]!, 'p', 'test')
      const path = signedPath(token)
      const plain = '/orgs/42/items/7?page=2'

      // Broker and exchange row: the evidence keeps the signature the oracle compares, and projects to the shared key.
      const saved = []
      for (const pathAndQuery of [path, plain]) {
        const exchange = await send(pathAndQuery)
        assert.equal(exchange.status, 200)
        assert.equal(exchange.pathAndQuery, redact(pathAndQuery))
        const { id } = recordWireExchange(storage, {
          ...{ run, assignmentId: assignment.id, exchange, secrets: [] },
        })
        saved.push({ id, pathAndQuery })
      }
      const key = '/shared/:id/notes'

      // Route ledger and coverage file, for a tapped hop and for an exchange no tap saw.
      const adapter = new RunSurfaceAdapter({
        target: origin,
        ledger: new RunSurfaceLedger(),
        counter: () => {},
        personas: [{ id: 'alice', authenticated: true }],
        onAnomaly: () => {},
      })
      const exchanges = saved.map(({ id, pathAndQuery }, i): ExploreScriptExchange => {
        const url = `${origin}${pathAndQuery}`
        adapter.recordHop(
          tappedHop({ url, persona: 'alice', status: 200, exchangeId: id, round: 0 }),
        )
        return {
          ...{ exchangeId: id, persona: 'alice', method: 'GET', path: pathAndQuery, status: 200 },
          ...{ bytes: 2, preview: '{}', bodyDigest: `sha256:${i}`, foreignCanaryHits: [] },
          universe: { kind: 'canonical' as const },
        }
      })
      const untapped = { ...exchanges[0]!, exchangeId: 'untapped' }
      adapter.foldExplore({
        ...{ workerId: 'w1', roundId: 'r1', personaCount: 1, plane: dir },
        exchanges: [...exchanges, untapped],
      })
      const spill = new RouteCoverageSpill(
        { hostDir: dir, mountedAt: dir },
        () => ({ ...adapter.coverage(), anchoredDirs: [], unvisitedDirs: null }),
        () => {},
      )
      await spill.flush()
      assertNoToken('route ledger', readFileSync(join(dir, ROUTE_LEDGER_FILE), 'utf8'))
      const coverage = assertNoToken('route coverage', readFileSync(spill.file!, 'utf8'))
      const { operations } = JSON.parse(coverage) as {
        operations: {
          op: string
          liveExemplar: string | null
          authEvidence: { exchangeId: string }[]
        }[]
      }
      assert.deepEqual(
        operations.map(o => [o.op, o.liveExemplar, o.authEvidence[0]?.exchangeId]),
        [
          [`GET ${key}`, null, saved[0]!.id],
          ['GET /orgs/:id/items/:id', '/orgs/42/items/7', saved[1]!.id],
        ],
        'both rows cite their exchange; only the ordinary path is one to send again',
      )
      const worded = adapter.readOperation(
        { method: 'GET', pathTemplate: `/shared/${token}/notes` },
        null,
      )
      const named = { kind: 'unqualified', method: 'GET', path: key }
      assert.deepEqual(worded, named, 'a worker may still name it raw')

      // Finding sink and SARIF.
      const log = new HostFactLog({ runId: run.id })
      log.recordExchange({
        ...{ exchangeId: saved[0]!.id, origin, method: 'GET', pathAndQuery: path, status: 200 },
        actor: 'alice',
      })
      const recording = createRecordingFindingSink({ storage, run, assignment })
      const persist = bindHostReceiptPersistence({
        ...{ sink: recording.sink, factLog: log, secrets: [] },
      })
      const ref = persist({
        ...{ oracle: 'cross_tenant_read', vulnClass: 'bola', confirmed: true },
        ...{ reasonCode: 'kernel_confirmed', exchangeIds: [saved[0]!.id], oobEventIds: [] },
        target: { kind: 'probe_exchange', exchangeId: saved[0]!.id },
        settlement: 'two_round',
      })
      assert.ok(ref)
      const finding = storage
        .queryFindings(run.id)
        .find(f => f.id === ref.findingId)! as TriagedFinding & {
        readonly endpoint: string
      }
      assert.equal(finding.endpoint, key)
      const { title, reason, endpoint } = finding
      assertNoToken('finding', { title, reason, endpoint })
      assertNoToken('finding coverage', recording.coverage)
      const sarifOf = (f: typeof finding) =>
        buildSarifLog({
          ...{ runId: run.id, reportVersion: 1, goal: 'g', capabilityTier: 2 },
          ...{ scopeRevision: 1, goalRevision: 1, approvedOrigins: [origin] },
          findings: [f as never],
        })
      const sarif = assertNoToken('SARIF', sarifOf(finding))
      assert.ok(sarif.includes(`${origin}${key}`))
      // A row stored before the sink projected it.
      const old = { ...finding, endpoint: path, title: `Read of ${path}`, reason: `GET ${path}` }
      assertNoToken('SARIF of an older row', sarifOf(old))

      // Coverage gaps: the signed route is joined, an untested one is listed by its key.
      const route = { runId: run.id, scopeRevision: run.scopeRevision, origin, method: 'GET' }
      const register = (pathTemplate: string) =>
        storage.upsertEndpoint({ ...route, pathTemplate, source: 'repo_ast' })
      register(`/shared/${token}/notes`)
      register('/orgs/{orgId}/items/{itemId}')
      register(`/exports/${token}/file`)
      const live = buildCoverageGapReport(storage, run.id)
      const routesOf = (r: typeof live) =>
        r.gaps.filter(g => g.kind === 'uncovered_routes').map(g => g.route)
      assert.deepEqual(routesOf(live), ['GET /exports/:id/file'])
      assertNoToken('gap report', live)
      assertNoToken('gap markdown', formatCoverageGapMarkdown(live))
      const body = { scopeRevision: run.scopeRevision, findings: [] } as unknown as ReportBody
      const asOfReport = filterCoverageGapsAsOfReport(
        ...([storage, run.id, Date.now() + 1, body, live, []] as const),
      )
      assert.deepEqual(
        routesOf(asOfReport),
        ['GET /exports/:id/file'],
        'a saved report keeps the gap',
      )
    })
})
