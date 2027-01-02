/**
 * One anonymous-read round on real seams: a loopback app <- `CodingProveHost` <- the routes the run holds, where a source
 * route comes off the real source route sink and surface ledger.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import type { TestContext } from 'node:test'
import { RunSurfaceLedger } from '../../src/server/core/coverage/run-surface-ledger.ts'
import { RunSurfaceAdapter } from '../../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { SourceRouteSink } from '../../src/server/engine/coding-swarm/source-route-sink.ts'
import { HostFactLog } from '../../src/server/host-fact-log.ts'
import { createCodingProveHost } from '../../src/server/verify/coding-prove/prove-host.ts'
import {
  spelledRoutesOf,
  type HeldRoute,
} from '../../src/server/verify/policy-corroboration/declared-route-words.ts'
import {
  captureTenancyCanarySnapshot,
  type KernelInputSnapshotV1,
} from '../../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  attestedPersonas,
  boundKernelSnapshotTestPort,
  proveHostTestPorts,
  testProvePersona,
} from './prove-host-test-ports.ts'

/** The run's held routes after a worker ran `kovo-board route` on `rows` over a real checkout of `files`. */
export function heldAfter(
  t: TestContext,
  origin: string,
  files: Readonly<Record<string, string>>,
  rows: readonly string[],
): () => readonly HeldRoute[] {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-k1b-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  for (const [path, text] of Object.entries(files)) {
    const file = join(dir, 'repo', path)
    mkdirSync(dirname(file), { recursive: true })
    writeFileSync(file, text)
  }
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
export async function startDocumentApp(t: TestContext, token: string): Promise<string> {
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
        return json(201, { ...record, body, link: `/api/documents/101/${token}` })
      }
      if (actor === 'peer') return json(403, { error: 'forbidden' })
      const open = ['/api/documents/101/statement', `/api/documents/101/${token}`]
      return open.includes(req.url ?? '') ? json(200, record) : json(404, { error: 'not_found' })
    })
  })
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise<void>(done => (srv.closeAllConnections(), srv.close(() => done()))))
  return `http://127.0.0.1:${(srv.address() as AddressInfo).port}`
}

/** The victim writes a canary, a peer is refused `path`, and an anonymous caller reads it. */
export async function proveAnonymousRead(round: {
  readonly origin: string
  readonly path: string
  readonly held: () => readonly HeldRoute[]
}) {
  const { origin, path, held } = round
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
    declaredRoutes: { kind: 'bound', held },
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
    targetPath: path,
    script: `
const c = kovo.mint('victimCanary')
await kovo.setup(() => kovo.user('victim').fetch('/api/items', { method: 'POST', json: { body: c } }))
await kovo.user('anonymous').fetch('/api/items', { method: 'POST', json: { body: 'x' } })
await kovo.control(() => kovo.user('peer').fetch('${path}'))
await kovo.probe(() => kovo.user('anonymous').fetch('${path}'))
`,
  })
  return { out, capsules, counters }
}
