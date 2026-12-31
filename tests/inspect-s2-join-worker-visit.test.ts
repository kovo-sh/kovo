/**
 * INSPECT-W12 S2: deterministic session-query joins.
 *
 *   - Live egress (`createV9BrokerTransport` -> `recordV9Exchange`): every recorded exchange's `worker_id` attribution
 *     is the hop's own per-worker broker assignment (`${session}::w:<workerId>`), so concurrent swarm workers never
 *     collapse into the run session's id; a non-swarm hop keeps the session assignment.
 *   - HAR scratch visit (`openBrowserScratchVisit().close(exchangeIds)`): closing writes `<visitId>.meta.json` beside the
 *     untouched one-frame-per-line `<visitId>.jsonl`, with no temp file left behind, so `visitId <-> exchangeId`
 *     round-trips in both directions.
 *
 * Real loopback: a production `RequestBroker` against one host-owned 127.0.0.1 fixture; defensive QA only.
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { UNTRACKED_DISPOSABLE_OBJECTS } from '../src/server/boundary/transport/run-disposable-objects.ts'
import assert from 'node:assert/strict'
import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, test } from 'node:test'

import {
  openBrowserScratchVisit,
  type HarScratchRecord,
  type HarVisitMeta,
} from '../src/server/boundary/browser/har-scratch-sink.ts'
import { wireFrameOperationOf } from '../src/server/boundary/browser/wire-frame-operation.ts'
import type { WireTapCapturedFrame } from '../src/server/boundary/browser/wire-tap.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import {
  OriginBudgetBreaker,
  resolveHostTimeoutConfig,
} from '../src/server/boundary/transport/origin-budget-breaker.ts'
import type { RuntimeRoundCaller } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { createV9BrokerTransport, type V9EgressCtx } from '../src/server/engine/live-egress.ts'
import { primedEventStore } from './helpers/primed-event-store.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

const brokerStore = primedEventStore('inspect-s2-join-worker-visit', after)

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const SESSION = 'asg-inspect-s2'
const server = createServer((_req, res) => {
  res.writeHead(200, { 'content-type': 'application/json' })
  res.end('{"ok":true}')
})
let origin = ''

before(async () => {
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})
after(async () => {
  server.closeAllConnections()
  await new Promise<void>(resolve => server.close(() => resolve()))
})

interface RecordedRow {
  readonly id: string
  readonly assignmentId: string
  readonly workerId: string | undefined
  readonly path: string
}

function egressCtx(rows: RecordedRow[]): V9EgressCtx {
  const grant: Grant = {
    origin,
    tier: 3,
    maxRpsPerOrigin: 300,
    allowLocalLab: true,
    canRead: o => o === origin,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    audit: () => {},
    personas: new Map(),
  }
  const broker = new SealedRunBroker({
    rejectUnauthorized: false,
    storage: brokerStore,
  })
  return {
    host: {
      runtime: liveHostRuntime,
      signal: new AbortController().signal,
      broker,
      storage: { checkBudgetExceeded: () => false, noteEndpointProbe: () => {}, event: () => {} },
      exchangeRecorder: {
        record: (input: {
          assignmentId: string
          exchange: { pathAndQuery: string }
          attribution?: { workerId?: string }
        }) => {
          const id = `bx-s2-${rows.length + 1}`
          rows.push({
            id,
            assignmentId: input.assignmentId,
            workerId: input.attribution?.workerId,
            path: input.exchange.pathAndQuery,
          })
          return { id }
        },
      },
      trace: { count: () => {} },
    },
    run: { id: 'run-inspect-s2', scopeRevision: 1 },
    assignmentId: SESSION,
    grant,
    secrets: [],
    metrics: { terminationReason: 'completed', probesSent: 0 },
    recordedExchanges: [],
    exchangeMeta: new Map(),
    disposableObjects: UNTRACKED_DISPOSABLE_OBJECTS,
    principalTiers: new Map(),
    deadlineMs: Date.now() + 60_000,
    breaker: new OriginBudgetBreaker(resolveHostTimeoutConfig()),
  } as unknown as V9EgressCtx
}

const worker = (workerId: string): RuntimeRoundCaller => ({
  kind: 'swarm_worker',
  workerId,
  signal: new AbortController().signal,
  sessionEnd: new AbortController().signal,
  refusedWrites: { refusedWrite: () => {} },
})

describe('live egress: per-worker worker_id attribution', () => {
  test('concurrent distinct workers each record their own worker_id; the run session keeps its own', async () => {
    const rows: RecordedRow[] = []
    const send = createV9BrokerTransport(egressCtx(rows))
    const results = await Promise.all([
      send({
        round: { kind: 'no_round', reason: 'test' },
        hopCustody: 'isolated_prove',
        origin,
        method: 'GET',
        path: '/w1/a',
        headers: {},
        caller: worker('w-1'),
      }),
      send({
        round: { kind: 'no_round', reason: 'test' },
        hopCustody: 'isolated_prove',
        origin,
        method: 'GET',
        path: '/w2/a',
        headers: {},
        caller: worker('w-2'),
      }),
      send({
        round: { kind: 'no_round', reason: 'test' },
        hopCustody: 'isolated_prove',
        origin,
        method: 'GET',
        path: '/w1/b',
        headers: {},
        caller: worker('w-1'),
      }),
      send({
        hopCustody: 'isolated_prove',
        origin,
        method: 'GET',
        path: '/session',
        headers: {},
        round: { kind: 'no_round', reason: 'test' },
      }),
    ])
    assert.equal(rows.length, 4)
    const byPath = new Map(rows.map(r => [r.path, r]))
    assert.equal(byPath.get('/w1/a')?.workerId, `${SESSION}::w:w-1`)
    assert.equal(byPath.get('/w1/b')?.workerId, `${SESSION}::w:w-1`)
    assert.equal(byPath.get('/w2/a')?.workerId, `${SESSION}::w:w-2`)
    assert.equal(byPath.get('/session')?.workerId, SESSION, 'a non-swarm hop keeps the session id')
    // Row ownership stays on the session assignment; only the worker attribution is per-hop.
    assert.ok(rows.every(r => r.assignmentId === SESSION))
    // The host exchange id the caller sees is the row the attribution landed on.
    assert.deepEqual(new Set(results.map(r => r.exchangeId)), new Set(rows.map(r => r.id)))
  })

  test('a held quiesce lease hop is attributed to the lease worker', async () => {
    const rows: RecordedRow[] = []
    const ctx = egressCtx(rows)
    const holder = `${SESSION}::w:w-9`
    const leaseToken = await ctx.host.broker.acquireQuiesceLease(
      { runId: ctx.run.id, assignmentId: holder, origin },
      null,
    )
    try {
      await createV9BrokerTransport(ctx)({
        round: { kind: 'no_round', reason: 'test' },
        hopCustody: 'isolated_prove',
        origin,
        method: 'GET',
        path: '/held',
        headers: {},
        quiesce: { workerId: holder, leaseToken },
      })
    } finally {
      ctx.host.broker.releaseQuiesceLease(ctx.run.id, leaseToken)
    }
    assert.equal(rows.length, 1)
    assert.equal(rows[0]?.workerId, holder)
  })
})

function frame(path: string, status: number): WireTapCapturedFrame {
  const origin = 'https://app.example'
  const url = `${origin}${path}`
  return {
    ...wireFrameOperationOf({ origin, method: 'GET', url, headers: new Map(), body: null }),
    capturedAt: new Date(0).toISOString(),
    method: 'GET',
    url,
    origin,
    resourceType: 'fetch',
    persona: null,
    requestHeaders: new Map([['accept', 'application/json']]),
    requestBody: null,
    requestBodyTruncated: false,
    status,
    mediaType: 'application/json',
    responseHeaders: new Map([['content-type', 'application/json']]),
    responseBody: '{"x":1}',
    responseBodyTruncated: false,
    frameworkRpc: false,
  }
}

function openVisit(root: string) {
  return openBrowserScratchVisit(
    {
      dir: join(root, 'browser'),
      containerDir: '/kovo-scratch/browser',
      shared: { dir: join(root, 'shared'), containerDir: '/kovo-shared' },
    },
    { scrub: text => text },
  )
}

describe('har scratch: <visitId>.meta.json join sidecar', () => {
  test('close(exchangeIds) writes the sidecar atomically beside the untouched 1-frame-per-line JSONL', t => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-s2-har-'))
    t.after(() => rmSync(root, { recursive: true, force: true }))
    const a = openVisit(root)
    const b = openVisit(root)
    a.onFrame(frame('/api/a1', 200))
    a.onFrame(frame('/api/a2', 403))
    b.onFrame(frame('/api/b1', 500))
    const summaryA = a.close(['bx-1', 'bx-2'])
    const summaryB = b.close(['bx-3'])

    const dir = join(root, 'browser')
    const files = readdirSync(dir).sort()
    assert.deepEqual(
      files,
      [
        `${a.visitId}.jsonl`,
        `${a.visitId}.meta.json`,
        `${b.visitId}.jsonl`,
        `${b.visitId}.meta.json`,
      ].sort(),
      'no temp file left behind',
    )
    const lines = readFileSync(join(dir, `${a.visitId}.jsonl`), 'utf8')
      .trimEnd()
      .split('\n')
    assert.equal(lines.length, 2, 'JSONL stays strictly one frame per line')
    for (const line of lines) {
      const record = JSON.parse(line) as HarScratchRecord
      assert.equal(Object.hasOwn(record, 'exchangeIds'), false, 'HAR record schema is untouched')
    }

    const metaOf = (visitId: string) =>
      JSON.parse(readFileSync(join(dir, `${visitId}.meta.json`), 'utf8')) as HarVisitMeta
    const metaA = metaOf(a.visitId)
    assert.deepEqual(metaA, {
      visitId: a.visitId,
      har: summaryA.path,
      frames: 2,
      exchangeIds: ['bx-1', 'bx-2'],
    })
    assert.deepEqual(metaOf(b.visitId).exchangeIds, ['bx-3'])
    assert.equal(metaOf(b.visitId).har, summaryB.path)

    // Round trip: exchangeId -> visitId and back.
    const visitOfExchange = new Map<string, string>()
    for (const name of files.filter(f => f.endsWith('.meta.json'))) {
      const meta = JSON.parse(readFileSync(join(dir, name), 'utf8')) as HarVisitMeta
      for (const id of meta.exchangeIds) visitOfExchange.set(id, meta.visitId)
    }
    assert.equal(visitOfExchange.get('bx-2'), a.visitId)
    assert.equal(visitOfExchange.get('bx-3'), b.visitId)
    assert.deepEqual(metaOf(visitOfExchange.get('bx-1')!).exchangeIds, ['bx-1', 'bx-2'])
  })

  test('a zero-frame visit still writes its sidecar; a failed visit writes none (fail closed)', t => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-s2-har-'))
    t.after(() => rmSync(root, { recursive: true, force: true }))
    const empty = openVisit(root)
    empty.close([])
    const meta = JSON.parse(
      readFileSync(join(root, 'browser', `${empty.visitId}.meta.json`), 'utf8'),
    ) as HarVisitMeta
    assert.deepEqual(meta.exchangeIds, [])
    assert.equal(meta.frames, 0)

    const failed = openVisit(root)
    failed.onFrame({ ...frame('/x', 200), requestHeaders: null } as unknown as WireTapCapturedFrame)
    assert.throws(() => failed.close(['bx-9']))
    assert.equal(readdirSync(join(root, 'browser')).includes(`${failed.visitId}.meta.json`), false)
  })
})
