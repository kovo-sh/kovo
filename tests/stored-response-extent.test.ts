/**
 * A stored response remembers whether the host kept all of it (<5s, $0, unmocked: 127.0.0.1 app -> real broker -> real
 * recorder -> real `Store`, closed and opened again before every read):
 *   CUT         an answer past the broker's window reloads as cut on both capture paths, and its reader marks it;
 *   WHOLE       the same app's short answer reloads whole, byte for byte, with no mark;
 *   UNRECORDED  a database from before v17 opens, and its rows say they do not know.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { describe, test, type TestContext } from 'node:test'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import {
  OriginBudgetBreaker,
  resolveHostTimeoutConfig,
} from '../src/server/boundary/transport/origin-budget-breaker.ts'
import { UNTRACKED_DISPOSABLE_OBJECTS } from '../src/server/boundary/transport/run-disposable-objects.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import type { SealedStoredBody, WholeText } from '../src/server/core/http/sealed-stored-body.ts'
import { resolveSealedStoredBody } from '../src/server/core/http/sealed-stored-body.ts'
import { createV9BrokerTransport, type V9EgressCtx } from '../src/server/engine/live-egress.ts'
import { listenDisposable } from '../src/server/runtime/disposable-handles.ts'
import { BROKER_RESPONSE_BODY_HARD_MAX_BYTES } from '../src/server/run-safety-budgets.ts'
import { Store } from '../src/server/store.ts'
import { recordWireExchange } from '../src/server/verify/exchange-recorder.ts'
import { createExchangeRecorder } from '../src/server/verify/inline/exec-verify-exchange.ts'
import {
  hydrateWireFact,
  streamRunWireSummaries,
} from '../src/server/verify/leads/run-wire-rows.ts'
import { workbookOf } from './fixtures/c111-open-by-design/timestamped-export-twin.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const LAST_ID = 'the-last-record'
/** A list whose last record lies past everything the broker can keep. */
const LONG = JSON.stringify([
  { pad: 'p'.repeat(BROKER_RESPONSE_BODY_HARD_MAX_BYTES) },
  { id: LAST_ID },
])
const SHORT = JSON.stringify([{ pad: 'p'.repeat(20 * 1024) }, { id: LAST_ID }])

async function recordedRun(t: TestContext) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-response-extent-'))
  let store = new Store(dir)
  const { origin } = await listenDisposable({ defer: fn => t.after(fn) }, (req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(req.url === '/long' ? LONG : SHORT)
  })
  const broker = new SealedRunBroker({ storage: store })
  t.after(async () => {
    await broker.closeTransport()
    store.close()
    rmSync(dir, { recursive: true, force: true })
    env[Symbol.dispose]()
  })
  const { run } = await setupApprovedRun(store, { seeds: [origin] })
  const { id: assignmentId } = store.makeWorker(
    run,
    'investigation',
    run.candidates[0]!,
    'Read',
    'Read',
  )
  const grant: Grant = {
    origin,
    tier: 3,
    maxRpsPerOrigin: 300,
    allowLocalLab: true,
    canRead: o => o === origin,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    audit: () => undefined,
    personas: new Map(),
  }
  /** The broker's recorder: the callback every verify and planner hop persists through. */
  const viaRecorder = async (path: string): Promise<string> => {
    const exchange = await broker.executeHttp(
      {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        ...{ origin, method: 'GET', pathAndQuery: path, runId: run.id },
      },
      grant,
      AbortSignal.timeout(10_000),
    )
    return createExchangeRecorder(
      store,
      () => run,
      assignmentId,
      () => [],
    )(exchange)
  }
  /** Captured traffic: the run's live egress, recording as `compose-run.ts` binds it. */
  const viaLiveEgress = async (path: string): Promise<string> => {
    const egress = {
      host: {
        runtime: liveHostRuntime,
        signal: new AbortController().signal,
        ...{ broker, storage: store },
        exchangeRecorder: {
          record: (input: Omit<Parameters<typeof recordWireExchange>[1], 'run'>) =>
            recordWireExchange(store, { run, ...input }),
        },
        trace: { count: () => {} },
      },
      ...{ run, assignmentId, grant, secrets: [] },
      metrics: { terminationReason: 'completed', probesSent: 0 },
      ...{ recordedExchanges: [], exchangeMeta: new Map(), principalTiers: new Map() },
      disposableObjects: UNTRACKED_DISPOSABLE_OBJECTS,
      deadlineMs: Date.now() + 60_000,
      breaker: new OriginBudgetBreaker(resolveHostTimeoutConfig()),
    } as unknown as V9EgressCtx
    const res = await createV9BrokerTransport(egress)({
      round: { kind: 'no_round', reason: 'test' },
      hopCustody: 'isolated_prove',
      ...{ origin, method: 'GET', path, headers: {} },
    })
    return res.exchangeId
  }
  const reopen = (between: (db: DatabaseSync) => void = () => undefined): Store => {
    store.close()
    const db = new DatabaseSync(join(dir, 'kovo.sqlite'))
    between(db)
    db.close()
    store = new Store(dir)
    return store
  }
  return { store: () => store, run, assignmentId, viaRecorder, viaLiveEgress, reopen }
}

const reasonOf = (body: SealedStoredBody): string =>
  body.kind === 'truncated' ? body.reason : body.kind

describe('a response reloads as it was kept', () => {
  for (const path of ['viaRecorder', 'viaLiveEgress'] as const)
    test(`${path}: cut stays cut, whole stays whole`, async t => {
      const app = await recordedRun(t)
      const [long, short] = [await app[path]('/long'), await app[path]('/short')]
      const store = app.reopen()

      const cut = store.getExchange(app.run.id, long)
      assert.equal(cut.extent, 'cut')
      assert.equal(reasonOf(cut.sealedBody), 'wire_cut')
      // All the host kept can still be read, far past the 8 KiB preview.
      const kept = cut.sealedBody.kind === 'truncated' ? cut.sealedBody.preview.clippedText : ''
      assert.ok(kept.length > 1024 * 1024 && LONG.startsWith(kept.slice(0, 1024 * 1024)))
      // The stored bytes hash to the row's digest: only the recorded extent tells them from a whole answer.
      assert.equal(
        reasonOf(
          resolveSealedStoredBody({ ...cut, extent: 'whole' }, id =>
            store.readBlobBytes(id, app.run.id),
          ),
        ),
        'complete',
      )

      const whole = store.getExchange(app.run.id, short)
      assert.equal(whole.extent, 'whole')
      assert.deepEqual(whole.sealedBody, { kind: 'complete', text: SHORT })

      const [cutFact, wholeFact] = [long, short].map(id => hydrateWireFact(store, app.run.id, id)!)
      assert.equal(cutFact!.responseHeaders?.['x-kovo-truncated'], '1')
      assert.equal(cutFact!.responseJson, undefined)
      assert.equal(wholeFact!.responseHeaders?.['x-kovo-truncated'], undefined)
      assert.deepEqual(wholeFact!.responseJson, JSON.parse(SHORT))
    })

  test('bytes the recorder could keep only as redacted text are cut', async t => {
    const app = await recordedRun(t)
    const secret = 'run-scoped-secret-value-2e8b55'
    const extentWith = (secrets: Parameters<typeof recordWireExchange>[1]['secrets']): string => {
      const bytes = workbookOf([secret], '2026-01-05T10:00:00Z')
      const { id } = recordWireExchange(app.store(), {
        ...{ run: app.run, assignmentId: app.assignmentId, secrets },
        exchange: {
          ...{ origin: 'http://app-a.test', method: 'GET', pathAndQuery: '/export', status: 200 },
          ...{ body: bytes.toString('utf8'), bodyTruncated: false },
          rawResponseBodyBase64: bytes.toString('base64'),
        },
      })
      return app.store().getExchange(app.run.id, id).extent
    }
    assert.equal(extentWith([{ value: secret, placeholder: '[run-secret]' }]), 'cut')
    assert.equal(extentWith([]), 'whole')
  })

  test('a whole body the store itself cuts while masking is cut', async t => {
    const app = await recordedRun(t)
    const exchange = {
      ...{ origin: 'http://app-a.test', method: 'GET', pathAndQuery: '/notes', status: 200 },
      ...{ body: 'abcd'.padEnd(BROKER_RESPONSE_BODY_HARD_MAX_BYTES, ' '), bodyTruncated: false },
    } as const
    const extentWith = (placeholder: string): string => {
      const { id } = recordWireExchange(app.store(), {
        ...{ run: app.run, assignmentId: app.assignmentId, exchange },
        secrets: [{ value: 'abcd', placeholder }],
      })
      return app.store().getExchange(app.run.id, id).extent
    }
    assert.equal(extentWith('[longer than the secret]'), 'cut')
    assert.equal(extentWith('[x]'), 'whole')
  })
})

test('a database from before v17 opens, and its rows load as unrecorded', async t => {
  const app = await recordedRun(t)
  const id = await app.viaRecorder('/short')
  const last = await app.viaRecorder('/long')
  const rowsOf = (db: DatabaseSync) =>
    db
      .prepare('SELECT rowid AS position, * FROM broker_exchanges ORDER BY rowid')
      .all()
      .map(row => ({ ...row }))
  let before: ReturnType<typeof rowsOf> = []
  const store = app.reopen(db => {
    // A gap in the row ids, as retention leaves one: the rebuild may not renumber them.
    db.exec('UPDATE broker_exchanges SET rowid = rowid + 40')
    db.exec('ALTER TABLE broker_exchanges DROP COLUMN extent; PRAGMA user_version = 16;')
    before = rowsOf(db)
  })
  assert.deepEqual(
    store.migrationReport.applied.map(step => step.version),
    [17],
  )
  assert.deepEqual(
    before.map(r => r.id),
    [id, last],
  )
  assert.deepEqual(
    rowsOf(store.client),
    before.map(r => ({ ...r, extent: 'unrecorded' })),
  )
  const row = store.getExchange(app.run.id, id)
  assert.equal(row.extent, 'unrecorded')
  assert.equal(reasonOf(row.sealedBody), 'wire_unrecorded')
  assert.equal(
    row.sealedBody.kind === 'truncated' && row.sealedBody.preview.clippedText,
    SHORT,
  )
  // The lead pipeline still lists the row as an answer whose content is unknown.
  const [summary] = [...streamRunWireSummaries(store, app.run.id, () => undefined)]
  assert.equal(summary?.id, id)
  assert.equal(summary?.status, 200)

  const next = await app.viaRecorder('/short')
  assert.equal(app.reopen().getExchange(app.run.id, next).extent, 'whole')
})

test('the compiler makes every writer name the extent, and no plain string is whole text', () => {
  type Row = Parameters<Store['recordExchange']>[0]
  type Wire = Parameters<typeof recordWireExchange>[1]['exchange']
  const wire = { origin: 'o', method: 'GET', pathAndQuery: '/', status: 200, body: '' }
  // @ts-expect-error a wire exchange says whether the broker cut its body
  const silent: Wire = wire
  // @ts-expect-error a new row is never `unrecorded`
  const unknown: Row['extent'] = 'unrecorded'
  // @ts-expect-error only the stored-body reader makes whole text
  const text: WholeText = randomUUID()
  assert.ok([silent, unknown, text].length)
})
