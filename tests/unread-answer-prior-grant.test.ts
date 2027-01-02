/**
 * Rung-1 (<5s, $0, no network): an earlier write whose answer the host could not read whole may have named the probed record
 * or its reader in the part nobody saw, so the reviewer is shown it. The app is SYNTHETIC; the exchanges go through the real
 * recorder, store and hydrator, and binary ones also as a prove round seals them (`responseBinary`).
 *
 *   SHOWN  the answer was cut off, or its bytes decode to no text;
 *   CLEAN  an answer read whole that names nothing stays unrelated, and an unread one never credits an effect.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, test } from 'node:test'
import { gzipSync } from 'node:zlib'
import { brokerHeaderFields } from '../src/server/boundary/transport/broker-types.ts'
import { BROKER_CUT_MARK_HEADER } from '../src/server/core/http/stream-horizon.ts'
import { Store } from '../src/server/store.ts'
import { recordWireExchange } from '../src/server/verify/exchange-recorder.ts'
import {
  hydrateWireFact,
  recordedReadsCapsuleOf,
  streamRunWireSummaries,
} from '../src/server/verify/leads/run-wire-rows.ts'
import {
  priorRunExchangesOf,
  probeReachOf,
} from '../src/server/verify/policy-corroboration/wire-facts.ts'
import type { KisFact } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { exportSnapshotOf } from './fixtures/c111-open-by-design/timestamped-export-twin.ts'
import { sentHeadersOf } from '../src/server/boundary/transport/broker-outbound-request-plane.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'http://127.0.0.1:4433'
const DOC = '/api/docs/7'
const PNG = Buffer.from('89504e470d0a1a0a0000000d49484452ffd8', 'hex')

interface Answer {
  readonly status?: number
  readonly type?: string
  readonly body: string | Buffer
  readonly cut?: boolean
}
const json = (body: string, over: Partial<Answer> = {}): Answer => ({ body, ...over })

const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
const dir = mkdtempSync(join(tmpdir(), 'kovo-unread-answer-'))
const storage = new Store(dir)
let run: Awaited<ReturnType<typeof setupApprovedRun>>['run']
before(async () => {
  run = (await setupApprovedRun(storage, { seeds: [ORIGIN] })).run
})
after(() => {
  storage.close()
  rmSync(dir, { recursive: true, force: true })
  env[Symbol.dispose]()
})

/** The owner's bulk share, answered with `answer`, then the member's read of doc 7, as the run recorded both. */
function recorded(answer: Answer) {
  const worker = storage.makeWorker(run, 'investigation', run.candidates[0]!, 'Explore', 'Explore')
  const record = (who: string, method: string, path: string, a: Answer, sent?: string): string => {
    const type = a.type ?? 'application/json'
    return recordWireExchange(storage, {
      ...{ run, assignmentId: worker.id, secrets: [] },
      exchange: {
        ...{ origin: ORIGIN, method, pathAndQuery: path, personaHandle: who },
        ...{ status: a.status ?? 200, mediaType: type, bodyTruncated: a.cut === true },
        reqHeaders: sentHeadersOf({ 'content-type': 'application/json' }),
        respHeaders: brokerHeaderFields({ 'content-type': type }),
        body: a.body.toString(),
        ...(typeof a.body === 'string' ? {} : { rawResponseBodyBase64: a.body.toString('base64') }),
        reqBody: sent ? { text: sent, truncated: false, wireBytes: Buffer.byteLength(sent) } : null,
      },
    }).id
  }
  const write = record('owner_a', 'POST', '/api/shares/bulk', answer, '{"visibility":"team"}')
  const probe = record('member_b', 'GET', DOC, json('{"id":7,"title":"Plan"}'))
  const factOf = (id: string): KisFact => {
    const fact = hydrateWireFact(storage, run.id, id)
    assert.ok(fact)
    return fact
  }
  const rows = [...streamRunWireSummaries(storage, run.id, () => undefined)]
  const capsule = recordedReadsCapsuleOf(factOf, rows, [factOf(probe)])
  return {
    write: factOf(write),
    probe: factOf(probe),
    /** The run's own capsule of the read carries the write as one that may have changed what it was answered. */
    isCarried: capsule.claims.priorRunGrants?.includes(write) === true,
  }
}

/** Where the write is filed beside the read, and what each reader says of it. */
function filed(write: KisFact, probe: KisFact) {
  const s = exportSnapshotOf([write, probe], probe.exchangeId)
  const claims = { ...s.claims, transcript: [probe.exchangeId], priorRunGrants: [write.exchangeId] }
  const snapshot = { ...s, claims }
  const reach = probeReachOf(snapshot, probe)
  return {
    shown: priorRunExchangesOf(snapshot).touching.length === 1,
    actor: reach.actor(write),
    object: reach.object(write),
    statedObject: reach.statedObject(write),
  }
}
const DOUBTED = { shown: true, actor: true, object: true, statedObject: false }
const UNRELATED = { shown: false, actor: false, object: false, statedObject: false }

const UNREAD: readonly (readonly [string, Answer])[] = [
  ['a cut JSON answer', json('{"shared":[{"docId":1},{"docI', { cut: true })],
  ['an answer cut before its first byte', json('', { cut: true })],
  ['a compressed answer', { type: 'application/gzip', body: gzipSync('{"docId":7}') }],
  ['an image', { type: 'image/png', body: PNG }],
]
const READ: readonly (readonly [string, Answer])[] = [
  ['{"ok":true}', json('{"ok":true}')],
  ['{"count":3}', json('{"count":3}')],
  ['[]', json('[]')],
  ['{"items":[]}', json('{"items":[]}')],
  ['null', json('null')],
  ['a page with no text', { type: 'text/html', body: '<html><body></body></html>' }],
  ['a page that names nothing', { type: 'text/html', body: '<p>Shared.</p>' }],
  ['204 with no content', json('', { status: 204 })],
  ['200 with an empty body', json('')],
]

describe('an earlier write beside the read of doc 7, as the run recorded them', () => {
  for (const [name, answer] of UNREAD)
    test(`SHOWN: ${name}`, () => {
      const { write, probe, isCarried } = recorded(answer)
      assert.deepEqual(filed(write, probe), DOUBTED)
      assert.equal(isCarried, true)
    })
  for (const [name, answer] of READ)
    test(`CLEAN: ${name}`, () => {
      const { write, probe, isCarried } = recorded(answer)
      assert.deepEqual(filed(write, probe), UNRELATED)
      assert.equal(isCarried, false)
    })
  test('CLEAN: a refused write changed nothing, however its answer reads', () => {
    const { write, probe } = recorded(json('{"err', { status: 403, cut: true }))
    assert.equal(filed(write, probe).shown, false)
  })
})

describe('an answer a prove round sealed', () => {
  const fact = (over: Partial<KisFact>): KisFact => ({
    ...{ exchangeId: 'w', seq: 1, origin: ORIGIN, method: 'POST', path: '/api/shares/bulk' },
    ...{ status: 200, requestHeaders: {}, responseHeaders: {}, actorPersona: 'owner_a' },
    ...{ actorTenant: 'org-a', isAnonymous: false },
    ...over,
  })
  const probe = fact({
    exchangeId: 'p',
    seq: 2,
    method: 'GET',
    path: DOC,
    actorPersona: 'member_b',
  })
  const bytes = (body: Buffer, truncated = false): Partial<KisFact> => ({
    responseBody: body.toString(),
    responseBinary: { bodyBase64: body.toString('base64'), truncated },
  })
  const cutMark = { responseHeaders: { [BROKER_CUT_MARK_HEADER]: '1' } }

  test('SHOWN: bytes no codec reads, and a cut prefix of an archive', () => {
    assert.deepEqual(filed(fact(bytes(PNG)), probe), DOUBTED)
    const archive = gzipSync('docs shared')
    assert.deepEqual(filed(fact(bytes(archive.subarray(0, 12), true)), probe), DOUBTED)
  })
  test('CLEAN: an archive read whole that names nothing, and a body of no bytes', () => {
    const archive = { ...bytes(gzipSync('docs shared')), responseBody: '' }
    assert.deepEqual(filed(fact(archive), probe), UNRELATED)
    assert.deepEqual(filed(fact(bytes(Buffer.alloc(0))), probe), UNRELATED)
  })
  test('an id the cut answer still shows ties the record, but credits nothing', () => {
    const page = { responseBody: '<td>7</td><td>Pl' }
    assert.equal(filed(fact(page), probe).statedObject, true, 'read whole, the wire says so')
    const read = fact({ ...page, ...cutMark, method: 'GET', path: '/api/list' })
    assert.deepEqual(filed(read, probe), { ...UNRELATED, object: true })
  })
  test('the request still says which record a write with an unread answer is of', () => {
    const write = fact({ path: `${DOC}/share`, ...cutMark })
    assert.deepEqual(filed(write, probe), { ...DOUBTED, statedObject: true })
  })
  test('CLEAN: a read whose answer was cut changed nothing', () => {
    const read = fact({ method: 'GET', path: '/api/list', ...cutMark })
    assert.deepEqual(filed(read, probe), UNRELATED)
  })
})
