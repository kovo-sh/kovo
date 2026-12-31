/**
 * Direct tests of the modules split from `broker-http.ts`: the best-effort HTTP-layer events (`broker-http-events.ts`)
 * and the single-use cache-buster check (`broker-cache-buster.ts`). The broker wiring around them is covered in
 * `v4-boundaries.test.ts` (cache busters) and `binary-upload-and-sql-ladder.test.ts` (binary bodies).
 */
import assert from 'node:assert/strict'
import { after, describe, it } from 'node:test'

import { admitCacheBuster } from '../src/server/boundary/transport/broker-cache-buster.ts'
import type { BrokerLocalDenialCode } from '../src/server/boundary/transport/broker-denial-codes.ts'
import {
  type BrokerEventScope,
  emitBinaryBodyEvent,
  emitRestoreDegradationEvent,
} from '../src/server/boundary/transport/broker-http-events.ts'
import { realRunStore } from './helpers/real-run-store.ts'

/** A scope over a real store that knows `run-a`; `rows` are the stored events in the emitters' argument order. */
function recorder(runKey: string) {
  const { store, events } = realRunStore(after, { runs: ['run-a'] })
  const rows = () => events().map(e => [e.runId, e.kind, e.message, e.detail])
  return { store, rows, scopeOf: (): BrokerEventScope => ({ runKey, store }) }
}

const bytesBody = (partCount: number) =>
  ({
    kind: 'bytes',
    wireBytes: Buffer.from([0, 255, 1]),
    contentType: 'application/octet-stream',
    partCount,
    binaryPartCount: partCount,
  }) as const

const throwingScope = (): never => {
  throw new Error('scope unavailable')
}

describe('broker HTTP events', () => {
  it('records a binary body by shape and size, never its bytes', () => {
    const { rows, scopeOf } = recorder('run-a')
    emitBinaryBodyEvent('POST', bytesBody(0), scopeOf)
    emitBinaryBodyEvent('PUT', bytesBody(2), scopeOf)
    const shared = { runId: 'run-a', contentType: 'application/octet-stream', binaryBytes: 3 }
    const message = 'Binary multipart body staged for the brokered wire (raw bytes preserved).'
    const kind = 'verify.transport.binary_multipart_sent'
    assert.deepEqual(rows(), [
      [
        'run-a',
        kind,
        message,
        { ...shared, method: 'POST', partCount: 0, binaryPartCount: 0, bodyKind: 'raw' },
      ],
      [
        'run-a',
        kind,
        message,
        { ...shared, method: 'PUT', partCount: 2, binaryPartCount: 2, bodyKind: 'multipart' },
      ],
    ])
  })

  it('does not even resolve the scope for an empty or text body', () => {
    let resolved = 0
    const scopeOf = (): never => {
      resolved += 1
      return throwingScope()
    }
    emitBinaryBodyEvent('GET', { kind: 'empty' }, scopeOf)
    emitBinaryBodyEvent('POST', { kind: 'utf8', text: 'a=1' }, scopeOf)
    assert.equal(resolved, 0)
  })

  it('records a restore degradation, with no run id for the default scope', () => {
    const { rows, scopeOf } = recorder('default')
    emitRestoreDegradationEvent({ message: 'restore denied', detail: { status: 403 } }, scopeOf)
    assert.deepEqual(rows(), [
      [
        null,
        'floor_recipe.restore_degraded',
        'restore denied',
        { runId: 'default', degradation: 'floor_recipe_restore_failed', status: 403 },
      ],
    ])
  })

  it('never throws when the scope or the store fails', () => {
    // The database refuses an event of a run it does not hold.
    const { scopeOf: failingStore } = recorder('run-unstored')
    const { store } = failingStore()
    assert.throws(() => store?.event('run-unstored', 'probe', ''))
    for (const scopeOf of [throwingScope, failingStore]) {
      assert.doesNotThrow(() => emitBinaryBodyEvent('POST', bytesBody(1), scopeOf))
      assert.doesNotThrow(() => emitRestoreDegradationEvent({ message: 'm', detail: {} }, scopeOf))
    }
  })
})

describe('cache-buster admission', () => {
  const token = (n: number): string => n.toString(16).padStart(16, '0')
  const makeAdmit = () => {
    const seen = new Map<string, { probeClass: string; verifyUsed: boolean }>()
    const admit = (
      gcb: string | null,
      probeClass = 'cache_differential',
      cacheVerify = false,
    ): BrokerLocalDenialCode | 'admitted' => {
      let refused: BrokerLocalDenialCode | null = null
      const deny = (code: BrokerLocalDenialCode, reason: string): never => {
        refused = code
        throw new Error(reason)
      }
      try {
        admitCacheBuster({ gcb, probeClass, cacheVerify, seen, deny })
      } catch (err) {
        if (refused === null) throw err
        return refused
      }
      return 'admitted'
    }
    return { seen, admit }
  }

  it('refuses a missing or malformed token without recording it', () => {
    const { seen, admit } = makeAdmit()
    for (const gcb of [null, '', '123', 'z'.repeat(16), 'a'.repeat(37)])
      assert.equal(admit(gcb), 'cache_buster_missing')
    assert.equal(seen.size, 0)
  })

  it('refuses reuse in any letter case, and allows exactly one differential verify read', () => {
    const { admit } = makeAdmit()
    const gcb = 'abcdef0123456789'
    assert.equal(admit(gcb), 'admitted')
    assert.equal(admit(gcb.toUpperCase()), 'cache_buster_reused')
    assert.equal(admit(gcb, 'cache_poison_deception', true), 'cache_buster_reused')
    assert.equal(admit(gcb, 'cache_differential', true), 'admitted')
    assert.equal(admit(gcb, 'cache_differential', true), 'cache_buster_reused')
  })

  it('drops only the oldest token once the ledger is full', () => {
    const { seen, admit } = makeAdmit()
    for (let i = 0; i < 10_000; i++) assert.equal(admit(token(i)), 'admitted')
    assert.equal(seen.size, 10_000)
    assert.equal(admit(token(10_000)), 'admitted')
    assert.equal(seen.size, 10_000)
    assert.equal(seen.has(token(0)), false)
    assert.equal(seen.has(token(1)), true)
  })
})
