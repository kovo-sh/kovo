import assert from 'node:assert/strict'
import { connect } from 'node:http2'
import { describe, test } from 'node:test'
import {
  isTimeoutError,
  isWireTimeout,
} from '../src/server/boundary/transport/origin-budget-breaker.ts'
import {
  awaitH2Connect,
  H2UnavailableError,
  isH2ProtocolFailure,
} from '../src/server/boundary/transport/transport-h2.ts'
import type { WireFailureKind } from '../src/server/boundary/egress/wire-stream.ts'
import {
  connectTcp,
  stampWireFailure,
  wireAbortReason,
  wireFailureOf,
} from '../src/server/boundary/egress/wire-stream.ts'
import { listenDisposable } from './helpers/disposable.ts'

const stamped = (kind: WireFailureKind) => stampWireFailure(new Error('opaque'), kind)

describe('typed WireFailureKind replaces prose timeout / H2 regexes', () => {
  test('prose-only errors never classify as timeouts or h2 unavailability', () => {
    for (const msg of [
      'upstream session timeout',
      'request timed out',
      'Timeout waiting for lock',
    ]) {
      assert.equal(isTimeoutError(new Error(msg)), false, msg)
      assert.equal(isWireTimeout(new Error(msg)), false, msg)
    }
    for (const msg of ['ALPN mismatch', 'protocol error', 'NGHTTP2_PROTOCOL_ERROR']) {
      assert.equal(isH2ProtocolFailure(new Error(msg)), false, msg)
    }
  })

  test('stamped wireFailure classifies with the includeAbort projection', () => {
    for (const kind of ['connect_timeout', 'headers_timeout', 'body_timeout'] as const) {
      assert.equal(isWireTimeout(stamped(kind)), true, kind)
      assert.equal(isTimeoutError(stamped(kind)), true, kind)
      assert.equal(
        isTimeoutError(new Error('fetch failed', { cause: stamped(kind) })),
        true,
        `${kind} via cause`,
      )
    }
    assert.equal(
      isWireTimeout(stamped('deadline_abort')),
      false,
      'aborts are never tarpit evidence',
    )
    assert.equal(
      isTimeoutError(stamped('deadline_abort')),
      true,
      'send seam counts deadline aborts',
    )
    assert.equal(isTimeoutError(stamped('h2_unavailable')), false)
    assert.equal(isTimeoutError(stamped('h2_stream_closed_before_headers')), false)
    assert.equal(isTimeoutError(stamped('unusable_status')), false)
    assert.equal(isH2ProtocolFailure(stamped('h2_unavailable')), true)
  })

  test('closed name / code sets still classify; policy names veto', () => {
    const coded = (code: string) => Object.assign(new Error('x'), { code })
    assert.equal(isWireTimeout(coded('UND_ERR_HEADERS_TIMEOUT')), true)
    assert.equal(isWireTimeout(coded('ETIMEDOUT')), true)
    assert.equal(isWireTimeout(coded('ABORT_ERR')), false)
    assert.equal(isTimeoutError(coded('ABORT_ERR')), true)
    assert.equal(isTimeoutError(Object.assign(new Error('x'), { name: 'TimeoutError' })), true)
    assert.equal(isTimeoutError(Object.assign(new Error('x'), { name: 'AbortError' })), true)
    assert.equal(isWireTimeout(Object.assign(new Error('x'), { name: 'AbortError' })), false)
    const denied = Object.assign(new Error('timeout'), {
      name: 'BrokerThrottled',
      cause: stamped('headers_timeout'),
    })
    assert.equal(isTimeoutError(denied), false)
    assert.equal(isWireTimeout(denied), false)
  })

  test('H2UnavailableError and closed h2 codes classify; prefix-only codes do not', () => {
    const err = new H2UnavailableError('x')
    assert.equal(wireFailureOf(err), 'h2_unavailable')
    assert.equal(isH2ProtocolFailure(err), true)
    assert.equal(
      isH2ProtocolFailure(Object.assign(new Error('x'), { code: 'ERR_HTTP2_SESSION_ERROR' })),
      true,
    )
    assert.equal(
      isH2ProtocolFailure(
        Object.assign(new Error('x'), { code: 'ERR_HTTP2_INVALID_HEADER_VALUE' }),
      ),
      false,
    )
    assert.equal(
      isH2ProtocolFailure(Object.assign(new Error('x'), { code: 'ECONNREFUSED' })),
      false,
    )
  })

  test('wireAbortReason: deadline clock -> phase timeout, other aborts -> deadline_abort, first stamp wins', () => {
    const clock = new AbortController()
    clock.abort(new DOMException('deadline', 'TimeoutError'))
    const reason = wireAbortReason(clock.signal, 'body')
    assert.equal(reason, clock.signal.reason, 'the original reason object is preserved')
    assert.equal(wireFailureOf(reason), 'body_timeout')
    assert.equal(wireFailureOf(wireAbortReason(clock.signal, 'connect')), 'body_timeout')
    assert.equal(
      Object.keys(reason as object).includes('wireFailure'),
      false,
      'stamp is non-enumerable',
    )
    const cancel = new AbortController()
    cancel.abort()
    assert.equal(wireFailureOf(wireAbortReason(cancel.signal, 'headers')), 'deadline_abort')
    assert.equal(isWireTimeout(cancel.signal.reason), false)
  })

  test('real dial producers stamp the connect phase', async t => {
    // A listener that never answers: the dial reaches it, but every request would hang.
    const { port } = await listenDisposable(t, () => {}, { host: '127.0.0.1' })
    const deadline = AbortSignal.timeout(1)
    await new Promise(r => setTimeout(r, 20))
    const err = await connectTcp('127.0.0.1', port, deadline).then(
      () => null,
      (e: unknown) => e,
    )
    assert.equal(wireFailureOf(err), 'connect_timeout')
    assert.equal(isWireTimeout(err), true)
    const session = connect(`http://127.0.0.1:${port}`)
    session.on('error', () => {})
    t.after(() => session.destroy())
    const cancel = new AbortController()
    cancel.abort()
    const h2err = await awaitH2Connect(session, cancel.signal).then(
      () => null,
      (e: unknown) => e,
    )
    assert.equal(wireFailureOf(h2err), 'deadline_abort')
    assert.equal(isWireTimeout(h2err), false)
    assert.equal(isTimeoutError(h2err), true)
  })
})
