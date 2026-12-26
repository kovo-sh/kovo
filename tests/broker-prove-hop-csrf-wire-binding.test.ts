/**
 * ABN R6 mode parity on the retest send (pmr-a33cc87d5bb3, <2s, $0). The broker binder's pre-redaction CSRF wire
 * binding (`BrokerExchangeResult.csrfWireBinding`) rides every live seam fact (`live-egress-witness-fields.ts`). The
 * retest tail shared by the Verify-Fix replay retest and the Gate-6 patch trial (`sendBrokerProveHop`) must record
 * the same binding into the retest fact log, or the kernel's mirrored-header admission
 * (`missing-authentication-anon-carriers.ts`) reads `null` on every retest entry and a live-proved finding can never
 * be re-proved.
 *
 * Real `RequestBroker` -> real 127.0.0.1 target, recorded into a real `HostFactLog`. The binding itself is a
 * synthetic fill overlaid on the real broker result (labelled: this test pins custody propagation, not the binder).
 * Clean twin: a hop the binder never bound records no binding, never a synthesized one.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest } from '../src/server/boundary/transport/broker-types.ts'
import { NO_CSRF_BOUND, type WireCsrfBinding } from '../src/server/core/ports/kernel-host-ports.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { sendBrokerProveHop } from '../src/server/verify/replay/broker-prove-hop.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { withEnv } from './helpers/with-env.ts'

const PATH = '/api/items'

/** Synthetic fill: one header mirrored from a session-jar cookie, plus one attached body field. */
const BINDING: WireCsrfBinding = {
  headerName: 'x-csrf-token',
  mirroredCookie: 'csrf_jar',
  bodyFields: [{ kind: 'carrier', name: '_token' }],
}

async function brokered(t: TestContext) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const { origin } = await listenDisposable(t, (_req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end('{"ok":true}')
  })
  const grant: Grant = {
    origin,
    tier: 2,
    allowLocalLab: true,
    canRead: o => o === origin,
    audit: () => undefined,
    personas: new Map(),
  }
  const brokerRequest: BrokerHttpRequest = {
    hopCustody: 'host_choreography',
    egress: { plane: 'script_http', roundId: null },
    origin,
    method: 'POST',
    pathAndQuery: PATH,
    headers: { 'content-type': 'application/json' },
    body: '{}',
    followRedirects: false,
  }
  const response = await new RequestBroker({ rejectUnauthorized: false }).executeHttp(
    brokerRequest,
    grant,
    AbortSignal.timeout(4_000),
  )
  const record = async (res: typeof response, exchangeId: string) => {
    const factLog = new HostFactLog()
    await sendBrokerProveHop({
      factLog,
      exchangeIdOf: () => exchangeId,
      scriptRequest: {
        method: 'POST',
        url: `${origin}${PATH}`,
        headers: {},
        round: { kind: 'no_round', reason: 'test' },
      },
      brokerRequest,
      execute: async () => res,
      grant,
      actorTenant: null,
      onRecordedUnadmitted: () => undefined,
      onWireBodyRecorded: () => undefined,
    })
    return factLog.getExchange(exchangeId)
  }
  return { response, record }
}

describe('sendBrokerProveHop carries the broker CSRF wire binding (live-seam parity)', () => {
  test('a bound hop records the binding on the retest fact (deep-frozen copy)', async t => {
    const { response, record } = await brokered(t)
    const fact = await record({ ...response, csrfWireBinding: BINDING }, 'csrf-bound')
    assert.ok(fact)
    assert.deepEqual(fact.csrfWireBinding, BINDING)
    assert.notEqual(fact.csrfWireBinding, BINDING)
    assert.ok(Object.isFrozen(fact.csrfWireBinding))
  })

  test('clean twin: an unbound hop records the explicit empty binding, an unprojected one none', async t => {
    const { response, record } = await brokered(t)
    const none = { headerName: null, mirroredCookie: null, bodyFields: [] }
    for (const [id, res, recorded] of [
      ['csrf-absent', { ...response, csrfWireBinding: undefined }, undefined],
      ['csrf-null', { ...response, csrfWireBinding: null }, none],
    ] as const) {
      const fact = await record(res, id)
      assert.ok(fact)
      assert.deepEqual(fact.csrfWireBinding, recorded)
    }
  })

  test('TP twin: a bound hop keeps its attested binding beside an unbound hop recorded as NO_CSRF_BOUND', async t => {
    const { response, record } = await brokered(t)
    const bound = await record({ ...response, csrfWireBinding: BINDING }, 'csrf-twin-bound')
    const unbound = await record({ ...response, csrfWireBinding: null }, 'csrf-twin-unbound')
    assert.ok(bound && unbound)
    assert.deepEqual(bound.csrfWireBinding, BINDING)
    assert.deepEqual(unbound.csrfWireBinding, NO_CSRF_BOUND)
    assert.notDeepEqual(bound.csrfWireBinding, NO_CSRF_BOUND)
  })
})
