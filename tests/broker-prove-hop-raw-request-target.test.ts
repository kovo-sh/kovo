/**
 * Live-seam parity of the retest fact's request target (<2s, $0).
 *
 * The live seam (`live-egress.ts`) records the sent `pathAndQuery` verbatim into the host fact log. The retest tail shared
 * by the Verify-Fix replay retest and the Gate-6 patch trial (`sendBrokerProveHop`) must do the same: the broker result's
 * `pathAndQuery` is already `redact()`ed, so recording it would collapse two retest requests that differ only in a
 * secret-named query parameter onto one recorded request target.
 *
 * Real `RequestBroker` -> real 127.0.0.1 target, recorded into a real `HostFactLog`.
 * Clean twin: a request target without a scrubbed parameter records verbatim.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest } from '../src/server/boundary/transport/broker-types.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { sendBrokerProveHop } from '../src/server/verify/replay/broker-prove-hop.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { withEnv } from './helpers/with-env.ts'

async function retestTarget(t: TestContext) {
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
  const broker = new RequestBroker({ rejectUnauthorized: false })
  const factLog = new HostFactLog()
  const send = async (pathAndQuery: string, exchangeId: string) => {
    const brokerRequest: BrokerHttpRequest = {
      hopCustody: 'host_choreography',
      egress: { plane: 'script_http', roundId: null },
      origin,
      method: 'GET',
      pathAndQuery,
      headers: {},
      followRedirects: false,
    }
    await sendBrokerProveHop({
      factLog,
      exchangeIdOf: () => exchangeId,
      scriptRequest: {
        method: 'GET',
        url: `${origin}${pathAndQuery}`,
        headers: {},
        round: { kind: 'no_round', reason: 'test' },
      },
      brokerRequest,
      execute: req => broker.executeHttp(req, grant, AbortSignal.timeout(4_000)),
      grant,
      actorTenant: null,
      onRecordedUnadmitted: () => undefined,
      onWireBodyRecorded: () => undefined,
    })
    const fact = factLog.getExchange(exchangeId)
    assert.ok(fact)
    return fact
  }
  return { send }
}

describe('sendBrokerProveHop records the raw sent request target (live-seam parity)', () => {
  test('a secret-named query parameter keeps its sent value on the retest fact', async t => {
    const { send } = await retestTarget(t)
    const pathA = '/api/items?id=a1&token=alpha-0123456789abcdef'
    const pathB = '/api/items?id=a1&token=beta-0123456789abcdef'
    const a = await send(pathA, 'retest-a')
    const b = await send(pathB, 'retest-b')
    // The live seam records `sent.pathAndQuery`; the retest fact must match it, not the broker's redacted projection.
    assert.equal(a.pathAndQuery, pathA)
    assert.equal(b.pathAndQuery, pathB)
    assert.notEqual(a.pathAndQuery, b.pathAndQuery)
  })

  test('clean twin: a request target without a scrubbed parameter records verbatim', async t => {
    const { send } = await retestTarget(t)
    const path = '/api/items?id=a1&page=2'
    const fact = await send(path, 'retest-clean')
    assert.equal(fact.pathAndQuery, path)
  })
})
