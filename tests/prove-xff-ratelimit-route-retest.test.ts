/**
 * `xff_ratelimit_bypass` mode parity on the retest send (pmr-b140da8ed76e, <2s, $0). The route binds every arm to
 * the broker-observed egress socket address and rejects an arm without one as `xff_arm_unattested`. The live seam
 * projects it (`live-egress.ts`). The retest tail shared by the Verify-Fix replay retest and the Gate-6 patch trial
 * (`sendBrokerProveHop`) must project the same broker fact through the same primitive
 * (`responseEgressAttestationOf`), or no retest arm of an XFF finding can ever be attested.
 *
 * Real `RequestBroker` -> real 127.0.0.1 target, recorded into a real `HostFactLog`. Clean twin: an exchange the
 * broker did not attest (`egressIp: null`) stays unattested on the script's response view, never synthesized.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest } from '../src/server/boundary/transport/broker-types.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { sendBrokerProveHop } from '../src/server/verify/replay/broker-prove-hop.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { withEnv } from './helpers/with-env.ts'

const PATH = '/api/search?q=kovo'

async function brokeredHop(t: TestContext) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const { origin } = await listenDisposable(t, (_req, res) => {
    res.writeHead(200, { 'content-type': 'application/json', 'ratelimit-remaining': '5' })
    res.end('{"results":[]}')
  })
  const grant: Grant = {
    origin,
    tier: 2,
    allowLocalLab: true,
    canRead: o => o === origin,
    audit: () => undefined,
    personas: new Map(),
  }
  const headers = { 'x-forwarded-for': '198.51.100.9' }
  const brokerRequest: BrokerHttpRequest = {
    hopCustody: 'host_choreography',
    egress: { plane: 'script_http', roundId: null },
    origin,
    method: 'GET',
    pathAndQuery: PATH,
    headers,
    followRedirects: false,
  }
  const broker = new RequestBroker({ rejectUnauthorized: false })
  const response = await broker.executeHttp(brokerRequest, grant, AbortSignal.timeout(4_000))
  const hop = (res: typeof response, exchangeId: string) =>
    sendBrokerProveHop({
      factLog: new HostFactLog(),
      exchangeIdOf: () => exchangeId,
      scriptRequest: {
        method: 'GET',
        url: `${origin}${PATH}`,
        headers,
        round: { kind: 'no_round', reason: 'test' },
      },
      brokerRequest,
      execute: async () => res,
      grant,
      actorTenant: null,
      onRecordedUnadmitted: () => undefined,
      onWireBodyRecorded: () => undefined,
    })
  return { response, hop }
}

describe('xff_ratelimit_bypass retest hop: broker egress attestation reaches the prove response', () => {
  test('the retest hop carries the broker-observed egress address the route binds', async t => {
    const { response, hop } = await brokeredHop(t)
    // Precondition: the broker itself observed the local socket address of the exchange.
    assert.ok(response.egressIp, 'broker observed the egress address')
    const view = await hop(response, 'retest:rt:x1')
    assert.equal(
      view.egressIp,
      response.egressIp,
      'retest hop dropped BrokerExchangeResult.egressIp',
    )
  })

  test('clean twin: an exchange the broker did not attest stays unattested (fail closed)', async t => {
    const { response, hop } = await brokeredHop(t)
    const view = await hop({ ...response, egressIp: null }, 'retest:rt:x2')
    assert.equal(Object.hasOwn(view, 'egressIp'), false, JSON.stringify(view.egressIp))
  })
})
