/**
 * Typed egress-isolation denial codes (`egress_denied:<EgressDenyCode>`): the broker's address-validation refusal keeps
 * the gateway's closed code on the thrown `BrokerDenied`, and the prove transport error surfaces it to the script as
 * its `reasonCode` instead of the coarse `BROKER_DENIED`. Clean twins: a non-egress broker refusal keeps its existing
 * code, and a malformed `egress_denied:` string is never minted into a typed code.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { EgressDeniedError } from '../src/server/boundary/egress/gateway-types.ts'
import {
  egressDenied,
  egressDeniedCodeIn,
  egressDeniedCodeOf,
} from '../src/server/boundary/transport/broker-lifecycle-custody.ts'
import { BrokerDenied, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { SeamBrokerRefusal } from '../src/server/engine/coding-swarm/broker-refusal.ts'
import {
  proveSendFailureOf,
  transportReasonCodeOf,
} from '../src/server/verify/coding-prove/prove-transport-error.ts'

const ORIGIN = 'https://app-a.example.test'

test('egressDeniedCodeIn reads only well-formed typed egress codes', () => {
  assert.equal(egressDeniedCodeOf('private_ip_blocked'), 'egress_denied:private_ip_blocked')
  assert.equal(
    egressDeniedCodeIn(new EgressDeniedError('metadata_blocked', 'link-local')),
    'egress_denied:metadata_blocked',
  )
  const denied = egressDenied('loopback_blocked', 'not public')
  assert.ok(denied instanceof BrokerDenied)
  assert.equal(denied.reasonCode, 'egress_denied:loopback_blocked')
  assert.equal(egressDeniedCodeIn(denied), 'egress_denied:loopback_blocked')
  // Clean twins: admission codes, malformed / prototype-key suffixes and non-objects are not egress denials.
  assert.equal(egressDeniedCodeIn(new BrokerDenied('scope', 'out_of_scope')), null)
  assert.equal(egressDeniedCodeIn(new BrokerDenied('bogus', 'egress_denied:bogus')), null)
  assert.equal(egressDeniedCodeIn(new BrokerDenied('proto', 'egress_denied:toString')), null)
  assert.equal(egressDeniedCodeIn(new BrokerDenied('untyped')), null)
  assert.equal(egressDeniedCodeIn('egress_denied:private_ip_blocked'), null)
  assert.equal(egressDeniedCodeIn(null), null)
})

test('broker address validation throws BrokerDenied carrying the typed egress code', async t => {
  const cases = [
    { address: '10.0.0.7', code: 'egress_denied:private_ip_blocked' },
    { address: '169.254.169.254', code: 'egress_denied:metadata_blocked' },
  ] as const
  for (const { address, code } of cases) {
    const broker = new RequestBroker({ resolve: async () => [{ address, family: 4 }] })
    t.after(() => broker.closeTransport())
    const grant: Grant = { tier: 3, canRead: () => true, audit: () => {} }
    await assert.rejects(
      broker.executeHttp(
        {
          hopCustody: 'host_choreography',
          egress: { plane: 'script_http', roundId: null },
          origin: ORIGIN,
          method: 'GET',
          pathAndQuery: '/health',
        },
        grant,
        AbortSignal.timeout(3_000),
      ),
      (err: unknown) => {
        assert.ok(err instanceof BrokerDenied, String(err))
        assert.equal(err.reasonCode, code)
        return true
      },
      address,
    )
  }
})

test('prove send failure surfaces the egress code to the script; other refusals keep theirs', () => {
  const egress = new SeamBrokerRefusal(
    'BROKER_DENIED',
    ORIGIN,
    'egress_denied:private_ip_blocked',
    egressDenied('private_ip_blocked', 'not public'),
  )
  assert.equal(proveSendFailureOf(egress, 'http').reasonCode, 'egress_denied:private_ip_blocked')
  assert.equal(proveSendFailureOf(egress, 'ws').reasonCode, 'ws_egress_denied:private_ip_blocked')
  // A gateway denial raised mid-exchange (no broker wrapper) is typed the same way.
  const midFlight = new EgressDeniedError('response_too_large', 'over budget')
  assert.equal(transportReasonCodeOf(midFlight), 'egress_denied:response_too_large')
  // Clean twins: a non-egress broker refusal and an untyped one keep the seam's closed refusal code.
  const scope = new SeamBrokerRefusal('BROKER_DENIED', ORIGIN, 'out_of_scope')
  assert.equal(proveSendFailureOf(scope, 'http').reasonCode, 'BROKER_DENIED')
  const untyped = new SeamBrokerRefusal('BROKER_DENIED', ORIGIN, null)
  assert.equal(proveSendFailureOf(untyped, 'http').reasonCode, 'BROKER_DENIED')
  const circuit = new SeamBrokerRefusal('BROKER_CIRCUIT_OPEN', ORIGIN, null)
  assert.equal(transportReasonCodeOf(circuit), 'BROKER_CIRCUIT_OPEN')
})
