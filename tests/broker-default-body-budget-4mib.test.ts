/**
 * Canary-10 v12 P0 #1: the broker's default response-body capture budget is the registered physical ceiling
 * `BROKER_RESPONSE_BODY_HARD_MAX_BYTES` (4 MiB), not an invented 1 MiB. A ~1.9 MiB asset is captured whole
 * (`bodyTruncated === false`); a body above the hard ceiling still fails closed (`bodyTruncated === true`).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type {
  Grant,
  PublicAddress,
  RawHttpResponse,
  Transport,
} from '../src/server/boundary/transport/broker.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import {
  defaultMaxBodyBytes,
  hardMaxBodyBytes,
} from '../src/server/boundary/transport/broker-types.ts'
import { BROKER_RESPONSE_BODY_HARD_MAX_BYTES } from '../src/server/run-safety-budgets.ts'

const origin = 'https://app.body-budget.example'
const publicAddr: PublicAddress = { address: '93.184.216.34', family: 4 }
const grant: Grant = {
  origin,
  tier: 2,
  maxRpsPerOrigin: 50,
  personas: new Map(),
  canRead: (value: string) => value === origin,
  audit: () => {},
}

/** Wire-faithful stub: cuts the body at the cap the broker hands the transport, like the real socket reader. */
function sizedTransport(totalBytes: number, seen: number[]): Transport {
  return async (_url, _addr, _signal, options): Promise<RawHttpResponse> => {
    const cap = options?.maxBodyBytes ?? Number.POSITIVE_INFINITY
    seen.push(cap)
    const kept = Math.min(totalBytes, cap)
    return {
      status: 200,
      headers: { 'content-type': 'text/css' },
      body: 'a'.repeat(kept),
      bodyBytes: kept,
      bodyTruncated: totalBytes > cap,
    }
  }
}

async function fetchSized(totalBytes: number) {
  const seen: number[] = []
  const broker = new RequestBroker({
    resolve: async () => [publicAddr],
    transport: sizedTransport(totalBytes, seen),
  })
  const result = await broker.executeHttp(
    {
      hopCustody: 'host_choreography',
      egress: { plane: 'script_http', roundId: null },
      origin,
      method: 'GET',
      pathAndQuery: '/assets/application.css',
    },
    grant,
    AbortSignal.timeout(30_000),
  )
  return { result, seen }
}

test('default body budget is the registered 4 MiB hard ceiling', () => {
  assert.equal(BROKER_RESPONSE_BODY_HARD_MAX_BYTES, 4 * 1024 * 1024)
  assert.equal(defaultMaxBodyBytes, BROKER_RESPONSE_BODY_HARD_MAX_BYTES)
  assert.equal(hardMaxBodyBytes, BROKER_RESPONSE_BODY_HARD_MAX_BYTES)
})

test('a ~1.9 MiB response is captured completely under the default budget', async () => {
  const size = Math.round(1.9 * 1024 * 1024)
  const { result, seen } = await fetchSized(size)
  assert.deepEqual(seen, [BROKER_RESPONSE_BODY_HARD_MAX_BYTES])
  assert.equal(result.bodyTruncated, false)
  assert.equal(result.bodyBytes, size)
})

test('a body above the 4 MiB hard ceiling still fails closed as truncated', async () => {
  const { result, seen } = await fetchSized(BROKER_RESPONSE_BODY_HARD_MAX_BYTES + 128)
  assert.deepEqual(seen, [BROKER_RESPONSE_BODY_HARD_MAX_BYTES])
  assert.equal(result.bodyTruncated, true)
})
