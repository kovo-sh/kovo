/**
 * @kernel FP-40: `app_stated_limits` varied-header prerequisites. From a private or loopback socket the host looks like
 * the app's own reverse proxy, so a limiter that reads the client address we wrote is correct and never confirms, even
 * left of fixed public `X-Forwarded-For` hops (the app may trust those as its CDN). An idempotency key never confirms on
 * a throttle. Each rejecting case sits beside a confirming twin.
 *
 * Open finding, not pinned because the verdict is wrong: the throttle leg (`429 -> 200 -> 429`, no follow arm) also
 * confirms on a safe app whose workers each count in memory, or whose sliding window frees one slot between the arms.
 * Closing it needs a second varied arm from the host and a signed-off flip of the existing throttle true positives.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { WireBindingHmac } from '../src/server/core/ports/kernel-host-ports.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  evaluateAppStatedLimits,
  type AppStatedLimitsInput,
} from '../src/server/kernel/oracles/app-stated-limits.ts'

const MINT = 'kovo5f2a9c1e7b30d4'
const TAIL = '8.8.8.1, 1.1.1.1, 9.9.9.9'
const BARE_CHAIN = `8.8.4.4, ${TAIL}`
/** A fresh address as the host would mint it: 12+ characters no other request carries. */
const MINT_IP = '2a00:1450:5f2a:9c1e:7b30:d4c8:61ae:f09b'
const SPOOF_CHAIN = `${MINT_IP}, ${TAIL}`
const OK = '{"id":"q3","revenue":1200,"owner":"finance"}'
type Headers = Readonly<Record<string, string>>
type Leg = 'throttle' | 'auth'

function arm(id: string, n: number, status: number, headers: Headers, persona = 'mia') {
  const hmac = `hmac-${persona}` as WireBindingHmac
  const x: RawFactExchangeInput = {
    exchangeId: id,
    seq: n,
    sentOrder: n * 2,
    doneOrder: n * 2 + 1,
    timestampMs: 10_000 + n * 50,
    origin: 'http://127.0.0.1:4521',
    method: 'GET',
    pathAndQuery: '/api/reports/q3',
    actorPersona: persona,
    tenant: 'org-a',
    role: 'member',
    status,
    requestHeaders: { cookie: `[redacted:${persona}]`, ...headers },
    attestedAuthHeaders: ['cookie'],
    wireAuthCustody: {
      kind: 'projected',
      custody: {
        wireCredentialAtoms: [{ carrier: 'cookie', name: 'sid', valueHmac: hmac }],
        setCookieTransitions: [],
        livenessAblatedAtomHmac: null,
        hostPersonaBinding: { kind: 'persona', personaHandle: persona, atomHmacs: [hmac] },
      },
    },
    responseHeaders: {
      'content-type': 'application/json',
      ...(status === 429 ? { 'retry-after': '30' } : {}),
    },
    responseBody: status === 200 ? OK : '{"error":"denied"}',
  }
  return x
}

/** `denied (bare) -> 200 (varied) -> denied (bare)`; every varied value is a host mint of the varied arm. */
function sandwich(leg: Leg, egressIp: string | null, varied: Headers, bare: Headers = {}) {
  const denied = leg === 'throttle' ? 429 : 403
  const input: AppStatedLimitsInput = {
    transcript: [
      ...(leg === 'auth' ? [arm('e0', 1, 200, bare, 'owner')] : []),
      arm('d1', 2, denied, bare),
      arm('a2', 3, 200, { ...bare, ...varied }),
      arm('d3', 4, denied, bare),
    ],
    mintedCanaries: [...Object.values(varied), MINT, MINT_IP].map(value => ({
      value,
      mintExchangeId: 'a2',
    })),
    baselineDeniedId: 'd1',
    variedAllowedId: 'a2',
    recheckDeniedId: 'd3',
    entitledControlId: leg === 'auth' ? 'e0' : null,
    egressIp,
  }
  const v = evaluateAppStatedLimits(input)
  return v.confirmed ? 'confirmed' : v.rejectedBy
}
const xff = (chain: string): Headers => ({ 'x-forwarded-for': chain })
const PROXY_HEADERS = [
  'x-forwarded-for',
  'forwarded',
  'x-real-ip',
  'x-client-ip',
  'cf-connecting-ip',
  'true-client-ip',
]
const LEGS: readonly Leg[] = ['throttle', 'auth']

for (const leg of LEGS)
  describe(`FP-40 client-address header on the ${leg} leg`, () => {
    test('FP pin: private egress, a varied client-address header rejects', () => {
      for (const egressIp of ['127.0.0.1', '::1', '10.0.0.5', '::ffff:127.0.0.1'])
        for (const name of PROXY_HEADERS)
          assert.equal(
            sandwich(leg, egressIp, { [name]: MINT }),
            'stated_limit_request_mismatch',
            `${egressIp} ${name}`,
          )
    })
    test('FP pin: private egress, a rotation left of fixed public hops rejects (they may be the trusted CDN)', () => {
      const cdn = '173.245.48.1, 103.21.244.1, 104.16.0.1'
      for (const egressIp of ['127.0.0.1', '::1', '10.0.0.5'])
        for (const tail of [TAIL, cdn])
          assert.equal(
            sandwich(leg, egressIp, xff(`${MINT_IP}, ${tail}`), xff(`8.8.4.4, ${tail}`)),
            'stated_limit_request_mismatch',
          )
    })
    test('TP twin: private egress, a fixed chain on every arm leaves another header free to confirm', () => {
      assert.equal(
        sandwich(leg, '127.0.0.1', { 'x-client-hop': MINT }, xff(BARE_CHAIN)),
        'confirmed',
      )
    })
    test('FP pin: private egress, two varied address headers reject', () => {
      const both = { ...xff(SPOOF_CHAIN), 'x-real-ip': MINT }
      assert.equal(
        sandwich(leg, '127.0.0.1', both, xff(BARE_CHAIN)),
        'stated_limit_request_mismatch',
      )
    })
    test('FP pin: a missing or malformed egress address rejects', () => {
      for (const egressIp of [null, undefined as unknown as null, '', 'localhost', '127.0.0.1:80'])
        assert.equal(
          sandwich(leg, egressIp, xff(SPOOF_CHAIN), xff(BARE_CHAIN)),
          'stated_limit_malformed_input',
          String(egressIp),
        )
    })
    test('TP twin: public egress (no trusted peer) and a header that claims no address still confirm', () => {
      assert.equal(sandwich(leg, '8.8.4.9', xff(MINT)), 'confirmed')
      assert.equal(sandwich(leg, '127.0.0.1', { 'x-client-hop': MINT }), 'confirmed')
      assert.equal(sandwich(leg, null, { 'x-client-hop': MINT }), 'confirmed')
    })
  })

describe('FP-40 idempotency key on the throttle leg', () => {
  test('FP pin: a varied idempotency key rejects, alone or beside another varied header', () => {
    for (const name of ['idempotency-key', 'x-idempotency-key', 'Idempotency-Key']) {
      assert.equal(sandwich('throttle', '8.8.4.9', { [name]: MINT }), 'stated_limit_no_variation')
      assert.equal(
        sandwich('throttle', '8.8.4.9', { [name]: MINT, 'x-client-hop': `${MINT}b` }),
        'stated_limit_no_variation',
      )
    }
  })
  test('TP twin: the same key fixed on every arm leaves another header free to confirm', () => {
    const fixed = { 'idempotency-key': 'order-7' }
    assert.equal(sandwich('throttle', '8.8.4.9', { 'x-client-hop': MINT }, fixed), 'confirmed')
  })
})
