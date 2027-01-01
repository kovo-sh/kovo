/**
 * @kernel
 * `quantity_conservation` serial control vs. a business selector carried in a query key that is also an auth-key name.
 * Redeeming `?code=A` (+10) and `?code=B` (+100) are two different, legitimate operations, so the first never sets the
 * ceiling of the second: no `controlDelta` is hydrated and the receipt is not confirmed. Twins: the same requests with
 * the selector under `coupon` already fail closed, and an identical control still calibrates and confirms a real excess.
 * The other auth keys carry a credential or a per-request value (nonce, send time, expiry, anti-forgery state), so a
 * fresh value there is still the same operation and a real excess confirms.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import '../src/server/terminal-oracle-registry.ts'
import {
  signHostRecord,
  verifyCompositeReceipt,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import { canonicalNonAuthQuery } from '../src/server/kernel/support/request-target-canon.ts'
import { hydrateV8OracleInput } from '../src/server/v8-oracle-hydrate.ts'

const ORIGIN = 'http://127.0.0.1:4410'
const SIGNING_KEY = 'test-quantity-control-query-selector-key-0123'
const WALLET = '/api/wallet'
const REDEEM = '/api/wallet/redeem'
const ORACLE_INPUT = {
  equation: 'quantity_conservation',
  quantitySelector: '$.credits',
  baselineReadback: 'v-base',
  actions: ['v-redeem'],
  finalReadback: 'v-fin',
  controlBaselineReadback: 'c-base',
  controlFinalReadback: 'c-fin',
}

function entry(
  seq: number,
  id: string,
  arm: 'control' | 'probe',
  method: string,
  pathAndQuery: string,
  json: unknown,
): HostTranscriptEntry {
  const sent = 1_700_000_000_000 + seq * 250
  const rec = {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    timestampMs: sent,
    startedAt: sent,
    endedAt: sent + 20,
    actorPersona: 'member_a',
    actorRoleLabel: 'member [slug=tenant-a] (tenant-a)',
    cleanSession: true,
    step: {
      id,
      arm,
      method,
      pathAndQuery,
      route: pathAndQuery.split('?')[0],
      status: 200,
      json,
      body: JSON.stringify(json),
      actor: {
        handle: 'member_a',
        role: 'member',
        tenant: 'tenant-a',
        auth: 'bearer',
        sameSite: null,
      },
      requestHeaders: { authorization: 'Bearer member-a' },
      responseHeaders: { 'content-type': 'application/json' },
      ...(method === 'POST' ? { requestJson: { wallet: 'wal_9' } } : {}),
    },
  } as HostTranscriptEntry
  return { ...rec, hostSignature: signHostRecord(rec, SIGNING_KEY) }
}

/** Control window `0 -> 10` around the control redeem, then probe window `10 -> 10 + probeGain` around the probe one. */
function redeemTwice(controlQuery: string, probeQuery: string, probeGain: number) {
  const entries = [
    entry(1, 'c-base', 'control', 'GET', WALLET, { wallet: 'wal_9', credits: 0 }),
    entry(2, 'c-redeem', 'control', 'POST', `${REDEEM}?${controlQuery}`, { ok: true }),
    entry(3, 'c-fin', 'control', 'GET', WALLET, { wallet: 'wal_9', credits: 10 }),
    entry(4, 'v-base', 'control', 'GET', WALLET, { wallet: 'wal_9', credits: 10 }),
    entry(5, 'v-redeem', 'probe', 'POST', `${REDEEM}?${probeQuery}`, { ok: true }),
    entry(6, 'v-fin', 'control', 'GET', WALLET, { wallet: 'wal_9', credits: 10 + probeGain }),
  ]
  const claim = 'A redeem raised the wallet credits by more than the same control redeem did.'
  const { controlDelta } = hydrateV8OracleInput(
    'economic_conservation',
    ORACLE_INPUT,
    { entriesById: new Map(entries.map(e => [e.exchangeId, e])) },
    'sig',
  )
  const receipt = verifyCompositeReceipt(
    {
      chainId: 'quantity-control-query-selector',
      terminalVulnClass: 'economic_conservation',
      replayMode: 'fresh_clean_replay',
      causalEdges: [],
      hops: [
        {
          hopId: 'hop_1',
          surface: 'http',
          target: { origin: ORIGIN, method: 'POST', pathAndQuery: `${REDEEM}?${probeQuery}` },
          exchangeIds: ['v-redeem'],
          oobEventIds: [],
          browserTraceIds: [],
          claimedDelta: claim,
          producedCapabilities: [],
          consumedCapabilities: [],
        },
      ],
      terminalImpact: {
        terminalHopId: 'hop_1',
        terminalExchangeId: 'v-redeem',
        claimedImpact: claim,
        summary: claim,
        oracleFamily: 'economic_conservation',
        oracleInput: ORACLE_INPUT,
        preChainControlExchangeIds: ['c-base', 'c-redeem', 'c-fin', 'v-base'],
        postChainReadbackExchangeIds: ['v-fin'],
      },
    },
    { entries },
    { signingKey: SIGNING_KEY, attackerPersonas: ['member_a'] },
  )
  return { controlDelta, confirmed: receipt.confirmed, reason: receipt.reason }
}

describe('quantity_conservation serial control binds a business selector in the query', () => {
  it('vulnerable twin: an identical control redeem calibrates and a real excess confirms', () => {
    const res = redeemTwice('code=A', 'code=A', 100)
    assert.equal(res.controlDelta, 10)
    assert.equal(res.confirmed, true, res.reason)
  })

  it('a control redeem of another `coupon` never calibrates the probe', () => {
    const res = redeemTwice('coupon=A', 'coupon=B', 100)
    assert.equal(res.controlDelta, undefined)
    assert.equal(res.confirmed, false, res.reason)
  })

  it('a control redeem of another `code` hydrates no control delta', () => {
    assert.equal(redeemTwice('code=A', 'code=B', 100).controlDelta, undefined)
  })

  it('two legitimate redeems of different `code` values are never confirmed', () => {
    const res = redeemTwice('code=A', 'code=B', 100)
    assert.equal(res.confirmed, false, res.reason)
  })

  // Every other key whose value `canonicalNonAuthQuery` drops: a credential or a per-request value, never the operation.
  const FRESH_KEYS =
    'sig signature hmac mac token access_token state nonce ts timestamp expires exp'.split(' ')
  // A one-hop receipt whose probe carries one of these is refused by the signature provenance rule, control or not.
  const SIGNATURE_KEYS = new Set(['sig', 'signature', 'hmac', 'mac'])
  for (const key of FRESH_KEYS) {
    it(`\`${key}\`: a fresh value still calibrates, also beside the same \`code\``, () => {
      assert.equal(canonicalNonAuthQuery(`/x?${key}=A`), '')
      for (const [control, probe] of [
        [`${key}=A`, `${key}=B`],
        [`${key}=A&code=C`, `code=C&${key}=B`],
      ] as const) {
        const res = redeemTwice(control, probe, 100)
        assert.equal(res.controlDelta, 10)
        assert.equal(res.confirmed, !SIGNATURE_KEYS.has(key), res.reason)
        if (!res.confirmed)
          assert.match(res.reason ?? '', /^forged_signature_unproven_secret_provenance/)
      }
      const other = redeemTwice(`${key}=A&code=C`, `${key}=A&code=D`, 100)
      assert.equal(other.controlDelta, undefined)
      assert.equal(other.confirmed, false, other.reason)
    })
  }

  it('the order of dropped parameters and the percent-encoding of one `code` are not another operation', () => {
    for (const [control, probe] of [
      ['state=s&token=t', 'token=t&state=s'],
      ['code=a%2Db', 'code=a-b'],
      ['code=a%2fb', 'code=a%2Fb'],
      ['c%6Fde=A', 'code=A'],
      ['code=A&', 'code=A'],
    ] as const) {
      const res = redeemTwice(control, probe, 100)
      assert.equal(res.controlDelta, 10, control)
      assert.equal(res.confirmed, true, res.reason)
    }
  })

  it('another `code` under an encoded key, in an encoded or malformed value, never calibrates', () => {
    for (const [control, probe] of [
      ['c%6Fde=A', 'c%6Fde=B'],
      ['code=a%2Db', 'code=a%2Dc'],
      ['code=%zzA', 'code=%zzB'],
      ['code=x;A', 'code=x;B'],
      ['code=x?A', 'code=x?B'],
      ['code=A=1', 'code=A=2'],
      ['code=A%26B', 'code=A&B'],
      ['code=A&code=B', 'code=B&code=A'],
      ['code=a', 'code=A'],
    ] as const) {
      const res = redeemTwice(control, probe, 100)
      assert.equal(res.controlDelta, undefined, control)
      assert.equal(res.confirmed, false, res.reason)
    }
  })

  it('a selector that is absent, repeated or in another key case is another operation', () => {
    for (const control of ['', 'code=B&code=A', 'CODE=B', 'code=b'])
      assert.equal(redeemTwice(control, 'code=B', 100).controlDelta, undefined, control)
  })

  it('noisy twin: reordered other parameters around the same `code` still calibrate and confirm', () => {
    const res = redeemTwice('lang=en&code=A&ref=x', 'ref=x&lang=en&code=A', 100)
    assert.equal(res.controlDelta, 10)
    assert.equal(res.confirmed, true, res.reason)
  })
})
