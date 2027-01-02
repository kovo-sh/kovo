/**
 * @kernel
 * Independent R3-05 review of `missing-authentication-unauth-tokens.ts` `sharedTargetPrefix` (K10): issuance of the
 * exempt pre-id segment is read on EVERY served plane (response body, JSON leaves, header values) of EVERY non-probe
 * exchange (owner, outsider, anonymous), so a segment first served by a `Location` header or by a peer's response
 * before the owner's landed write stays an issued capability. Rejecting pin:
 * `tests/parity/corpus/r305-k10-prefix-issued-by-header-or-peer-before-owner-write-fp.json`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { unissuedCapabilityGap } from '../src/server/kernel/oracles/missing-authentication-unauth-tokens.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'

interface Hop {
  readonly id: string
  readonly who: 'owner' | 'outsider' | 'anon'
  readonly method: string
  readonly path: string
  readonly status: number
  readonly body: unknown
  readonly headers?: Readonly<Record<string, string>>
}
interface Pin {
  readonly id: string
  readonly probe: string
  readonly others: readonly Hop[]
  readonly expected: { readonly confirmed: false; readonly gap: true }
}

const CASE_ID = 'r305-k10-prefix-issued-by-header-or-peer-before-owner-write-fp'
const ORIGIN = 'http://127.0.0.1:4720'
const TENANTS = { owner: 'tenant-a', outsider: 'tenant-b', anon: null } as const
const exOf = (h: Hop, seq: number): TenancyCanaryExchange => ({
  exchangeId: h.id,
  seq,
  origin: ORIGIN,
  method: h.method,
  path: h.path,
  query: {},
  requestHeaders: h.who === 'anon' ? {} : { authorization: `Bearer ${h.who}-credential` },
  status: h.status,
  responseHeaders: { 'content-type': 'application/json', ...h.headers },
  responseBody: JSON.stringify(h.body),
  responseJson: h.body,
  actorPersona: h.who === 'anon' ? null : h.who,
  actorTenant: TENANTS[h.who],
  actorRole: h.who === 'anon' ? null : 'member',
})

function gap(probe: string, others: readonly Hop[]): boolean {
  const probeEx = exOf(
    { id: 'prb', who: 'anon', method: 'GET', path: probe, status: 200, body: {} },
    99,
  )
  const probeFact = buildOracleFactGraph([probeEx]).exchangesById.get(oracleFactId(probeEx))
  assert.ok(probeFact)
  const found = unissuedCapabilityGap(
    ...([probeFact, { text: '' }, others.map(exOf), '42', 'tenant-a'] as const),
    { kind: 'unattested' },
  )
  return found !== null
}

const pinned = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${CASE_ID}.json`, import.meta.url), 'utf8'),
) as { id: string; side: string; expected: { confirmed: boolean }; sevenLinkPins: readonly Pin[] }

describe('K10 issuance channel: a header or peer response serving the prefix first keeps it issued (@kernel)', () => {
  test('the pinned corpus case is a rejecting FP', () => {
    assert.equal(pinned.id, CASE_ID)
    assert.equal(pinned.side, 'fp')
    assert.equal(pinned.expected.confirmed, false)
    assert.ok(pinned.sevenLinkPins.length > 0)
  })

  for (const pin of pinned.sevenLinkPins)
    test(`FP ${pin.id}`, () => assert.equal(gap(pin.probe, pin.others), pin.expected.gap))

  test('control: the same transcripts with the issuing exchange moved after the owner write stay exempt', () => {
    for (const pin of pinned.sevenLinkPins) {
      const [doc, issuer, ownerWrite, ...rest] = pin.others
      assert.ok(doc && issuer && ownerWrite)
      assert.equal(gap(pin.probe, [doc, ownerWrite, issuer, ...rest]), false, pin.id)
    }
  })
})
