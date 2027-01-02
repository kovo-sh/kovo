/**
 * @kernel
 * R3-05 P0 `kernel-r305-seven-link-recal-012bbb2740d7-p0-d78dac9ae7` (`missing-authentication-unauth-tokens.ts`
 * `sharedTargetPrefix`, K10): a pre-id path segment leaves the issued-capability scan only when a served (`2xx`, no
 * typed denial) owner write carried it and completed in sealed host order before every other exchange that served it
 * (or a capability-sized piece of it). A share token issued by `POST /api/documents/42/share` and only then written
 * under (by a failed or a landed owner write) stays an issued capability, whatever an outsider was served on it.
 * Rejecting pins: `tests/parity/corpus/r305-k10-share-prefix-issued-before-owner-write-6ada8a5eae33-fp.json`.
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
}
interface Pin {
  readonly id: string
  readonly probe: string
  readonly others: readonly Hop[]
  readonly expected: { readonly confirmed: false; readonly gap: true }
}

const CASE_ID = 'r305-k10-share-prefix-issued-before-owner-write-6ada8a5eae33-fp'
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
  responseHeaders: { 'content-type': 'application/json' },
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

const TOK = 'shr9x2k4m7q1'
const ownerWrite = (status: number): Hop => ({
  id: 'owner-write',
  who: 'owner',
  method: 'POST',
  path: `/s/${TOK}/documents`,
  status,
  body: status < 300 ? { id: '7' } : { error: 'not found' },
})
const SHARE: Hop = {
  id: 'share',
  who: 'owner',
  method: 'POST',
  path: '/api/documents/42/share',
  status: 200,
  body: { token: TOK },
}
const OUTSIDER: readonly Hop[] = [
  {
    id: 'out-share',
    who: 'outsider',
    method: 'GET',
    path: `/s/${TOK}/documents`,
    status: 200,
    body: { documents: [] },
  },
  {
    id: 'out-403',
    who: 'outsider',
    method: 'GET',
    path: `/s/${TOK}/documents/42`,
    status: 403,
    body: { error: 'forbidden' },
  },
]
const PROBE = `/s/${TOK}/documents/42`

describe('K10 issuance order: a served owner write must predate every issuance of the exempt prefix (@kernel)', () => {
  test('the pinned corpus case is a rejecting FP', () => {
    assert.equal(pinned.id, CASE_ID)
    assert.equal(pinned.side, 'fp')
    assert.equal(pinned.expected.confirmed, false)
    assert.ok(pinned.sevenLinkPins.length > 0)
  })

  for (const pin of pinned.sevenLinkPins)
    test(`FP ${pin.id}`, () => assert.equal(gap(pin.probe, pin.others), pin.expected.gap))

  test('a failed owner write after issuance never vouches for the share prefix', () => {
    assert.equal(gap(PROBE, [SHARE, ownerWrite(404), ...OUTSIDER]), true)
  })

  test('a landed owner write after issuance never vouches for the share prefix', () => {
    assert.equal(gap(PROBE, [SHARE, ownerWrite(201), ...OUTSIDER]), true)
  })

  test('a failed owner write never vouches even before any issuance', () => {
    assert.equal(gap(PROBE, [ownerWrite(404), SHARE, ...OUTSIDER]), true)
  })

  test('TP: a landed owner write before any exchange served the prefix keeps it route vocabulary', () => {
    assert.equal(gap(PROBE, [ownerWrite(201), SHARE, ...OUTSIDER]), false)
  })
})
