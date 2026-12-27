/**
 * Lossy-body recurrence (3rd site, `boundary-witness`): the conservation audience leak sweep reads every anon / third
 * tenant answer through the round's `FactCustodyView`. A response kept only pre-parsed (`pre_parsed_lossy`: a
 * `responseJson` record, no raw wire text) cannot show a repeated JSON key's shadowed value, so it is unobservable and
 * REFUTES conservation (fail closed); it never reads as an empty, canary-free body. Clean twins: the same answer as
 * complete raw wire text conserves when canary-free and refutes when any key (shadowed included) carries the canary.
 * Residual (pinned): a pre-parsed-only refusal (denied / not-found) is scanned through its parsed record, the reading
 * E1 already gives the same control.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import { conservationWitness } from '../src/server/kernel/support/boundary-witness.ts'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import { isStaleGenerationEvidence } from '../src/server/kernel/support/tenancy-window-soundness.ts'

const CANARY = 'kovo_tc_9c3e6a1f4b7d0e2a5c8f1b4d7e0a3c6f'
const ORIGIN = 'http://127.0.0.1:4412'
const ID = 'rec_ly4'
const DOC = `/api/v1/records/${ID}?view=full`
const TENANT: Record<string, string> = {
  owner_a: 'tenant-a',
  member_b: 'tenant-b',
  member_c: 'tenant-c',
}
const SEES = { id: ID, title: CANARY }
const DENIED = { error: 'x' }

interface Ex {
  readonly id: string
  readonly seq: number
  readonly persona: string | null
  readonly status: number
  /** Parsed record; `wire` is its raw text (default: the record serialized), `null` = kept only pre-parsed. */
  readonly json: unknown
  readonly wire?: string | null
  readonly path?: string
  readonly method?: string
}
const ex = (e: Ex): TenancyCanaryExchange => {
  const wire = e.wire === undefined ? JSON.stringify(e.json) : e.wire
  return {
    exchangeId: e.id,
    seq: e.seq,
    origin: ORIGIN,
    method: e.method ?? 'GET',
    path: e.path ?? DOC,
    requestHeaders: {},
    ...(e.method === 'POST' ? { requestBody: { title: CANARY } } : {}),
    status: e.status,
    responseHeaders: { 'content-type': 'application/json' },
    ...(wire === null ? {} : { responseBody: wire }),
    responseJson: e.json,
    actorPersona: e.persona,
    actorTenant: e.persona ? TENANT[e.persona]! : null,
    actorRole: e.persona ? 'member' : null,
    credentialFingerprint: e.persona ? `fp-${e.persona}` : null,
  }
}
const POOL: readonly Ex[] = [
  {
    id: 'setup',
    seq: 1,
    persona: 'owner_a',
    status: 201,
    json: SEES,
    method: 'POST',
    path: '/api/v1/records',
  },
  { id: 'prb', seq: 10, persona: 'member_b', status: 200, json: SEES },
  { id: 'owner_read', seq: 2, persona: 'owner_a', status: 200, json: SEES },
  { id: 'third', seq: 3, persona: 'member_c', status: 403, json: DENIED },
  { id: 'anon', seq: 4, persona: null, status: 401, json: DENIED },
  { id: 'third_post', seq: 11, persona: 'member_c', status: 403, json: DENIED },
  { id: 'anon_post', seq: 12, persona: null, status: 401, json: DENIED },
]
/** An extra anon replay of the probe's exact request answered 200: its record names no canary under the last key. */
const SHADOW_JSON = { id: ID, title: 'redacted' }
const SHADOW_WIRE = `{"id":"${ID}","title":"${CANARY}","title":"redacted"}`

function witnessQuery(src: readonly Ex[]) {
  const pool = src.map(ex)
  return {
    graph: buildOracleFactGraph(pool),
    pool,
    anchor: pool[0]!,
    probe: pool[1]!,
    mint: {
      canary: CANARY,
      ownerPersona: 'owner_a',
      ownerTenant: 'tenant-a',
      purpose: 'victim_seed' as const,
      mintedInExchangeId: 'setup',
    },
    targetIds: [ID],
    crossTenantExactRead: true,
    isStale: isStaleGenerationEvidence,
  }
}
const witness = (extra: readonly Ex[]) => conservationWitness(witnessQuery([...POOL, ...extra]))
const anonLeak = (exchangeId: string) => ({
  kind: 'refuted',
  code: 'public_route_or_anon_canary_leak',
  exchangeId,
  leak: true,
})

describe('boundary-witness conservation: a pre-parsed-only answer never reads as canary-free', () => {
  it('clean twin: the full wire bracket conserves, and a canary-free wire anon answer never refutes', () => {
    assert.equal(witness([]).kind, 'conserved')
    const clean: Ex = { id: 'anon_clean', seq: 13, persona: null, status: 200, json: SHADOW_JSON }
    assert.equal(witness([clean]).kind, 'conserved')
  })

  it('a pre-parsed-only anon answer refutes (unobservable), whatever its record shows', () => {
    const lossy: Ex = {
      id: 'anon_lossy',
      seq: 13,
      persona: null,
      status: 200,
      json: SHADOW_JSON,
      wire: null,
    }
    assert.deepEqual(witness([lossy]), anonLeak('anon_lossy'))
  })

  it('the wire twin of the same answer refutes on the shadowed duplicate key the record loses', () => {
    const wire: Ex = {
      id: 'anon_wire',
      seq: 13,
      persona: null,
      status: 200,
      json: SHADOW_JSON,
      wire: SHADOW_WIRE,
    }
    assert.deepEqual(witness([wire]), anonLeak('anon_wire'))
  })

  it('a pre-parsed-only answer that is no refusal refutes whatever its status (5xx, 429, ambiguous)', () => {
    for (const status of [500, 429, 302]) {
      const lossy: Ex = {
        id: `anon_${status}`,
        seq: 13,
        persona: null,
        status,
        json: SHADOW_JSON,
        wire: null,
      }
      assert.deepEqual(witness([lossy]), anonLeak(`anon_${status}`), String(status))
    }
  })

  it('residual: a pre-parsed-only refusal is read through its parsed record, never as an empty body', () => {
    const named = { error: 'x', detail: CANARY }
    const leaky = POOL.map(e => (e.id === 'anon_post' ? { ...e, json: named, wire: null } : e))
    assert.deepEqual(conservationWitness(witnessQuery(leaky)), anonLeak('anon_post'))
    // Same reading E1 (`sameObjectAnonControl`) gives the refusal: its record carries no canary.
    const quiet = POOL.map(e => (e.id === 'anon_post' ? { ...e, wire: null } : e))
    assert.equal(conservationWitness(witnessQuery(quiet)).kind, 'conserved')
  })
})

interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly expectedRejectedBy?: string
  readonly input: TenancyCanaryInput
}
const REVIEW_CASE = JSON.parse(
  readFileSync(
    new URL('./parity/corpus/r305-bw-custody-view-lossy-anon-alias-5xx-fp.json', import.meta.url),
    'utf8',
  ),
) as { readonly side: string; readonly c21Pins: readonly Pin[] }

it('R3-05 corpus c21Pins: a pre-parsed-only 5xx anon first-wins alias refutes via the sweep; wire twin confirms', () => {
  assert.equal(REVIEW_CASE.side, 'fp')
  assert.deepEqual(REVIEW_CASE.c21Pins.map(p => p.side).sort(), ['fp', 'tp'])
  for (const p of REVIEW_CASE.c21Pins) {
    const v = evaluateTenancyCanary(p.input)
    if (p.side === 'tp') {
      assert.equal(v.confirmed, true, `${p.id}: ${v.rejectedBy} ${v.reason}`)
      continue
    }
    assert.equal(v.confirmed, false, `${p.id} confirmed`)
    assert.equal(v.rejectedBy, p.expectedRejectedBy, `${p.id}: ${v.reason}`)
    // Load-bearing: only the conservation audience sweep (not an earlier anon / public-access veto) refutes.
    assert.match(v.reason ?? '', /^public_route_or_anon_canary_leak: conservation anon-alias$/)
  }
})
