/**
 * P0 9d364fe007: the anonymous soft-error scoping keeps the public-access veto for every display rendering of a record
 * leaf (shortened, escaped, regrouped, rounded, re-dated), not only an equal or quoted one.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  R305_BE_FACTORIES,
  R305_BE_VARIANTS,
  softReplyBeside,
  withAbsentTrio,
} from '../scripts/lib/clean-twin-mutators-r305-be-anon-record-rendering.mts'
import {
  hasPublicAccessVeto,
  publicVetoCode,
} from '../src/server/kernel/fact-graph/predicates.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/shared-authz-bedrock.ts'
import type { TenancyCanaryExchange, TenancyCanaryInput } from '../src/server/kernel/support/tenancy-types.ts'
import { stampHostOrderBySeq } from './helpers/tenancy-exchange-map.ts'

const CANARY = 'kovo_tc_7f3a9c1e5b8d2f4a6c0e9b7d3a5f1c8e'
const ORIGIN = 'http://127.0.0.1:4410'
const PATH = '/api/items/item_a1'
const RECORD = {
  id: 'item_a1',
  tenant_id: 'tenant-a',
  secret: CANARY,
  overdue: true,
  fee: 8000.5,
  cap: 99.96,
}

const exchange = (
  id: string,
  seq: number,
  who: readonly [string, string, string] | null,
  status: number,
  body: unknown,
): TenancyCanaryExchange => ({
  exchangeId: id,
  seq,
  origin: ORIGIN,
  method: 'GET',
  path: PATH,
  query: {},
  requestHeaders: who ? { authorization: `Bearer ${who[0]}` } : {},
  status,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify(body),
  responseJson: body,
  actorPersona: who?.[0] ?? null,
  actorTenant: who?.[1] ?? null,
  actorRole: who?.[2] ?? null,
})
const seed = (extra: object = {}): TenancyCanaryInput => {
  const record = { ...RECORD, ...extra }
  const anon = [exchange('anon401', 3, null, 401, { error: 'authentication_required' })]
  return {
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'owner_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'own',
      },
    ],
    victimSetupExchange: exchange('own', 1, ['owner_a', 'tenant-a', 'owner'], 200, record),
    probeExchange: exchange('prb', 2, ['member_b', 'tenant-b', 'member'], 200, record),
    anonExchanges: anon,
    controlExchanges: [],
    transcript: anon,
    priorRunGrants: [],
  }
}
type Mutate = ReturnType<typeof softReplyBeside>
const ABSENT = ['item_q7', 'item_z4'] as const
/** `input` with the host's two absent-item controls of its soft reply: each absent item gets `reply` with its own id. */
const withAbsentControls = (input: TenancyCanaryInput, reply: object): TenancyCanaryInput => {
  const controls = ABSENT.map((id, i) => ({
    ...exchange(
      `abs${i}`,
      2000 + i,
      null,
      200,
      JSON.parse(JSON.stringify(reply).replaceAll('item_a1', id)),
    ),
    path: `/api/items/${id}`,
  }))
  const cite = (x: TenancyCanaryExchange): TenancyCanaryExchange =>
    x.exchangeId === 'be_soft'
      ? {
          ...x,
          absentAnonControls: {
            targetId: 'item_a1',
            control1ExchangeId: 'abs0',
            absentId1: ABSENT[0],
            control2ExchangeId: 'abs1',
            absentId2: ABSENT[1],
          },
        }
      : x
  return stampHostOrderBySeq({
    ...input,
    anonExchanges: (input.anonExchanges ?? []).map(cite),
    transcript: [...(input.transcript ?? []).map(cite), ...controls],
  })
}
interface Sighting {
  readonly confirmed: boolean
  readonly rejectedBy: string | null
  readonly reason: string
}
/** The kernel's public-access veto over the whole round (`confirmed`: no anonymous reply shows the object). */
const sightingOf = (input: TenancyCanaryInput): Sighting => {
  const pool = [input.victimSetupExchange!, input.probeExchange, ...(input.transcript ?? [])]
  const byId = new Map([...pool, ...(input.anonExchanges ?? [])].map(x => [x.exchangeId, x]))
  const v = hasPublicAccessVeto(buildOracleFactGraph([...byId.values()]), {
    probeExchangeId: oracleFactId(input.probeExchange),
    targetObjectId: 'item_a1',
  })
  const code = v.ok ? null : publicVetoCode(v, 'public_access_veto')
  return { confirmed: v.ok, rejectedBy: code, reason: code ?? 'no public sighting' }
}
/** `absentReply`: what an item that does not exist gets (by default a bare refusal, showing no record). */
const judge = (
  mutate: Mutate,
  extra: object = {},
  absentReply: object = { error: 'Please sign in' },
): Sighting => {
  const out = mutate({ kind: 'oracle_input', oracle: 'tenancy_canary', input: seed(extra) })
  assert.ok(out.applied)
  assert.ok(out.mutated.kind === 'oracle_input')
  const input = out.mutated.input as unknown as TenancyCanaryInput
  return sightingOf(withAbsentControls(input, absentReply))
}
const vetoed = (mutate: Mutate, label: string): void => {
  const v = judge(mutate)
  assert.equal(v.confirmed, false, label)
  assert.equal(v.rejectedBy, 'anon_refusal_differs_from_absent', label)
}

test('@kernel P0 9d364fe007 FP: a record leaf rendered beside an anonymous error keeps the veto', () => {
  for (const variant of R305_BE_VARIANTS.renderRecordBesideAnonError)
    vetoed(R305_BE_FACTORIES.renderRecordBesideAnonError(variant), variant)
})

test('@kernel P0 9d364fe007 FP: cents, a compact amount, an accent and a renamed flag keep the veto', () => {
  for (const more of [
    { cents: 123456750 },
    { at: 1773050400 },
    { at: 1773050400000 },
    { price: '$1.2M' },
    { rounded: 8001 },
    { rounded: 100 },
    { heading: 'Quàrterly' },
    { link: 'https://quarterly.example.test/' },
    { past_due: true, login_url: '/login' },
  ])
    vetoed(softReplyBeside({ error: 'Please sign in', ...more }), JSON.stringify(more))
})

test('@kernel P0 9d364fe007 TP: a refusal with its own links, numbers and flags still confirms', () => {
  for (const reply of [
    { error: 'Please sign in', login_url: '/login', retry_after: 30 },
    { error: 'Please sign in', login_url: `${ORIGIN}/login?next=${encodeURIComponent(PATH)}` },
    { error: 'Something went wrong', message: 'Try later', help: 'https://docs.example.test/e/77' },
    { error: 'Please sign in', authenticated: false, login_url: '/login' },
  ]) {
    const v = judge(softReplyBeside(reply), {}, reply)
    assert.equal(v.confirmed, true, `${JSON.stringify(reply)}: ${v.reason}`)
  }
})

test('@kernel P0 9d364fe007 FP: units, zoneless times, joined names and 0/1 flags keep the veto', () => {
  const error = 'Please sign in'
  const login_url = '/login'
  const cases: readonly (readonly [object, object])[] = [
    [{ sum: '2,468.50 USD' }, { error, price: 2469 }],
    [{ sum: '2,468.50 USD' }, { error, price_minor: 246850 }],
    [{ sum: '-2,468.50 USD' }, { error: 'Pay USD2,469 in 30 days', login_url }],
    [{ sum: 2468.5 }, { error: 'Sign in within 30 days to pay $2,469', login_url }],
    [{ sent: '2025-07-09 10:00:00' }, { error, at: 1752055200 }],
    [{ sent: '2025-07-09T10:00:00' }, { error, at: 1752055200000 }],
    [{ sent: '2025-07-09 12:00:00 +02:00' }, { error, at: 1752055200 }],
    [{ sent: '2025-07-09T12:00:00+02:00' }, { error, at: 1752055200 }],
    [{ sent: 'Wed, 09 Jul 2025 10:00:00 GMT' }, { error, at: 1752055200 }],
    [{ sent: 1752055200 }, { error, link: '/calendar/2025/07/09' }],
    [{ sent: '2025-07-09' }, { error, link: '/archive/20250709' }],
    [{ name: 'Acme Corp' }, { error, logo: '/logos/acmecorp.png' }],
    [{ handle: 'acmecorp' }, { error: 'Sign in to view Acme Corp', login_url }],
    [{ name: 'München Nord' }, { error, link: 'https://münchen.example.test/' }],
    [{}, { error, late: 1 }],
    [{ paid: 0 }, { error, settled: false, login_url }],
  ]
  for (const [extra, reply] of cases) {
    const v = judge(softReplyBeside(reply), extra)
    const label = JSON.stringify([extra, reply])
    assert.equal(v.confirmed, false, label)
    assert.equal(v.rejectedBy, 'anon_refusal_differs_from_absent', label)
  }
})

test('@kernel P0 9d364fe007 TP: units, dates and ids in the record leave an unrelated refusal scoped out', () => {
  const extra = {
    sum: '2,468.50 USD',
    sent: '2025-07-09 10:00:00',
    ref: '12345678-1234-4123-8123-123456789012',
    note: 'Meeting 2025-07-09 at 10:45',
  }
  for (const reply of [
    { error: 'Please sign in', login_url: '/login', retry_after: 30 },
    { error: 'Please sign in', ts: 1773060000 },
  ]) {
    const v = judge(softReplyBeside(reply), extra, reply)
    assert.equal(v.confirmed, true, `${JSON.stringify(reply)}: ${v.reason}`)
  }
})

test('@kernel P0 edc5bfe33e28: a target id left beside the swapped slot of both absent controls keeps the veto', () => {
  const subject = { kind: 'oracle_input', oracle: 'tenancy_canary', input: seed() } as const
  const judged = (mutate: Mutate): Sighting => {
    const twin = mutate(subject)
    assert.ok(twin.applied && twin.mutated.kind === 'oracle_input')
    return sightingOf(twin.mutated.input as unknown as TenancyCanaryInput)
  }
  const clean = judged(withAbsentTrio(() => ({ 'x-api-version': '2025-07' })))
  assert.equal(clean.confirmed, true, clean.reason)
  for (const v of R305_BE_VARIANTS.nameTargetInAbsentControls)
    assert.equal(
      judged(R305_BE_FACTORIES.nameTargetInAbsentControls(v)).rejectedBy,
      'absent_control_custody_invalid',
      v,
    )
})
