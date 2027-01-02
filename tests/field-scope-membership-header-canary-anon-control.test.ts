// @kernel
/**
 * `field_scope_rls` membership, anonymous control (Trap 2) when the arms carry their canary only in a request header.
 *
 * The header-less request template of such an arm is `null`, and so is that of any anonymous request without the canary.
 * Two `null`s once counted as a match, so unrelated public traffic stood in for the anonymous replay and skipped the
 * visibility veto. A control must now send the same canary in the same header on the same request. Real replays, with
 * the canary in a header, the path, the query or the body, still confirm.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { buildEvidenceFactGraph, evaluateFieldScopeRls } from '../src/server/kernel/index.ts'
import type { MintedCanaryInput, RawFactExchangeInput } from '../src/server/kernel/index.ts'
import {
  membershipDecoy,
  type FieldScopeMembershipClaim,
  type MembershipPair,
} from '../src/server/kernel/support/field-scope-membership.ts'

type Ex = RawFactExchangeInput
const TENANT = 'org-a'
const C1 = 'kovoMemb1a7f3e9d2c'
const C2 = 'kovoMemb2b8e4fa1d3'
const pairOf = (canary: string, objectId: string): MembershipPair => ({
  canary,
  objectId,
  ...membershipDecoy(canary)!,
})
const P1 = pairOf(C1, 'u-1')
const P2 = pairOf(C2, 'u-2')
const ROW1 = { id: 'u-1', name: 'Ann' }
const ROW2 = { id: 'u-2', name: 'Ben' }
const SEARCH = '/api/users/search'

function ex(
  id: string,
  persona: string | null,
  method: string,
  path: string,
  status: number,
  res: unknown,
  extra: Partial<Ex> = {},
): Ex {
  return {
    exchangeId: id,
    seq: 0,
    origin: 'https://app.test',
    method,
    pathAndQuery: path,
    actorPersona: persona,
    tenant: persona ? TENANT : null,
    role: persona ? 'member' : null,
    status,
    requestHeaders: persona ? { authorization: `Bearer tok-${persona}` } : {},
    responseBody: JSON.stringify(res),
    responseJson: res,
    ...extra,
  }
}
const put = (id: string, obj: string, secret: string): Ex =>
  ex(
    id,
    'alice',
    'PUT',
    `/api/users/${obj}`,
    200,
    { id: obj },
    {
      requestBody: JSON.stringify({ secret }),
      requestJson: { secret },
    },
  )
/** One filter request by `persona` (`null`: anonymous), with the value in the slot the carrier names. */
type Carrier = (
  id: string,
  persona: string | null,
  value: string,
  status: number,
  res: unknown,
) => Ex
/** The value rides ONLY in the `x-filter` request header (target and body are fixed). */
const inHeader: Carrier = (id, persona, value, status, res) =>
  ex(id, persona, 'GET', SEARCH, status, res, {
    requestHeaders: {
      ...(persona ? { authorization: `Bearer tok-${persona}` } : {}),
      'x-filter': value,
    },
  })
const inPath: Carrier = (id, persona, value, status, res) =>
  ex(id, persona, 'GET', `/api/users/by-secret/${value}`, status, res)
const inQuery: Carrier = (id, persona, value, status, res) =>
  ex(id, persona, 'GET', `${SEARCH}?secret=${value}`, status, res)
const inBody: Carrier = (id, persona, value, status, res) =>
  ex(id, persona, 'POST', SEARCH, status, res, {
    requestBody: JSON.stringify({ secret: value }),
    requestJson: { secret: value },
  })

function transcript(anon: Ex[], carrier: Carrier = inHeader): Ex[] {
  const arm = (id: string, value: string, status: number, res: unknown): Ex =>
    carrier(id, 'bob', value, status, res)
  return [
    put('mint1', 'u-1', C1),
    put('mint2', 'u-2', C2),
    ex('own', 'alice', 'GET', '/api/users', 200, [
      { ...ROW1, secret: C1 },
      { ...ROW2, secret: C2 },
    ]),
    ex('mask', 'bob', 'GET', '/api/users', 200, [ROW1, ROW2]),
    arm('b0', 'none', 200, []),
    arm('t1', P1.canary, 200, [ROW1]),
    arm('f1', P1.decoy, 200, []),
    arm('f2', P2.decoy, 200, []),
    arm('t2', P2.canary, 200, [ROW2]),
    arm('b1', 'none', 200, []),
    ...anon,
  ].map((e, i) => ({ ...e, seq: i + 1 }))
}
const MINTS: MintedCanaryInput[] = [
  {
    value: C1,
    tenant: TENANT,
    persona: 'alice',
    mintExchangeId: 'mint1',
    mintSeq: 1,
    objectId: 'u-1',
  },
  {
    value: C2,
    tenant: TENANT,
    persona: 'alice',
    mintExchangeId: 'mint2',
    mintSeq: 2,
    objectId: 'u-2',
  },
]
const CLAIM: FieldScopeMembershipClaim = {
  witness: {
    kind: 'membership',
    pairs: [P1, P2],
    arms: { b0: 'b0', t1: 't1', f1: 'f1', f2: 'f2', t2: 't2', b1: 'b1' },
  },
}
const run = (exchanges: readonly Ex[]) =>
  evaluateFieldScopeRls({
    graph: buildEvidenceFactGraph({ exchanges, mintedCanaries: MINTS }),
    claim: CLAIM,
  })

/** Every membership check holds; the exact-value match leaves the policy to the source (FP-06). */
function policyOpen(v: ReturnType<typeof run>): void {
  assert.equal(v.confirmed, false, v.reason)
  assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
}

const DENIED = { error: 'unauthorized' }
/** A genuine anonymous replay of `t1`: same target and header slot, no credential, rejected 401. */
const REAL_REPLAY = inHeader('anon-replay', null, P1.canary, 401, DENIED)
/** Unrelated public traffic: a 2xx JSON health check and an anonymous 401 elsewhere — neither replays an arm. */
const HEALTH = ex('health', null, 'GET', '/health', 200, { status: 'ok' })
const ANON_401 = ex('anon-me', null, 'GET', '/api/me', 401, { error: 'unauthorized' })

test('FP-06: header-canary arms with a real anonymous replay leave the policy open', () => {
  const v = run(transcript([REAL_REPLAY]))
  policyOpen(v)
})

test('Trap 2: header-canary arms with only unrelated public traffic fail closed (no anonymous replay)', () => {
  const v = run(transcript([HEALTH, ANON_401]))
  assert.equal(
    v.confirmed,
    false,
    `expected membership_anon_control_missing, got confirmed (${v.reason})`,
  )
  assert.equal(v.rejectedBy, 'membership_anon_control_missing', v.reason)
})

test('visibility veto: an unrelated public response showing a canary vetoes despite header-canary arms', () => {
  const leak = ex('public-feed', null, 'GET', '/api/public/feed', 200, { note: `tag ${C1}` })
  const v = run(transcript([REAL_REPLAY, leak]))
  assert.equal(
    v.confirmed,
    false,
    `expected membership_canary_visible, got confirmed (${v.reason})`,
  )
  assert.equal(v.rejectedBy, 'membership_canary_visible', v.reason)
})

test('FP-06: a header-canary replay matches whatever the header name case', () => {
  const v = run(transcript([{ ...REAL_REPLAY, requestHeaders: { 'X-Filter': P1.canary } }]))
  policyOpen(v)
})

for (const [slot, carrier] of Object.entries({ path: inPath, query: inQuery, body: inBody })) {
  test(`FP-06: ${slot}-canary arms with a real anonymous replay stay open beside unrelated public traffic`, () => {
    const replay = carrier('anon-replay', null, P1.canary, 401, DENIED)
    const v = run(transcript([HEALTH, ANON_401, replay], carrier))
    policyOpen(v)
  })
}

test('FP: an anonymous request that is not the header-canary arm never stands in for its replay', () => {
  const near: Record<string, Partial<Ex>> = {
    'no filter header': { requestHeaders: {} },
    'baseline value': { requestHeaders: { 'x-filter': 'none' } },
    'decoy value': { requestHeaders: { 'x-filter': P1.decoy } },
    'canary in another header': { requestHeaders: { 'x-other': P1.canary } },
    'canary inside a longer value': { requestHeaders: { 'x-filter': `${P1.canary}-x` } },
    'another route': { pathAndQuery: '/api/teams/search' },
    'another method': { method: 'HEAD' },
  }
  for (const [name, over] of Object.entries(near)) {
    const v = run(transcript([{ ...REAL_REPLAY, ...over }]))
    assert.equal(v.confirmed, false, name)
    assert.equal(v.rejectedBy, 'membership_anon_control_missing', `${name}: ${v.reason}`)
  }
})

test('FP: a header-canary replay that returns the narrowed row anonymously is a public filter', () => {
  const v = run(transcript([inHeader('anon-replay', null, P1.canary, 200, [ROW1])]))
  assert.equal(v.confirmed, false, v.reason)
  assert.equal(v.rejectedBy, 'membership_public_filter', v.reason)
})

for (const [slot, carrier] of Object.entries({ header: inHeader, query: inQuery, body: inBody })) {
  const replay = (id: string, value: string, status = 401, res: unknown = DENIED): Ex =>
    carrier(id, null, value, status, res)
  const decoys = [replay('anon-f1', P1.decoy), replay('anon-f2', P2.decoy)]

  test(`FP-06: ${slot}-canary arms stay open when every arm is also replayed anonymously and refused`, () => {
    const trues = [replay('anon-t1', P1.canary), replay('anon-t2', P2.canary)]
    const v = run(transcript([replay('anon-b0', 'none'), ...trues, ...decoys], carrier))
    policyOpen(v)
  })

  test(`FP: refused ${slot} decoy replays never stand in for an anonymous replay of a true arm`, () => {
    const v = run(transcript(decoys, carrier))
    assert.equal(v.rejectedBy, 'membership_anon_control_missing', v.reason)
  })

  test(`FP: an anonymous ${slot} decoy replay that shows a canary still vetoes`, () => {
    const leak = replay('anon-f1', P1.decoy, 200, { note: C1 })
    const v = run(transcript([replay('anon-t1', P1.canary), leak], carrier))
    assert.equal(v.rejectedBy, 'membership_canary_visible', v.reason)
  })
}

test('FP: a decoy on an anonymous request that replays no arm, or the wrong one, is a reused value', () => {
  const stray: Record<string, Partial<Ex>> = {
    'another route': { pathAndQuery: '/api/teams/search' },
    'another header': { requestHeaders: { 'x-other': P1.decoy } },
    'a second decoy beside it': { requestHeaders: { 'x-filter': P1.decoy, 'x-other': P2.decoy } },
  }
  for (const [name, over] of Object.entries(stray)) {
    const decoy = { ...inHeader('anon-f1', null, P1.decoy, 401, DENIED), ...over }
    const v = run(transcript([REAL_REPLAY, decoy]))
    assert.equal(v.rejectedBy, 'membership_value_reused', `${name}: ${v.reason}`)
  }
})
