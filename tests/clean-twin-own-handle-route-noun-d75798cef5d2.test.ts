/**
 * @kernel R3-05 rule 8 closed loop for P0s kernel-r305-p56-3b-grant-wor-85fb21252101-p0-1f057aae46 and -p0-3544cf9822: a
 * write whose path held the writer's own handle lost its grant route word, so a membership write that seats the prober no
 * longer vetoed. Only a safe read keeps an own-handle segment whole, and only a handle that is no membership noun.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { R305_CB_WRITE_ID } from '../scripts/lib/clean-twin-mutators-r305-cb-own-handle-route-noun-d75798cef5d2.mts'
import type { TenancyCanaryExchange, TenancyCanaryInput } from '../src/server/kernel/index.ts'
import { evaluateAnonymousPrivateRead } from '../src/server/kernel/oracles/missing-authentication-unauth-read.ts'
import {
  evaluateTenancyHandleSquat,
  type SequentialPredictionInput,
} from '../src/server/kernel/oracles/tenancy-handle-squat.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { isGrantRouteWord } from '../src/server/kernel/support/tenancy-third-party-reach.ts'
import { anonymousReadRound, stampedAnonymousRound } from './helpers/anonymous-read-round.ts'
import { corpusTenancyInput } from './helpers/ep-corpus-tenancy-input.ts'
import { pinnedCase } from './helpers/pinned-case-variant.ts'
import { mapTenancyExchanges } from './helpers/tenancy-exchange-map.ts'

const PINS = [
  'r305-own-handle-route-noun-d75798cef5d2-fp',
  'r305-own-handle-nonterminal-d75798cef5d2-fp',
  'r305-review-own-handle-noun-link-read-d75798cef5d2-fp',
]
const POINTS = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  v => mutatorCategoryOf(v.name) === 'r305_cb_own_handle_route_noun',
)
type Verdict = { confirmed: boolean; rejectedBy?: string | null; reason?: string }
const vetoes = (label: string, v: Verdict): void => {
  assert.equal(v.confirmed, false, `${label}: confirmed`)
  assert.equal(v.rejectedBy, 'intervening_share_or_grant', `${label}: ${v.reason}`)
}
const confirms = (label: string, v: Verdict): void =>
  assert.equal(v.confirmed, true, `${label}: ${v.reason}`)
/** The handle squat never confirms (FP-07): past every veto, the round leaves the policy open. */
const staysOpen = (label: string, v: Verdict): void =>
  assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.reason}`)

test('clean twin Family CB: every variant vetoes, and confirms once the write names no membership route', () => {
  assert.equal(POINTS.length, 3)
  for (const seed of [stampedAnonymousRound(), anonymousReadRound()]) {
    confirms('seed', evaluateAnonymousPrivateRead(seed))
    for (const { variant, mutate } of POINTS) {
      const r = mutate({ kind: 'oracle_input', oracle: 'tenancy_canary', input: seed })
      assert.ok(r.applied && r.mutated.kind === 'oracle_input', String(variant))
      const input = r.mutated.input as TenancyCanaryInput
      vetoes(String(variant), evaluateAnonymousPrivateRead(input))
      const plain = mapTenancyExchanges(input, x =>
        x.exchangeId === R305_CB_WRITE_ID ? { ...x, path: '/drafts/7' } : x,
      )
      confirms(`${variant} on a plain route`, evaluateAnonymousPrivateRead(plain))
    }
  }
})

for (const pin of PINS)
  test(`FP pin: ${pin} vetoes`, () => {
    vetoes(pin, evaluateAnonymousPrivateRead(corpusTenancyInput(pinnedCase(pin))))
  })

const CANARY = 'kovo_tc_W4nB8qT2xK6vR9mZ3pL7dH5jF1'
const ORDER = '/api/orders/8842'
type Actor = { persona: string; tenant: string; role: string }
const PROBER: Actor = { persona: 'member_a', tenant: 'tenant-a', role: 'member' }
const OWNER: Actor = { persona: 'owner_b', tenant: 'tenant-b', role: 'owner' }
const OUTSIDER: Actor = { persona: 'outsider_c', tenant: 'tenant-c', role: 'member' }
const JSON_HDR = { 'content-type': 'application/json' }
const hop = (
  exchangeId: string,
  at: number,
  { persona, tenant, role }: Actor,
  over: Partial<TenancyCanaryExchange>,
): TenancyCanaryExchange => ({
  exchangeId,
  ...{ seq: at, factLogSeq: at, sentOrder: 2 * at, doneOrder: 2 * at + 1 },
  ...{ origin: 'http://127.0.0.1:4471', method: 'GET', path: ORDER, status: 200 },
  responseHeaders: JSON_HDR,
  ...{ actorPersona: persona, actorTenant: tenant, actorRole: role },
  ...over,
  requestHeaders: { authorization: `Bearer tok-${tenant}-48r`, ...over.requestHeaders },
})
const absent = { status: 404, responseJson: { error: 'not_found' } }
const record = { id: 8842, note: CANARY }
/** A predicted-handle round of `owner` in which `by` sends one more hop before the prober's read. */
const squat = (owner: Actor, by: Actor, method: string, path: string) => {
  const input: SequentialPredictionInput = {
    witness: 'sequential_prediction',
    ...{ handle: '8842', victimCanary: CANARY },
    hostMintLedger: [
      {
        ...{ canary: CANARY, ownerPersona: owner.persona, ownerTenant: owner.tenant },
        ...{ purpose: 'victim_seed', mintedInExchangeId: 'setup' },
      },
    ],
    commitExchange: hop('commit', 1, PROBER, absent),
    victimSetupExchange: hop('setup', 2, owner, {
      ...{ method: 'POST', path: '/api/orders', status: 201, responseJson: record },
      requestHeaders: JSON_HDR,
      requestBody: { note: CANARY },
    }),
    probeExchange: hop('probe', 4, PROBER, { responseJson: record }),
    controlExchange: hop('control', 5, OUTSIDER, absent),
    transcript: [
      hop('between', 3, by, {
        ...{ method, path, responseJson: { state: 'active' } },
        ...(method === 'GET' ? {} : { requestHeaders: JSON_HDR, requestBody: { state: 'active' } }),
      }),
    ],
    priorRunGrants: [],
    originQuiesceProof: {
      kind: 'broker_origin_quiesced',
      ...{ epochStart: 10, epochEnd: 11, ownMutatingExchanges: 1 },
      ...{ foreignMutationsInWindow: 0, uncertainEpoch: false },
    },
  }
  return evaluateTenancyHandleSquat(input)
}

test('the reported rounds: a membership write under an own handle vetoes the handle squat', () => {
  const role = { ...OWNER, persona: 'project_member' }
  const slug = { ...OWNER, tenant: 'workspace-members' }
  vetoes('persona is the route noun', squat(role, role, 'PATCH', '/api/project_member/7'))
  vetoes('tenant is the route noun', squat(slug, slug, 'PATCH', '/api/workspace-members/7'))
  vetoes('action verb in a read', squat(role, role, 'GET', '/api/project_member/add/9'))
  vetoes('self-join', squat(OWNER, PROBER, 'PUT', `${ORDER}/member_a/status`))
  staysOpen('plain owner write', squat(role, role, 'PATCH', '/api/drafts/7'))
})

test('R3-05 review: a link read under a handle that is a membership noun vetoes the handle squat', () => {
  const persona = { ...PROBER, persona: 'project_member' }
  const tenant = { ...PROBER, tenant: 'workspace-members' }
  for (const link of ['Zk3Qx9Lw7Rt2Vb8N', 'K7QP2M', 'confirm/qwertyuiop']) {
    vetoes(`persona ${link}`, squat(OWNER, persona, 'GET', `/api/project_member/${link}`))
    vetoes(`tenant ${link}`, squat(OWNER, tenant, 'GET', `/api/workspace-members/${link}`))
  }
})

test('TP twin: a safe read under an own handle never vetoes the handle squat', () => {
  const owner = { ...OWNER, persona: 'member_b' }
  staysOpen('owner', squat(owner, owner, 'GET', '/api/member_b/items'))
  staysOpen('prober', squat(OWNER, PROBER, 'GET', '/api/member_a/items'))
  const read = hop('read', 1, PROBER, { path: '/api/member_a/items' })
  const fact = buildOracleFactGraph([read]).exchangesById.get(oracleFactId(read))!
  assert.equal(isGrantRouteWord(fact, fact.pathAndQuery), false)
  assert.equal(isGrantRouteWord({ ...fact, method: 'POST' }, fact.pathAndQuery), true)
})
