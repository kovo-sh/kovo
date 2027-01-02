/**
 * @kernel R3-05 rule 8 closed loop for P0 kernel-r305-p55-1b-share-gra-2b6fd6106b52-p0-b12108079b: a share form that lands
 * one field and refuses another was read as wholly refused, so the grant it made no longer vetoed. Every submitted field
 * must be refused or served back unlanded.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { R305_BZ_SHARE_ID } from '../scripts/lib/clean-twin-mutators-r305-bz-partial-landing-form-9fd3122b77d6.mts'
import type { TenancyCanaryExchange, TenancyCanaryInput } from '../src/server/kernel/index.ts'
import { evaluateAnonymousPrivateRead } from '../src/server/kernel/oracles/missing-authentication-unauth-read.ts'
import {
  evaluateTenancyHandleSquat,
  type SequentialPredictionInput,
} from '../src/server/kernel/oracles/tenancy-handle-squat.ts'
import { anonymousReadRound, stampedAnonymousRound } from './helpers/anonymous-read-round.ts'
import { corpusTenancyInput } from './helpers/ep-corpus-tenancy-input.ts'
import { pinnedCase } from './helpers/pinned-case-variant.ts'
import { mapTenancyExchanges } from './helpers/tenancy-exchange-map.ts'

const PIN = 'r305-share-form-partial-landing-9fd3122b77d6-fp'
const CHOICE_PIN = 'r305-share-form-choice-as-sent-9fd3122b77d6-fp'
const POINTS = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  v => mutatorCategoryOf(v.name) === 'r305_bz_partial_landing_form',
)
const mutant = (variant: string, input: TenancyCanaryInput): TenancyCanaryInput => {
  const point = POINTS.find(p => p.variant === variant)
  assert.ok(point, variant)
  const r = point.mutate({ kind: 'oracle_input', oracle: 'tenancy_canary', input })
  assert.ok(r.applied && r.mutated.kind === 'oracle_input', variant)
  return r.mutated.input as TenancyCanaryInput
}
const vetoes = (label: string, i: TenancyCanaryInput): void => {
  const v = evaluateAnonymousPrivateRead(i)
  assert.equal(v.confirmed, false, `${label}: confirmed`)
  assert.equal(v.rejectedBy, 'intervening_share_or_grant', `${label}: ${v.reason}`)
}
const confirms = (label: string, i: TenancyCanaryInput): void => {
  const v = evaluateAnonymousPrivateRead(i)
  assert.equal(v.confirmed, true, `${label}: ${v.reason}`)
}
const page = (action: string, controls: string): string =>
  `<!doctype html><html><body><form method="post" action="${action}">${controls}` +
  '<button type="submit" name="op" value="send">Send</button></form></body></html>'
/** `i` with its share form sent and answered as given. */
const answered = (i: TenancyCanaryInput, requestBody: string, controls: string) =>
  mapTenancyExchanges(i, x =>
    x.exchangeId === R305_BZ_SHARE_ID
      ? { ...x, requestBody, responseBody: page(x.path, controls) }
      : x,
  )

const REFUSED = '<input type="text" name="editor" value="nobody.example" aria-invalid="true">'
const ROLE = '<select name="role"><option value="read" selected>Read</option></select>'
const NOTE = '<textarea name="note"></textarea>'
const TOKEN = '<input type="hidden" name="csrf" value="rotated">'

test('clean twin Family BZ: every variant vetoes on stamped and unstamped rounds', () => {
  assert.equal(POINTS.length, 13)
  for (const seed of [stampedAnonymousRound(), anonymousReadRound()]) {
    confirms('seed', seed)
    for (const { variant } of POINTS) vetoes(String(variant), mutant(String(variant), seed))
  }
})

test('TP twin: a form whose every field is refused or served back unlanded still confirms', () => {
  const base = mutant('reset_text', stampedAnonymousRound())
  const viewer = '<input type="text" name="viewer" value="no-one.example" aria-invalid="true">'
  const sent = 'csrf=first&editor=nobody.example&role=read&note=&op=send'
  confirms('one recipient beside its settings', answered(base, sent, TOKEN + REFUSED + ROLE + NOTE))
  confirms(
    'both recipients refused',
    answered(base, `viewer=no-one.example&${sent}`, TOKEN + viewer + REFUSED + ROLE + NOTE),
  )
})

test('FP pin: the recorded partial landing vetoes', () => {
  vetoes(PIN, corpusTenancyInput(pinnedCase(PIN)))
})

test('FP pin (review): a choice that landed is served back as sent and vetoes', () => {
  vetoes(CHOICE_PIN, corpusTenancyInput(pinnedCase(CHOICE_PIN)))
})

test('FP (review): no field beside a refused one is cleared by being served back as sent', () => {
  const base = mutant('reset_text', stampedAnonymousRound())
  const fields: readonly (readonly [string, string])[] = [
    ['public=on', '<input type="checkbox" name="public" checked>'],
    ['viewer=member_b', '<select name="viewer"><option value="member_b">B</option></select>'],
    ['viewer=member_b', '<input type="hidden" name="viewer" value="member_b">'],
    ['visibility=public', '<input type="hidden" name="visibility" value="private">'],
    ['access=link', '<select name="access"><option value="link">Link</option></select>'],
    ['role=anyone', '<select name="role"><option value="anyone">Anyone</option></select>'],
    ['audience=', '<select name="audience"><option value="">Everyone</option></select>'],
    ['publish=', '<button name="publish">Publish</button>'],
  ]
  for (const [sent, control] of fields)
    vetoes(`${sent} ${control}`, answered(base, `${sent}&editor=nobody.example`, control + REFUSED))
  const buttons = '<button name="op" value="copy">Copy</button>' // beside the page's own `op=send`
  vetoes('one of two buttons', answered(base, 'op=copy&editor=nobody.example', buttons + REFUSED))
})

test('FP (review): a grant in the query of a refused form vetoes', () => {
  const base = mutant('reset_text', stampedAnonymousRound())
  const at = (query: string) =>
    mapTenancyExchanges(base, x => {
      if (x.exchangeId !== R305_BZ_SHARE_ID) return x
      const path = x.path + query
      return { ...x, path, requestBody: 'editor=nobody.example', responseBody: page(path, REFUSED) }
    })
  confirms('no query', at(''))
  vetoes('query recipient', at('?viewer=anyone'))
})

const CANARY = 'kovo_tc_W4nB8qT2xK6vR9mZ3pL7dH5jF1'
const ORDER = '/api/orders/8842'
const ACTORS = {
  member_a: { actorTenant: 'tenant-a', actorRole: 'member' },
  owner_b: { actorTenant: 'tenant-b', actorRole: 'owner' },
  outsider_c: { actorTenant: 'tenant-c', actorRole: 'member' },
} as const
const hop = (
  exchangeId: string,
  at: number,
  actorPersona: keyof typeof ACTORS,
  over: Partial<TenancyCanaryExchange>,
): TenancyCanaryExchange => ({
  exchangeId,
  ...{ seq: at, factLogSeq: at, sentOrder: 2 * at, doneOrder: 2 * at + 1 },
  ...{ origin: 'http://127.0.0.1:4471', method: 'GET', path: ORDER, status: 200 },
  responseHeaders: { 'content-type': 'application/json' },
  ...{ actorPersona, ...ACTORS[actorPersona] },
  ...over,
  requestHeaders: { authorization: `Bearer tok-${actorPersona}-48r`, ...over.requestHeaders },
})
const absent = { status: 404, responseJson: { error: 'not_found' } }
const record = { id: 8842, note: CANARY }
/** A predicted-handle round whose owner posts a two-recipient share form before the prober reads. */
const squat = (controls: string): SequentialPredictionInput => ({
  witness: 'sequential_prediction',
  ...{ handle: '8842', victimCanary: CANARY },
  hostMintLedger: [
    {
      ...{ canary: CANARY, ownerPersona: 'owner_b', ownerTenant: 'tenant-b' },
      ...{ purpose: 'victim_seed', mintedInExchangeId: 'setup' },
    },
  ],
  commitExchange: hop('commit', 1, 'member_a', absent),
  victimSetupExchange: hop('setup', 2, 'owner_b', {
    ...{ method: 'POST', path: '/api/orders', status: 201, responseJson: record },
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: { note: CANARY },
  }),
  probeExchange: hop('probe', 4, 'member_a', { responseJson: record }),
  controlExchange: hop('control', 5, 'outsider_c', absent),
  transcript: [
    hop('share', 3, 'owner_b', {
      ...{ method: 'POST', path: `${ORDER}/share` },
      requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' },
      requestBody: 'viewer=member_a&editor=nobody.example',
      responseHeaders: { 'content-type': 'text/html' },
      responseBody: page(`${ORDER}/share`, controls),
    }),
  ],
  priorRunGrants: [],
  originQuiesceProof: {
    kind: 'broker_origin_quiesced',
    ...{ epochStart: 10, epochEnd: 11, ownMutatingExchanges: 1 },
    ...{ foreignMutationsInWindow: 0, uncertainEpoch: false },
  },
})

test('the reported round: a grant to the prober beside a refused recipient vetoes the handle squat', () => {
  const landed = evaluateTenancyHandleSquat(
    squat(`<input type="text" name="viewer" value="">${REFUSED}`),
  )
  assert.equal(landed.confirmed, false)
  assert.equal(landed.rejectedBy, 'intervening_share_or_grant', landed.reason)
  const refused = evaluateTenancyHandleSquat(
    squat(`<input type="text" name="viewer" value="member_a" aria-invalid="true">${REFUSED}`),
  )
  assert.equal(refused.rejectedBy, 'effect_policy_open', refused.reason)
})
