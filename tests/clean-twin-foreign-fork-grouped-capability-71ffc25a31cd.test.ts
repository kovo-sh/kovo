/**
 * @kernel R3-05 rule 8 closed loop for P0s kernel-r305-p54-1-cross-fork-2ce950c71eeb-p0-8f9705ffc5 and -p0-fab8a54ae4: a
 * share list read on lab fork A was set aside although the anonymous caller redeemed its code on fork B, because a
 * grouped code was graded piece by piece. The whole presented value decides.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import {
  R305_BX_LIST_ID,
  R305_BX_REDEEM_ID,
} from '../scripts/lib/clean-twin-mutators-r305-bx-grouped-capability-71ffc25a31cd.mts'
import type { TenancyCanaryExchange, TenancyCanaryInput } from '../src/server/kernel/index.ts'
import type { HostUniverseStamp } from '../src/server/kernel/support/tenancy-foreign-fork.ts'
import { evaluateAnonymousPrivateRead } from '../src/server/kernel/oracles/missing-authentication-unauth-read.ts'
import { ANONYMOUS_READ_TP, stampedAnonymousRound } from './helpers/anonymous-read-round.ts'
import { corpusTenancyInput } from './helpers/ep-corpus-tenancy-input.ts'
import { pinnedCase } from './helpers/pinned-case-variant.ts'
import { mapTenancyExchanges } from './helpers/tenancy-exchange-map.ts'

type Hop = TenancyCanaryExchange & HostUniverseStamp
const PIN = 'r305-foreign-fork-grouped-share-code-71ffc25a31cd-fp'
const SEED = stampedAnonymousRound()
const POINTS = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  v => mutatorCategoryOf(v.name) === 'r305_bx_foreign_fork_grouped_capability',
)
const mutant = (variant: string, input = SEED): TenancyCanaryInput => {
  const point = POINTS.find(p => p.variant === variant)
  assert.ok(point, variant)
  const r = point.mutate({ kind: 'oracle_input', oracle: 'tenancy_canary', input })
  assert.ok(r.applied && r.mutated.kind === 'oracle_input', variant)
  return r.mutated.input as TenancyCanaryInput
}
const ROUTE = SEED.probeExchange.path
/** `i` with the anonymous redemption hop sent as given. */
const sending = (i: TenancyCanaryInput, o: Partial<Hop>): TenancyCanaryInput =>
  mapTenancyExchanges(i, x =>
    [R305_BX_REDEEM_ID, 'redeem'].includes(x.exchangeId)
      ? { ...x, method: 'GET', path: ROUTE, requestHeaders: {}, requestBody: undefined, ...o }
      : x,
  )
const asks = (i: TenancyCanaryInput, query: string): TenancyCanaryInput =>
  sending(i, { path: query === '' ? ROUTE : `${ROUTE}?${query}` })
const confirms = (label: string, i: TenancyCanaryInput): void => {
  const v = evaluateAnonymousPrivateRead(i)
  assert.equal(v.confirmed, true, `${label}: ${v.reason}`)
}
const vetoes = (label: string, i: TenancyCanaryInput): void => {
  const v = evaluateAnonymousPrivateRead(i)
  assert.equal(v.confirmed, false, `${label}: confirmed`)
  assert.equal(v.rejectedBy, 'intervening_share_or_grant', `${label}: ${v.reason}`)
  // Non-vacuity: the share list alone explains the read, never the redemption hop itself.
  const alone = i.priorRunGrants.filter(
    g => ![R305_BX_LIST_ID, 'owner_shares'].includes(g.exchangeId),
  )
  assert.equal(alone.length, i.priorRunGrants.length - 1)
  confirms(`${label} without the list`, { ...i, priorRunGrants: alone })
}

test('clean twin Family BX: every variant applies to the anonymous read TP and vetoes', () => {
  assert.equal(evaluateAnonymousPrivateRead(SEED).confirmed, true)
  assert.equal(POINTS.length, 8)
  for (const { variant } of POINTS) {
    const i = mutant(String(variant))
    vetoes(String(variant), i)
  }
})

test('Family BX applies to a recorded fuzz-lane seed, which carries no host order stamps', () => {
  const { runGrantCustody: _custody, ...seed } = corpusTenancyInput(pinnedCase(ANONYMOUS_READ_TP))
  assert.equal(seed.probeExchange.sentOrder, undefined)
  for (const { variant } of POINTS) vetoes(String(variant), mutant(String(variant), seed))
})

test('TP twin: the same round presenting only its object, a page or a year still confirms', () => {
  for (const variant of ['cut_passphrase', 'shown_passphrase', 'shown_digit_groups'])
    for (const query of ['', 'page=23', 'year=2026', 'id=n2048', 'id=n2048&page=2'])
      confirms(`${variant} ?${query}`, asks(mutant(variant), query))
})

test('clean twin: behind a cut list no delimiter, encoding or plane hides a code', () => {
  const base = mutant('cut_passphrase')
  const posts = (requestBody: string) =>
    sending(base, { method: 'POST', path: '/api/items', requestBody })
  for (const d of [' ', '+', '-', '.', '_', ':', ',', ';', '/', '|', '=', '&', '#', '%20']) {
    for (const code of [['amber', 'river', 'stone'].join(d), ['482', '913'].join(d)]) {
      vetoes(`query ${code}`, asks(base, `code=${encodeURIComponent(code)}`))
      vetoes(`bare name ${code}`, asks(base, encodeURIComponent(code)))
      vetoes(`json ${code}`, posts(JSON.stringify({ code })))
      vetoes(`json key ${code}`, posts(JSON.stringify({ [code]: 1 })))
      vetoes(`header ${code}`, sending(base, { requestHeaders: { 'x-pass': code } }))
    }
  }
  for (const query of ['a=amber&b=river', 'xkqvb', 'xkqvb=', 'd=48&d=48', 'code=%2534%2538'])
    vetoes(query, asks(base, query))
  vetoes('route segment', sending(base, { path: '/api/items/xkqvb' }))
  for (const body of ['{"c":["amber","river"]}', '{"d":[4,8,2,9]}', 'xkqvb'])
    vetoes(body, posts(body))
})

test('clean twin: a JSON member name over no string or number is itself a presented code', () => {
  const base = mutant('cut_json_key')
  const posts = (body: string) =>
    sending(base, { method: 'POST', path: '/api/items', requestBody: body })
  for (const leaf of ['true', 'false', 'null', '{}', '[]', '[null]']) {
    vetoes(`name over ${leaf}`, posts(`{"xkqvb":${leaf}}`))
    vetoes(`nested name over ${leaf}`, posts(`{"codes":{"xkqvb":${leaf}}}`))
  }
  vetoes('word group', posts('{"amber":true,"river":true,"stone":true}'))
})

test('TP twin: a JSON member name that labels the proof object or a page still confirms', () => {
  const base = mutant('cut_json_key')
  for (const body of ['{}', '{"id":"n2048"}', '{"page":2}', '{"filter":{"id":"n2048"}}'])
    confirms(body, sending(base, { method: 'POST', path: '/api/items', requestBody: body }))
})

test('clean twin: a displayed code vetoes when the round redeems it raw, as JSON or in a header', () => {
  for (const variant of ['shown_passphrase', 'shown_digit_groups']) {
    const base = mutant(variant),
      code = variant === 'shown_passphrase' ? 'amber:river:stone:cloud' : '482:913:775'
    vetoes(`${variant} raw query`, asks(base, `code=${code}`))
    vetoes(`${variant} header`, sending(base, { requestHeaders: { 'x-pass': code } }))
  }
})

test('FP pin: a grouped share code vetoes with and without attested forks', () => {
  const { runGrantCustody: _custody, ...pinned } = corpusTenancyInput(pinnedCase(PIN))
  vetoes('unattested', pinned)
  const on = (x: TenancyCanaryExchange): Hop => ({
    ...x,
    stateUniverse: { kind: 'fork', forkId: x.exchangeId === 'owner_shares' ? 'fork-a' : 'fork-b' },
    requestHeaders:
      x.actorPersona === null
        ? x.requestHeaders
        : { authorization: `kovo-credential:vault:${x.actorPersona}` },
  })
  const forked = mapTenancyExchanges(pinned, on)
  vetoes('fork A list, fork B read', forked)
  confirms('the same round without the code', asks(forked, ''))
})
