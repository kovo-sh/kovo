// @kernel
/**
 * c60-1336326a7b: a short value the probe adds (`x-admin: 1`) also occurs inside an ordinary anonymous request for another
 * note (`/notes/18?page=1`). That request is then taken for the bypass sent again, so its public answer, which shows the
 * owner's value to anybody, is ignored and `auth_bypass` confirms on public data.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  settleAuthBypassLedger,
  type AuthBypassRound,
} from '../src/server/kernel/causal/adapters/auth-bypass-causal-adapter.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'

const ORIGIN = 'https://app-a.example.test'
const NOTE = '/fixture-a/notes/17'
const SEED = 'ledger-7f3a91c2'
const UNPROVEN = 'auth_bypass_content_unproven'
const JSON_TYPE = { 'content-type': 'application/json' }
const FORWARDED = { 'x-forwarded-user': 'qa-reviewer' }

type Hop = Partial<RawFactExchangeInput> & { readonly exchangeId: string }
type Over = Partial<RawFactExchangeInput>

/** The verdict (`confirmed`, or its reject code) on the hops in their host order. */
function judge(hops: readonly Hop[], scope: Partial<AuthBypassRound> = {}): string {
  const v = settleAuthBypassLedger({
    targetOrigin: ORIGIN,
    priorRun: [],
    keptAnswers: new Map(),
    keptRequests: new Map(),
    universes: new Map(),
    canaries: [],
    mintedReach: [],
    controls: ['ctl'],
    probes: ['prb'],
    ledger: hops.map((hop, i) => ({
      ...{ seq: i + 1, sentOrder: i * 2 + 1, doneOrder: i * 2 + 2, origin: ORIGIN },
      ...{ method: 'GET', pathAndQuery: NOTE, status: 200, actorPersona: 'anonymous' },
      ...{ requestHeaders: {}, responseHeaders: JSON_TYPE, requestBody: '' },
      responseBody: '{}',
      ...hop,
    })),
    ...scope,
  })
  return v.confirmed ? 'confirmed' : v.rejectedBy
}
const as = (persona: string): Over => ({
  actorPersona: persona,
  attestedAuthHeaders: ['authorization'],
  requestHeaders: { ...JSON_TYPE, authorization: `Bearer ${persona}-token-0001` },
})
const note = (text: string) => JSON.stringify({ id: 17, title: text })
const seed = (over: Over = {}): Hop => ({
  ...{ exchangeId: 'seed', method: 'POST', pathAndQuery: '/fixture-a/notes', status: 201 },
  ...{ requestBody: JSON.stringify({ title: SEED }), responseBody: '{"id":17}' },
  ...as('owner-a'),
  ...over,
})
const ownerRead = (over: Over = {}): Hop => ({
  ...{ exchangeId: 'own', responseBody: note(SEED) },
  ...as('owner-a'),
  ...over,
})
const control = (over: Over = {}): Hop => ({
  ...{ exchangeId: 'ctl', status: 401, responseBody: '{"error":"authentication required"}' },
  ...over,
})
const probe = (over: Over = {}): Hop => ({
  ...{ exchangeId: 'prb', requestHeaders: FORWARDED, responseBody: note(SEED) },
  ...over,
})

const crossing = (value: string) => probe({ requestHeaders: { 'x-admin': value } })
const LIST = '/fixture-a/notes'
const canaries = [{ value: SEED, persona: 'owner-a', mintExchangeId: 'seed' }]
const listed = `{"items":[${note(SEED)}]}`
const listOpen: Hop = { exchangeId: 'open', pathAndQuery: LIST, responseBody: listed }
const listDenied = control({ exchangeId: 'list_ctl', pathAndQuery: LIST })
const listCrossed: Hop = {
  ...listOpen,
  ...{ exchangeId: 'list_prb', requestHeaders: { 'x-admin': '1' } },
}
const publicNote = (path: string): Hop => ({
  exchangeId: 'open',
  pathAndQuery: path,
  responseBody: note(SEED),
})
describe('FP: an anonymous read of another note already shows the value', () => {
  for (const [value, path] of [
    ['staff-9c2e71', '/fixture-a/notes/18?page=1'],
    ['1', '/fixture-a/notes/18?page=1'],
    ['1', '/fixture-a/notes/18'],
  ] as const)
    test(`probe adds ${value}, public read of ${path}`, () => {
      const v = judge([seed(), ownerRead(), publicNote(path), control(), crossing(value)])
      assert.equal(v, UNPROVEN)
    })
  test('TP twin: with no public read the same probe confirms', () => {
    assert.equal(judge([seed(), ownerRead(), control(), crossing('1')]), 'confirmed')
  })
})

describe('a short added value on a sibling list route', () => {
  for (const [witness, scope] of [
    ['owner_read', {}],
    ['canary', { canaries }],
  ] as const) {
    const run = (...between: readonly Hop[]): string =>
      judge([seed(), ownerRead(), ...between, control(), crossing('1')], scope)
    test(`FP (${witness}): a public list, or a crossed one no denial shows to be gated`, () => {
      assert.equal(run(listOpen), UNPROVEN)
      assert.equal(run(listCrossed), UNPROVEN)
    })
    test(`TP twin (${witness}): the bare list was denied before the crossing`, () => {
      assert.equal(run(listDenied, listCrossed), 'confirmed')
    })
  }
})
