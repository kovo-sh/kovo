/**
 * Rung-1 (<5s, `$0`, no network, SYNTHETIC generic app): which values a read sends may have come from another lab fork.
 *   1. a hidden value in a header the vault attests is the sender's own session; one sent anywhere else may be a handover;
 *   2. a value the live target showed in an earlier round, or a provisioned principal's identity, came from no fork.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { NO_DECLARED_ROUTES } from '../src/server/verify/policy-corroboration/declared-route-words.ts'
import {
  forkScopeClauseOf,
  hidValueNonePresented,
  NO_OWN_STATE,
  ownStateReaderOf,
  type OwnStateReader,
  type RunStateHistory,
  type StateUniverse,
} from '../src/server/verify/policy-corroboration/fork-universe-scope.ts'
import type { KisFact } from '../src/server/verify/replay/kernel-input-snapshot.ts'

const LIVE: StateUniverse = { kind: 'canonical' }
const fork = (forkId: string): StateUniverse => ({ kind: 'fork', forkId })
const [ONE, TWO] = [fork('fork-1'), fork('fork-2')]
const HIDDEN = '[redacted]'
const JSON_TYPE = { 'content-type': 'application/json' }

const fact = (
  exchangeId: string,
  stateUniverse: StateUniverse,
  over: Partial<KisFact> = {},
): KisFact => ({
  ...{ exchangeId, seq: null, origin: 'http://app-a.test', method: 'GET', path: '/api/v1/users' },
  ...{ status: 200, stateUniverse, requestHeaders: {}, responseHeaders: JSON_TYPE },
  ...{ actorPersona: 'member', actorTenant: 'org-a', isAnonymous: false },
  ...over,
})
const minted = (body: unknown, over: Partial<KisFact> = {}): KisFact =>
  fact('g', ONE, {
    ...{ method: 'POST', path: '/api/v1/access-token', responseBody: JSON.stringify(body) },
    ...over,
  })
const probed = (over: Partial<KisFact> = {}): KisFact =>
  fact('p', TWO, { method: 'POST', path: '/api/v1/users/42', ...over })
const BEARER = { authorization: `Bearer ${HIDDEN}` }
const vaulted = (requestHeaders: Record<string, string>, ...names: string[]): Partial<KisFact> => ({
  ...{ requestHeaders, attestedAuthHeaders: names },
})

/** No read presented what `g` hid: `g` is scoped out of the round. */
const scopedOut = (g: KisFact, read: KisFact, isKnown: OwnStateReader = NO_OWN_STATE): boolean =>
  hidValueNonePresented(g, [read], NO_DECLARED_ROUTES, isKnown, [])

describe('1. the plane a hidden value was sent on', () => {
  const g = minted({ token: HIDDEN })

  test('TP: a header the vault attests is the session of its own fork', () => {
    assert.ok(scopedOut(g, probed(vaulted(BEARER, 'authorization'))), 'bearer')
    assert.ok(scopedOut(g, probed(vaulted(BEARER, 'Authorization'))), 'attested name in any case')
    const cookie = { Cookie: `sid=${HIDDEN}` }
    assert.ok(scopedOut(g, probed(vaulted(cookie, 'cookie'))), 'cookie')
    const own = minted({ token: HIDDEN }, vaulted(BEARER, 'authorization'))
    assert.ok(scopedOut(own, probed(vaulted(BEARER, 'authorization'))), 'both forks signed in')
  })

  test('CLEAN: the same placeholder anywhere else may be the token fork 1 minted', () => {
    const sent: readonly (readonly [string, Partial<KisFact>])[] = [
      ['a header', { requestHeaders: { 'X-Api-Key': HIDDEN } }],
      ['an unattested credential', { requestHeaders: BEARER }],
      ['a query value', { query: { invite: HIDDEN } }],
      ['a JSON body', { requestHeaders: JSON_TYPE, requestBody: `{"token":"${HIDDEN}"}` }],
      [
        'a form body',
        {
          requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' },
          requestBody: `token=${encodeURIComponent(HIDDEN)}`,
        },
      ],
    ]
    // Fork 1 having sent a hidden session of its own changes nothing.
    const signedIn = minted({ token: HIDDEN }, vaulted(BEARER, 'authorization'))
    for (const [name, over] of sent)
      for (const from of [g, signedIn]) {
        assert.equal(scopedOut(from, probed(over)), false, name)
        const beside = {
          ...over,
          ...vaulted({ ...BEARER, ...over.requestHeaders }, 'authorization'),
        }
        if (name !== 'an unattested credential')
          assert.equal(scopedOut(from, probed(beside)), false, `${name}, beside the vault's`)
      }
  })

  test('CLEAN: a raw token nobody else showed, sent outside the vault header', () => {
    const TOKEN = 'Zk3Lq9XvB7nM2pR5'
    const session = vaulted({ ...BEARER, 'X-Api-Key': TOKEN }, 'authorization')
    assert.equal(scopedOut(g, probed(session)), false, 'hidden in the answer')
    const shown = minted({ token: TOKEN })
    const isKnown = ownStateReaderOf([shown], () => true)
    assert.equal(
      forkScopeClauseOf(shown, [probed(session)], NO_DECLARED_ROUTES, isKnown),
      'shown_value_presented',
    )
  })

  test('TP: the readable session of the vault, echoed in another header, stays its own', () => {
    const session = 'Sess9f8e7d6c5b4a'
    const echoed = { authorization: `Bearer ${session}`, 'x-session': session }
    assert.ok(scopedOut(g, probed(vaulted(echoed, 'authorization'))))
    assert.equal(scopedOut(g, probed({ requestHeaders: echoed })), false, 'CLEAN: unattested')
  })
})

describe('2. what the run already knew before the round', () => {
  const UUID = '7c9e6679-7425-40de-944b-e07fc1f90ae7'
  const EMAIL = 'Member.One+qa7@app-a.test'
  const ORDER = ['stored', 'listed', 'later', 'g', 'p']
  const recordedBefore = (a: KisFact, b: KisFact): boolean =>
    ORDER.indexOf(a.exchangeId) < ORDER.indexOf(b.exchangeId)
  const listed = (at: StateUniverse = LIVE, id = 'listed'): KisFact =>
    fact(id, at, { responseBody: JSON.stringify([{ id: UUID }]) })
  const reader = (g: KisFact, p: KisFact, over: Partial<RunStateHistory>): OwnStateReader =>
    ownStateReaderOf([g, p], () => false, {
      ...{ facts: [], recordedBefore, personaIdentities: [] },
      ...over,
    })
  /** Both checks of a fork handover, for a read that sends `value`: `g` shows it, or hides something. */
  function isHandover(value: string, history: Partial<RunStateHistory>, at = TWO) {
    const p = probed({ stateUniverse: at, query: { ref: value } })
    const [shows, hides] = [minted({ ref: value }), minted({ token: HIDDEN })]
    return {
      shown: forkScopeClauseOf(shows, [p], NO_DECLARED_ROUTES, reader(shows, p, history)) !== null,
      hidden: !scopedOut(hides, p, reader(hides, p, history)),
    }
  }
  const [HANDED, OWN] = [
    { shown: true, hidden: true },
    { shown: false, hidden: false },
  ]

  test('TP: a seeded id the live target, or the fork itself, showed in an earlier round', () => {
    assert.deepEqual(isHandover(UUID, {}), HANDED, 'the capsule alone')
    assert.deepEqual(isHandover(UUID, { facts: [listed()] }), OWN)
    assert.deepEqual(isHandover(UUID, { facts: [listed(TWO)] }), OWN, 'its own fork')
    assert.deepEqual(isHandover(UUID, { facts: [listed()] }, LIVE), OWN, 'a live-target read')
  })

  test('CLEAN: an id only another fork, nobody attested, or a later exchange showed', () => {
    for (const at of [ONE, fork('fork-3'), { kind: 'unattested' } as const])
      assert.deepEqual(isHandover(UUID, { facts: [listed(at)] }), HANDED, at.kind)
    const after = (a: KisFact, b: KisFact): boolean => recordedBefore(b, a)
    const facts = [listed()]
    assert.deepEqual(isHandover(UUID, { facts, recordedBefore: after }), HANDED, 'later')
    assert.deepEqual(isHandover(UUID, { facts, recordedBefore: () => false }), HANDED, 'unplaced')
  })

  test('CLEAN: an id some request carried in before the live target listed it', () => {
    const carried = (id: string): KisFact =>
      fact(id, LIVE, { method: 'POST', requestHeaders: JSON_TYPE, requestBody: `{"id":"${UUID}"}` })
    assert.deepEqual(isHandover(UUID, { facts: [carried('stored'), listed()] }), HANDED)
    assert.deepEqual(isHandover(UUID, { facts: [listed(), carried('later')] }), OWN, 'TP twin')
  })

  test("TP: a provisioned principal's email, which no exchange need show", () => {
    const attested = { kind: 'attested', persona: 'member', identities: ['member', EMAIL] } as const
    assert.deepEqual(isHandover(EMAIL, {}), HANDED, 'the capsule alone')
    assert.deepEqual(isHandover(EMAIL, { personaIdentities: [attested] }), OWN)
    assert.deepEqual(
      isHandover('other.two+qa8@app-a.test', { personaIdentities: [attested] }),
      HANDED,
    )
    const unattested = { kind: 'unattested', persona: EMAIL, reason: 'host_unattested' } as const
    assert.deepEqual(isHandover(EMAIL, { personaIdentities: [unattested] }), HANDED, 'unattested')
  })

  test('CLEAN: a placeholder is never known, whatever the run showed', () => {
    const facts = [fact('listed', LIVE, { responseBody: `{"id":"${HIDDEN}"}` })]
    assert.equal(isHandover(HIDDEN, { facts }).hidden, true)
  })
})
