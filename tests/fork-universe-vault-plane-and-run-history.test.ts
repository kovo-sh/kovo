/**
 * Rung-1 (<5s, `$0`, no network, SYNTHETIC generic app): which values a read sends may have come from another lab fork.
 *   1. a value sent beside the header the vault filled may be a handover;
 *   2. a value the live target showed in an earlier round, or a provisioned principal's identity, came from no fork.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { NO_DECLARED_ROUTES } from '../src/server/verify/policy-corroboration/declared-route-words.ts'
import {
  forkScopeClauseOf,
  ownStateReaderOf,
  type OwnStateReader,
  type RunStateHistory,
  type StateUniverse,
} from '../src/server/verify/policy-corroboration/fork-universe-scope.ts'
import type { WireBindingHmac } from '../src/server/core/ports/kernel-host-ports.ts'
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
/** The broker's custody of one hop: header name to the value it recorded there, and the values the vault put on. */
const custodyOf = (sent: Record<string, string>, vault: readonly string[]): Partial<KisFact> => ({
  wireAuthCustody: {
    kind: 'projected',
    custody: {
      wireCredentialAtoms: Object.entries(sent).map(([name, hmac]) => ({
        ...{ carrier: 'header', name, valueHmac: hmac as WireBindingHmac },
      })),
      ...{ setCookieTransitions: [], livenessAblatedAtomHmac: null },
      hostPersonaBinding:
        vault.length === 0
          ? { kind: 'unbound' }
          : { kind: 'persona', personaHandle: 'member', atomHmacs: vault as WireBindingHmac[] },
    },
  },
})
/** A hop whose vault filled every header in `names`. */
const vaulted = (requestHeaders: Record<string, string>, ...names: string[]): Partial<KisFact> => ({
  ...{ requestHeaders, attestedAuthHeaders: names },
  ...custodyOf(Object.fromEntries(names.map(name => [name.toLowerCase(), 'own'])), ['own']),
})

test('1. CLEAN: a raw token nobody else showed, sent beside the header the vault filled', () => {
  const TOKEN = 'Zk3Lq9XvB7nM2pR5'
  const session = vaulted({ ...BEARER, 'X-Api-Key': TOKEN }, 'authorization')
  const shown = minted({ token: TOKEN })
  const isKnown = ownStateReaderOf([shown], () => true)
  assert.equal(
    forkScopeClauseOf(shown, [probed(session)], NO_DECLARED_ROUTES, isKnown),
    'shown_value_presented',
  )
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
      ...{ facts: [], unattestedSenders: [], recordedBefore, personaIdentities: [] },
      ...over,
    })
  /** Whether a read that sends `value`, which `g` shows, may have got it from there. */
  function isHandover(value: string, history: Partial<RunStateHistory>, at = TWO): boolean {
    const p = probed({ stateUniverse: at, query: { ref: value } })
    const g = minted({ ref: value })
    return forkScopeClauseOf(g, [p], NO_DECLARED_ROUTES, reader(g, p, history)) !== null
  }
  const [HANDED, OWN] = [true, false]

  test('TP: a seeded id the live target, or the fork itself, showed in an earlier round', () => {
    assert.equal(isHandover(UUID, {}), HANDED, 'the capsule alone')
    assert.equal(isHandover(UUID, { facts: [listed()] }), OWN)
    assert.equal(isHandover(UUID, { facts: [listed(TWO)] }), OWN, 'its own fork')
    assert.equal(isHandover(UUID, { facts: [listed()] }, LIVE), OWN, 'a live-target read')
  })

  test('CLEAN: an id only another fork, nobody attested, or a later exchange showed', () => {
    for (const at of [ONE, fork('fork-3'), { kind: 'unattested' } as const])
      assert.equal(isHandover(UUID, { facts: [listed(at)] }), HANDED, at.kind)
    const after = (a: KisFact, b: KisFact): boolean => recordedBefore(b, a)
    const facts = [listed()]
    assert.equal(isHandover(UUID, { facts, recordedBefore: after }), HANDED, 'later')
    assert.equal(isHandover(UUID, { facts, recordedBefore: () => false }), HANDED, 'unplaced')
  })

  test('CLEAN: an id some request carried in before the live target listed it', () => {
    const carried = (id: string): KisFact =>
      fact(id, LIVE, { method: 'POST', requestHeaders: JSON_TYPE, requestBody: `{"id":"${UUID}"}` })
    assert.equal(isHandover(UUID, { facts: [carried('stored'), listed()] }), HANDED)
    assert.equal(isHandover(UUID, { facts: [listed(), carried('later')] }), OWN, 'TP twin')
  })

  test("TP: a provisioned principal's email, which no exchange need show", () => {
    const attested = { kind: 'attested', persona: 'member', identities: ['member', EMAIL] } as const
    assert.equal(isHandover(EMAIL, {}), HANDED, 'the capsule alone')
    assert.equal(isHandover(EMAIL, { personaIdentities: [attested] }), OWN)
    assert.equal(isHandover('other.two+qa8@app-a.test', { personaIdentities: [attested] }), HANDED)
    const unattested = { kind: 'unattested', persona: EMAIL, reason: 'host_unattested' } as const
    assert.equal(isHandover(EMAIL, { personaIdentities: [unattested] }), HANDED, 'unattested')
  })

  test('CLEAN: a placeholder is never known, whatever the run showed', () => {
    const facts = [fact('listed', LIVE, { responseBody: `{"id":"${HIDDEN}"}` })]
    assert.equal(isHandover(HIDDEN, { facts }), HANDED)
  })
})
