/**
 * Three Tier 2 precision and cost rules (rung 1, `<5s`, `$0`, SYNTHETIC generic app):
 *   1. a signed small integer (`?o=-1`) is no value one exchange handed another; a minted code still is;
 *   2. nor are the words of a declared route a query value links to (`?next=/crmwrkspcs/settings`); any other value is;
 *   3. a conviction that is already its lead's second answer settles, and is not argued a third time.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { BriefedCase } from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import {
  declaredRouteReaderOf,
  type HeldRoute,
} from '../src/server/verify/policy-corroboration/declared-route-words.ts'
import {
  argueFirstReview,
  type FirstReviews,
} from '../src/server/verify/policy-corroboration/first-review.ts'
import {
  forkScopeClauseOf,
  handedNothingTo,
  NO_OWN_STATE,
} from '../src/server/verify/policy-corroboration/fork-universe-scope.ts'
import type { KisFact } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  acquits,
  AUTHZ,
  convicts,
  DOC,
  HISTORY,
  passOf,
  READ,
  route,
  SCOPED_LIST,
  type Review,
} from './helpers/sibling-review-pass.ts'

const ORIGIN = 'https://app-a.test'
const fact = (exchangeId: string, forkId: string, over: Partial<KisFact>): KisFact => ({
  ...{ exchangeId, seq: null, origin: ORIGIN, method: 'GET', path: '/api/notes' },
  ...{ status: 200, stateUniverse: { kind: 'fork', forkId }, requestHeaders: {} },
  ...{ actorPersona: 'member', actorTenant: 'org-a', isAnonymous: false },
  ...over,
})
const shows = (...values: string[]): KisFact =>
  fact('g', 'fork-a', { responseBody: JSON.stringify({ values }) })
/** The same query, recorded beside the path or on it. */
const sending = (name: string, value: string): readonly KisFact[] => [
  fact('p', 'fork-b', { query: { [name]: value } }),
  fact('q', 'fork-b', { path: `/api/notes?${new URLSearchParams({ [name]: value })}` }),
]
const declared = (pathTemplate: string, over: Partial<HeldRoute> = {}): HeldRoute => ({
  ...{ origin: ORIGIN, method: 'GET', pathTemplate, provenance: 'declared' },
  ...over,
})
const NONE = declaredRouteReaderOf([])

describe('1. a signed small integer', () => {
  /** A form page with a hidden value that `member` merely opened on another fork. */
  const PAGE = fact('f', 'fork-a', {
    responseHeaders: { 'content-type': 'text/html' },
    responseBody: '<form method="post"><input type="hidden" name="csrf" value="[redacted]"></form>',
  })
  /** Whether an answer of one fork that shows `value` is tied to the reads there that send it. */
  const isTied = (value: string): readonly boolean[] =>
    sending('o', value).map(
      read =>
        !handedNothingTo(
          shows(value),
          { ...read, stateUniverse: { kind: 'fork', forkId: 'fork-a' } },
          NONE,
          NO_OWN_STATE,
        ),
    )
  const underPage = (value: string) =>
    sending('o', value).map(read => forkScopeClauseOf(PAGE, [read], NONE, NO_OWN_STATE))

  test('TP: `?o=-1` ties two exchanges no more than `?o=1` does', () => {
    for (const value of ['-1', '-42', '-999', '1']) {
      assert.deepEqual(isTied(value), [false, false], value)
      assert.deepEqual(underPage(value), [null, null], value)
    }
  })

  test('CLEAN: a longer number, signed or not, and a minted code still count', () => {
    for (const value of ['-4829', '482913', '-01', '--1', '-k7Qm2Xv9Rp4L', 'ZQ81']) {
      assert.deepEqual(isTied(value), [true, true], value)
      assert.deepEqual(underPage(value), ['hidden_value_shown', 'hidden_value_shown'], value)
    }
    for (const read of sending('o', '482913'))
      assert.equal(
        forkScopeClauseOf(shows('482913'), [read], NONE, NO_OWN_STATE),
        'shown_value_presented',
      )
  })
})

describe('2. a declared route inside a query value', () => {
  /** Letters nobody can speak: without a route that spells them, they may be a token. */
  const SETTINGS = '/crmwrkspcs/settings'
  const clausesOf = (routes: readonly HeldRoute[], next: string, shown = 'crmwrkspcs') =>
    sending('next', next).map(read =>
      forkScopeClauseOf(shows(shown), [read], declaredRouteReaderOf(routes), NO_OWN_STATE),
    )
  const HANDED = ['shown_value_presented', 'shown_value_presented']

  test('TP: its literal words are no token', () => {
    assert.deepEqual(clausesOf([declared(SETTINGS)], SETTINGS), [null, null])
    assert.deepEqual(clausesOf([declared(SETTINGS)], `${SETTINGS}?tab=2#top`), [null, null])
    assert.deepEqual(clausesOf([declared('/crmwrkspcs/{id}')], '/crmwrkspcs/7'), [null, null])
  })

  test('TP: a long spoken word is no token, whether or not a route spells it', () => {
    assert.deepEqual(clausesOf([], '/workspaces/settings', 'workspaces'), [null, null])
  })

  test('CLEAN: a token in the link, or the word where no route spells it', () => {
    const routes = [declared('/crmwrkspcs/{id}'), declared('/crmwrkspcs')]
    for (const [next, shown] of [
      ['/crmwrkspcs/xkqvbmzt', 'xkqvbmzt'],
      ['/crmwrkspcs/crmwrkspcs', 'crmwrkspcs'],
      ['/crmwrkspcs/7?invite=xkqvbmzt', 'xkqvbmzt'],
      ['/crmwrkspcs/7#xkqvbmzt', 'xkqvbmzt'],
      ['crmwrkspcs', 'crmwrkspcs'],
      ['//app-b.test/crmwrkspcs', 'crmwrkspcs'],
      ['/join/crmwrkspcs', 'crmwrkspcs'],
    ] as const)
      assert.deepEqual(clausesOf(routes, next, shown), HANDED, next)
  })

  test('CLEAN: a route of another origin or method, or one only the wire showed', () => {
    for (const over of [
      { origin: 'https://app-b.test' },
      { method: 'POST' },
      { provenance: 'captured' },
    ] as const)
      assert.deepEqual(clausesOf([declared(SETTINGS, over)], SETTINGS), HANDED)
    assert.deepEqual(clausesOf([], SETTINGS), HANDED)
  })

  test('CLEAN: the same word in a header or a body field beside the link, or a link on a write', () => {
    const [link] = sending('next', SETTINGS)
    const besides: readonly Partial<KisFact>[] = [
      { requestHeaders: { 'x-invite': 'crmwrkspcs' } },
      { method: 'POST' },
      {
        method: 'POST',
        requestHeaders: { 'content-type': 'application/json' },
        requestBody: '{"invite":"crmwrkspcs"}',
      },
    ]
    for (const over of besides)
      assert.equal(
        forkScopeClauseOf(
          shows('crmwrkspcs'),
          [{ ...link!, ...over }],
          declaredRouteReaderOf([declared(SETTINGS)]),
          NO_OWN_STATE,
        ),
        'shown_value_presented',
      )
  })
})

describe('3. a lead is reopened once', () => {
  const CONVICTS = convicts('same_entity_read_restricted', READ, SCOPED_LIST)
  /** `held` was reviewed during the scan, on another probe than the one the pass argues. */
  const reviewedEarly =
    (answered: boolean) =>
    (pass: Parameters<typeof argueFirstReview>[0]): FirstReviews => ({
      claim: c => {
        if (c.leadId !== 'held') return null
        const sealed: BriefedCase = {
          ...{ ...c, packetSha256: 'e'.repeat(64) },
          effect: { ...c.effect, probeExchangeId: 'an-earlier-probe' },
        }
        pass.timeline.opened(sealed)
        const ended = argueFirstReview(pass, sealed)
        return { sealed, ended: answered ? ended : ended.then(() => null) }
      },
      releaseUnclaimed: () => undefined,
    })
  const run = (t: Parameters<typeof passOf>[0], review: Review, answered = true) =>
    passOf(
      t,
      DOC,
      {
        held: { route, review },
        // It cites lines `held` never read, which reopens a first answer.
        sibling: { route: HISTORY, review: () => acquits(READ, SCOPED_LIST, AUTHZ) },
      },
      { firstReviewsOf: reviewedEarly(answered) },
    )

  test('TP: a second conviction settles without a third review', async t => {
    const { reviews, judged, summary } = await run(t, () => CONVICTS)
    assert.deepEqual(reviews, { held: 2, sibling: 2 })
    // The one reopened is the sibling, which acquitted the handler `held` convicted.
    assert.deepEqual([judged, summary.siblingReopened], [['held'], 1])
  })

  test('CLEAN: an acquittal is still reopened on lines it never read', async t => {
    const { reviews, judged, summary } = await run(t, (_b, nth) =>
      nth === 1 ? CONVICTS : acquits(READ, SCOPED_LIST),
    )
    assert.deepEqual(reviews, { held: 3, sibling: 1 })
    assert.deepEqual([judged, summary.siblingReopened], [[], 1])
  })

  test('CLEAN: an early review that answered nothing uses up no reopen', async t => {
    const { reviews, judged, summary } = await run(t, () => CONVICTS, false)
    assert.deepEqual(reviews, { held: 3, sibling: 2 })
    assert.deepEqual([judged, summary.siblingReopened], [['held'], 2])
  })
})
