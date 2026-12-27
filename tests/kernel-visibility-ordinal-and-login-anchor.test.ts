/**
 * FIX-C10V8-VISIBILITY-INDEX-LOGIN-ANCHOR (kernel):
 *   - `tenancy-visibility`: a bare `index` key carrying a number is a list ordinal, never a public-indexing flag.
 *     Explicit public-indexing flags keep vetoing. PMR-B69F419592AF: a verb token (`preventIndexing`) never flips a
 *     key toward private; it only fails the key closed to `ambig`, which vetoes for every value.
 *   - `LOGIN_HTML_RE` (fact-graph builder + session boundary): `auth` in a form action is boundary-anchored, so an
 *     authenticated page posting to an embedded `...-oauth` import route is not a login shell, while a genuine
 *     `/auth/...` form still is.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/index.ts'
import { decodeEntryRequest } from '../src/server/kernel/support/protocol-entry-codec.ts'
import { foldTranscriptEntryOutcome } from '../src/server/kernel/support/typed-outcome.ts'
import { classifySessionBoundary } from '../src/server/kernel/support/session-boundary.ts'
import {
  objectHasPublicShareIntent,
  objectHasShareKey,
} from '../src/server/kernel/support/share-grant-visibility.ts'

/** Whether the entry's answer says the session was lost, as the composite AuthZ core reads it. */
const isLostSession = (e: HostTranscriptEntry): boolean =>
  classifySessionBoundary({
    outcome: foldTranscriptEntryOutcome(e, decodeEntryRequest(e)),
    presentedCredential: true,
    responseHeaders: e.step.responseHeaders,
    body: e.step.body ?? null,
  }) === 'boundary'

const publicVeto = (node: unknown): boolean =>
  objectHasShareKey(node) || objectHasPublicShareIntent(node)

test('bare index ordinals and negated indexing flags are not public-visibility vetoes', () => {
  assert.equal(publicVeto({ media: { audioFiles: [{ index: 0 }, { index: 1 }] } }), false)
  assert.equal(publicVeto({ tracks: [{ Index: 2 }, { _index: 3 }] }), false)
  assert.equal(publicVeto({ noIndex: true }), false)
  // A negation verb on a non-visibility noun stays out of the visibility lattice.
  assert.equal(publicVeto({ disableComments: false }), false)
})

test('explicit public-indexing flags keep vetoing (0 FP)', () => {
  for (const node of [
    { allowIndexing: true },
    { indexable: true },
    { isIndexed: true },
    { index: true },
    { index: 'public' },
    { preventIndexing: false },
    { disallowIndexing: false },
    { noIndex: false },
    { searchIndex: 3 },
    // `prevent` not adjacent to a stem never negates it: fail closed.
    { preventPublicIndexing: true },
    // R3-05 review: a verb negates only a key-final stem; a compound noun / chained verb fails closed to `ambig`.
    { preventPublicIndexing: false },
    { disableVisibilityRestrictions: true },
    { disableSearchFilter: true },
    { preventDisableIndexing: true },
  ])
    assert.equal(publicVeto(node), true, JSON.stringify(node))
})

test('PMR-B69F419592AF: a verb token beside a visibility stem never lifts the public-anchor veto', () => {
  // A key-name verb list cannot decide sensitivity (R2): it may widen the veto (`ambig`), never flip it to private.
  for (const value of [true, false, 'true', 'false', 1, 0, 'yes', 'no'])
    for (const key of [
      'preventIndexing',
      'disallowIndexing',
      'disableIndexing',
      'disable_visibility',
    ])
      assert.equal(
        publicVeto({ feed: { meta: { [key]: value } } }),
        true,
        `${key}=${String(value)}`,
      )
})

const PAGE = (action: string): string =>
  `<!doctype html><html><body><h3>Library</h3><p>Your watched items and ratings sync.</p>` +
  `<form method="post" action="${action}"><button>Import</button></form></body></html>`

const htmlFact = (body: string) => {
  const graph = buildEvidenceFactGraph({
    exchanges: [
      {
        exchangeId: 'page',
        seq: 1,
        origin: 'https://app.test',
        method: 'GET',
        pathAndQuery: '/settings/import',
        actorPersona: 'alice',
        status: 200,
        responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
        responseBody: body,
      },
    ],
    mintedCanaries: [],
  })
  return graph.exchanges[0]!
}

const htmlEntry = (body: string): HostTranscriptEntry => ({
  exchangeId: 'page',
  step: {
    id: 'page',
    arm: 'probe',
    method: 'GET',
    pathAndQuery: '/settings/import',
    status: 200,
    actor: { handle: 'alice', role: null, tenant: 'tenant-a', auth: 'cookie', sameSite: null },
    body,
    responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
  },
})

test('embedded oauth import action is not a login shell; boundary-anchored auth action still is', () => {
  const imported = PAGE('/import/trakt-oauth')
  assert.equal(htmlFact(imported).isSubstantive, true)
  assert.equal(isLostSession(htmlEntry(imported)), false)
  for (const action of [
    '/auth/login',
    '/auth/session',
    'auth',
    '/oauth/authorize',
    '/users/signin',
  ]) {
    const page = PAGE(action)
    assert.equal(htmlFact(page).isSubstantive, false, action)
    assert.equal(isLostSession(htmlEntry(page)), true, action)
  }
})
