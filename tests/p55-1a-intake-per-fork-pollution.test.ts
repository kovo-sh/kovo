/**
 * Rung-1 (<5s, $0, no network): the review intake scopes state pollution to the fork it ran on.
 *
 *   TP     a clean live effect on an isolated fork is argued beside a polluted attempt on another; a grant on another fork
 *          that showed only short ids, years, route words or transport values hands the round nothing;
 *   CLEAN  a live-target, unattested or same-fork pollution still taints every attempt (`state_pollution`), a veto of every
 *          review stays lead-wide, and an opaque value or a sealed credential still crosses the forks.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { BROKER_CUT_MARK_HEADER } from '../src/server/core/http/stream-horizon.ts'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import {
  mayHaveReached,
  type StateUniverse,
} from '../src/server/verify/policy-corroboration/fork-universe-scope.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { settleWitnessEffect } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import { selectUnifiedReviewCandidates } from '../src/server/verify/policy-corroboration/unified-intake.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { grantReadingOf, withProvenFlip } from './helpers/earlier-grants.ts'
import { leadWitness, leadWitnessesOf } from './helpers/lead-witness.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'
import { rankedAbove } from './helpers/wire-dominance.ts'

const ORIGIN = 'http://app-a.test'
const DOC = '/api/docs/7'
const [A, B, C] = ['fork-a', 'fork-b', 'fork-c'].map((forkId): StateUniverse => ({
  kind: 'fork',
  forkId,
})) as [StateUniverse, StateUniverse, StateUniverse]
const LIVE: StateUniverse = { kind: 'canonical' }
const NONE: StateUniverse = { kind: 'unattested' }
const nameOf = (u: StateUniverse): string => (u.kind === 'fork' ? u.forkId : u.kind)

const fact = (
  exchangeId: string,
  who: string,
  method: string,
  path: string,
  status: number,
  stateUniverse: StateUniverse,
  over: Partial<KisFact> = {},
): KisFact => ({
  ...{ exchangeId, seq: null, origin: ORIGIN, method, path, status, stateUniverse },
  ...{ actorPersona: who, actorTenant: 'team-a', actorRole: 'member' },
  ...over,
})
const answering = (body: unknown): Partial<KisFact> => ({ responseBody: JSON.stringify(body) })

/** The probe on `at` discloses a record a higher-ranked peer is refused: a live effect, before `extra`. */
const attempt = (
  at: StateUniverse,
  extra: readonly KisFact[] = [],
  probed: Partial<KisFact> = {},
): KernelInputSnapshotV1 => {
  const probe = fact('p', 'principal_b', 'GET', DOC, 200, at, {
    ...answering({ id: 7, title: 'Plan' }),
    ...probed,
  })
  const peer = fact('peer', 'principal_c', 'GET', DOC, 403, at)
  const ranks = rankedAbove(peer, probe).map(f => ({ ...f, stateUniverse: at }))
  return {
    ...{ schemaVersion: 1, oracle: 'intra_tenant_rbac', opId: null, outcome: 'rejected' },
    ...{ reasonCode: 'missing_role_restriction_premise', failedStage: null },
    facts: [probe, peer, ...ranks, ...extra],
    personas: [],
    claims: {
      ...{ probe: 'p', anonControls: [], controls: [], transcript: ['p', 'peer'] },
      priorRunGrants: extra.map(f => f.exchangeId),
    },
    ...{ canaries: [], policyPremise: null },
    verdict: { confirmed: false, reasonCode: 'r', rejectedBy: 'r', reason: 'rejected' },
  }
}
/** The owner shares the probed document on the fork the probe reads it on. */
const shared = (at: StateUniverse): KernelInputSnapshotV1 =>
  attempt(at, [
    fact('g', 'owner_a', 'POST', `${DOC}/shares`, 201, at, { requestBody: { to: 'viewer' } }),
  ])
/** The actor was refused the document before that share, and served it after: a flip the host proves. */
const polluted = (at: StateUniverse): KernelInputSnapshotV1 => withProvenFlip(shared(at), 'g')
const publicOn = (at: StateUniverse): KernelInputSnapshotV1 =>
  attempt(at, [
    fact('anon', 'anonymous', 'GET', DOC, 200, at, {
      ...answering({ id: 7, title: 'Plan' }),
      isAnonymous: true,
    }),
  ])

const LEAD = {
  ...{ id: 'lead-1', origin: ORIGIN, method: 'GET', pathTemplate: '/api/docs/{id}' },
  ...{ operationKey: 'GET /api/docs/:id', vulnClass: 'intra_tenant_rbac' },
  ...{ rejectCode: 'missing_role_restriction_premise', admitClass: 'premise_gap' },
  kisSnapshotId: 'kis-0',
} as StoredVerificationLead

/** What the intake decides for a lead of these attempts: the universe argued, or why it is not. */
function decide(attempts: readonly KernelInputSnapshotV1[]): string {
  const [entry] = selectUnifiedReviewCandidates(
    {
      leads: [LEAD],
      witnessesOf: lead =>
        leadWitnessesOf(attempts.map((s, i) => leadWitness(lead, s, `kis-${i}`))),
      ...{
        settledChoices: new Map(),
        observedDenialsOf: () => [],
        authority: NO_RUN_AUTHORITY,
        effects: WIRE_ONLY,
        secrets: [],
      },
      source: NO_SOURCE_FACTS,
    },
    hostDrawOf({ kind: 'seeded', seed: 1 }),
  )
  assert.ok(entry)
  switch (entry.kind) {
    case 'review':
      return `review:${entry.case.effect.probeExchangeId}`
    case 'refused':
      return entry.refusal.reason
    case 'excluded':
      return entry.reason
    case 'snapshot_unresolved':
      return entry.kind
  }
}
/** Both witness orders decide alike. */
const decideEither = (a: KernelInputSnapshotV1, b: KernelInputSnapshotV1): string => {
  const [x, y] = [decide([a, b]), decide([b, a])]
  assert.equal(x, y, 'witness order decides nothing')
  return x
}
/** `s` with its probe recorded under another exchange id, so the argued witness is told apart. */
const probedAs = (id: string, s: KernelInputSnapshotV1): KernelInputSnapshotV1 => ({
  ...s,
  facts: s.facts.map(f => (f.exchangeId === 'p' ? { ...f, exchangeId: id } : f)),
  claims: { ...s.claims, probe: id, transcript: [id, 'peer'] },
})

describe('pollution stays on its own fork', () => {
  test('the fixtures: a clean attempt is a live effect, a polluted one is not', () => {
    for (const at of [A, B, LIVE, NONE]) {
      assert.equal(decide([attempt(at)]), 'review:p', nameOf(at))
      assert.ok(settleWitnessEffect(polluted(at), WIRE_ONLY, NO_RUN_AUTHORITY).pollution)
    }
  })

  test('TP: a clean live effect on an isolated fork is argued, and only that one', () => {
    const clean = probedAs('clean', attempt(B))
    assert.equal(decideEither(polluted(A), clean), 'review:clean')
    assert.equal(decide([polluted(A), polluted(C), clean]), 'review:clean')
    // The live target is attested off the polluted fork too.
    assert.equal(decideEither(polluted(A), probedAs('clean', attempt(LIVE))), 'review:clean')
    // A clean sibling of the polluted fork is tainted; the isolated one is still argued.
    assert.equal(decide([attempt(A), polluted(A), clean]), 'review:clean')
  })

  test('CLEAN: a live-target, unattested or same-fork pollution taints every attempt', () => {
    for (const [dirty, clean] of [
      [LIVE, B],
      [LIVE, LIVE],
      [NONE, B],
      [NONE, NONE],
      [B, B],
      [A, NONE],
    ] as const)
      assert.equal(
        decideEither(polluted(dirty), attempt(clean)),
        'state_pollution',
        `${nameOf(dirty)} / ${nameOf(clean)}`,
      )
    // One pollution that isolates nothing is enough.
    assert.equal(decide([polluted(A), polluted(LIVE), attempt(B)]), 'state_pollution')
  })

  test('a lead polluted on every universe is excluded as polluted, whatever its probe obtained; a share alone is not', () => {
    assert.equal(decide([polluted(A)]), 'state_pollution')
    assert.equal(decideEither(polluted(A), polluted(B)), 'state_pollution')
    assert.equal(decide([shared(A)]), 'review:p', 'TP: nobody was refused before it')
    assert.equal(decide([attempt(A, [], { status: 403 })]), 'probe_not_served', 'its clean twin')
  })
})

describe('a veto of every review is lead-wide', () => {
  test('CLEAN: a public object or an unrecorded probe on one fork refuses the live effect of another', () => {
    const unrecorded = { ...attempt(A), claims: { ...attempt(A).claims, probe: 'lost' } }
    for (const [veto, reason] of [
      [publicOn(A), 'anonymous_public_object'],
      [unrecorded, 'probe_unrecorded'],
    ] as const) {
      assert.equal(decideEither(veto, attempt(B)), reason)
      assert.equal(decideEither(veto, polluted(B)), reason)
    }
  })

  test('TP: a refusal that only says one attempt showed nothing vetoes no other attempt', () => {
    const unserved = attempt(A, [], { status: 403 })
    assert.equal(decideEither(unserved, probedAs('clean', attempt(B))), 'review:clean')
  })
})

describe('a value handed across forks', () => {
  /** Whether a grant on fork A whose answer shows `body` may have reached a read on fork B. */
  const crosses = (body: unknown, read: Partial<KisFact>, grant: Partial<KisFact> = {}): boolean =>
    mayHaveReached(
      fact('g', 'owner_a', 'POST', '/api/grants', 201, A, { ...answering(body), ...grant }),
      [fact('r', 'principal_b', 'GET', '/api/me', 200, B, read)],
      NO_RUN_AUTHORITY.declaredRoute,
    )
  const JSON_BODY = { 'content-type': 'application/json' }

  test('TP: short ids, years, short route words and transport headers hand nothing on', () => {
    for (const [name, body, read] of [
      ['a one-digit id', { id: 3 }, { path: '/api/docs/3' }],
      ['a three-digit id', { id: 123 }, { path: '/api/docs/123' }],
      ['a year', { year: 2026 }, { query: { year: '2026' } }],
      ['a route word', { kind: 'docs' }, { path: '/api/docs' }],
      ['a link to a route', { href: `${ORIGIN}${DOC}` }, { path: DOC }],
      ['a relative link to a route', { href: DOC }, { path: DOC }],
      ['the read origin', { href: `${ORIGIN}/x` }, { requestHeaders: { host: 'app-a.test' } }],
      ['Accept', { type: 'application/json' }, { requestHeaders: { Accept: 'application/json' } }],
      ['User-Agent', { ua: 'probe/1.0' }, { requestHeaders: { 'User-Agent': 'probe/1.0' } }],
      ['a header name', { h: 'x-widget-1' }, { requestHeaders: { 'X-Widget-1': 'on' } }],
      ['a piece of a word', { note: 'renewed by zq812' }, { query: { q: 'zq81' } }],
      [
        'short prose',
        { message: 'Shared docs 3 in 2026' },
        { path: '/docs/3', query: { y: '2026' } },
      ],
      ['an Origin', { href: `${ORIGIN}/x` }, { requestHeaders: { Origin: ORIGIN } }],
    ] as const)
      assert.equal(crosses(body, read), false, name)
  })

  test('TP: a value the grant itself sent is not one it handed on', () => {
    const body = { token: 'zq81-code' }
    const read = { query: { q: 'zq81-code' } }
    assert.equal(crosses(body, read), true)
    assert.equal(crosses(body, read, { path: '/api/grants/zq81-code' }), false)
    const sent = { requestHeaders: JSON_BODY, requestBody: '{"code":"zq81-code"}' }
    assert.equal(crosses(body, read, sent), false)
  })

  test('CLEAN: an opaque value is linked wherever the read presents it', () => {
    const invite = { link: 'https://app-a.test/join/ZQ81?via=mail' }
    const gql = JSON.stringify({ query: '{ join(code: "ZQ81") { id } }' })
    for (const [name, read] of [
      ['a path segment', { path: '/join/ZQ81' }],
      ['an escaped path segment', { path: '/join/%5AQ81' }],
      ['a query value', { query: { code: 'zq81' } }],
      [
        'a repeated query value',
        {
          queryPairs: [
            ['c', 'x'],
            ['c', 'zq81'],
          ],
        },
      ],
      ['a bare query name', { query: { zq81: '' } }],
      ['a JSON leaf', { requestHeaders: JSON_BODY, requestBody: '{"a":[{"code":"ZQ81"}]}' }],
      ['a GraphQL literal', { path: '/graphql', requestHeaders: JSON_BODY, requestBody: gql }],
      ['a custom header', { requestHeaders: { 'X-Invite': 'ZQ81' } }],
      ['a bearer credential', { requestHeaders: { Authorization: 'Bearer ZQ81' } }],
      ['a cookie', { requestHeaders: { Cookie: 'a=1; invite=ZQ81' } }],
      ['a body the host cannot read', { method: 'POST', requestBody: 'opaque text' }],
    ] as const)
      assert.equal(crosses(invite, read as Partial<KisFact>), true, name)
    const redirected = { responseHeaders: { Location: '/join/ZQ81' } }
    assert.equal(crosses({}, { path: '/join/ZQ81' }, redirected), true, 'a redirect target')
    const long = '9007199254740993'
    const raw = { responseBody: `{"id":${long}}` }
    assert.equal(
      crosses({}, { requestHeaders: JSON_BODY, requestBody: `{"id":${long}}` }, raw),
      true,
    )
    assert.equal(crosses({ word: 'xkqvbmzt' }, { query: { c: 'xkqvbmzt' } }), true, 'a long word')
  })

  test('CLEAN: a token inside a JSON message is linked like one inside a page (pmr-05891eceec55)', () => {
    const token = 'eyJhbGciOi.eyJkb2MiOjd9.c2ln-81_x'
    const read = { path: DOC, query: { token } }
    for (const message of [
      `Shared with viewer. Use ${token} to open it.`,
      `Open ${ORIGIN}${DOC}?token=${token}.`,
      `code:${token}`,
    ])
      assert.equal(crosses({ message }, read), true, message)
    const signed = 'q7/Zk+81=='
    const escaped = { message: `100% ready: ${ORIGIN}/join?t=${encodeURIComponent(signed)}, enjoy` }
    assert.equal(
      crosses(escaped, { query: { t: signed } }),
      true,
      'an escaped token in a prose link',
    )

    const unread = { method: 'POST', requestBody: 'opaque text' }
    assert.equal(crosses({ note: 'id zq81' }, unread), true, 'a short message may name a code')
    assert.equal(crosses({ id: 3, note: 'ok' }, unread), false, 'TP: nothing shown could redeem')

    // The same grant beside a probe: it is shown with the probe that presents its token, and only with that one.
    const grant = fact('g', 'owner_a', 'POST', `${DOC}/shares`, 201, A, {
      requestHeaders: JSON_BODY,
      requestBody: '{"to":"principal_b"}',
      ...answering({ message: `Use ${token} to open it.` }),
    })
    const presenting = attempt(B, [grant], { query: { token } })
    assert.deepEqual(grantReadingOf(presenting).shown?.forkScope, ['shown_value_presented'])
    assert.equal(decide([presenting]), 'review:p')
    assert.equal(grantReadingOf(attempt(B, [grant])).shown, null, 'TP: no token presented')
  })

  test('CLEAN: a text answer has no whole values, so an opaque value anywhere inside it is linked', () => {
    const read = { path: '/join/ZQ81' }
    for (const responseBody of [
      '<p>Your code is ZQ81, valid today</p>',
      '<a href="/join/ZQ81">open</a>',
      '{"id":3}\n{"code":"ZQ81"}',
      'id,code\n3,ZQ81',
      'id ZQ81',
    ])
      assert.equal(crosses({}, read, { responseBody }), true, responseBody)
    for (const responseBody of ['<p>Shared with 3 members</p>', 'id,code\n3,ZQ812'])
      assert.equal(crosses({}, read, { responseBody }), false, `TP: ${responseBody}`)
    const page = { responseBody: '<p>docs 3 of 2026</p>' }
    assert.equal(crosses({}, { path: '/docs/3', query: { y: '2026' } }, page), false, 'TP: no code')
  })

  test('CLEAN: a sealed credential, a redacted value or a credential header crosses unseen', () => {
    for (const [name, body, over] of [
      ['a sealed credential', { token: 'kis-fp-0011223344556677' }, {}],
      ['a redacted value', { note: '[redacted]' }, {}],
      ['a credential header', {}, { responseHeaders: { 'X-Auth-Token': 'k' } }],
      ['a cut answer', {}, { responseHeaders: { [BROKER_CUT_MARK_HEADER]: '1' } }],
    ] as const)
      assert.equal(crosses(body, {}, over), true, name)
  })

  test('CLEAN: a grant on the live target or of no attested universe reaches every read', () => {
    for (const stateUniverse of [LIVE, NONE, B])
      assert.equal(crosses({ ok: true }, {}, { stateUniverse }), true, nameOf(stateUniverse))
    assert.equal(crosses({ ok: true }, { stateUniverse: NONE }), true, 'an unattested read')
    assert.equal(crosses({ ok: true }, {}), false, 'its clean twin')
  })
})
