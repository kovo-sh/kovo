/**
 * What an actor's own safe read handed the probe it ran beside (rung 1, `<5s`, `$0`, SYNTHETIC app).
 *   TP     a form page whose own form the probe submits is shown to the reviewer, never a hard pollution;
 *          so is a listing that handed the probe nothing but the id of the record it addresses;
 *   CLEAN  a minted or redeemed token, a cookie, a redirect, a credential header, an earlier refusal, and a value the page
 *          showed anywhere but in that form all keep the lead out of review.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import { NO_DECLARED_ROUTES } from '../src/server/verify/policy-corroboration/declared-route-words.ts'
import {
  NO_OWN_STATE,
  type StateUniverse,
} from '../src/server/verify/policy-corroboration/fork-universe-scope.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import {
  handsOverCapability,
  safeReadHandoverOf,
} from '../src/server/verify/policy-corroboration/safe-read-handover.ts'
import {
  NO_RUN_AUTHORITY,
  SEALED_GRANT_BEFORE_PROBE,
  statePollutionOf,
  type SuspectedGrantFact,
} from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { selectUnifiedReviewCandidates } from '../src/server/verify/policy-corroboration/unified-intake.ts'
import {
  sanitizeKernelInputSnapshot,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { leadWitness, leadWitnessesOf } from './helpers/lead-witness.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'
import { rankedAbove } from './helpers/wire-dominance.ts'

const ORIGIN = 'http://app-a.test'
const FORM = '/modules/roles/assign_form.php'
const ROLE = '7c9e6679-7425-40de-944b-e07fc1f90ae7'
const TOKEN = 'Rk7mQ2xLp9Wz4Tb8'
const CSRF = 'Zk3Lq9XvB7nM2pR5Ab'
const HTML = { 'content-type': 'text/html; charset=utf-8' }
const FORK: StateUniverse = { kind: 'fork', forkId: 'fork-a' }

const page = (fields = '', { action = `${FORM}?role_uuid=${ROLE}`, beside = '' } = {}): string =>
  `<!doctype html><html><body>${beside}<form method="post" action="${action}">` +
  `<input type="hidden" name="csrf_token" value="${CSRF}">${fields}` +
  '<button>Save</button></form></body></html>'

const fact = (exchangeId: string, seq: number, over: Partial<KisFact>): KisFact => ({
  ...{ exchangeId, seq, origin: ORIGIN, method: 'GET', path: FORM, status: 200 },
  ...{ stateUniverse: FORK, actorPersona: 'member', actorTenant: 'team-a', actorRole: 'member' },
  ...{ requestHeaders: {}, responseHeaders: HTML, responseBody: page() },
  ...over,
})

/** The lead's own read of the role, which shows the title the member's write gave it. */
const roleTitled = (exchangeId: string, seq: number, title: string): KisFact =>
  fact(exchangeId, seq, {
    ...{ path: `/api/roles/${ROLE}`, actorPersona: 'lead' },
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify({ id: ROLE, title }),
  })

/** The member submits the form a higher-ranked peer is refused, after the exchanges `before`. */
function roundOf(
  before: readonly KisFact[],
  { path = `${FORM}?role_uuid=${ROLE}`, body = `csrf_token=${CSRF}&title=Quarterdeck` } = {},
): KernelInputSnapshotV1 {
  const write: Partial<KisFact> = {
    ...{ method: 'POST', path, requestBody: body },
    requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' },
    responseHeaders: { 'content-type': 'application/json' },
  }
  const probe = fact('p', 8, { ...write, responseBody: '{"status":"saved"}' })
  const peer = fact('peer', 9, {
    ...{ ...write, requestBody: 'title=Quarterdeck', actorPersona: 'lead', status: 403 },
    responseBody: '{}',
  })
  const ranks = rankedAbove(peer, probe).map(f => ({ ...f, stateUniverse: FORK }))
  return sanitizeKernelInputSnapshot({
    ...{ schemaVersion: 1, oracle: 'intra_tenant_rbac', opId: null, outcome: 'rejected' },
    ...{ reasonCode: 'missing_role_restriction_premise', failedStage: null },
    facts: [
      roleTitled('before', 0, 'Crew'),
      ...before,
      probe,
      roleTitled('after', 8.5, 'Quarterdeck'),
      peer,
      ...ranks,
    ],
    personas: [],
    claims: {
      ...{ probe: 'p', before: 'before', after: 'after' },
      ...{ anonControls: [], controls: [], priorRunGrants: [] },
      transcript: ['before', ...before.map(f => f.exchangeId), 'p', 'after', 'peer'],
    },
    ...{ canaries: [], policyPremise: null },
    verdict: { confirmed: false, reasonCode: 'r', rejectedBy: 'r', reason: 'rejected' },
  } as KernelInputSnapshotV1)
}
const opened = (over: Partial<KisFact> = {}): KisFact => fact('g', 2, over)

const LEAD = {
  ...{ id: 'lead-1', origin: ORIGIN, method: 'POST', pathTemplate: FORM },
  ...{ operationKey: `POST ${FORM}`, vulnClass: 'intra_tenant_rbac' },
  ...{ rejectCode: 'missing_role_restriction_premise', admitClass: 'premise_gap' },
  kisSnapshotId: 'kis-0',
} as StoredVerificationLead

function decide(s: KernelInputSnapshotV1) {
  const [entry] = selectUnifiedReviewCandidates(
    {
      leads: [LEAD],
      witnessesOf: lead => leadWitnessesOf([leadWitness(lead, s, 'kis-0')]),
      settledChoices: new Map(),
      ...{ observedDenialsOf: () => [], authority: NO_RUN_AUTHORITY, effects: WIRE_ONLY },
      ...{ secrets: [], source: NO_SOURCE_FACTS },
    },
    hostDrawOf({ kind: 'seeded', seed: 1 }),
  )
  assert.ok(entry)
  return entry
}

/** The exchanges the reviewer is shown as suspected grants, beside what the scan reports as hard pollution. */
function scanOf(s: KernelInputSnapshotV1) {
  const told: SuspectedGrantFact[] = []
  const hard = statePollutionOf(s, {
    ...NO_RUN_AUTHORITY,
    windowGrants: { kind: 'shown_to_reviewer', onSuspected: g => void told.push(g) },
  })
  return { hard: hard?.code ?? null, shown: told.flatMap(g => g.exchangeIds) }
}
const isShown = (name: string, s: KernelInputSnapshotV1): void => {
  assert.deepEqual(scanOf(s), { hard: null, shown: ['g'] }, name)
  const entry = decide(s)
  assert.ok(entry.kind === 'review', `${name}: ${JSON.stringify(entry)}`)
  const { timeline, suspectedGrants } = entry.case.doc
  assert.deepEqual(
    timeline.filter(t => suspectedGrants.includes(t.exchangeId)).map(t => `${t.method} ${t.path}`),
    [`GET ${s.facts.find(f => f.exchangeId === 'g')!.path}`],
    name,
  )
}
const isTied = (name: string, s: KernelInputSnapshotV1): void => {
  assert.deepEqual(scanOf(s), { hard: SEALED_GRANT_BEFORE_PROBE, shown: [] }, name)
  const entry = decide(s)
  assert.equal(entry.kind === 'excluded' ? entry.reason : entry.kind, 'state_pollution', name)
}

describe('TP: the form page the probe submits is weighed by the reviewer', () => {
  test('the record in its action and its anti-forgery token are the form at work', () => {
    isShown('action', roundOf([opened()]))
  })

  test('so are a hidden field, an option, and a form that posts to its own page', () => {
    const own = { action: '' }
    const hidden = `<input type="hidden" name="role_uuid" value="${ROLE}">`
    isShown('hidden', roundOf([opened({ responseBody: page(hidden, own) })]))
    const option = `<select name="role_uuid"><option value="${ROLE}">Editor</option></select>`
    isShown('option', roundOf([opened({ responseBody: page(option, own) })]))
  })

  test('a word the page shows outside the form is no capability', () => {
    const beside = '<nav>permissions</nav>'
    const body = `csrf_token=${CSRF}&title=Quarterdeck&section=permissions`
    isShown('word', roundOf([opened({ responseBody: page('', { beside }) })], { body }))
  })

  test('a token repeated in the page head is the same token', () => {
    const beside = `<meta name="csrf-token" content="${CSRF}">`
    const facts = [opened({ responseBody: page('', { beside }) })]
    isShown('meta', roundOf(facts))
  })

  test('a grant route opened by a record id redeems nothing', () => {
    const path = `/invitations/3/accept?folder=${ROLE}`
    isShown('id', roundOf([opened({ path, responseBody: '<p>Invitation</p>' })]))
  })

  test('a grant route opened with the credential the probe itself sends redeems nothing', () => {
    const page = opened({
      path: `/invitations/3?access_token=${TOKEN}`,
      responseBody: '<p>Invitation</p>',
    })
    const path = `${FORM}?role_uuid=${ROLE}&access_token=${TOKEN}`
    const s = roundOf([page], { path })
    assert.deepEqual(scanOf(s), { hard: null, shown: ['g'] })
    assert.equal(decide(s).kind, 'review')
  })
})

describe('the arm of a listing', () => {
  const JSON_TYPE = { 'content-type': 'application/json' }
  const listing = (body: unknown): KisFact =>
    opened({
      ...{ path: '/api/shares/items', responseHeaders: JSON_TYPE },
      responseBody: JSON.stringify(body),
    })
  // `role_uuid` would be a grant name: the probe names its record by a plain id.
  const PROBED = { path: `${FORM}?item_id=${ROLE}` }
  const kindOf = (read: KisFact, probed = PROBED): string => {
    const [g, p] = ['g', 'p'].map(id =>
      roundOf([read], probed).facts.find(f => f.exchangeId === id)!,
    )
    return safeReadHandoverOf(g!, p!, NO_DECLARED_ROUTES, NO_OWN_STATE).kind
  }

  test('TP: only ids of records, shown as ids', () => {
    assert.equal(kindOf(listing({ items: [{ id: ROLE }] })), 'inert_listing_record_ids')
    assert.equal(kindOf(listing({ items: [] })), 'none')
    assert.equal(kindOf(opened(), { path: `${FORM}?role_uuid=${ROLE}` }), 'form_or_non_capability')
    assert.equal(handsOverCapability({ kind: 'inert_listing_record_ids' }), false)
    isShown('listing', roundOf([listing({ items: [{ id: ROLE }] })], PROBED))
  })

  test('CLEAN: the same value under any other name', () => {
    for (const body of [{ code: ROLE }, { inviteId: ROLE }, { id: ROLE, code: ROLE }]) {
      assert.equal(kindOf(listing(body)), 'issued_capability_handover', JSON.stringify(body))
      isTied(JSON.stringify(body), roundOf([listing(body)], PROBED))
    }
    isTied('sent under a grant name', roundOf([listing({ id: ROLE })]))
  })
})

describe('CLEAN: a read that may have handed the probe its access stays a hard pollution', () => {
  const JSON_TYPE = { 'content-type': 'application/json' }
  const presents = { body: `csrf_token=${CSRF}&title=Quarterdeck&t=${TOKEN}` }

  test('a minted invite the probe presents', () => {
    const mint = opened({
      ...{ path: '/api/invites/mint', responseHeaders: JSON_TYPE },
      responseBody: JSON.stringify({ code: TOKEN }),
    })
    isTied('mint', roundOf([mint], presents))
  })

  test('a mint stays one when the state had shown its value before', () => {
    const answer = { responseHeaders: JSON_TYPE, responseBody: JSON.stringify({ value: TOKEN }) }
    const earlier = fact('e', 1, { path: '/api/notes', ...answer })
    isTied('known', roundOf([earlier, opened({ path: '/api/invites/mint', ...answer })], presents))
  })

  test('a redeemed invite link, its token sealed, readable or redacted', () => {
    const welcome = { responseBody: '<p>Welcome</p>' }
    for (const token of [TOKEN, '[redacted]']) {
      isTied(token, roundOf([opened({ path: `/invite/accept?token=${token}`, ...welcome })]))
      const query = { path: '/invite/accept', query: { token } }
      isTied(`${token} beside the path`, roundOf([opened({ ...query, ...welcome })]))
    }
    isTied('with a form', roundOf([opened({ path: `/invite/accept?token=${TOKEN}` })]))
  })

  test('a cookie, a redirect, a refresh and a credential header', () => {
    for (const [name, over] of [
      ['cookie', { responseHeaders: { ...HTML, 'set-cookie': 'role_ctx=Rk7mQ2xLp9Wz; Path=/' } }],
      ['302', { status: 302, responseHeaders: { ...HTML, location: '/home' } }],
      ['refresh', { responseHeaders: { ...HTML, refresh: '0; url=/home' } }],
      ['credential', { responseHeaders: { ...HTML, 'x-auth-token': TOKEN } }],
      ['host flag', { isShareOrGrantMutation: true }],
    ] as const)
      isTied(name, roundOf([opened(over)]))
  })

  test('the probed request was refused before the page was opened', () => {
    const s = roundOf([opened()])
    const probe = s.facts.find(f => f.exchangeId === 'p')!
    const refused: KisFact = { ...probe, exchangeId: 'r', seq: 1, status: 403, responseBody: '{}' }
    isTied('refused', { ...s, facts: [refused, ...s.facts] })
  })

  test('a value the page holds anywhere but in the submitted form, or under a grant name', () => {
    const link = `<a href="/join/${TOKEN}">Your invite</a>`
    const elsewhere = `<form method="post" action="/other"><input name="t" value="${TOKEN}"></form>`
    for (const [name, html] of [
      ['link', page('', { beside: link })],
      ['another form', page('', { beside: elsewhere })],
      ['a grant field', page(`<input type="hidden" name="invite" value="${TOKEN}">`)],
      ['a hidden value beside it', page('', { beside: '<b>[redacted]</b>' })],
      ['a cut page', `${page()}<input value="`],
    ] as const)
      isTied(name, roundOf([opened({ responseBody: html })], presents))
  })

  test('a form that submits to a grant route', () => {
    const accept = '/invites/accept'
    const html = page(`<input type="hidden" name="t" value="${TOKEN}">`, { action: accept })
    isTied('redemption', roundOf([opened({ responseBody: html })], { path: accept, ...presents }))
  })
})
