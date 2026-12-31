/**
 * A form page the actor merely opened on another fork is no grant (rung 1, `<5s`, `$0`, SYNTHETIC generic app). The page
 * sits on a route that reads like a grant (`/access/create`) and embeds an anti-forgery token, which the capsule seal
 * redacts. The redacted value used to pollute every read of the run, whatever those reads sent.
 *   TP     the page clears when the actor's reads on the other fork send no value the page could have shown;
 *   CLEAN  a redeemed link, a value handed on, and an unattested, live-target or same-fork page still veto outside the
 *          review, and the `PollutionFact` names the clause that decided. The review argues a lead beside such a page and
 *          shows it to the reviewer.
 * A peer denial recorded on that other fork is evidence about the policy, never the probe's own state: it does not pull
 * its fork into the probe's scope, and a grant that moved it counts only when the witness rests on it alone.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { BROKER_CUT_MARK_HEADER } from '../src/server/core/http/stream-horizon.ts'
import type { AttorneyInvocation } from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import type {
  ForkScopeClause,
  StateUniverse,
} from '../src/server/verify/policy-corroboration/fork-universe-scope.ts'
import {
  isGrantOnWire,
  NO_RUN_AUTHORITY,
  pollutionDetailOf,
  SEALED_GRANT_BEFORE_PROBE,
  statePollutionOf,
} from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { wirePeerDenialsOf } from '../src/server/verify/policy-corroboration/wire-facts.ts'
import {
  sanitizeKernelInputSnapshot,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { fingerprintOf } from '../src/server/verify/replay/kis-fingerprint.ts'
import { exportSnapshotOf } from './fixtures/c111-open-by-design/timestamped-export-twin.ts'
import { closeScan, type RecordedHit } from './helpers/close-scan.ts'
import { ORIGIN } from './helpers/review-lead-premise-fixture.ts'
import type { ApprovedRunPersona } from './v4-tier-helpers.ts'

const [A, B] = ['fork-a', 'fork-b'].map((forkId): StateUniverse => ({ kind: 'fork', forkId })) as [
  StateUniverse,
  StateUniverse,
]
const LIVE: StateUniverse = { kind: 'canonical' }
const UNATTESTED: StateUniverse = { kind: 'unattested' }

const FORM = '/access/create'
const DOC = '/api/docs/7'
const TOKEN = 'Zk3Lq9XvB7nM2pR5'
const HTML = { 'content-type': 'text/html; charset=utf-8' }
/** A several-KB page whose inline script carries `TOKEN`; the seal turns it into its fingerprint. */
const page = (extra = ''): string =>
  '<!doctype html><html><head><title>New access</title>' +
  `<script>window.boot={"csrfToken":"${TOKEN}"}</script></head><body>` +
  '<form method="post" action="/access/create"><select name="team">' +
  Array.from({ length: 80 }, (_, i) => `<option value="${i}">Team ${i}</option>`).join('') +
  `</select><button>Save</button></form>${extra}</body></html>`

const fact = (
  exchangeId: string,
  who: string,
  path: string,
  stateUniverse: StateUniverse,
  over: Partial<KisFact> = {},
): KisFact => ({
  ...{ exchangeId, seq: null, origin: ORIGIN, method: 'GET', path, status: 200, stateUniverse },
  ...{ requestHeaders: {}, actorPersona: who, actorTenant: 'org-a', isAnonymous: false },
  ...over,
})
const opened = (over: Partial<KisFact> = {}, at: StateUniverse = A): KisFact =>
  fact('g', 'member', FORM, at, { responseHeaders: HTML, responseBody: page(), ...over })

/** The stored capsule of a round on `at` whose window holds `g`. */
const roundOf = (g: KisFact, probed: Partial<KisFact> = {}, at = B): KernelInputSnapshotV1 => {
  const probe = fact('p', 'member', DOC, at, { responseBody: '{"id":7}', ...probed })
  const s = exportSnapshotOf([g, probe], 'p')
  return sanitizeKernelInputSnapshot({
    ...s,
    claims: { ...s.claims, transcript: ['g', 'p'], priorRunGrants: [] },
  })
}
const pollutionOf = (s: KernelInputSnapshotV1) => statePollutionOf(s, NO_RUN_AUTHORITY)
const vetoes = (name: string, s: KernelInputSnapshotV1, clause: ForkScopeClause): void => {
  const pollution = pollutionOf(s)
  assert.equal(pollution?.code, SEALED_GRANT_BEFORE_PROBE, name)
  assert.deepEqual(pollution.forkScope, [clause], name)
  assert.ok(pollutionDetailOf([pollution]).endsWith(` (${clause})`), name)
}

describe('an opened form page on an attested foreign fork', () => {
  test('TP: it clears, and the run is told', () => {
    const s = roundOf(opened())
    const g = s.facts.find(f => f.exchangeId === 'g')!
    assert.ok(isGrantOnWire(g), 'the route alone still reads as a grant')
    const sealed = String(g.responseBody)
    assert.ok(!sealed.includes(TOKEN) && !sealed.includes('[redacted]'), 'the seal hid the token')
    assert.ok(sealed.includes(`"csrfToken":"${fingerprintOf(TOKEN)}"`), 'and it stays comparable')
    const scoped: string[] = []
    const run = { ...NO_RUN_AUTHORITY, onForkScoped: (id: string) => void scoped.push(id) }
    assert.equal(statePollutionOf(s, run), null)
    assert.deepEqual(scoped, ['p'])
    assert.equal(pollutionOf(roundOf(opened(), {}, LIVE)), null, 'a live-target round')
  })

  test("TP: the actor's own credential, sent on both forks, came from no page", () => {
    const auth = { requestHeaders: { authorization: 'Bearer Sess9f8e7d6c5b4a' } }
    assert.equal(pollutionOf(roundOf(opened(auth), auth)), null)
  })

  test('CLEAN: a value of unknown source may be the hidden one', () => {
    for (const [name, probed] of [
      ['a path segment', { path: `/api/docs/${TOKEN}` }],
      ['a query value', { query: { invite: TOKEN } }],
      ['a header', { requestHeaders: { 'x-invite': TOKEN } }],
      ['another credential', { requestHeaders: { authorization: `Bearer ${TOKEN}` } }],
      ['a body the host cannot read', { method: 'POST', requestBody: 'opaque text' }],
    ] as const)
      vetoes(name, roundOf(opened(), probed), 'hidden_value_shown')
  })

  test('CLEAN: a readable invite code on the page is linked to the read that presents it', () => {
    const plain = '<form action="/join"><a href="/join/ZQ81x">Your invite</a></form>'
    const g = opened({ responseBody: plain })
    vetoes('presented', roundOf(g, { query: { invite: 'ZQ81x' } }), 'shown_value_presented')
    assert.equal(pollutionOf(roundOf(g)), null, 'its twin that presents none')
  })

  test('CLEAN: an answer that is not an inert form page keeps the veto on its hidden value', () => {
    for (const [name, over] of [
      ['it set a cookie', { responseHeaders: { ...HTML, 'set-cookie': 'sid=1; Path=/' } }],
      ['it refreshed elsewhere', { responseHeaders: { ...HTML, refresh: '0; url=/home' } }],
      ['it is JSON', { responseHeaders: {}, responseBody: `{"csrfToken":"${TOKEN}"}` }],
      ['it holds no form', { responseBody: page().replaceAll('form', 'main') }],
      ['its last tag is cut', { responseBody: `${page()}<input value="` }],
      ['the host flagged it', { isShareOrGrantMutation: true }],
      ['it was submitted', { method: 'POST' }],
    ] as const)
      vetoes(name, roundOf(opened(over)), 'hidden_value_shown')
    const cut = { responseHeaders: { ...HTML, [BROKER_CUT_MARK_HEADER]: '1' } }
    vetoes('it was cut', roundOf(opened(cut)), 'unreadable_answer')
    const issued = { responseHeaders: { ...HTML, 'x-auth-token': TOKEN } }
    vetoes('it issued a credential', roundOf(opened(issued)), 'issued_credential_header')
  })
})

describe('a page or a redeemed link whose state may have reached the round', () => {
  const redeemed = (at: StateUniverse): KisFact =>
    fact('g', 'member', '/invitations/Xk9mQ2pLr7Wz/accept', at, {
      responseHeaders: { ...HTML, 'set-cookie': 'session=Rk7mQ2xLp9Wz; Path=/' },
      responseBody: '<p>Welcome to the team</p>',
    })

  test('CLEAN: the same fork, the live target and no attested universe veto, each by its clause', () => {
    for (const [at, clause] of [
      [B, 'same_fork'],
      [LIVE, 'live_target'],
      [UNATTESTED, 'unattested_universe'],
    ] as const) {
      vetoes(`page: ${clause}`, roundOf(opened({}, at)), clause)
      vetoes(`redemption: ${clause}`, roundOf(redeemed(at)), clause)
    }
    vetoes('an unattested read', roundOf(opened(), {}, UNATTESTED), 'unattested_universe')
  })

  test('CLEAN: a redemption on another fork vetoes the read that presents what it issued', () => {
    const issuing = {
      ...redeemed(A),
      responseBody: '<p>Your access code is <b>ZQ81x</b></p>',
    }
    vetoes('issued', roundOf(issuing, { query: { code: 'ZQ81x' } }), 'shown_value_presented')
  })
})

describe("a peer denial on an explore fork never joins the probe's own scope", () => {
  const C: StateUniverse = { kind: 'fork', forkId: 'fork-c' }
  const denied = (id: string, at: StateUniverse): KisFact =>
    fact(id, 'admin', DOC, at, { status: 403 })
  /** The wire of `at` ranks `admin` above the prober. */
  const ranked = (at: StateUniverse): readonly KisFact[] => [
    fact('rank-served', 'admin', '/api/admin/keys', at, { responseBody: '{"keys":3}' }),
    fact('rank-refused', 'member', '/api/admin/keys', at, { status: 403 }),
  ]
  /** A probe on `fork-b` beside `g` and the peer denials. */
  const beside = (
    g: KisFact,
    denials: readonly KisFact[],
    { rank = B, probed = {} }: { rank?: StateUniverse; probed?: Partial<KisFact> } = {},
  ): KernelInputSnapshotV1 => {
    const probe = fact('p', 'member', DOC, B, {
      responseBody: '{"id":7,"title":"Plan"}',
      ...probed,
    })
    const s = exportSnapshotOf([g, ...denials, probe, ...ranked(rank)], 'p')
    return sanitizeKernelInputSnapshot({
      ...s,
      claims: { ...s.claims, transcript: ['g', 'p'], priorRunGrants: [] },
    })
  }
  const credited = (s: KernelInputSnapshotV1): readonly string[] =>
    wirePeerDenialsOf(
      s,
      s.facts.find(f => f.exchangeId === 'p')!,
    ).map(f => f.exchangeId)
  /** The owner shares the probed document; the answer hands nothing on. */
  const share = (at: StateUniverse, body = '{"ok":true}'): KisFact =>
    fact('g', 'owner', `${DOC}/shares`, at, {
      ...{ method: 'POST', status: 201, responseBody: body },
      ...{ requestHeaders: { 'content-type': 'application/json' }, requestBody: '{"to":"member"}' },
    })

  test('TP: a form page opened on the fork of the denial clears, wherever the rank was read', () => {
    for (const rank of [A, B, C]) {
      const s = beside(opened(), [denied('peer', A)], { rank })
      assert.deepEqual(credited(s), ['peer'], 'the denial is credited run-wide')
      assert.equal(pollutionOf(s), null)
    }
  })

  test('TP: a grant that handed nothing on clears when a denial it never reached stands', () => {
    for (const at of [B, C]) {
      const s = beside(share(A), [denied('peer', A), denied('other', at)])
      assert.deepEqual(credited(s), ['peer', 'other'])
      assert.equal(pollutionOf(s), null)
    }
  })

  test('CLEAN: a grant beside the only denial the witness rests on vetoes', () => {
    vetoes('sole denial', beside(share(A), [denied('peer', A)]), 'same_fork')
  })

  test("CLEAN: the probe's own fork, a value handed to it and no attested universe veto", () => {
    const denials = [denied('peer', A), denied('other', C)]
    vetoes('page', beside(opened({}, B), denials), 'same_fork')
    vetoes('share', beside(share(B), denials), 'same_fork')
    vetoes('unattested', beside(share(UNATTESTED), denials), 'unattested_universe')
    vetoes('unattested page', beside(opened({}, UNATTESTED), denials), 'unattested_universe')
    const probed = { requestHeaders: { 'x-invite': 'ZQ81x' } }
    const handed = beside(share(A, '{"code":"ZQ81x"}'), denials, { probed })
    vetoes('handed over', handed, 'shown_value_presented')
  })
})

describe('a value the state of the read had itself issued', () => {
  const ID = 'k7qm2xv9rp4l'
  const C: StateUniverse = { kind: 'fork', forkId: 'fork-c' }
  const JSON_TYPE = { 'content-type': 'application/json' }
  const at = (seq: number, f: KisFact): KisFact => ({ ...f, seq })
  const lists = (id: string, on: StateUniverse, over: Partial<KisFact> = {}): KisFact =>
    fact(id, 'member', '/api/docs', on, { responseBody: `{"docs":[{"id":"${ID}"}]}`, ...over })
  /** A grant whose answer shows `ID`. */
  const echo = (on: StateUniverse): KisFact =>
    fact('g', 'owner', '/api/folders/31/shares', on, {
      ...{ method: 'POST', status: 201, responseBody: `{"docId":"${ID}"}` },
      ...{ requestHeaders: JSON_TYPE, requestBody: '{"to":"viewer_z"}' },
    })
  /** The round in the order given; its probe on `fork-b` reads the document `ID` names. */
  const inOrder = (
    before: readonly KisFact[],
    { after = [], probed = {} }: { after?: readonly KisFact[]; probed?: Partial<KisFact> } = {},
  ): KernelInputSnapshotV1 => {
    const probe = fact('p', 'member', `/api/docs/${ID}`, B, {
      responseBody: '{"title":"Plan"}',
      ...probed,
    })
    const s = exportSnapshotOf(
      [...before, probe, ...after].map((f, i) => at(i + 1, f)),
      'p',
    )
    return sanitizeKernelInputSnapshot({ ...s, claims: { ...s.claims, priorRunGrants: [] } })
  }
  /** `member` stores the value on `on`. */
  const stores = (on: StateUniverse, body = `{"ref":"${ID}"}`): KisFact =>
    fact('w', 'member', '/api/notes', on, {
      ...{ method: 'POST', status: 201, responseBody: '{"ok":true}' },
      ...{ requestHeaders: JSON_TYPE, requestBody: body },
    })

  test('TP: a seeded id the live target or the own fork showed first is no handover', () => {
    for (const on of [LIVE, B]) {
      assert.equal(pollutionOf(inOrder([lists('l', on), echo(A)])), null)
      assert.equal(pollutionOf(inOrder([echo(A), lists('l', on)])), null, 'the echo came first')
    }
    const form = {
      ...{ method: 'POST', path: '/api/import' },
      requestHeaders: { 'content-type': 'multipart/form-data; boundary=b' },
      requestBody:
        '--b\r\ncontent-disposition: form-data; name="f"; filename="a.csv"\r\n\r\n' +
        `id,${ID}\r\n--b--\r\n`,
    }
    assert.equal(pollutionOf(inOrder([lists('l', LIVE), echo(A)], { probed: form })), null, 'file')
    vetoes('CLEAN: file', inOrder([echo(A)], { probed: form }), 'shown_value_presented')
  })

  test('CLEAN: a value the own state did not provably issue before the read is one', () => {
    const list = lists('l', LIVE)
    for (const [name, s] of [
      ['only the foreign fork showed it', inOrder([echo(A)])],
      ['a third fork showed it', inOrder([lists('l', C), echo(A)])],
      ['an unattested exchange showed it', inOrder([lists('l', UNATTESTED), echo(A)])],
      ['it was listed after the read', inOrder([echo(A)], { after: [list] })],
      ['its answer only repeats the request', inOrder([{ ...list, query: { q: ID } }, echo(A)])],
      ['it was stored there first', inOrder([echo(A), stores(LIVE), list])],
      ['inside a text', inOrder([echo(A), stores(LIVE, `{"text":"see ${ID} now"}`), list])],
      ['by a request nobody can read', inOrder([echo(A), stores(LIVE, 'opaque text'), list])],
    ] as const)
      vetoes(name, s, 'shown_value_presented')
    const unordered = inOrder([list, echo(A)])
    const facts = unordered.facts.map(f => (f.exchangeId === 'l' ? { ...f, seq: null } : f))
    vetoes('no order places it', { ...unordered, facts }, 'shown_value_presented')
  })

  test('TP: a write that sent it after it was issued takes nothing back', () => {
    assert.equal(pollutionOf(inOrder([lists('l', LIVE), stores(LIVE), echo(A)])), null)
  })

  test('CLEAN: a known id beside a fresh one, and a grant on the own state, still veto', () => {
    const probed = { requestHeaders: { 'x-invite': 'ZQ81x' } }
    const both = { ...echo(A), responseBody: `{"docId":"${ID}","code":"ZQ81x"}` }
    vetoes('fresh', inOrder([lists('l', LIVE), both], { probed }), 'shown_value_presented')
    vetoes('same fork', inOrder([lists('l', LIVE), echo(B)]), 'same_fork')
    vetoes('live target', inOrder([lists('l', LIVE), echo(LIVE)]), 'live_target')
  })
})

describe('the production close over a real store', () => {
  const persona = (handle: string, privilege: 'member' | 'admin'): ApprovedRunPersona => ({
    ...{ handle, roleLabel: privilege, privilege, tenantRef: 'org-a' },
    ...{ authKind: 'bearer', secret: `synthetic-credential-of-${handle}` },
  })
  const cite = (line: number, role: string) => ({
    ...{ path: 'src/keys.js', startLine: line, endLine: line },
    role,
  })
  const CONVICTION: AttorneyInvocation = {
    kind: 'submitted',
    args: {
      violationCase: 'The handler never checks the role.',
      steelmanDefense: 'A guard may be mounted in front of it.',
      platformGlobalAuthority: 'none',
      executedBranchData: 'tenant_private_or_state_change',
      executedBranchPolicy: 'restricted_or_bypassed',
      restrictionBasis: 'same_entity_read_restricted',
      requirementBasis: 'executable_production_code',
      label: 'EXPLICIT_RESTRICTION_VIOLATED',
      citations: [cite(1, 'unguarded_path'), cite(2, 'restriction')],
    },
  }
  const CONFIG = '/api/billing/config'
  const BILLING = JSON.stringify({ plan: 'Enterprise', seats: 48, contact: 'Harbour desk' })

  const ROLES = '/access-control/user-roles/list.php'
  for (const [name, pageFork, path, tier2, scoped, opens] of [
    ['TP: the lead beside a foreign form page is argued', 'fork-a', CONFIG, 1, 1, FORM],
    [
      'TP: the lead beside a roles page on the probed fork is argued',
      'fork-b',
      CONFIG,
      1,
      0,
      ROLES,
    ],
    [
      'TP: beside a form page on the probed fork, which the reviewer is shown',
      'fork-b',
      CONFIG,
      1,
      0,
      FORM,
    ],
    ['TP: beside a form page of no attested universe, shown too', null, CONFIG, 1, 0, FORM],
    [
      'CLEAN: not when the probe may present its token',
      'fork-a',
      `${CONFIG}?t=${TOKEN}`,
      0,
      0,
      FORM,
    ],
  ] as const)
    test(name, async t => {
      const s = await closeScan(t, {
        personas: [persona('admin', 'admin'), persona('member', 'member')],
      })
      const steps: readonly RecordedHit[] = [
        { who: 'member', status: 200, path: opens, response: page(), forkId: pageFork },
        { who: null, status: 401, path, response: '{}', forkId: 'fork-b' },
        { who: 'admin', status: 200, path, response: BILLING, forkId: 'fork-b' },
        { who: 'member', status: 200, path, response: BILLING, forkId: 'fork-b' },
      ].map(h => ({ ...h, method: 'GET' }))
      const ids = s.record(steps)
      s.record(
        [
          { who: 'admin', status: 200, response: '{"keys":3}' },
          { who: 'member', status: 403, response: '{}' },
        ].map(h => ({ ...h, method: 'GET', path: '/api/admin/keys', forkId: 'fork-b' })),
      )
      const facts = steps.map(({ who, path: target, status, response }, i): KisFact => {
        const { stateUniverse: _unstated, ...f } = fact(ids[i]!, who ?? '', target, UNATTESTED)
        const actor = who === null ? { actorPersona: null, actorTenant: null } : {}
        const type = target === opens ? { responseHeaders: HTML } : {}
        return {
          ...f,
          status,
          responseBody: response,
          isAnonymous: who === null,
          ...actor,
          ...type,
        }
      })
      const [form, anon, control, probe] = ids
      s.seal({
        ...exportSnapshotOf(facts, probe!),
        ...{ oracle: 'access_control', reasonCode: 'missing_role_restriction_premise' },
        claims: {
          ...{ probe: probe!, privilegedControl: control!, anonControls: [anon!], controls: [] },
          ...{ transcript: [form!, anon!, control!, probe!], priorRunGrants: [] },
        },
        verdict: { confirmed: false, reasonCode: 'r', rejectedBy: 'r', reason: 'rejected' },
      } as KernelInputSnapshotV1)
      const session = s.open()
      await s.close(session, 'complete', async () => CONVICTION)
      assert.equal(s.storage.listPolicyCorroboratedAssessmentsForRun(s.runId).length, tier2)
      assert.equal(session.graph.trace.get('policy.review.pollution_fork_scoped'), scoped)
      const shown = opens === FORM && pageFork !== 'fork-a' ? 1 : 0
      assert.equal(session.graph.trace.get('policy.review.suspected_grants_shown') ?? 0, shown)
    })
})
