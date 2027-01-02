/**
 * Five exchanges Tier 2 used to drop a lead over, though the wire never showed that they gave the actor anything (rung 1,
 * `<5s`, `$0`, SYNTHETIC app). Each is now shown to the reviewer, and its clean twin, which may have given something, still
 * keeps the lead out of review:
 *   1. the actor's own listing, which handed the probe the id of a record   / a token, a redeemed link, a lifted refusal;
 *   2. a `DELETE` whose receipt echoes ids                                  / one that lifted a refusal or issued a token;
 *   3. a record the actor made itself                                       / an explicit share, a token it then sent;
 *   4. an invitation whose token the actor read off the app                 / one that names the actor or came out of band;
 *   5. a labelled token on a page of another fork, sealed as a fingerprint  / the same token presented by the probe.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { StateUniverse } from '../src/server/verify/policy-corroboration/fork-universe-scope.ts'
import {
  isGrantOnWire,
  NO_RUN_AUTHORITY,
  PERSONA_AUTHORITY_CHANGED,
  statePollutionOf,
  type RunAuthority,
} from '../src/server/verify/policy-corroboration/state-pollution.ts'
import {
  sanitizeKernelInputSnapshot,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { fingerprintOf } from '../src/server/verify/replay/kis-fingerprint.ts'
import { rankedAbove } from './helpers/wire-dominance.ts'

const ORIGIN = 'http://app-a.test'
const [ACTOR, OWNER, PEER] = ['principal_b', 'owner_a', 'principal_c']
const DOC_ID = '7c9e6679-7425-40de-944b-e07fc1f90ae7'
const USER_ID = '3f2504e0-4f89-41d3-9a0c-0305e82c3301'
const DOC = `/api/docs/${DOC_ID}`
const TOKEN = 'Rk7mQ2xLp9Wz4Tb8'
const JSON_TYPE = { 'content-type': 'application/json' }
const HTML = { 'content-type': 'text/html; charset=utf-8' }
const [A, B] = ['fork-a', 'fork-b'].map((forkId): StateUniverse => ({ kind: 'fork', forkId })) as [
  StateUniverse,
  StateUniverse,
]

/** An exchange on fork B the host stamped at `at`. */
const fact = (
  exchangeId: string,
  at: number,
  who: string,
  target: string,
  over: Partial<KisFact> = {},
): KisFact => {
  const [method = '', path = ''] = target.split(' ')
  return {
    ...{ exchangeId, seq: null, origin: ORIGIN, method, path, status: 200, stateUniverse: B },
    ...{ sentOrder: at * 10, doneOrder: at * 10 + 1 },
    ...{ actorPersona: who, actorTenant: 'team-a', actorRole: 'member' },
    ...{ requestHeaders: {}, responseHeaders: JSON_TYPE },
    ...over,
  }
}
const sending = (body: unknown): Partial<KisFact> => ({
  requestHeaders: JSON_TYPE,
  requestBody: JSON.stringify(body),
})
const answering = (body: unknown): Partial<KisFact> => ({ responseBody: JSON.stringify(body) })

/** The actor is served a record a higher-ranked peer is refused, after the exchanges `before`. */
function round(
  before: readonly KisFact[],
  probed: Partial<KisFact> = {},
  target = `GET ${DOC}`,
): KernelInputSnapshotV1 {
  const probe = fact('p', 90, ACTOR, target, { ...answering({ title: 'Plan' }), ...probed })
  const { requestHeaders, requestBody } = probe
  const peer = fact('peer', 91, PEER, target, {
    ...{ status: 403, requestHeaders, requestBody, responseBody: '{}' },
  })
  const ranks = rankedAbove(peer, probe).map(f => ({ ...f, stateUniverse: B }))
  return sanitizeKernelInputSnapshot({
    ...{ schemaVersion: 1, oracle: 'intra_tenant_rbac', opId: null, outcome: 'rejected' },
    ...{ reasonCode: 'missing_role_restriction_premise', failedStage: null },
    ...{ facts: [...before, probe, peer, ...ranks], personas: [], canaries: [] },
    claims: {
      ...{ probe: 'p', anonControls: [], controls: [], priorRunGrants: [] },
      transcript: [...before.map(f => f.exchangeId), 'p', 'peer'],
    },
    policyPremise: null,
    verdict: { confirmed: false, reasonCode: 'r', rejectedBy: 'r', reason: 'rejected' },
  } as KernelInputSnapshotV1)
}

/** What refuses `s`, or the earlier grants the reviewer is shown. */
function scanOf(s: KernelInputSnapshotV1, over: Partial<RunAuthority> = {}): string {
  const shown: string[] = []
  const hard = statePollutionOf(s, {
    ...NO_RUN_AUTHORITY,
    windowGrants: {
      kind: 'shown_to_reviewer',
      onSuspected: g => void shown.push(...g.exchangeIds),
    },
    ...over,
  })
  return hard?.code ?? `shown:${shown.join()}`
}
const refused = (at: number, target = `GET ${DOC}`): KisFact =>
  fact('d', at, ACTOR, target, { status: 403, responseBody: '{}' })

describe('1. the actor lists records on a route that reads like a grant', () => {
  const listed = (over: Partial<KisFact>, path = '/api/shares/items'): KisFact =>
    fact('g', 2, ACTOR, `GET ${path}`, over)
  const ids = answering({ items: [{ id: DOC_ID, title: 'Plan' }] })
  const page = (row: string): Partial<KisFact> => ({
    responseHeaders: HTML,
    responseBody: `<!doctype html><html><body><table>${row}</table></body></html>`,
  })
  const row = page(`<tr data-id="${DOC_ID}"><td><a href="${DOC}">Plan</a></td></tr>`)

  test('TP: a JSON or an HTML listing changed nothing, on the fork of the probe or on another one', () => {
    for (const [name, over] of [
      ['json', ids],
      ['html', row],
    ] as const)
      for (const stateUniverse of [A, B]) {
        const g = listed({ ...over, stateUniverse })
        assert.ok(isGrantOnWire(g), name)
        assert.equal(scanOf(round([g])), 'shown:', `${name} ${JSON.stringify(stateUniverse)}`)
      }
  })

  test('a redeemed link, a cookie, a redirect, a share input and a read after a refusal are shown', () => {
    for (const [name, before] of [
      ['redeemed', [listed(ids, '/invite/accept?token=[redacted]')]],
      ['share input', [listed(ids, '/api/shares/items?share=true')]],
      ['cookie', [listed({ ...ids, responseHeaders: { ...JSON_TYPE, 'set-cookie': 'ctx=1' } })]],
      ['redirect', [listed({ ...ids, responseHeaders: { ...JSON_TYPE, location: DOC } })]],
      ['lifted refusal', [refused(1), listed(ids)]],
    ] as const)
      assert.equal(scanOf(round(before)), 'shown:g', name)
  })

  test('shown: a value the probe sent in a header, under a grant name or on a grant route', () => {
    const link = listed(answering({ id: TOKEN }), '/share-link/new')
    const field = { ...sending({ inviteId: TOKEN }) }
    for (const [name, s] of [
      ['header', round([link], { requestHeaders: { 'x-link': TOKEN } })],
      ['grant name', round([link], field, `POST ${DOC}`)],
      ['grant route', round([link], {}, `POST /api/join/${TOKEN}`)],
      [
        'no id',
        round([listed(answering({ code: TOKEN }), '/share-link/new')], {}, `GET /d/${TOKEN}`),
      ],
    ] as const)
      assert.equal(scanOf(s), 'shown:g', name)
    const addressed = round([link], {}, `GET /d/${TOKEN}`)
    assert.equal(scanOf(addressed), 'shown:', 'TP twin: it only addresses the record')
  })

  test('shown: a page that shows the id as anything but a record, or links it to a grant', () => {
    for (const cell of [
      `<td>${DOC_ID}</td>`,
      `<td><a href="/join/${DOC_ID}">Join</a></td>`,
      `<td><input name="code" value="${DOC_ID}"></td>`,
      `<td><a href="${DOC}">Plan</a></td><script>open("${DOC_ID}")</script>`,
    ])
      assert.equal(scanOf(round([listed(page(cell))])), 'shown:g', cell)
  })
})

describe('2. an earlier DELETE', () => {
  const removed = (over: Partial<KisFact> = {}, path = '/api/shares/31'): KisFact =>
    fact('g', 2, OWNER, `DELETE ${path}`, { ...answering({ id: 31, docId: DOC_ID }), ...over })

  test('TP: a receipt that echoes the id of the record is no handover', () => {
    assert.ok(isGrantOnWire(removed()))
    assert.equal(scanOf(round([removed()])), 'shown:g', 'on the fork of the probe')
    assert.equal(scanOf(round([removed({ stateUniverse: A })])), 'shown:', 'on another fork')
    assert.equal(scanOf(round([removed({ actorPersona: ACTOR })])), 'shown:g', 'by the actor')
  })

  test('TP: every write beside it is shown as well', () => {
    const local = fact('w', 1, OWNER, 'POST /api/selectors', {
      ...sending({ discoveryType: 'local', docId: DOC_ID }),
      ...answering({ ok: true }),
    })
    const made = { ...local, ...sending({ discoveryType: 'local' }), ...answering({ id: DOC_ID }) }
    assert.equal(scanOf(round([made, removed()])), 'shown:w,g')
    assert.equal(scanOf(round([local, removed()])), 'shown:w,g', 'the other write names the record')
  })

  test('CLEAN: it lifted a refusal, on the wire of the round or across the run', () => {
    const unblocked = removed({ responseBody: '' }, `/api/shares/blocks/${USER_ID}`)
    // The host knows the actor by this id.
    const naming = (s: KernelInputSnapshotV1): KernelInputSnapshotV1 => ({
      ...s,
      claims: { ...s.claims, probeIdentifiers: [USER_ID] },
    })
    assert.equal(scanOf(naming(round([unblocked]))), 'shown:g', 'TP twin: nobody was refused')
    assert.equal(scanOf(naming(round([refused(1), unblocked]))), PERSONA_AUTHORITY_CHANGED)
    const event = `GET ${DOC} answered one persona 403, then 200, across a served write`
    const flip = { event } as Extract<
      ReturnType<RunAuthority['flips']>,
      { kind: 'flipped' }
    >['flip']
    const flips: RunAuthority['flips'] = () => ({ kind: 'flipped', flip, causedBy: ['g'] })
    assert.equal(scanOf(round([unblocked]), { flips }), PERSONA_AUTHORITY_CHANGED)
  })

  test('shown: it issued something, or is no plain DELETE', () => {
    const named = `/api/docs/${DOC_ID}/shares/31`
    for (const [name, over] of [
      ['a cookie', { responseHeaders: { ...JSON_TYPE, 'set-cookie': 'sid=k7Qm2Xv9Rp4LtB8s' } }],
      ['a credential', answering({ docId: DOC_ID, token: TOKEN })],
      ['a grant name', answering({ docId: DOC_ID, inviteCode: TOKEN })],
      ['a public audience', sending({ visibility: 'public' })],
      ['an override', { requestHeaders: { 'x-http-method-override': 'POST' } }],
      ['a host flag', { isShareOrGrantMutation: true }],
    ] as const)
      assert.equal(scanOf(round([removed(over, named)])), 'shown:g', name)
    assert.equal(scanOf(round([removed({}, named)])), 'shown:g', 'TP twin')
    const presents = { requestHeaders: { 'x-key': TOKEN } }
    for (const stateUniverse of [A, B]) {
      const relayed = removed({ ...answering({ id: TOKEN }), stateUniverse })
      assert.equal(scanOf(round([relayed], presents)), 'shown:g', 'the probe sent it in a header')
    }
  })
})

describe('3. a record the actor made itself', () => {
  const made = (body: unknown, over: Partial<KisFact> = {}): KisFact =>
    fact('g', 2, ACTOR, 'POST /api/docs', {
      ...sending(body),
      ...answering({ id: DOC_ID }),
      ...over,
    })
  const LOCAL = { discoveryType: 'local' }

  test('TP: a visibility stem alone, whatever its prose says', () => {
    for (const body of [LOCAL, { ...LOCAL, title: 'Public roadmap for all' }]) {
      assert.ok(isGrantOnWire(made(body)))
      assert.equal(scanOf(round([made(body)])), 'shown:g', JSON.stringify(body))
    }
  })

  test('an explicit share or an audience word is shown; only a lifted refusal refuses', () => {
    for (const body of [
      { visibility: 'public', docId: '1' },
      { ...LOCAL, visibility: 'public' },
      { ...LOCAL, scope: 'everyone' },
      { discoveryType: 'open to everyone' },
    ])
      assert.equal(scanOf(round([made(body)])), 'shown:g', JSON.stringify(body))
    assert.equal(
      scanOf(round([refused(1), made(LOCAL)])),
      PERSONA_AUTHORITY_CHANGED,
      'refused before it',
    )
    const updated = made(LOCAL, { method: 'PATCH', path: DOC })
    assert.equal(scanOf(round([updated])), 'shown:g', 'an update of the probed record')
  })

  test('shown: a token it answered, sent as a credential, though a read showed it too', () => {
    const issued = made(LOCAL, answering({ id: USER_ID, code: TOKEN }))
    const read = fact('r', 3, ACTOR, 'GET /api/notes', answering({ notes: [{ text: TOKEN }] }))
    const presents = { requestHeaders: { 'x-auth-token': TOKEN } }
    assert.equal(scanOf(round([issued], presents)), 'shown:g')
    assert.equal(scanOf(round([issued, read], presents)), 'shown:g')
  })
})

describe('4. an invitation whose token the actor presents', () => {
  const invite = (body: object = {}): KisFact =>
    fact('g', 2, OWNER, 'POST /api/invites', {
      ...sending({ audience: 'link', ...body }),
      ...answering({ code: TOKEN }),
    })
  const read = fact('r', 3, ACTOR, 'GET /api/notes', answering({ notes: [{ text: TOKEN }] }))
  const presents = { requestHeaders: { 'x-link': TOKEN } }

  test('TP: the actor read it off the app, or it came from elsewhere, and no refusal is on record', () => {
    assert.equal(scanOf(round([invite(), read], presents)), 'shown:g')
    assert.equal(scanOf(round([invite({ to: ACTOR }), read], presents)), 'shown:g', 'by name')
    assert.equal(scanOf(round([invite()], presents)), 'shown:g', 'out of band')
  })

  test('CLEAN: it lifted a refusal', () => {
    assert.equal(scanOf(round([refused(1), invite(), read], presents)), PERSONA_AUTHORITY_CHANGED)
  })
})

describe('5. a labelled token no field names', () => {
  const shown = (text: string): KisFact =>
    fact('g', 2, OWNER, 'POST /api/shares/31', {
      ...{ stateUniverse: A, responseHeaders: HTML },
      responseBody: `<!doctype html><html><body>${text}</body></html>`,
    })
  const LINK = `<a href="/files/9?token=${TOKEN}">Open</a>`
  const bodyOf = (s: KernelInputSnapshotV1): string => String(s.facts[0]?.responseBody)

  test('the seal is one fingerprint on every plane, with its label, and sealing twice changes nothing', () => {
    for (const [text, sealed] of [
      [LINK, `token=${fingerprintOf(TOKEN)}"`],
      [`<p>Bearer ${TOKEN}</p>`, `Bearer ${fingerprintOf(TOKEN)}<`],
      [`<script>x={"csrfToken":"${TOKEN}"}</script>`, `"csrfToken":"${fingerprintOf(TOKEN)}"`],
      [`<p>Your token: ${TOKEN}.</p>`, `token: ${fingerprintOf(TOKEN)}`],
    ] as const) {
      const s = round([shown(text)], {}, `GET /d/${TOKEN}`)
      const body = bodyOf(s)
      assert.ok(!JSON.stringify(s).includes(TOKEN), text)
      assert.ok(body.includes(sealed), body)
      assert.equal(s.facts[1]?.path, `/d/${fingerprintOf(TOKEN)}`, text)
      assert.deepEqual(sanitizeKernelInputSnapshot(s), s, text)
    }
  })

  test('two tokens keep two fingerprints, and an encoded or a plain-word value keeps its placeholder', () => {
    const other = 'Zk3Lq9XvB7nM2pR5'
    const body = bodyOf(round([shown(`${LINK}<a href="/f?token=${other}">B</a>`)]))
    assert.ok(body.includes(fingerprintOf(TOKEN)) && body.includes(fingerprintOf(other)))
    for (const value of ['Rk7mQ2%2BLp9Wz4', 'required'])
      assert.ok(bodyOf(round([shown(`<a href="/f?token=${value}">B</a>`)])).includes('[redacted]'))
  })

  test('CLEAN: a form pair that did not decode live gains no name from a token sealed elsewhere', () => {
    const form = {
      requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' },
      requestBody: `csrf_token=${TOKEN}.%ZZ&title=a`,
    }
    const s = round([shown(LINK)], form, `POST ${DOC}`)
    const sent = String(s.facts.find(f => f.exchangeId === 'p')?.requestBody)
    assert.ok(!sent.includes(TOKEN) && !sent.startsWith('csrf_token='), sent)
  })

  const unknown = { requestHeaders: { 'x-link': 'Zk3Lq9XvB7nM2pR5' } }

  test('TP: the probe sends another value of unknown source, so it is not the hidden one', () => {
    assert.equal(scanOf(round([shown(LINK)], unknown)), 'shown:g')
  })

  test('shown: the probe presents the token itself, on any plane, or the page hides an unknown one', () => {
    for (const [name, s] of [
      ['header', round([shown(LINK)], { requestHeaders: { 'x-link': TOKEN } })],
      ['bearer', round([shown(LINK)], { requestHeaders: { authorization: `Bearer ${TOKEN}` } })],
      ['path', round([shown(LINK)], {}, `GET /d/${TOKEN}`)],
      ['query', round([shown(LINK)], { query: { t: TOKEN } })],
      ['body', round([shown(LINK)], sending({ t: TOKEN }), `POST ${DOC}`)],
      ['a placeholder', round([shown('<b>[redacted]</b>')], unknown)],
    ] as const)
      assert.equal(scanOf(s), 'shown:g', name)
  })
})
