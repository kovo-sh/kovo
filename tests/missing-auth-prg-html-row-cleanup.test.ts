/**
 * `missing_authentication` (CWE-306) Post-Redirect-Get readback on a server-rendered list whose created row is deleted
 * afterwards (<5s, no network). An accepted `DELETE` of the very row that showed the anonymous canary explains why a
 * later read of the same page lacks it when the list is JSON, whose record names its own id. An HTML list names no row, so
 * the same round fails closed there (an accepted sound limit). Without that delete, with a delete of another
 * row, or on an app that enforces the check, nothing confirms.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { verifyReceipt, type ScriptProofExchange } from '../src/server/proof-receipt.ts'
import { buildAgentScriptReceipt } from './helpers/agent-script-receipt.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const ORIGIN = 'https://crm.example.invalid'
const LIST = '/app/contacts'
const CREATE = `${LIST}/new`
const SIBLING = `${LIST}/import`
const CANARY = 'kovo_tc_3f9a1c7e5b2d48a6c0e9f1b7d3a5c8e2'
const FORM = { 'content-type': 'application/x-www-form-urlencoded' }
const SESSION = { cookie: 'sessionid=sess-alice-0123456789abcdef' }

type Ex = ScriptProofExchange
type Row = readonly [id: number, note: string]
type Render = (rows: readonly Row[]) => Pick<Ex, 'body' | 'responseHeaders'>

const html: Render = rows => ({
  body: `<ul>${rows.map(([id, note]) => `<li><a href="${LIST}/${id}">${note}</a></li>`).join('')}</ul>`,
  responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
})
const json: Render = rows => ({
  body: JSON.stringify({ items: rows.map(([id, note]) => ({ id, note })) }),
  responseHeaders: { 'content-type': 'application/json' },
})

const anon = (exchangeId: string, status: number, over: Partial<Ex>): Omit<Ex, 'seq'> => ({
  ...{ exchangeId, status, method: 'POST', pathAndQuery: CREATE, origin: ORIGIN },
  ...{ personaHandle: null, actorRoleLabel: null, requestHeaders: FORM },
  ...over,
})
const owner = (exchangeId: string, status: number, over: Partial<Ex>): Omit<Ex, 'seq'> => ({
  ...anon(exchangeId, status, {}),
  ...{ personaHandle: 'alice', actorRoleLabel: 'owner (acme)', ambientAuth: 'cookie' },
  requestHeaders: SESSION,
  ...over,
})
const WIRE: NonNullable<Ex['wireCredentialProvenance']> = {
  ...{ authenticated: true, source: 'persona_vault', sources: ['persona_vault'] },
  ...{ personaHandle: 'alice', session: null, headerNames: [], cookieNames: ['sessionid'] },
  ...{ vaultCookieNames: ['sessionid'], jarCookieNames: [], vaultHeaderNames: [] },
  ...{ callerAuthHeaderNames: [], authMutated: false },
}

const GRACE: Row = [39, 'Grace']
const OWNERS: Row = [40, 'owner-note']
const LEAKED: Row = [41, CANARY]

interface Round {
  readonly render: Render
  /** Where the anonymous create redirects. */
  readonly probeLocation?: string
  /** The list right after the anonymous create. */
  readonly after: readonly Row[]
  /** The row the owner deletes next (`null`: none). */
  readonly deletes: number | null
  /** The last read of the list. */
  readonly later: readonly Row[]
}

function verdict(r: Round) {
  const read = (id: string, rows: readonly Row[]) =>
    owner(id, 200, { method: 'GET', pathAndQuery: LIST, ...r.render(rows) })
  const exchanges = [
    anon('ex-guard', 401, { pathAndQuery: SIBLING, body: 'Unauthorized' }),
    owner('ex-guard-authed', 200, {
      ...{ pathAndQuery: SIBLING, requestHeaders: { ...FORM, ...SESSION } },
      ...{ wireCredentialProvenance: WIRE, body: '<p>import ready</p>' },
    }),
    read('ex-before', [GRACE]),
    owner('ex-ctl', 302, {
      ...{ requestBody: 'note=owner-note', requestHeaders: { ...FORM, ...SESSION } },
      responseHeaders: { location: LIST },
    }),
    anon('ex-prb', 302, {
      ...{ requestBody: `note=${CANARY}` },
      responseHeaders: { location: r.probeLocation ?? LIST },
    }),
    read('ex-after', r.after),
    ...(r.deletes === null
      ? []
      : [owner('ex-rm', 204, { method: 'DELETE', pathAndQuery: `${LIST}/${r.deletes}` })]),
    read('ex-later', r.later),
  ].map((e, i): Ex => ({ ...e, seq: i + 1 }))
  const built = buildAgentScriptReceipt({
    origin: ORIGIN,
    title: 'Unauthenticated contact create (CWE-306)',
    exchanges,
    claims: [
      {
        ...{ kind: 'boundary', boundaryClass: 'auth', vulnClass: 'missing_authentication' },
        ...{ controlExchangeId: 'ex-ctl', probeExchangeId: 'ex-prb', expectControlDenied: false },
      },
    ],
  })
  assert.ok(built, 'a missing_authentication boundary claim must build a ProofReceipt')
  return verifyReceipt(built.receipt, built.transcript)
}

const shown = [GRACE, OWNERS, LEAKED]
const cleaned = { after: shown, deletes: 41, later: [GRACE, OWNERS] }

describe('missing_authentication PRG readback whose created row is cleaned up', () => {
  test('TP: the canary row is still listed on the last read', () => {
    const v = verdict({ render: html, after: shown, deletes: null, later: shown })
    assert.equal(v.confirmed, true, v.reason)
  })
  test('TP: a JSON list, the owner deletes the canary row', () => {
    const v = verdict({ render: json, ...cleaned })
    assert.equal(v.confirmed, true, v.reason)
  })
  test('sound limit: a server-rendered list, the owner deletes the canary row', () => {
    const v = verdict({ render: html, ...cleaned })
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.evidence?.rejectedBy, 'mutation_not_persisted')
  })
  for (const [name, render] of Object.entries({ html, json })) {
    test(`clean twin (${name}): the pending row was shown once and dropped with no delete`, () => {
      const v = verdict({ render, ...cleaned, deletes: null })
      assert.equal(v.confirmed, false, v.reason)
      assert.equal(v.evidence?.rejectedBy, 'mutation_not_persisted')
    })
    test(`clean twin (${name}): the owner deleted another row while the pending row was dropped`, () => {
      const v = verdict({ render, ...cleaned, deletes: 40, later: [GRACE] })
      assert.equal(v.confirmed, false, v.reason)
      assert.equal(v.evidence?.rejectedBy, 'mutation_not_persisted')
    })
    test(`clean twin (${name}): the app bounces the anonymous create to login`, () => {
      const v = verdict({
        ...{ render, probeLocation: `/login?next=${CREATE}` },
        ...{ after: [GRACE, OWNERS], deletes: 40, later: [GRACE] },
      })
      assert.equal(v.confirmed, false, v.reason)
      assert.equal(v.evidence?.rejectedBy, 'probe_denied')
    })
  }
})
