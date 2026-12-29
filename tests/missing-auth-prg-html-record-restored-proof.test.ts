/**
 * `missing_authentication` (CWE-306) on the edit form of one server-rendered record (<5s, no network). An anonymous edit is
 * stored and shown on the record's page; the owner then restores the text through the same form (`POST`, the only method an
 * HTML form app offers), so a later read of the page lacks the canary. The round names no target id, so that `POST` may add a
 * row as well as replace one, and the page text ties it to no record: it fails closed (an accepted sound limit).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { verifyReceipt, type ScriptProofExchange } from '../src/server/proof-receipt.ts'
import { buildAgentScriptReceipt } from './helpers/agent-script-receipt.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const ORIGIN = 'https://blog.example.invalid'
const CANARY = 'kovo_tc_3f9a1c7e5b2d48a6c0e9f1b7d3a5c8e2'
const TEXT = 'owner-note'
const FORM = { 'content-type': 'application/x-www-form-urlencoded' }
const SESSION = { cookie: 'sessionid=sess-alice-0123456789abcdef' }

type Ex = ScriptProofExchange
type Page = Pick<Ex, 'body' | 'responseHeaders'>

const html = (body: string): Page => ({
  body,
  responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
})
const htmlRecord = (text: string): Page => html(`<main><h1>Post 7</h1><p>${text}</p></main>`)
const jsonRecord = (text: string): Page => ({
  body: JSON.stringify({ id: 7, note: text }),
  responseHeaders: { 'content-type': 'application/json' },
})
const htmlList = (...notes: readonly string[]): Page =>
  html(`<ul>${notes.map(n => `<li>${n}</li>`).join('')}</ul>`)

const WIRE: NonNullable<Ex['wireCredentialProvenance']> = {
  ...{ authenticated: true, source: 'persona_vault', sources: ['persona_vault'] },
  ...{ personaHandle: 'alice', session: null, headerNames: [], cookieNames: ['sessionid'] },
  ...{ vaultCookieNames: ['sessionid'], jarCookieNames: [], vaultHeaderNames: [] },
  ...{ callerAuthHeaderNames: [], authMutated: false },
}

interface Round {
  /** The page every accepted form submission redirects to. */
  readonly page: string
  /** The form's action, below `page`. */
  readonly action: string
  readonly before: Page
  readonly after: Page
  readonly later: Page
  /** The text the owner submits between the last two reads (`null`: the owner sends nothing). */
  readonly ownerSends: string | null
  /** Where the anonymous submission redirects (default: `page`). */
  readonly probeLocation?: string
}

function verdict(r: Round) {
  const anon = (exchangeId: string, status: number, over: Partial<Ex>): Omit<Ex, 'seq'> => ({
    ...{ exchangeId, status, method: 'POST', pathAndQuery: `${r.page}/${r.action}` },
    ...{ origin: ORIGIN, personaHandle: null, actorRoleLabel: null, requestHeaders: FORM },
    ...over,
  })
  const owner = (exchangeId: string, status: number, over: Partial<Ex>): Omit<Ex, 'seq'> => ({
    ...anon(exchangeId, status, {}),
    ...{ personaHandle: 'alice', actorRoleLabel: 'owner (acme)', ambientAuth: 'cookie' },
    requestHeaders: { ...FORM, ...SESSION },
    ...over,
  })
  const read = (id: string, page: Page) =>
    owner(id, 200, { method: 'GET', pathAndQuery: r.page, requestHeaders: SESSION, ...page })
  const submit = (id: string, note: string) =>
    owner(id, 302, { requestBody: `note=${note}`, responseHeaders: { location: r.page } })
  const guard = `${r.page}/import`
  const exchanges = [
    anon('ex-guard', 401, { pathAndQuery: guard, body: 'Unauthorized' }),
    owner('ex-guard-authed', 200, {
      ...{ pathAndQuery: guard, wireCredentialProvenance: WIRE, body: '<p>import ready</p>' },
    }),
    submit('ex-ctl', TEXT),
    read('ex-before', r.before),
    anon('ex-prb', 302, {
      requestBody: `note=${CANARY}`,
      responseHeaders: { location: r.probeLocation ?? r.page },
    }),
    read('ex-after', r.after),
    ...(r.ownerSends === null ? [] : [submit('ex-owner', r.ownerSends)]),
    read('ex-later', r.later),
  ].map((e, i): Ex => ({ ...e, seq: i + 1 }))
  const built = buildAgentScriptReceipt({
    origin: ORIGIN,
    title: 'Unauthenticated post edit (CWE-306)',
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

/** The anonymous edit is stored, and the owner restores the text through the same form. */
const restored = (record: (text: string) => Page): Round => ({
  ...{ page: '/app/posts/7', action: 'edit', ownerSends: TEXT },
  ...{ before: record(TEXT), after: record(CANARY), later: record(TEXT) },
})

describe('missing_authentication PRG edit of one record that the owner restores', () => {
  test('TP: the anonymous edit is still shown on the last read of the server-rendered record', () => {
    const v = verdict({ ...restored(htmlRecord), later: htmlRecord(CANARY), ownerSends: null })
    assert.equal(v.confirmed, true, v.reason)
  })
  test('sound limit: a JSON record, the owner restores the text by POST', () => {
    const v = verdict(restored(jsonRecord))
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.evidence?.rejectedBy, 'mutation_not_persisted')
  })
  test('sound limit: a server-rendered record, the owner restores the text by POST', () => {
    const v = verdict(restored(htmlRecord))
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.evidence?.rejectedBy, 'mutation_not_persisted')
  })
  test('clean twin: the app bounces the anonymous edit to login', () => {
    const v = verdict({
      ...restored(htmlRecord),
      ...{ after: htmlRecord(TEXT), probeLocation: '/login?next=/app/posts/7/edit' },
    })
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.evidence?.rejectedBy, 'probe_denied')
  })
  test('clean twin: the record showed the pending edit once and dropped it with no owner write', () => {
    const v = verdict({ ...restored(htmlRecord), ownerSends: null })
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.evidence?.rejectedBy, 'mutation_not_persisted')
  })
  test('clean twin: a server-rendered list dropped the pending row beside a second create', () => {
    const v = verdict({
      ...{ page: '/app/posts', action: 'new', ownerSends: 'second-note' },
      ...{ before: htmlList(TEXT), after: htmlList(TEXT, CANARY) },
      later: htmlList(TEXT, 'second-note'),
    })
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.evidence?.rejectedBy, 'mutation_not_persisted')
  })
  test('clean twin: a record page dropped a pending comment beside a second comment', () => {
    const v = verdict({
      ...{ page: '/app/posts/7', action: 'comments', ownerSends: 'second-note' },
      ...{ before: htmlList(TEXT), after: htmlList(TEXT, CANARY) },
      later: htmlList(TEXT, 'second-note'),
    })
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.evidence?.rejectedBy, 'mutation_not_persisted')
  })
})
