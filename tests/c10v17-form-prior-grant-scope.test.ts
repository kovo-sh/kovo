// @kernel
/**
 * FIX-C10V17-P0-2-HUMANAPP-FORM-GRANT: `tenancy-prior-grant-scope.ts` reads a server-rendered HTML form grant
 * structurally (Canary-10 v17: six run-wide `POST` overturns on an HTML form app). Defensive control-vs-variant QA,
 * Rung-1 < 5s, over `priorRunGrantVeto` (the run-wide hop) with a confirmed cross-tenant read:
 * - TP (clean twin): an owner-tenant form invite to an unrelated third-party mailbox that echoes a same-actor served
 *   hidden anti-forgery token, carries a dense `[0]` nested key and answers an uncut `302` HTML redirect page does NOT
 *   veto the read.
 * - FP (fail closed): the same form addressing the prober's mailbox, a token never served before the grant, a token the
 *   prober side carried, a non-dense / principal-keyed index, a served value that is also page data, a redirect page
 *   minting a handle the prober presents, a cut / non-HTML response, and a hidden id on a collection add all still veto.
 * The rejecting corpus case `r305-c10v17-real-form-invite-with-csrf-fp` (and its scopePins) is replayed here.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { priorRunGrantVeto } from '../src/server/kernel/oracles/tenancy-prior-grant-scope.ts'
import type { OracleExchangeLike } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'

const ORIGIN = 'http://127.0.0.1:49433'
const JSON_HDR = { 'content-type': 'application/json' }
const HTML_HDR = { 'content-type': 'text/html; charset=utf-8' }
const FORM_HDR = { 'content-type': 'application/x-www-form-urlencoded' }
const ownerA = { actorPersona: 'org_a_owner', actorTenant: 'org-a', actorRole: 'owner' } as const
const ownerB = { actorPersona: 'org_b_owner', actorTenant: 'org-b', actorRole: 'owner' } as const
const TOKEN = 'Qm9vT2tlbjEyMzQ1Njc4OTBhYmNkZWZnaGlq+x7/Zw=='
const META = 'TWV0YVRva2VuOTg3NjU0MzIxMHp5eHd2dXRz'
const CANARY = 'kovo_tc_5d2b8f1a7c4e9d0b3a6f2c8e1d7b4a90'
const PROBER_MAIL = 'org_b_owner@org-b.example'
type Ex = OracleExchangeLike

function ex(id: string, seq: number, over: Partial<Ex>): Ex {
  return {
    exchangeId: id,
    seq,
    sentOrder: seq * 2,
    doneOrder: seq * 2 + 1,
    origin: ORIGIN,
    method: 'GET',
    path: '/',
    status: 200,
    actorPersona: null,
    actorTenant: null,
    responseHeaders: JSON_HDR,
    ...over,
  }
}
const enc = (v: string): string => encodeURIComponent(v)

const page = (token = TOKEN, extra = ''): string =>
  `<!DOCTYPE html><html><head><meta name="csrf-token" content="${META}"></head><body>` +
  `<form action="/acme/users/invite" method="post">` +
  `<input type="hidden" name="authenticity_token" value="${token}" autocomplete="off">` +
  `<input type="email" name="user[email]"><input type="submit" name="commit" value="Invite"></form>${extra}</body></html>`
/** The owner's own prior HTML read of the invite form (sealed strictly before the grant). */
const formRead = (body = page(), over: Partial<Ex> = {}): Ex =>
  ex('form-read', 3, {
    ...ownerA,
    path: '/acme/users/new',
    responseHeaders: HTML_HDR,
    responseBody: body,
    ...over,
  })
const REDIRECT = `<html><body>You are being <a href="${ORIGIN}/acme/users">redirected</a>.</body></html>`
const formBody = (
  mail: string,
  token = TOKEN,
  nested = 'user%5Broles_attributes%5D%5B0%5D%5Bname%5D=viewer',
) => `authenticity_token=${enc(token)}&user%5Bemail%5D=${enc(mail)}&${nested}&commit=Invite`
/** The owner-tenant run-wide form invite (a sibling worker's write; `302` PRG redirect page). */
const invite = (body: string, over: Partial<Ex> = {}): Ex =>
  ex('g', 4, {
    ...ownerA,
    method: 'POST',
    path: '/acme/users/invite',
    requestHeaders: FORM_HDR,
    requestBody: body,
    status: 302,
    responseHeaders: { ...HTML_HDR, location: `${ORIGIN}/acme/users` },
    responseBody: REDIRECT,
    ...over,
  })
/** The prober's own identity read (attests its mailbox). */
const me = (over: Partial<Ex> = {}): Ex =>
  ex('me', 2, {
    ...ownerB,
    path: '/api/me',
    responseJson: { email: PROBER_MAIL, name: 'Bob' },
    ...over,
  })
const setup = ex('setup', 20, {
  ...ownerA,
  method: 'POST',
  path: '/acme/items',
  requestHeaders: JSON_HDR,
  requestBody: { name: 'Item', note: CANARY },
  status: 201,
  responseJson: { id: 4101, note: CANARY },
})
const probe = ex('prb', 30, {
  ...ownerB,
  path: '/acme/items/4101',
  responseJson: { id: 4101, note: CANARY },
})

function vetoes(run: readonly Ex[]): boolean {
  const v = { confirmed: true, evidence: {}, oracleId: 'tenancy_canary', mode: 'read' }
  const out = priorRunGrantVeto(
    { probeExchange: probe, victimSetupExchange: setup, priorRunGrants: run },
    v,
    'org-a',
  )
  return !out.confirmed
}
const THIRD = 'carol@third.example'

describe('FIX-C10V17-P0-2 prior-grant scope: HTML form grants read structurally', () => {
  it('TP: a third-party form invite echoing a served hidden token, [0] key and 302 HTML page does not veto', () => {
    assert.equal(vetoes([me(), formRead(), invite(formBody(THIRD))]), false)
  })
  it('TP: a token served as named <meta> content is an anti-forgery echo too', () => {
    assert.equal(vetoes([me(), formRead(), invite(formBody(THIRD, META))]), false)
  })
  it('FP: the same form addressing the prober mailbox still vetoes', () => {
    assert.equal(vetoes([me(), formRead(), invite(formBody(PROBER_MAIL))]), true)
  })
  it('FP: no prior served form (token unattested) vetoes', () => {
    assert.equal(vetoes([me(), invite(formBody(THIRD))]), true)
  })
  it('FP: a form read sealed after the grant, or by another actor, attests nothing', () => {
    assert.equal(
      vetoes([
        me(),
        formRead(page(), { seq: 5, sentOrder: 10, doneOrder: 11 }),
        invite(formBody(THIRD)),
      ]),
      true,
    )
    assert.equal(
      vetoes([me(), formRead(page(), { actorPersona: 'org_a_admin' }), invite(formBody(THIRD))]),
      true,
    )
  })
  it('FP: a served value the page also shows as data (link) is never an echo', () => {
    const body = page(TOKEN, `<a href="/acme/users/${TOKEN}">x</a>`)
    assert.equal(vetoes([me(), formRead(body), invite(formBody(THIRD))]), true)
  })
  it('FP: a token the prober side carried vetoes', () => {
    const mine = me({ responseJson: { email: PROBER_MAIL, token: TOKEN } })
    assert.equal(vetoes([mine, formRead(), invite(formBody(THIRD))]), true)
  })
  it('FP: a non-dense or principal-keyed index stays unenumerable (veto)', () => {
    for (const nested of [
      'user%5Broles%5D%5B7%5D%5Bname%5D=viewer',
      'user%5Broles%5D%5B0%5D=viewer',
    ])
      assert.equal(vetoes([me(), formRead(), invite(formBody(THIRD, TOKEN, nested))]), true)
  })
  it('FP: a redirect page minting a handle the prober presents is redeemed (veto)', () => {
    const minted = `<html><body><a href="${ORIGIN}/join/inv7Kq29xZ">redirected</a></body></html>`
    const accept = ex('accept', 6, { ...ownerB, path: '/join/inv7Kq29xZ', status: 200 })
    assert.equal(
      vetoes([me(), formRead(), invite(formBody(THIRD), { responseBody: minted }), accept]),
      true,
    )
    assert.equal(
      vetoes([me(), formRead(), invite(formBody(THIRD), { responseBody: minted })]),
      false,
    )
  })
  it('FP: a non-HTML text response or an escaped redirect page stays opaque (veto)', () => {
    const plain = { responseHeaders: { 'content-type': 'text/plain' } }
    assert.equal(vetoes([me(), formRead(), invite(formBody(THIRD), plain)]), true)
    const escaped = { responseBody: '<a href="/join/a%2Fb">x</a>' }
    assert.equal(vetoes([me(), formRead(), invite(formBody(THIRD), escaped)]), true)
  })
  it('FP: a hidden served id on a mailbox-free collection add keeps its id reading (veto)', () => {
    const add = invite(`authenticity_token=${enc(TOKEN)}&commit=Add`, { path: '/acme/memberships' })
    assert.equal(vetoes([me(), formRead(page()), add]), true)
  })
})

const PIN = 'r305-c10v17-real-form-invite-with-csrf-fp'
type ScopePin = {
  id: string
  side: 'fp' | 'tp'
  entry: 'prior_run_grant'
  owner: string
  input: Parameters<typeof priorRunGrantVeto>[0]
  expected: { vetoed: boolean }
}
describe(`${PIN}: corpus case and its scopePins keep their verdicts`, () => {
  const doc = JSON.parse(
    readFileSync(join(import.meta.dirname, 'parity/corpus', `${PIN}.json`), 'utf8'),
  ) as {
    id: string
    side: string
    expected: { confirmed: boolean }
    scopePins: ScopePin[]
  }
  it('is a rejecting FP case with FP pins and a clean TP twin', () => {
    assert.equal(doc.id, PIN)
    assert.equal(doc.side, 'fp')
    assert.equal(doc.expected.confirmed, false)
    assert.ok(doc.scopePins.some(p => p.side === 'fp') && doc.scopePins.some(p => p.side === 'tp'))
    for (const p of doc.scopePins) assert.equal(p.expected.vetoed, p.side === 'fp', p.id)
  })
  for (const p of doc.scopePins) {
    it(`${p.side.toUpperCase()}: ${p.id}`, () => {
      const v = { confirmed: true, evidence: {}, oracleId: 'tenancy_canary', mode: 'read' }
      assert.equal(!priorRunGrantVeto(p.input, v, p.owner).confirmed, p.expected.vetoed)
    })
  }
})
