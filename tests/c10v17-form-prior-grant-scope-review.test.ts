// @kernel
/**
 * Independent R3-05 review tests for FIX-C10V17-P0-2-HUMANAPP-FORM-GRANT (`tenancy-prior-grant-scope.ts`).
 * Pins the clean-twin FP bypasses closed during review and replays `r305-c10v17-review-form-csrf-and-html-handle-bypass-fp`.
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
const SECOND = 'dXNyX2hpZGRlbl85ZjhlN2Q2YzViNGEzMjEw'
const CANARY = 'kovo_tc_5d2b8f1a7c4e9d0b3a6f2c8e1d7b4a90'
const PROBER_MAIL = 'org_b_owner@org-b.example'
const THIRD = 'carol@third.example'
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
const page = (token = TOKEN, extra = '', field = 'authenticity_token'): string =>
  `<!DOCTYPE html><html><body><form action="/acme/users/invite" method="post">` +
  `<input type="hidden" name="${field}" value="${token}">` +
  `<input type="email" name="user[email]"></form>${extra}</body></html>`
const formRead = (body = page(), over: Partial<Ex> = {}): Ex =>
  ex('form-read', 3, {
    ...ownerA,
    path: '/acme/users/new',
    responseHeaders: HTML_HDR,
    responseBody: body,
    ...over,
  })
const REDIRECT = `<html><body>You are being <a href="${ORIGIN}/acme/users">redirected</a>.</body></html>`
const formBody = (mail = THIRD, token = TOKEN, field = 'authenticity_token') =>
  `${field}=${enc(token)}&user%5Bemail%5D=${enc(mail)}&user%5Broles_attributes%5D%5B0%5D%5Bname%5D=viewer&commit=Invite`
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

function vetoes(run: readonly Ex[], setupOver: Ex = setup): boolean {
  const v = { confirmed: true, evidence: {}, oracleId: 'tenancy_canary', mode: 'read' }
  return !priorRunGrantVeto(
    { probeExchange: probe, victimSetupExchange: setupOver, priorRunGrants: run },
    v,
    'org-a',
  ).confirmed
}

describe('R3-05 review: FIX-C10V17-P0-2 bypass hardening', () => {
  it('FP: whitespace-padded numeric hidden value fails the 16-char non-numeric echo floor (veto)', () => {
    const padded = '           41099'
    assert.equal(
      vetoes([
        me(),
        formRead(page(padded, '', 'user_id')),
        invite(formBody(THIRD, padded, 'user_id')),
      ]),
      true,
    )
  })

  it('FP: served value repeated percent-encoded or char-ref-encoded on the page is page data (veto)', () => {
    const pctLink = page(TOKEN, `<a href="/acme/users?id=${enc(TOKEN)}">x</a>`)
    assert.equal(vetoes([me(), formRead(pctLink), invite(formBody())]), true)
    const refLink = page(TOKEN, `<a href="/acme/users/${TOKEN.replace('+', '&#43;')}">x</a>`)
    assert.equal(vetoes([me(), formRead(refLink), invite(formBody())]), true)
  })

  it('FP: run-wide encoded form / JSON-escaped / prober path / Basic header carrier disqualifies echo (veto)', () => {
    const diffKey = ex('other-form', 5, {
      ...ownerA,
      method: 'POST',
      path: '/acme/audit',
      requestHeaders: FORM_HDR,
      requestBody: `target_user_id=${enc(TOKEN)}`,
      status: 200,
      responseJson: { ok: true },
    })
    assert.equal(vetoes([me(), formRead(), invite(formBody()), diffKey]), true)

    const jsonEsc = ex('other-json', 5, {
      ...ownerA,
      method: 'POST',
      path: '/acme/audit',
      requestHeaders: JSON_HDR,
      requestBody: `{"target_id":"${TOKEN.replace('/', '\\/')}"}`,
      status: 200,
      responseJson: { ok: true },
    })
    assert.equal(vetoes([me(), formRead(), invite(formBody()), jsonEsc]), true)

    const proberPath = ex('prober-path', 5, {
      ...ownerB,
      path: `/acme/users/${enc(TOKEN)}`,
      responseJson: { ok: true },
    })
    assert.equal(vetoes([me(), formRead(), invite(formBody()), proberPath]), true)

    const proberBasic = ex('prober-basic', 5, {
      ...ownerB,
      path: '/acme/profile',
      requestHeaders: { authorization: `Basic ${Buffer.from(`bob:${TOKEN}`).toString('base64')}` },
      responseJson: { ok: true },
    })
    assert.equal(vetoes([me(), formRead(), invite(formBody()), proberBasic]), true)

    const setupHeader = { ...setup, responseHeaders: { ...JSON_HDR, 'x-subject': enc(TOKEN) } }
    assert.equal(vetoes([me(), formRead(), invite(formBody())], setupHeader), true)
  })

  it('FP: two distinct hidden opaque echoes on one form fail closed (veto)', () => {
    const twoInputs =
      `<!DOCTYPE html><html><body><form action="/acme/users/invite" method="post">` +
      `<input type="hidden" name="authenticity_token" value="${TOKEN}">` +
      `<input type="hidden" name="grantee_id" value="${SECOND}">` +
      `<input type="email" name="user[email]"></form></body></html>`
    const body = `${formBody()}&grantee_id=${enc(SECOND)}`
    assert.equal(vetoes([me(), formRead(twoInputs), invite(body)]), true)
  })

  it('FP: named HTML entity, <script>, inline tag-split, or header-presented HTML handle still vetoes', () => {
    const namedRef = `<html><body><a href="${ORIGIN}/join/inv&lowbar;7Kq29xZ">go</a></body></html>`
    const acceptUnderscore = ex('acc1', 6, { ...ownerB, path: '/join/inv_7Kq29xZ', status: 200 })
    assert.equal(
      vetoes([me(), formRead(), invite(formBody(), { responseBody: namedRef }), acceptUnderscore]),
      true,
    )

    const scripted = `<html><body><script>location="/join/inv"+"7Kq29xZ"</script></body></html>`
    const acceptJoined = ex('acc2', 6, { ...ownerB, path: '/join/inv7Kq29xZ', status: 200 })
    assert.equal(
      vetoes([me(), formRead(), invite(formBody(), { responseBody: scripted }), acceptJoined]),
      true,
    )

    const splitTags = `<html><body>Code: <span>inv</span><span>7Kq29xZ</span></body></html>`
    assert.equal(
      vetoes([me(), formRead(), invite(formBody(), { responseBody: splitTags }), acceptJoined]),
      true,
    )

    const plainCode = `<html><body>Code: inv7Kq29xZ</body></html>`
    const acceptHdr = ex('acc3', 6, {
      ...ownerB,
      path: '/acme/accept',
      requestHeaders: { 'x-invite-token': 'inv7Kq29xZ' },
      status: 200,
    })
    assert.equal(
      vetoes([me(), formRead(), invite(formBody(), { responseBody: plainCode }), acceptHdr]),
      true,
    )
    const acceptCookie = ex('acc4', 6, {
      ...ownerB,
      path: '/acme/accept',
      requestHeaders: { cookie: 'invite=inv7Kq29xZ' },
      status: 200,
    })
    assert.equal(
      vetoes([me(), formRead(), invite(formBody(), { responseBody: plainCode }), acceptCookie]),
      true,
    )
  })

  it('FP: nested indexed form keys on PUT/PATCH entity updates fail flatness (veto); flat twin stays exempt', () => {
    const nestedUpdate = invite(
      `authenticity_token=${enc(TOKEN)}&member%5Broles_attributes%5D%5B0%5D%5Brole%5D=admin`,
      { method: 'PATCH', path: '/acme/members/77' },
    )
    assert.equal(vetoes([me(), formRead(), nestedUpdate]), true)

    const flatUpdate = invite(`authenticity_token=${enc(TOKEN)}&member%5Brole%5D=editor`, {
      method: 'PATCH',
      path: '/acme/members/77',
    })
    assert.equal(vetoes([me(), formRead(), flatUpdate]), false)
  })

  it('TP: clean redirect with &amp; query params and prober UTF-8 content-type stays exempt', () => {
    const ampRedirect = `<html><head><meta charset="utf-8"></head><body><a href="${ORIGIN}/acme/users?ok=1&amp;tab=active">go</a></body></html>`
    const proberUtf8 = ex('prober-utf8', 6, {
      ...ownerB,
      method: 'GET',
      path: '/acme/other',
      requestHeaders: { 'content-type': 'application/json; charset=utf-8' },
      status: 200,
      responseJson: { ok: true },
    })
    assert.equal(
      vetoes([me(), formRead(), invite(formBody(), { responseBody: ampRedirect }), proberUtf8]),
      false,
    )
  })
})

const PIN = 'r305-c10v17-review-form-csrf-and-html-handle-bypass-fp'
type ScopePin = {
  id: string
  side: 'fp' | 'tp'
  entry: 'prior_run_grant'
  owner: string
  input: Parameters<typeof priorRunGrantVeto>[0]
  expected: { vetoed: boolean }
}
describe(`${PIN}: review corpus case and its scopePins keep their verdicts`, () => {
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
