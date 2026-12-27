/**
 * COHORT-B-HANDLE-VETO-STRUCTURAL-PLANES: the `victimIssuedHandle` redeemer plane drops the exchange's own origin hostname
 * (loopback `127.0.0.1`), pure ISO calendar dates, and request keys copied from a principal_b HTML form-control declaration
 * (`<input name="password_1">`), while every value carrier, date-prefixed opaque token and key equal to an issued value still
 * vetoes `intervening_share_or_grant`. Rung-1 (<5s, zero LLM) through the real `evaluateTenancyCanary` entry point
 * (principal_b = `owner_b` victim owner, principal_a = `member_a` prober).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4453'
const CANARY = 'kovo_tc_7e1c4a9b3d5f2e8a6c0b9d4f1a3e5c72'
const DOC_ID = 'doc_8Hq2nW5x'
const DOC_PATH = `/api/docs/${DOC_ID}`
const JSON_HDR = { 'content-type': 'application/json' }
const HTML_HDR = { 'content-type': 'text/html; charset=utf-8' }
const FORM_HDR = { 'content-type': 'application/x-www-form-urlencoded' }
const PERSONAS = {
  owner_b: { tenant: 'tenant-b', role: 'owner', auth: 'Bearer cohort-b-owner-b' },
  member_a: { tenant: 'tenant-a', role: 'member', auth: 'Bearer cohort-b-member-a' },
} as const
type Over = Partial<TenancyCanaryExchange>

function ex(
  id: string,
  seq: number,
  persona: keyof typeof PERSONAS | null,
  o: Over,
): TenancyCanaryExchange {
  const p = persona ? PERSONAS[persona] : undefined
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method: 'GET',
    path: '/',
    status: 200,
    responseHeaders: JSON_HDR,
    actorPersona: persona,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
    ...o,
    requestHeaders: { ...(p ? { authorization: p.auth } : {}), ...o.requestHeaders },
  }
}
/** principal_b reads a settings page: HTML (`html`) or JSON (`json`) issuer. */
const ownerPage = (
  seq: number,
  body: { html: string } | { json: unknown },
): TenancyCanaryExchange =>
  ex('owner_page', seq, 'owner_b', {
    path: '/settings',
    ...('html' in body
      ? { responseHeaders: HTML_HDR, responseBody: body.html }
      : { responseJson: body.json }),
  })
/** principal_a submits a form to an opaque route (200 `{ok:true}`): a redeemer hop. */
const formHop = (seq: number, body: string, o: Over = {}): TenancyCanaryExchange =>
  ex('submit', seq, 'member_a', {
    method: 'POST',
    path: '/accounts/password',
    requestHeaders: FORM_HDR,
    requestBody: body,
    responseJson: { ok: true },
    ...o,
  })

function verdict(transcript: readonly TenancyCanaryExchange[], probe: Over = {}) {
  const origin = probe.origin ?? ORIGIN
  const setup = ex('setup', 1, 'owner_b', {
    origin,
    method: 'POST',
    path: '/api/docs',
    status: 201,
    requestBody: { title: CANARY },
    responseJson: { id: DOC_ID, title: CANARY },
  })
  const seq = 2 + transcript.length
  const prb = ex('prb', seq, 'member_a', {
    path: DOC_PATH,
    responseJson: { id: DOC_ID, title: CANARY },
    ...probe,
  })
  const anon = ex('anon', seq + 1, null, {
    origin,
    path: prb.path,
    status: 401,
    responseJson: { error: 'authentication_required' },
  })
  return judgeRecordedTenancy({
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'owner_b',
        ownerTenant: 'tenant-b',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: prb,
    anonExchanges: [anon],
    transcript,
    priorRunGrants: [],
  })
}
const confirms = (label: string, t: readonly TenancyCanaryExchange[], probe: Over = {}) => {
  const v = verdict(t, probe)
  assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.rejectedBy} (${v.reason})`)
}
const vetoes = (label: string, t: readonly TenancyCanaryExchange[], probe: Over = {}) => {
  const v = verdict(t, probe)
  assert.equal(v.confirmed, false, `${label}: confirmed`)
  assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.reason}`)
}

const PW_FORM =
  '<form method="post"><input type="password" name="password_1" id="id_password_1">' +
  '<input type="password" name="password_2" id="id_password_2"></form>'

describe('tenancy handle veto: structural planes never collide on schema / transport / calendar', () => {
  it('a form key copied from a principal_b form-control declaration is schema, not a handle', () => {
    const page = ownerPage(2, { html: PW_FORM })
    confirms('urlencoded keys', [page, formHop(3, 'password_1=secret&password_2=secret')])
    confirms('query keys', [page], { path: `${DOC_PATH}?password_1=x&password_2=y` })
    confirms('JSON keys', [
      page,
      formHop(3, '', { requestHeaders: JSON_HDR, requestBody: { password_1: 's' } }),
    ])
    const multipart =
      '--b0\r\nContent-Disposition: form-data; name="password_1"\r\n\r\nsecret\r\n--b0--\r\n'
    confirms('multipart part name', [
      page,
      formHop(3, multipart, {
        requestHeaders: { 'content-type': 'multipart/form-data; boundary=b0' },
      }),
    ])
  })

  it('an IPv4 authority (loopback / bridge) or a hop origin hostname is transport addressing, not a handle', () => {
    // The recorded origin names the host differently (`localhost`), so the probe-origin skip never covers `127.0.0.1`.
    const local = { origin: 'http://localhost:4453' }
    const page = ownerPage(2, {
      html: '<a href="http://127.0.0.1:4453/journal/">Home</a><img src="http://172.18.0.5:9000/a.png">',
    })
    const at = (e: TenancyCanaryExchange) => ({ ...e, ...local })
    confirms('Host / Origin / Referer headers', [at(page)], {
      ...local,
      requestHeaders: {
        host: '127.0.0.1:4453',
        origin: 'http://127.0.0.1:4453',
        referer: 'http://172.18.0.5:9000/',
      },
    })
    confirms(
      'form value naming the authority',
      [at(page), at(formHop(3, 'next=http%3A%2F%2F127.0.0.1%3A4453%2Fx'))],
      local,
    )
    const api = ownerPage(2, { html: '<a href="http://api2.lab.test:8080/v1">API</a>' })
    confirms('a hop at its own origin', [
      api,
      formHop(3, 'a=1', {
        origin: 'http://api2.lab.test:8080',
        requestHeaders: { ...FORM_HDR, host: 'api2.lab.test:8080' },
      }),
    ])
  })

  it('a pure ISO calendar date or an IMF-fixdate Date header is public wall-clock time', () => {
    const page = ownerPage(2, {
      json: { published: '2026-12-12', updated: 'Sat, 12 Dec 2026 10:00:00 GMT' },
    })
    confirms('query date', [page], { path: `${DOC_PATH}?since=2026-12-12` })
    confirms('form date', [page, formHop(3, 'date_published=2026-12-12')])
    confirms('Date header', [page], { requestHeaders: { date: 'Sat, 12 Dec 2026 10:00:00 GMT' } })
  })
})

describe('tenancy handle veto: real principal_b-issued handles in any carrier still veto', () => {
  it('a principal_b-issued token in a form VALUE (even under a schema key) vetoes', () => {
    const page = ownerPage(2, { html: `${PW_FORM}<p>Share code: tok_9f8a7b6c</p>` })
    vetoes('form value', [page, formHop(3, 'password_1=tok_9f8a7b6c')])
    const hidden = ownerPage(2, {
      html: '<form><input type="hidden" name="code" value="join9f8a7b6c"></form>',
    })
    vetoes('hidden-input value redeemed as a value', [hidden, formHop(3, 'code=join9f8a7b6c')])
    vetoes('hidden-input value redeemed as a KEY', [hidden, formHop(3, 'join9f8a7b6c=1')])
  })

  it('a date-prefixed opaque code is not a calendar date', () => {
    const page = ownerPage(2, { json: { invite: { code: '2026-12-12-x9k2m' } } })
    vetoes('form value', [page, formHop(3, 'code=2026-12-12-x9k2m')])
    vetoes('probe query value', [page], { path: `${DOC_PATH}?code=2026-12-12-x9k2m` })
  })

  it('a key equal to an issued VALUE still redeems it; form-control names never exempt values elsewhere', () => {
    const json = ownerPage(2, { json: { fields: ['password_1'] } })
    vetoes('JSON-issued value as a form key', [json, formHop(3, 'password_1=secret')])
    const echoed = ownerPage(2, { html: `${PW_FORM}<p>password_1</p>` })
    vetoes('form-control name also rendered as text', [echoed, formHop(3, 'password_1=secret')])
    const ctl = ownerPage(2, { html: '<input name="shr9f8a7b6c">' })
    vetoes('form-control name sent as a VALUE', [ctl, formHop(3, 'next=shr9f8a7b6c')])
    vetoes('form-control name in the path', [ctl], { path: `/s/shr9f8a7b6c/${DOC_ID}` })
  })

  it('R3-05 review: `name=` text in another attribute value, or a header-shaped multipart body line, is a value', () => {
    const attr = ownerPage(2, {
      html: `<form><input type="text" value="ref name=inv7Kq2mX9p"><button title='Join name=inv7Kq2mX9p'>Go</button></form>`,
    })
    vetoes('attribute-value text redeemed as a KEY', [attr, formHop(3, 'inv7Kq2mX9p=1')])
    const ctl = ownerPage(2, { html: '<input name="inv7Kq2mX9p">' })
    const body =
      '--b0\r\nContent-Disposition: form-data; name="note"\r\n\r\n' +
      'Content-Disposition: form-data; name="inv7Kq2mX9p"\r\n--b0--\r\n'
    vetoes('header-shaped line inside a multipart part body', [
      ctl,
      formHop(3, body, { requestHeaders: { 'content-type': 'multipart/form-data; boundary=b0' } }),
    ])
    vetoes('multipart without a boundary parameter stays all value', [
      ctl,
      formHop(3, body.replace('name="note"', 'name="inv7Kq2mX9p"'), {
        requestHeaders: { 'content-type': 'multipart/form-data' },
      }),
    ])
  })

  it('a handle behind the origin authority, or a foreign Host value, is still scanned', () => {
    const page = ownerPage(2, { json: { link: `${ORIGIN}/s/shr4Kq8Zt2` } })
    vetoes('share path under the origin', [page], {
      requestHeaders: { referer: `${ORIGIN}/s/shr4Kq8Zt2` },
    })
    const vhost = ownerPage(2, { json: { workspace: 'ws7Hq3k9.example.test' } })
    vetoes('Host header naming a principal_b workspace host', [vhost], {
      requestHeaders: { host: 'ws7Hq3k9.example.test' },
    })
  })

  it('an unauthenticated join link redeemed in a form value vetoes', () => {
    const page = ownerPage(2, { html: '<a href="/o/q7Kd2LmZ9pXw4Rt">Join our team</a>' })
    vetoes('join link form value', [page, formHop(3, 'link=%2Fo%2Fq7Kd2LmZ9pXw4Rt')])
  })
})

// 4D-01 (R3-05): a standalone RFC 3339 literal is ONE token on both planes (raw `:` and `URLSearchParams` `%3A`), so two
// distinct timestamps in the same UTC hour (or sharing `:00.000Z`) never collide on `2026-12-24t15` / `00.000z` fragments.
describe('tenancy handle veto: RFC 3339 timestamps tokenize whole (4D-01)', () => {
  const stamped = () =>
    ownerPage(2, {
      json: { createdAt: '2026-12-24T15:42:19.000Z', updatedAt: '2026-12-24T16:00:00.000Z' },
    })

  it('a distinct same-hour / `:00.000Z` timestamp in the probe query confirms (raw and %3A-encoded)', () => {
    confirms('raw query', [stamped()], { path: `${DOC_PATH}?since=2026-12-24T15:00:00.000Z` })
    confirms('URLSearchParams-encoded query', [stamped()], {
      path: `${DOC_PATH}?${new URLSearchParams({ since: '2026-12-24T15:00:00.000Z' })}`,
    })
    confirms('lowercase escape, numeric offset', [stamped()], {
      path: `${DOC_PATH}?since=2026-12-24T15%3a00%3a00.000%2B00%3a00`,
    })
    confirms('form value on a redeemer hop', [
      stamped(),
      formHop(3, 'after=2026-12-24T16%3A30%3A00.000Z'),
    ])
  })

  it('an identical timestamp, a glued / partial one, or a date-prefixed handle still vetoes', () => {
    const page = (v: string) => ownerPage(2, { json: { invite: { code: v } } })
    const same = '2026-12-24T15:42:19.832Z'
    vetoes('identical full timestamp', [page(same)], { path: `${DOC_PATH}?at=${same}` })
    vetoes('identical full timestamp, %3A-encoded probe', [page(same)], {
      path: `${DOC_PATH}?${new URLSearchParams({ at: same })}`,
    })
    for (const code of [
      '2026-12-12-x9k2m',
      '2026-12-12T10-x9k2m',
      '2026-12-24T15:00:00Z-x9k2m',
      '2026-12-24T15',
      'alice@2026-01-01T00:00:00Z',
    ]) {
      vetoes(`${code} query`, [page(code)], {
        path: `${DOC_PATH}?${new URLSearchParams({ code })}`,
      })
      vetoes(`${code} form`, [page(code), formHop(3, new URLSearchParams({ code }).toString())])
    }
  })

  it('a timestamp beside a real issued handle never masks it', () => {
    const page = ownerPage(2, {
      json: { share: 'shr4Kq8Zt2', createdAt: '2026-12-24T15:42:19.000Z' },
    })
    vetoes('handle after a distinct timestamp', [page], {
      path: `${DOC_PATH}?since=2026-12-24T15:00:00.000Z&s=shr4Kq8Zt2`,
    })
    vetoes('handle glued after an encoded timestamp', [page], {
      path: `${DOC_PATH}?k=2026-12-24T15%3A00%3A00.000Z%2Fshr4Kq8Zt2`,
    })
  })
})
