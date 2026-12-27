/**
 * FIX-C10V9-HANDLE-VETO-READONLY-EMPTY: `victimIssuedHandle` no longer reads a principal_a replay-safe empty-collection read
 * (plain query-free GET, integer 2xx, no Set-Cookie / Location, complete JSON body with >= 1 array and no scalar at any depth,
 * e.g. `GET /api/users/<own id>/listening-sessions -> 200 {"sessions":[]}`) as a redemption of a token a principal_b plain READ
 * merely listed (a user roster naming principal_a's own id). Every other shape fails closed and still vetoes
 * `intervening_share_or_grant`: a scalar / `{}` / non-empty body, a cookie, a redirect, any query, a verb override, a non-GET hop,
 * and any token a principal_b WRITE issued. Rung-1 (<5s, zero LLM) through the real `evaluateTenancyCanary` entry point
 * (principal_b = `owner_b`, principal_a = `member_a`).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4462'
const CANARY = 'kovo_tc_7c1e4a9b2d5f8e3a6c0b2d9f4a1e7c51'
const DOC_ID = 'doc_5Rt8mW2q'
const DOC_PATH = `/api/docs/${DOC_ID}`
const JSON_HDR = { 'content-type': 'application/json' }
const MEMBER_ID = 'usr_4Kp9mQ2w'
const ROSTER = { users: [{ id: 'usr_owner7Rb2' }, { id: MEMBER_ID }] }
const PERSONAS = {
  owner_b: { tenant: 'tenant-b', role: 'owner', auth: 'Bearer handle-empty-owner-b' },
  member_a: { tenant: 'tenant-a', role: 'member', auth: 'Bearer handle-empty-member-a' },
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
/** principal_b lists the user roster with a plain GET (it names principal_a's own id). */
const rosterRead = ex('owner_roster', 2, 'owner_b', { path: '/api/users', responseJson: ROSTER })
/** principal_b creates a user with a POST whose response returns principal_a's id (a write issuer). */
const rosterWrite = ex('owner_roster', 2, 'owner_b', {
  method: 'POST',
  path: '/api/users',
  status: 201,
  requestHeaders: JSON_HDR,
  requestBody: { username: 'member' },
  responseJson: { user: { id: MEMBER_ID } },
})
/** principal_a reads its own listening sessions under the id the roster listed. */
/** Its wire body is the JSON text of `responseJson` unless the override sets `responseBody` (even to `undefined`). */
const selfRead = (o: Over = {}): TenancyCanaryExchange => {
  const json = 'responseJson' in o ? o.responseJson : { sessions: [] }
  return ex('sessions', 3, 'member_a', {
    path: `/api/users/${MEMBER_ID}/listening-sessions`,
    responseJson: json,
    responseBody: JSON.stringify(json),
    ...o,
    responseHeaders: { ...JSON_HDR, ...o.responseHeaders },
  })
}

function verdict(transcript: readonly TenancyCanaryExchange[]) {
  const setup = ex('setup', 1, 'owner_b', {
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
  })
  const anon = ex('anon', seq + 1, null, {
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
const confirms = (label: string, t: readonly TenancyCanaryExchange[]) => {
  const v = verdict(t)
  assert.equal(v.confirmed, true, `${label}: ${v.rejectedBy} (${v.reason})`)
}
const vetoes = (label: string, t: readonly TenancyCanaryExchange[]) => {
  const v = verdict(t)
  assert.equal(v.confirmed, false, `${label}: confirmed`)
  assert.equal(v.rejectedBy, 'intervening_share_or_grant', `${label}: ${v.reason}`)
  assert.ok(v.reason.includes('victim-issued handle'), `${label}: ${v.reason}`)
}

describe('handle veto: replay-safe empty-collection reads', () => {
  it('a scalar-free empty collection under a roster-listed own id is no redemption', () => {
    confirms('{"sessions":[]}', [rosterRead, selfRead()])
    confirms('bare []', [rosterRead, selfRead({ responseJson: [] })])
    confirms('nested empty page', [rosterRead, selfRead({ responseJson: { page: { items: [] } } })])
  })

  it('any scalar, {} or non-empty array in the body still redeems', () => {
    vetoes('{}', [rosterRead, selfRead({ responseJson: {} })])
    vetoes('ack leaf', [rosterRead, selfRead({ responseJson: { sessions: [], ok: true } })])
    vetoes('null leaf', [rosterRead, selfRead({ responseJson: { sessions: [], next: null } })])
    vetoes('array item', [rosterRead, selfRead({ responseJson: { sessions: [{}] } })])
  })

  it('a cookie, a redirect, a query or a verb override fails closed', () => {
    vetoes('set-cookie', [
      rosterRead,
      selfRead({ responseHeaders: { 'set-cookie': 'sid=x7Qm2; Path=/' } }),
    ])
    vetoes('302 location', [
      rosterRead,
      selfRead({ status: 302, responseHeaders: { location: '/api/home' } }),
    ])
    vetoes('query', [
      rosterRead,
      selfRead({ path: `/api/users/${MEMBER_ID}/listening-sessions?p=1` }),
    ])
    vetoes('method override', [
      rosterRead,
      selfRead({ requestHeaders: { 'x-http-method-override': 'DELETE' } }),
    ])
    vetoes('POST hop', [
      rosterRead,
      selfRead({ method: 'POST', requestHeaders: JSON_HDR, requestBody: { a: 1 } }),
    ])
  })

  it('only the sealed wire text proves the collection empty (R3-05 review)', () => {
    // A body kept only pre-parsed is blind: the record may have dropped what the wire answered.
    vetoes('pre-parsed only', [rosterRead, selfRead({ responseBody: undefined })])
    // A framed non-JSON wire body whose host decode is a scalar-free empty collection: the dropped frame acknowledged a grant.
    vetoes('decoded frame', [
      rosterRead,
      selfRead({
        responseHeaders: { 'content-type': 'text/x-component' },
        responseBody: '0:{"joined":true,"role":"viewer"}\n1:{"sessions":[]}',
      }),
    ])
  })

  it('a token a principal_b write issued still vetoes an empty-collection read', () => {
    vetoes('write issuer', [rosterWrite, selfRead()])
  })
})
