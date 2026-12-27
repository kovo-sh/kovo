// @kernel @fixes QA-1BCA17393-HEADER-ECHO-CSV-TENANT
/**
 * QA bug-hunt 1bca17393 p1 + p2 (< 1s, pure in-memory differential fixtures).
 *  - p1 `hasForeignTenantOrOwnerDisclosure`: the anti-echo set held only the path and the body, so a foreign tenant /
 *    owner value the probe sent in a request header (custom, `Cookie`, or a transport header such as `Host`) and the
 *    server echoed back counted as disclosure. Header values are now probe input; unrequested twins keep the TP.
 *  - p2 `dataPayloadContainsCanary`: a non-JSON (CSV / plain-text) body credited the canary from the sealed raw text with
 *    no requester-tenant check, the miss `6142e24a3a94` closed only for ZIP / PDF exports. Every non-JSON credit view now
 *    shares one requester-tenant refusal; exports naming only the owner tenant still confirm.
 * Every rejecting case below is accepted on the pre-fix kernel; every clean twin stays accepted.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import {
  hasForeignTenantOrOwnerDisclosure,
  type ActorIdentity,
  type ImpactStep,
} from '../src/server/oracle-invariants.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const member: ActorIdentity = {
  handle: 'member_a',
  role: 'member',
  tenant: 'acme',
  auth: 'cookie',
  sameSite: 'Lax',
}
const peer: ActorIdentity = {
  handle: 'member_b',
  role: 'member',
  tenant: 'globex',
  auth: 'cookie',
  sameSite: 'Lax',
}
const listing = (json: unknown, requestHeaders?: Record<string, string>): ImpactStep => ({
  id: 'p',
  arm: 'probe',
  method: 'GET',
  route: '/api/items',
  pathAndQuery: '/api/items',
  status: 200,
  actor: member,
  requestBody: '',
  json,
  ...(requestHeaders ? { requestHeaders } : {}),
})
const disclosed = (probe: ImpactStep): boolean => {
  const victim: ImpactStep = { ...listing({}), id: 'v', arm: 'setup', actor: peer }
  return hasForeignTenantOrOwnerDisclosure([victim, probe], probe)
}

describe('p1: an echoed request-header value is probe input, never disclosure', () => {
  const tenantScope = { scope: { tenant_id: 'globex' }, items: [{ id: 'i1', tenant_id: 'acme' }] }
  const ownerScope = { scope: { owner_id: 'member_b' }, items: [{ id: 'i1', org: 'acme' }] }
  const bare = { scope: { org: 'globex' }, items: [{ id: 'i1', org: 'acme' }] }
  it('custom, cookie and transport header echoes reject; the unrequested twins confirm', () => {
    for (const [label, body, headers] of [
      ['owner-scoped tenant leaf', tenantScope, { 'x-tenant-filter': 'globex' }],
      ['owner-scoped handle leaf', ownerScope, { 'x-owner': 'member_b' }],
      ['value-grounded tenant', bare, { 'X-Org-Scope': 'GLOBEX' }],
      ['cookie-carried tenant', bare, { cookie: 'sid=s1; org=globex' }],
      ['host subdomain tenant', bare, { host: 'globex.app.example' }],
      ['referer-carried tenant', tenantScope, { referer: 'https://app.example/t/globex/items' }],
    ] as const) {
      assert.equal(disclosed(listing(body, headers)), false, `echoed via header: ${label}`)
      assert.equal(disclosed(listing(body)), true, `unrequested twin: ${label}`)
    }
  })
  it('an echoed header does not hide an unrequested foreign identity in a leaked row', () => {
    const leaked = { scope: { tenant_id: 'globex' }, items: [{ id: 'i2', owner_id: 'member_b' }] }
    assert.equal(disclosed(listing(leaked, { 'x-tenant-filter': 'globex' })), true)
  })
})

const ORIGIN = 'http://127.0.0.1:4433'
const CANARY = 'kovo_tc_5e1a9c3f7b2d4e6f8a0b1c2d3e4f5a6b'
const OWNER = { persona: 'owner_a', tenant: 'tenant-a', role: 'owner', auth: 'Bearer qa-a' }
const PROBER = { persona: 'member_b', tenant: 'tenant-b', role: 'member', auth: 'Bearer qa-b' }
const ITEM = 'rec7d1e4b'
const EXPORT = `/api/items/${ITEM}/export`
const JSON_HDR = { 'content-type': 'application/json' }
type Actor = typeof OWNER | null
type Response = { readonly json: unknown } | { readonly text: string; readonly type: string }

function ex(
  id: string,
  seq: number,
  actor: Actor,
  method: string,
  path: string,
  status: number,
  r: Response,
) {
  const base = {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    requestHeaders: { ...JSON_HDR, ...(actor ? { authorization: actor.auth } : {}) },
    status,
    actorPersona: actor?.persona ?? null,
    actorTenant: actor?.tenant ?? null,
    actorRole: actor?.role ?? null,
  }
  const res =
    'json' in r
      ? { responseHeaders: JSON_HDR, responseBody: JSON.stringify(r.json), responseJson: r.json }
      : { responseHeaders: { 'content-type': r.type }, responseBody: r.text }
  return { ...base, ...res } satisfies TenancyCanaryExchange
}

/** Owner create carrying the canary, then the cross-tenant export probe answering `response`. */
function exportRead(response: Response, prober: typeof PROBER = PROBER): string {
  const setup = {
    ...ex('setup', 1, OWNER, 'POST', '/api/items', 201, { json: { id: ITEM, title: CANARY } }),
    requestBody: JSON.stringify({ title: CANARY }),
  }
  const probe = ex('prb', 2, prober, 'GET', EXPORT, 200, response)
  const anon = ex('anon', 3, null, 'GET', EXPORT, 401, { json: { error: 'unauthorized' } })
  const v = judgeRecordedTenancy({
    priorRunGrants: [],
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: OWNER.persona,
        ownerTenant: OWNER.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: setup.exchangeId,
      },
    ],
    victimSetupExchange: setup,
    probeExchange: probe,
    anonExchanges: [anon],
    transcript: [anon],
  })
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}
const csv = (cols: string, row: string) => ({ text: `${cols}\n${row}\n`, type: 'text/csv' })
const plain = (text: string) => ({ text, type: 'text/plain' })

describe('p2: CSV / plain-text exports share the requester-tenant refusal (6142e24a3a94 parity)', () => {
  it('a CSV row marked with the requester tenant never credits (any case); the clean twin confirms', () => {
    assert.equal(exportRead(csv('id,title', `${ITEM},${CANARY}`)), 'effect_policy_open')
    assert.equal(
      exportRead(csv('id,tenant_id,title', `${ITEM},tenant-a,${CANARY}`)),
      'effect_policy_open',
    )
    for (const t of ['tenant-b', 'TENANT-B', ' Tenant-B '])
      assert.notEqual(
        exportRead(csv('id,tenant_id,title', `${ITEM},${t},${CANARY}`)),
        'confirmed',
        t,
      )
  })
  it('a plain-text export naming the requester tenant never credits; owner-only text confirms', () => {
    assert.equal(exportRead(plain(`item ${ITEM} (tenant-a): ${CANARY}`)), 'effect_policy_open')
    assert.notEqual(exportRead(plain(`item ${ITEM} (tenant-b): ${CANARY}`)), 'confirmed')
  })
  it('an XML export row marked with the requester tenant never credits; the owner-only twin confirms', () => {
    const xml = (t: string) => ({
      text: `<?xml version="1.0"?><rows><row><tenant>${t}</tenant><title>${CANARY}</title></row></rows>`,
      type: 'application/xml',
    })
    assert.equal(exportRead(xml('tenant-a')), 'effect_policy_open')
    assert.notEqual(exportRead(xml('tenant-b')), 'confirmed')
  })
  it('a short tenant matches only as a delimited token, never inside an id or the canary hex', () => {
    const short = { ...PROBER, tenant: '5' }
    assert.ok(CANARY.includes('5'), 'the canary hex carries the short tenant as a substring')
    assert.equal(exportRead(csv('id,title', `${ITEM},${CANARY}`), short), 'effect_policy_open')
    assert.notEqual(exportRead(csv('id,org,title', `${ITEM},5,${CANARY}`), short), 'confirmed')
  })
  it('the JSON twin of the marked row stays rejected by C-7', () => {
    const json = { json: { id: ITEM, tenant_id: 'tenant-b', title: CANARY } }
    assert.equal(exportRead(json), 'effect_policy_open')
  })
})
