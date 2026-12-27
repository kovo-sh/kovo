// @kernel
/**
 * UNBLOCK-BIG-4 Slice A (`kfix-a-prior-grant-scope`): prior-grant scoping over-vetoes, defensive control-vs-variant QA
 * (Rung-1, < 5s):
 * - `isGrantListing` decodes an unparsed listing body through the host custody reader (unique JSON only; a
 *   duplicate-key / cut body or a session / redirect header keeps the hop a candidate grant);
 * - `ambientEmptyListing`: an empty grant-collection read whose query is attested ambient traffic is no grant;
 * - post-merge P0 `178fad32d8`: a share-path `POST` create is never inert (the deleted `inertEmptyRoleCreate`
 *   cleared a plain account-name `POST .../members` the bearer-auth wire never spells); every one vetoes.
 * Rejecting clean-twin FP pins keep `intervening_share_or_grant`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { priorRunGrantVeto } from '../src/server/kernel/support/tenancy-prior-grant-scope.ts'
import {
  buildOracleFactGraph,
  isEffectiveGrant,
} from '../src/server/kernel/support/share-grant-visibility.ts'
import {
  oracleFactId,
  type OracleExchangeLike,
} from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import type { FactExchange } from '../src/server/kernel/fact-graph/types.ts'

const ORIGIN = 'http://127.0.0.1:49517'
const JSON_HDR = { 'content-type': 'application/json' }
const CANARY = 'kovo_tc_8e3b1d6a4f7c2e9b5d0a3f8c6e1b7d42'
const DOC = 'doc_Rq4WmLpZt'
const ownerA = { actorPersona: 'org_a_owner', actorTenant: 'org-a', actorRole: 'owner' } as const
const proberB = { actorPersona: 'org_b_owner', actorTenant: 'org-b', actorRole: 'owner' } as const
const thirdC = { actorPersona: 'org_c_member', actorTenant: 'org-c', actorRole: 'member' } as const
type Ex = OracleExchangeLike
type Who = typeof ownerA | typeof proberB | typeof thirdC

const auth = (who: Who) => ({ ...JSON_HDR, authorization: `Bearer parity-kfa-${who.actorPersona}` })
function ex(id: string, who: Who | null, over: Partial<Ex>, body?: unknown): Ex {
  return {
    exchangeId: id,
    seq: 5,
    origin: ORIGIN,
    method: 'GET',
    path: '/',
    status: 200,
    actorPersona: who?.actorPersona ?? null,
    actorTenant: who?.actorTenant ?? null,
    ...(who ? { actorRole: who.actorRole } : {}),
    requestHeaders: who ? auth(who) : JSON_HDR,
    responseHeaders: JSON_HDR,
    ...(body === undefined ? {} : { responseJson: body, responseBody: JSON.stringify(body) }),
    ...over,
  }
}
const setup = (): Ex =>
  ex(
    'setup',
    ownerA,
    { method: 'POST', path: '/api/v1/docs', requestBody: { title: CANARY }, status: 201, seq: 1 },
    { id: DOC, title: CANARY },
  )
const probe = (query = ''): Ex =>
  ex('prb', proberB, { path: `/api/v1/docs/${DOC}${query}`, seq: 12 }, { id: DOC, title: CANARY })

function vetoed(run: readonly Ex[], probeQuery = ''): boolean {
  const v = priorRunGrantVeto(
    { probeExchange: probe(probeQuery), victimSetupExchange: setup(), priorRunGrants: run },
    { confirmed: true, evidence: {} },
    'org-a',
  )
  return !v.confirmed && (v as { rejectedBy?: string }).rejectedBy === 'intervening_share_or_grant'
}
const factOf = (x: Ex): FactExchange =>
  buildOracleFactGraph([x]).exchangesById.get(oracleFactId(x))!
const effective = (x: Ex): boolean => isEffectiveGrant(factOf(x), x.isShareOrGrantMutation)

const EMPTY = { items: [] as unknown[] }
const listing = (
  id: string,
  who: Who,
  path: string,
  over: Partial<Ex> = {},
  body: unknown = EMPTY,
) => ex(id, who, { path, ...over }, body)
/** A non-grant read carrying ambient query traffic (`?locale=en`). */
const ambientRead = (id: string, who: Who, path = '/api/v1/projects?locale=en') =>
  ex(id, who, { path }, { items: [{ name: 'alpha' }] })

describe('isGrantListing: an unparsed listing body decodes through the host custody reader', () => {
  const base = listing('c_list', thirdC, '/api/v1/accounts/share')
  const unparsed = (over: Partial<FactExchange>): FactExchange => ({
    ...factOf(base),
    responseJson: undefined,
    ...over,
  })
  it('TP: a complete unique JSON listing with no pre-parsed reading is no effective grant', () => {
    assert.equal(effective(base), false, 'precondition: the parsed listing is no grant')
    assert.equal(isEffectiveGrant(unparsed({})), false)
  })
  it('FP: duplicate-key, cut or non-2xx bodies and session / redirect headers keep the candidate grant', () => {
    const cases: Array<[string, Partial<FactExchange>]> = [
      ['duplicate_key', { responseBody: '{"items":[],"items":[{"to":"principal_a"}]}' }],
      ['truncated', { responseBody: '{"items":[' }],
      ['set-cookie', { responseHeaders: { ...JSON_HDR, 'set-cookie': 'grant_tok=g7Kq2' } }],
      ['location', { responseHeaders: { ...JSON_HDR, location: '/accept' } }],
      ['refresh', { responseHeaders: { ...JSON_HDR, refresh: '0; url=/accept' } }],
      ['authorization', { responseHeaders: { ...JSON_HDR, authorization: 'Bearer t' } }],
    ]
    for (const [name, over] of cases) assert.equal(isEffectiveGrant(unparsed(over)), true, name)
  })
})

describe('ambientEmptyListing: an empty grant collection read on ambient query traffic is no grant', () => {
  const grant = (who: Who, path = '/api/v1/accounts/share?locale=en', over: Partial<Ex> = {}) =>
    listing('g_list', who, path, over)
  it('precondition: the queried empty listing is an effective (candidate) grant that vetoes on main', () => {
    assert.equal(effective(grant(ownerA)), true)
    assert.equal(vetoed([grant(ownerA)]), true, 'no ambient attestation: the veto stays')
  })
  it('TP: an owner read + the probe attest the query: the owner empty listing does not veto', () => {
    assert.equal(vetoed([ambientRead('a_read', ownerA), grant(ownerA)], '?locale=en'), false)
  })
  it('TP: two distinct non-prober tenants attest the query: an unrelated third tenant listing does not veto', () => {
    const run = [ambientRead('a_read', ownerA), ambientRead('c_read', thirdC), grant(thirdC)]
    assert.equal(vetoed(run), false)
  })
  it('FP pin 1: GET /docs/42/share -> 200 empty keeps vetoing (id segment)', () => {
    const run = [ambientRead('a_read', ownerA), ambientRead('c_read', thirdC)]
    assert.equal(vetoed([...run, grant(thirdC, '/api/v1/docs/42/share?locale=en')]), true)
    assert.equal(vetoed([grant(thirdC, '/api/v1/docs/42/share')]), true)
  })
  it('FP pin 2: GET /accounts/share?to=principal_a&doc=42 -> 200 empty keeps vetoing (non-ambient query)', () => {
    const run = [ambientRead('a_read', ownerA), ambientRead('c_read', thirdC)]
    const path = '/api/v1/accounts/share?to=principal_a&doc=42'
    assert.equal(vetoed([...run, grant(thirdC, path)]), true)
    assert.equal(vetoed([...run, grant(ownerA, path)]), true)
  })
  it('FP pin 3: GET /accounts/share -> 200 empty with Set-Cookie grant_tok keeps vetoing', () => {
    const cookie = { responseHeaders: { ...JSON_HDR, 'set-cookie': 'grant_tok=g7Kq2Wm' } }
    const run = [ambientRead('a_read', ownerA), ambientRead('c_read', thirdC)]
    assert.equal(vetoed([grant(thirdC, '/api/v1/accounts/share', cookie)]), true)
    assert.equal(vetoed([...run, grant(thirdC, undefined, cookie)]), true)
  })
  it('FP: a single attesting tenant, a prober-only attestation, a non-empty or token-bearing body keep vetoing', () => {
    assert.equal(vetoed([ambientRead('c_read', thirdC), grant(thirdC)]), true, 'one tenant')
    assert.equal(vetoed([ambientRead('b_read', proberB), grant(ownerA)], '?locale=en'), true)
    const run = [ambientRead('a_read', ownerA), ambientRead('c_read', thirdC)]
    const rows = { items: [{ to: 'principal_a' }] }
    assert.equal(
      vetoed([...run, listing('g', thirdC, '/api/v1/accounts/share?locale=en', {}, rows)]),
      true,
    )
    const tok = { items: [], next: { token: 'tk_9Lm2Qw' } }
    assert.equal(
      vetoed([...run, listing('g', thirdC, '/api/v1/accounts/share?locale=en', {}, tok)]),
      true,
    )
  })
})

describe('178fad32d8: a share-path POST create is never an inert hop (fail closed)', () => {
  const create = (
    who: Who | null,
    body: unknown,
    res: unknown = { id: 812, name: 'auditor' },
    over: Partial<Ex> = {},
  ) =>
    ex(
      'g_role',
      who,
      { method: 'POST', path: '/api/v1/roles', requestBody: body, status: 201, ...over },
      res,
    )
  it('precondition: the role create is an effective (candidate) grant', () => {
    assert.equal(effective(create(ownerA, { name: 'auditor' })), true)
  })
  it('FP pin 178fad32d8: a plain account-name POST .../members under bearer auth keeps vetoing', () => {
    // The reader's login (`bob`) never appears on wire under bearer auth, so no identity check can clear it.
    const member = (who: Who, seg: string) =>
      create(who, { user: 'bob' }, { id: 7 }, { path: `/api/v1/${seg}` })
    for (const seg of ['members', 'collaborators', 'acl', 'permissions', 'access', 'roles'])
      for (const who of [ownerA, thirdC]) {
        assert.equal(effective(member(who, seg)), true, `precondition ${seg}`)
        assert.equal(vetoed([member(who, seg)]), true, `${seg} by ${who.actorPersona}`)
      }
  })
  it('FP: an owner or third-tenant unreferenced role shell create keeps vetoing', () => {
    assert.equal(vetoed([create(ownerA, { name: 'auditor' })]), true)
    assert.equal(vetoed([create(thirdC, { name: 'auditor', description: 'read only' })]), true)
  })
  it('FP pin 4: POST /roles/assign {"userId":7,"roleId":1} keeps vetoing', () => {
    const over = { path: '/api/v1/roles/assign' }
    for (const who of [ownerA, thirdC])
      assert.equal(vetoed([create(who, { userId: 7, roleId: 1 }, { ok: true, id: 9 }, over)]), true)
    assert.equal(vetoed([create(ownerA, { user: 'carol', role: 'admin' }, { id: 9 }, over)]), true)
  })
  it('FP pin 5: POST /roles with permissions:["ALL_FUNCTIONS"] or default:true keeps vetoing', () => {
    const bodies = [
      { name: 'auditor', permissions: ['ALL_FUNCTIONS'] },
      { name: 'auditor', default: true },
      { name: 'auditor', default: 'true' },
      { name: 'everyone' },
      { name: '*' },
    ]
    for (const body of bodies)
      for (const who of [ownerA, thirdC])
        assert.equal(vetoed([create(who, body)]), true, JSON.stringify(body))
  })
  it('FP pin 6: POST /roles -> {resourceId:12} then any exchange referencing 12 keeps vetoing', () => {
    const made = create(ownerA, { name: 'auditor' }, { resourceId: 12 })
    const refs = [
      ex('a_cfg', ownerA, { path: '/api/v1/settings' }, { defaultRoleId: 12 }),
      ex('b_get', proberB, { path: '/api/v1/roles/12' }, { name: 'auditor' }),
      ex(
        'a_hdr',
        ownerA,
        { path: '/api/v1/settings', requestHeaders: { ...auth(ownerA), 'x-role': '12' } },
        {},
      ),
      ex('a_name', ownerA, { path: '/api/v1/settings' }, { defaultRole: 'auditor' }),
    ]
    assert.equal(vetoed([made]), true, '178fad32d8: an unreferenced shell vetoes too')
    for (const r of refs) assert.equal(vetoed([made, r]), true, r.exchangeId)
  })
  it('FP pin 7: POST /roles by the prober or anonymously keeps vetoing', () => {
    assert.equal(vetoed([create(proberB, { name: 'auditor' })]), true)
    assert.equal(vetoed([create(null, { name: 'auditor' })]), true)
  })
  it('FP: no minted id, a sub-resource, a query, a mailbox value or a declared grant keeps vetoing', () => {
    assert.equal(vetoed([create(ownerA, { name: 'auditor' }, { ok: true })]), true)
    assert.equal(
      vetoed([create(ownerA, { name: 'auditor' }, undefined, { path: '/api/v1/roles/3/members' })]),
      true,
    )
    assert.equal(
      vetoed([create(ownerA, { name: 'auditor' }, undefined, { path: '/api/v1/roles?to=b' })]),
      true,
    )
    assert.equal(vetoed([create(ownerA, { name: 'b@org-b.test' })]), true)
    assert.equal(
      vetoed([create(ownerA, { name: 'auditor' }, undefined, { isShareOrGrantMutation: true })]),
      true,
    )
  })
})

describe('r305-kfix-a-prior-grant-scope-fp: corpus case stays a pinned rejection', () => {
  it('declares a rejecting FP tenancy pin covering the inert-hop module', () => {
    const file = join(import.meta.dirname, 'parity/corpus', 'r305-kfix-a-prior-grant-scope-fp.json')
    const doc = JSON.parse(readFileSync(file, 'utf8')) as {
      side: string
      expected: { confirmed: boolean }
      covers: { files: string[] }
      tenancyPin: { priorRunGrants: string[] }
    }
    assert.equal(doc.side, 'fp')
    assert.equal(doc.expected.confirmed, false)
    assert.ok(doc.covers.files.includes('src/server/kernel/support/tenancy-inert-role-shell.ts'))
    assert.ok(doc.tenancyPin.priorRunGrants.length > 0)
  })
})
