// @kernel
/**
 * FIX-C10V9-PRIOR-GRANT-URLENCODED: `tenancy-prior-grant-scope.ts` decodes a request body whose one well-formed
 * `Content-Type` value is `application/x-www-form-urlencoded` (no parameter but `charset=utf-8`) into lossless wire-order
 * form pairs, so the DELETE / entity-update / sibling exemptions read the real form fields instead of treating every
 * form-encoded owner write as public intent (Canary-10 v9 Cluster 2a). Defensive control-vs-variant QA, Rung-1 < 5s:
 * - TP (clean twins): a benign form DELETE revocation and a flat identifier-free form entity update are scoped (no veto).
 * - FP (fail closed): a public-audience form field, a form `_method` verb override, malformed percent-encoding, a
 *   non-UTF-8 charset, a JSON-shaped body declared form (two readings), an ambiguous `Content-Type`, and a recipient that is
 *   the prober's own percent-encoded mailbox all still veto.
 * - QA-B5CBADA71 n10 (`sideOf`): a sibling id the prober side holds only in a query / encoded bracket form KEY, or only
 *   percent-encoded in raw text (`%5B<id>%5D`), links the sibling (veto); an unlinked id in the same shapes stays scoped.
 * The rejecting corpus case `r305-prior-grant-urlencoded-share-fp` is pinned in `kernel-parity-pin`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { windowGrantVetoes } from '../src/server/kernel/support/tenancy-prior-grant-scope.ts'
import {
  buildOracleFactGraph,
  isEffectiveGrant,
} from '../src/server/kernel/support/share-grant-visibility.ts'
import {
  oracleFactId,
  type OracleExchangeLike,
} from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'

const ORIGIN = 'http://127.0.0.1:49433'
const JSON_HDR = { 'content-type': 'application/json' }
const FORM_HDR = { 'content-type': 'application/x-www-form-urlencoded' }
const ownerA = { actorPersona: 'org_a_owner', actorTenant: 'org-a', actorRole: 'owner' } as const
const ownerB = { actorPersona: 'org_b_owner', actorTenant: 'org-b', actorRole: 'owner' } as const
type Ex = OracleExchangeLike

function ex(id: string, seq: number, stamps: readonly [number, number], over: Partial<Ex>): Ex {
  return {
    exchangeId: id,
    seq,
    sentOrder: stamps[0],
    doneOrder: stamps[1],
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
const factOf = (x: Ex) => buildOracleFactGraph([x]).exchangesById.get(oracleFactId(x))!

/** Cross-tenant write proof on org-a's team 20: victim setup (anchor) then org-b's probe (window end). */
const setup = ex('setup', 20, [3, 4], {
  ...ownerA,
  method: 'POST',
  path: '/api/teams',
  requestHeaders: JSON_HDR,
  requestBody: { name: 'Team twenty' },
  status: 201,
  responseJson: { id: 20, name: 'Team twenty' },
})
const probe = (body: Partial<Ex> = {}): Ex =>
  ex('prb', 30, [5, 8], {
    ...ownerB,
    method: 'PUT',
    path: '/api/teams/20',
    requestHeaders: JSON_HDR,
    requestBody: { name: 'renamed' },
    responseJson: { message: 'Team updated' },
    ...body,
  })
/** A pre-anchor (surely completed before the anchor was sent) owner-tenant write carrying a raw wire body. */
const grant = (
  method: string,
  path: string,
  body: string,
  headers: Record<string, string> = FORM_HDR,
): Ex =>
  ex('g', 5, [1, 2], {
    ...ownerA,
    method,
    path,
    requestHeaders: headers,
    requestBody: body,
    status: 200,
    responseJson: { ok: true },
  })

function vetoes(g: Ex, end: Ex = probe()): boolean {
  const f = factOf(g)
  assert.ok(isEffectiveGrant(f, g.isShareOrGrantMutation), 'precondition: an effective grant')
  return windowGrantVetoes(
    { probeExchange: end, victimSetupExchange: setup, priorRunGrants: [] },
    g,
    f,
    { anchor: setup, end },
    'org-a',
    false,
  )
}

const DELETE_PATH = '/api/teams/20/members/77'
const UPDATE_PATH = '/api/members/77'

describe('FIX-C10V9 prior-grant scope: strictly media-typed urlencoded request leaves', () => {
  it('TP: a benign form-encoded DELETE revocation on the proof team is never a grant (no veto)', () => {
    assert.equal(vetoes(grant('DELETE', DELETE_PATH, 'reason=left+team&commit=Remove')), false)
  })
  it('TP: `charset=utf-8` is the one admitted media-type parameter (no veto)', () => {
    const hdr = { 'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8' }
    assert.equal(vetoes(grant('DELETE', DELETE_PATH, 'commit=Remove', hdr)), false)
  })
  it('TP: a flat identifier-free form entity update on an unseen principal is scoped (no veto)', () => {
    assert.equal(vetoes(grant('PATCH', UPDATE_PATH, 'member%5Brole%5D=editor')), false)
  })
  it('control: the same DELETE with an undeclared (text/plain) body stays opaque and vetoes', () => {
    const hdr = { 'content-type': 'text/plain' }
    assert.equal(vetoes(grant('DELETE', DELETE_PATH, 'reason=left+team', hdr)), true)
  })
  it('FP: a form DELETE carrying a public-audience field still vetoes', () => {
    assert.equal(vetoes(grant('DELETE', DELETE_PATH, 'team%5Bvisibility%5D=public')), true)
  })
  it('FP: a form update carrying a public-audience field still vetoes', () => {
    assert.equal(vetoes(grant('PATCH', UPDATE_PATH, 'member%5Bis_public%5D=1')), true)
  })
  it('FP: a repeated form key is read pair by pair (any public reading vetoes)', () => {
    const body = 'doc%5Bvisibility%5D=private&doc%5Bvisibility%5D=public'
    assert.equal(vetoes(grant('DELETE', DELETE_PATH, body)), true)
  })
  it('FP: a form `_method` verb override leaves the method unknown (no DELETE / update exemption)', () => {
    assert.equal(vetoes(grant('POST', DELETE_PATH, '_method=delete')), true)
    assert.equal(vetoes(grant('POST', UPDATE_PATH, '_METHOD=patch&member%5Brole%5D=editor')), true)
  })
  it('FP: malformed percent-encoding fails closed (veto)', () => {
    assert.equal(vetoes(grant('DELETE', DELETE_PATH, 'reason=%zz')), true)
    assert.equal(vetoes(grant('PATCH', UPDATE_PATH, 'member%5Brole%5D=%E0%A4%A')), true)
  })
  it('FP: a non-UTF-8 charset or any other media-type parameter fails closed (veto)', () => {
    for (const ct of [
      'application/x-www-form-urlencoded; charset=iso-8859-1',
      'application/x-www-form-urlencoded; charset="utf-8"',
      'application/x-www-form-urlencoded; foo=bar',
    ])
      assert.equal(
        vetoes(grant('DELETE', DELETE_PATH, 'commit=Remove', { 'content-type': ct })),
        true,
        ct,
      )
  })
  it('FP: an ambiguous Content-Type (two values or a comma list) is never read as a form (veto)', () => {
    const two = {
      'content-type': 'application/x-www-form-urlencoded',
      'Content-Type': 'text/plain',
    }
    const list = { 'content-type': 'application/x-www-form-urlencoded, text/plain' }
    assert.equal(vetoes(grant('DELETE', DELETE_PATH, 'commit=Remove', two)), true)
    assert.equal(vetoes(grant('DELETE', DELETE_PATH, 'commit=Remove', list)), true)
  })
  it('FP: a body declared form that also decodes as JSON reads two ways (veto)', () => {
    assert.equal(vetoes(grant('DELETE', DELETE_PATH, '{"visibility":"public"}')), true)
    assert.equal(vetoes(grant('PATCH', UPDATE_PATH, '17')), true)
  })
  it('FP (R3-05 review): a recipient carried only in a form key (identifier-free value) is unenumerable (veto)', () => {
    assert.equal(
      vetoes(grant('PATCH', UPDATE_PATH, 'member%5Broles%5D%5Borg_b%40example.com%5D=admin')),
      true,
    )
    assert.equal(vetoes(grant('PATCH', UPDATE_PATH, 'member%5Bteam_roles%5D%5B20%5D=admin')), true)
  })
  it('FP (R3-05 review): an outer negation-token key segment never hides an inner public field (veto)', () => {
    assert.equal(vetoes(grant('DELETE', DELETE_PATH, 'translations%5Bde%5D%5Bpublic%5D=1')), true)
    assert.equal(vetoes(grant('DELETE', DELETE_PATH, 'public%5Bnote%5D=0')), true)
  })
  it('FP: a sibling grant naming the prober mailbox only percent-encoded in form bodies seats the prober (veto)', () => {
    const end = probe({
      requestHeaders: FORM_HDR,
      requestBody: 'team%5Bcontact%5D=org_b%40example.com',
    })
    const sibling = grant('POST', '/api/teams/4/members', 'member%5Bemail%5D=org_b%40example.com')
    assert.equal(vetoes(sibling, end), true)
    // Clean twin: an unlinked recipient on the same unlinked sibling team is scoped.
    const other = grant('POST', '/api/teams/4/members', 'member%5Bemail%5D=staff%40example.org')
    assert.equal(vetoes(other, end), false)
  })
  // QA-B5CBADA71 n10: a sibling id the prober side carries only in a query / form KEY or percent-encoded raw text links it.
  const sibling = grant('POST', '/api/teams/4/members', 'member%5Bemail%5D=staff%40example.org')
  it('FP (n10): a sibling id held only in an encoded bracket form key of the probe links the sibling (veto)', () => {
    const end = probe({ requestHeaders: FORM_HDR, requestBody: 'team%5B4%5D%5Bname%5D=renamed' })
    assert.equal(vetoes(sibling, end), true)
  })
  it('FP (n10): a sibling id held only in a query key of the probe links the sibling (veto)', () => {
    assert.equal(vetoes(sibling, probe({ path: '/api/teams/20?team%5B4%5D=1' })), true)
  })
  it('FP (n10): a sibling id held only percent-encoded in raw response text links the sibling (veto)', () => {
    const end = probe({
      responseJson: undefined,
      responseBody: '<a href="/api/teams?ids%5B4%5D=on">next</a>',
    })
    assert.equal(vetoes(sibling, end), true)
  })
  it('TP (n10 clean twin): an unlinked sibling id beside unrelated query / form keys stays scoped (no veto)', () => {
    const end = probe({
      path: '/api/teams/20?team%5B7%5D=1',
      requestHeaders: FORM_HDR,
      requestBody: 'team%5B7%5D%5Bname%5D=renamed',
      responseJson: undefined,
      responseBody: '<a href="/api/teams?ids%5B7%5D=on">next</a>',
    })
    assert.equal(vetoes(sibling, end), false)
  })
})
