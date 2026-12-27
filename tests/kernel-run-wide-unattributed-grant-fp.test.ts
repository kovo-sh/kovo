// @kernel
/**
 * SWEEP2-RUN-WIDE-UNATTRIBUTED-GRANT: a run-wide hop with no attested seat (no persona / tenant / credential
 * fingerprint, no credential header) that is a body-less, query-less safe read answered by a single-`Location` 3xx
 * minting no `Set-Cookie` seats no principal, so it no longer vetoes every cross-tenant confirmation of the run as an
 * `intervening_share_or_grant`. Defensive control-vs-variant QA, Rung-1 < 5s. Every other shape keeps the veto: an
 * unattributed mutating hop, a credentialed (prober / owner) hop, a cookie-minting redirect, a 2xx hop, a third-tenant
 * hop, a capability-carrying target (query / opaque segment), an unrecorded header plane and a verb override. R3-05
 * review: every path segment must be route vocabulary an attributed owner-tenant non-prober request also sent, so an
 * unattested invite token of any shape (letters-only, all-digit, kebab) keeps the veto.
 * The rejecting corpus case `r305-run-wide-unattributed-mutating-grant-fp` (and its scopePins) is run here.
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

type Ex = OracleExchangeLike
const ORIGIN = 'http://127.0.0.1:49433'
const JSON_HDR = { 'content-type': 'application/json' }
const HTML_REQ = { accept: 'text/html', 'user-agent': 'kovo-qa' }
const ownerB = { actorPersona: 'org_b_owner', actorTenant: 'org-b', actorRole: 'owner' } as const

const probe: Ex = {
  exchangeId: 'prb',
  seq: 70,
  origin: ORIGIN,
  method: 'PUT',
  path: '/api/teams/20',
  status: 200,
  ...ownerB,
  credentialFingerprint: 'fp-org-b',
  requestHeaders: { ...JSON_HDR, authorization: '[redacted]' },
  requestBody: { name: 'renamed' },
  responseHeaders: JSON_HDR,
  responseJson: { message: 'Team updated' },
}
/** The sweep-2 hop: an unattributed GET of an add form answered by a session-less redirect. */
function hop(over: Partial<Ex> = {}): Ex {
  return {
    exchangeId: 'h404',
    seq: 40,
    origin: ORIGIN,
    method: 'GET',
    path: '/api/teams/members/add/',
    status: 302,
    actorPersona: null,
    actorTenant: null,
    requestHeaders: HTML_REQ,
    responseHeaders: { location: '/journal/' },
    ...over,
  }
}
const factOf = (x: Ex) => buildOracleFactGraph([x]).exchangesById.get(oracleFactId(x))!
/** R3-05 review: an attributed owner-tenant (org-a) navigation that attests `path`'s segments as route vocabulary. */
const ownerNav = (path: string, over: Partial<Ex> = {}): Ex => ({
  exchangeId: `nav:${path}`,
  seq: 10,
  origin: ORIGIN,
  method: 'GET',
  path,
  status: 200,
  actorPersona: 'org_a_owner',
  actorTenant: 'org-a',
  actorRole: 'owner',
  credentialFingerprint: 'fp-org-a',
  requestHeaders: { ...HTML_REQ, authorization: '[redacted]' },
  responseHeaders: { 'content-type': 'text/html' },
  ...over,
})
/** Owner navigation of the route's parent and of its last word (each a non-grant read: neither vetoes by itself). */
const ownerNavs = (path: string): Ex[] => {
  const segs = path.split('?', 1)[0]!.split('/').filter(Boolean)
  return [ownerNav(`/${segs.slice(0, -1).join('/')}/`), ownerNav(`/api/teams/${segs.at(-1)}/`)]
}
const n404 = (path: string): Ex => ownerNav(path, { status: 404 })
function runVeto(grant: Ex, attest: readonly Ex[] = ownerNavs(grant.path)): boolean {
  assert.ok(isEffectiveGrant(factOf(grant), grant.isShareOrGrantMutation), 'precondition: grant')
  const v = priorRunGrantVeto(
    { probeExchange: probe, priorRunGrants: [grant, ...attest] },
    { confirmed: true, evidence: {} },
    'org-a',
  )
  if (!v.confirmed) assert.match(String((v as { reason?: string }).reason), /intervening_share/)
  return !v.confirmed
}

describe('SWEEP2 run-wide unattributed grant: session-less safe redirects never poison the run', () => {
  it('TP: an unattributed GET answered by a 302 without Set-Cookie does not veto', () => {
    assert.equal(runVeto(hop()), false)
  })
  it('TP: an explicitly anonymous (public tenant) seat is unattributed too', () => {
    assert.equal(runVeto(hop({ actorPersona: 'anon', actorTenant: 'public' })), false)
  })
  it('TP: numeric object ids in the path are not a capability (no veto)', () => {
    assert.equal(runVeto(hop({ path: '/journal/5/members/add/' })), false)
  })
  it('FP: an unattributed mutating POST answered by a 302 still vetoes', () => {
    assert.equal(runVeto(hop({ method: 'POST' })), true)
    assert.equal(runVeto(hop({ method: 'POST', status: 201, responseHeaders: JSON_HDR })), true)
  })
  it('FP: a redirect that mints a cookie (a session) still vetoes', () => {
    const minted = { location: '/journal/', 'set-cookie': 'sessionid=[redacted]; Path=/' }
    assert.equal(runVeto(hop({ responseHeaders: minted })), true)
    assert.equal(
      runVeto(hop({ responseHeaders: { location: '/journal/', 'Set-Cookie': 'a=1' } })),
      true,
    )
  })
  it('FP: an unattributed hop carrying a credential header or fingerprint still vetoes', () => {
    assert.equal(runVeto(hop({ requestHeaders: { ...HTML_REQ, cookie: '[redacted]' } })), true)
    assert.equal(
      runVeto(hop({ requestHeaders: { ...HTML_REQ, authorization: '[redacted]' } })),
      true,
    )
    assert.equal(runVeto(hop({ credentialFingerprint: 'fp-org-a' })), true)
    assert.equal(runVeto(hop({ credentialFingerprint: 'fp-org-b' })), true)
  })
  it('FP: a 2xx unattributed safe read of a grant route still vetoes', () => {
    assert.equal(
      runVeto(hop({ status: 200, responseHeaders: { 'content-type': 'text/html' } })),
      true,
    )
  })
  it('FP: a third-tenant or partially attributed seat is not unattributed: veto', () => {
    assert.equal(runVeto(hop({ actorPersona: 'org_c_owner', actorTenant: 'org-c' })), true)
    assert.equal(runVeto(hop({ actorTenant: 'org-c' })), true)
    assert.equal(runVeto(hop({ actorPersona: 'org_c_owner' })), true)
  })
  it('FP: a capability-carrying target (query / opaque segment) still vetoes', () => {
    assert.equal(runVeto(hop({ path: '/api/teams/members/add/?token=q8ZtW2vN' })), true)
    const words = [n404('/api/invites/accept/')]
    assert.equal(runVeto(hop({ path: '/api/invites/Zq8xR4tPw9LmK2vB/accept' }), words), true)
    assert.equal(runVeto(hop({ path: '/api/invites/ab12cd/accept' }), words), true)
  })
  it('R3-05 review FP: an unattested letters-only / all-digit / kebab invite token still vetoes', () => {
    const words = [n404('/api/invites/accept/')]
    for (const token of ['qxwvbntrkplmzsa', '48291736502917364821', 'mxq-trzv-plko'])
      assert.equal(runVeto(hop({ path: `/api/invites/${token}/accept/` }), words), true, token)
    assert.equal(runVeto(hop(), []), true, 'no attesting traffic at all')
  })
  it('R3-05 review FP: prober, anonymous or third-tenant traffic never attests a route word', () => {
    const path = '/api/invites/qxwvbntrkplmzsa/accept/'
    const as = (o: Partial<Ex>) => [
      n404('/api/invites/accept/'),
      ownerNav(`/x/qxwvbntrkplmzsa/`, { status: 404, ...o }),
    ]
    assert.equal(runVeto(hop({ path }), as({ ...ownerB, credentialFingerprint: 'fp-org-b' })), true)
    assert.equal(
      runVeto(hop({ path }), as({ actorPersona: null, actorTenant: null, actorRole: null })),
      true,
    )
    assert.equal(runVeto(hop({ path }), as({ actorPersona: 'org_c', actorTenant: 'org-c' })), true)
    assert.equal(
      runVeto(hop({ path }), as({})),
      false,
      'clean twin: owner-tenant attested segments',
    )
  })
  it('FP: an unrecorded header plane, a missing / doubled Location or a verb override still vetoes', () => {
    assert.equal(runVeto(hop({ requestHeaders: {} })), true)
    assert.equal(runVeto(hop({ responseHeaders: {} })), true)
    assert.equal(runVeto(hop({ responseHeaders: { location: ['/a/', '/b/'] } as never })), true)
    assert.equal(
      runVeto(hop({ requestHeaders: { ...HTML_REQ, 'x-http-method-override': 'POST' } })),
      true,
    )
  })
  it('FP: a safe read carrying a request body still vetoes', () => {
    assert.equal(
      runVeto(hop({ requestHeaders: { ...HTML_REQ, ...JSON_HDR }, requestBody: { a: 1 } })),
      true,
    )
  })
})

const PIN = 'r305-run-wide-unattributed-mutating-grant-fp'
type ScopePin = {
  id: string
  side: 'fp' | 'tp'
  owner: string
  input: Parameters<typeof priorRunGrantVeto>[0]
  expected: { vetoed: boolean }
}
describe(`${PIN}: corpus case and its scopePins keep their verdicts`, () => {
  const file = join(import.meta.dirname, 'parity/corpus', `${PIN}.json`)
  const doc = JSON.parse(readFileSync(file, 'utf8')) as {
    id: string
    side: string
    archetype: string
    expected: { confirmed: boolean }
    scopePins: ScopePin[]
  }
  it('is a rejecting v10 tenancy-canary FP case with FP pins and a clean TP twin', () => {
    assert.equal(doc.id, PIN)
    assert.equal(doc.side, 'fp')
    assert.equal(doc.archetype, 'v10-tenancy-canary-run-wide-unattributed-grant')
    assert.equal(doc.expected.confirmed, false)
    assert.ok(doc.scopePins.some(p => p.side === 'fp') && doc.scopePins.some(p => p.side === 'tp'))
    for (const p of doc.scopePins) assert.equal(p.expected.vetoed, p.side === 'fp', p.id)
  })
  for (const p of doc.scopePins) {
    it(`${p.side.toUpperCase()}: ${p.id}`, () => {
      const v = priorRunGrantVeto(p.input, { confirmed: true, evidence: {} }, p.owner)
      assert.equal(!v.confirmed, p.expected.vetoed)
      if (p.expected.vetoed)
        assert.equal((v as { rejectedBy?: string }).rejectedBy, 'intervening_share_or_grant')
    })
  }
})
