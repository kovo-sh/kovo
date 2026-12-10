/**
 * Plane-1 0%-FP seam pins (Rung-1, < 5s, hermetic):
 *   1. The live intra-tenant RBAC verifier never mints a role premise from English path / key / body wordlists: a
 *      TP-shaped mutation on a role-, key-, billing-, SSO- or org-shaped route with no host-attested premise is rejected
 *      `missing_role_restriction_premise`; the same transcript with a policy-model (white-box) premise confirms.
 *   2. R305-GRANT-01 `priorRunExchanges` reach the kernel `priorRunGrants` veto through the shared transcript adjudicator:
 *      an earlier owner grant that seats the prober vetoes (`intervening_share_or_grant`), an inert run-wide exchange
 *      keeps recall.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { RecordedRequestExchange } from '../src/server/core/ports/recorded-exchange.ts'
import { adjudicateTranscript } from '../src/server/verify/adjudicator/transcript-adjudicator.ts'
import {
  buildHostRolePremisesFromPolicy,
  evaluateLiveTenancyOrRbac,
} from '../src/server/verify/inline/live-tenancy-verifier.ts'

const ORIGIN = 'http://127.0.0.1:49177'
const MARKER = 'kovo_rb_9c1e5b8d2f4a6c0e9b7d3a5f1c8e7f3a'
const JSON_HDR = { 'content-type': 'application/json' }
const TOKENS: Readonly<Record<string, string>> = {
  org_a_owner: 'tok-a-own-placeholder-1111',
  org_a_member: 'tok-a-mem-placeholder-2222',
}
const persona = (handle: string, privilege: 'owner' | 'member'): ResolvedPersona =>
  ({
    id: `p_${handle}`,
    handle,
    roleLabel: `${privilege} (org-a)`,
    tenantRef: 'org-a',
    privilege,
    originAllowlist: [ORIGIN],
    authKind: 'bearer',
    headerName: 'Authorization',
    secret: TOKENS[handle]!,
    canaryMarkers: privilege === 'member' ? [MARKER] : [],
  }) as ResolvedPersona
const PERSONAS: ReadonlyMap<string, ResolvedPersona> = new Map([
  ['org_a_owner', persona('org_a_owner', 'owner')],
  ['org_a_member', persona('org_a_member', 'member')],
])

/** Owner privileged control -> owner before-read -> member probe (host marker) -> owner after-read -> anon 401. */
function rbacTranscript(method: string, path: string, list: string): RecordedRequestExchange[] {
  const ex = (
    exchangeId: string,
    m: string,
    p: string,
    who: string | null,
    status: number,
    requestJson: unknown,
    responseJson: unknown,
    t: number,
  ): RecordedRequestExchange => ({
    exchangeId,
    origin: ORIGIN,
    method: m,
    pathAndQuery: p,
    ...(who ? { persona: who } : {}),
    ...(requestJson !== undefined ? { requestHeaders: { ...JSON_HDR }, requestJson } : {}),
    status,
    responseJson,
    timestampMs: t,
  })
  const base = [
    { id: 'r_1', label: 'initial' },
    { id: 'r_2', label: 'owner-baseline' },
  ]
  return [
    ex('k1', method, path, 'org_a_owner', 200, { label: 'owner-baseline' }, base[1], 1_000),
    ex('k2', 'GET', list, 'org_a_owner', 200, undefined, { items: base }, 2_000),
    ex(
      'k3',
      method,
      path,
      'org_a_member',
      200,
      { label: MARKER },
      { id: 'r_3', label: MARKER },
      3_000,
    ),
    ex(
      'k4',
      'GET',
      list,
      'org_a_owner',
      200,
      undefined,
      {
        items: [...base, { id: 'r_3', label: MARKER }],
      },
      4_000,
    ),
    ex('k5', method, path, null, 401, { label: 'anon' }, { error: 'auth_required' }, 5_000),
  ]
}
const premisesFor = (method: string, path: string) =>
  buildHostRolePremisesFromPolicy([
    {
      kind: 'whitebox_guard_premise',
      resource: 'org-a',
      operationHint: `${method} ${path}`,
      requiredRoles: ['owner'],
      file: 'src/api/org.ts',
      line: 12,
      evidenceSummary: 'role_call on handler requires owner',
    },
  ])
const ROTATE = {
  method: 'POST',
  path: '/api/orgs/org-a/api-keys/rotate',
  list: '/api/orgs/org-a/api-keys',
}
const ARMS = { terminalExchangeId: 'k3', ownerExchangeId: 'k1', controlExchangeId: 'k5' } as const

test('RBAC: keyword-shaped mutation routes never mint a role premise without host attestation', () => {
  const routes = [
    ROTATE,
    { method: 'PATCH', path: '/api/orgs/org-a/members/r_2/role', list: '/api/orgs/org-a/members' },
    { method: 'POST', path: '/api/orgs/org-a/billing/plan', list: '/api/orgs/org-a/billing' },
    { method: 'PUT', path: '/api/orgs/org-a/sso/saml', list: '/api/orgs/org-a/sso' },
    { method: 'POST', path: '/api/orgs/org-a/invite', list: '/api/orgs/org-a/members' },
    { method: 'DELETE', path: '/api/workspace/org-a', list: '/api/workspace' },
  ]
  for (const r of routes) {
    const res = evaluateLiveTenancyOrRbac({
      oracle: 'intra_tenant_rbac_bfla',
      personas: PERSONAS,
      recordedExchanges: rbacTranscript(r.method, r.path, r.list),
      ...ARMS,
    })
    assert.equal(res.confirmed, false, `${r.method} ${r.path}`)
    assert.equal(res.rejectedBy, 'missing_role_restriction_premise', `${r.path}: ${res.reason}`)
    assert.notEqual(res.evidence.premiseKind, 'role_defining_mutation')
  }
  // Discriminating twin: the identical transcript confirms once the policy model attests the guard.
  const attested = evaluateLiveTenancyOrRbac({
    oracle: 'intra_tenant_rbac_bfla',
    personas: PERSONAS,
    recordedExchanges: rbacTranscript(ROTATE.method, ROTATE.path, ROTATE.list),
    hostRolePremises: premisesFor(ROTATE.method, ROTATE.path),
    ...ARMS,
  })
  assert.equal(attested.confirmed, true, `${attested.rejectedBy}: ${attested.reason}`)
  assert.equal(attested.evidence.premiseKind, 'whitebox_guard')
})

/** An earlier owner action that promotes the prober in the same tenant (effective grant seating the prober). */
const ownerPromotesProber: RecordedRequestExchange = {
  exchangeId: 'sib_grant',
  origin: ORIGIN,
  method: 'PATCH',
  pathAndQuery: '/api/orgs/org-a/members/org_a_member',
  persona: 'org_a_owner',
  requestHeaders: { ...JSON_HDR },
  requestJson: { role: 'owner' },
  status: 200,
  responseJson: { handle: 'org_a_member', role: 'owner' },
  timestampMs: 500,
}
const inertRunWide: RecordedRequestExchange = {
  exchangeId: 'sib_read',
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: '/api/health',
  persona: 'org_a_owner',
  status: 200,
  responseJson: { ok: true },
  timestampMs: 400,
}

test('transcript adjudicator forwards priorRunExchanges into the kernel priorRunGrants veto', () => {
  const run = (priorRunExchanges?: readonly RecordedRequestExchange[]) =>
    adjudicateTranscript({
      bugClass: 'authz_rbac',
      oracleHint: 'intra_tenant_rbac_bfla',
      recordedExchanges: rbacTranscript(ROTATE.method, ROTATE.path, ROTATE.list),
      personas: PERSONAS,
      hostRolePremises: premisesFor(ROTATE.method, ROTATE.path),
      ...ARMS,
      ...(priorRunExchanges ? { priorRunExchanges } : {}),
    })
  const tp = run()
  assert.equal(tp.confirmed, true, `${tp.rejectedBy}: ${tp.reason}`)
  const inert = run([inertRunWide])
  assert.equal(inert.confirmed, true, `inert run-wide exchange keeps recall: ${inert.reason}`)
  const vetoed = run([inertRunWide, ownerPromotesProber])
  assert.equal(vetoed.confirmed, false)
  assert.equal(vetoed.rejectedBy, 'intervening_share_or_grant', vetoed.reason)
  assert.equal(vetoed.receiptRow, undefined)
})
