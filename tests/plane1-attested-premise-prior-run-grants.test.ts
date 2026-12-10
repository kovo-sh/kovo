/**
 * Plane-1 0%-FP seam pins (Rung-1, < 5s, hermetic):
 *   1. The live intra-tenant RBAC verifier never mints a role premise from English path / key / body wordlists: a
 *      TP-shaped mutation on a role-, key-, billing-, SSO- or org-shaped route with no host-attested premise is rejected
 *      `missing_role_restriction_premise`; the same transcript with a policy-model (white-box) premise confirms.
 *   2. R305-GRANT-01 `priorRunExchanges` reach the kernel `priorRunGrants` veto through the shared transcript adjudicator,
 *      and Plane-1 forwards the stage's full recorded capture on every adjudication: an earlier owner grant that
 *      seats the prober vetoes (`intervening_share_or_grant`), an inert run-wide exchange keeps recall.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { AutorizeAnomaly } from '../src/server/engine/autorize-diff.ts'
import {
  Plane1ExchangeCapture,
  verifyPlane1Anomalies,
  type VerifyPlane1AnomaliesDeps,
} from '../src/server/orchestration/run-session-plane1-verify.ts'
import type { RecordedRequestExchange } from '../src/server/core/ports/recorded-exchange.ts'
import {
  adjudicateTranscript,
  type AdjudicateWithChoreographyInput,
} from '../src/server/verify/adjudicator/transcript-adjudicator.ts'
import {
  buildHostRolePremisesFromPolicy,
  evaluateLiveTenancyOrRbac,
} from '../src/server/verify/inline/live-tenancy-verifier.ts'
import { testVerifyQuiesceCustody } from './helpers/verify-quiesce-custody.ts'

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

test('Plane-1 forwards the stage capture as priorRunExchanges on every adjudication (kernel veto end to end)', async () => {
  const anomaly = {
    kind: 'ANOMALY_INTRA_TENANT_RBAC',
    captureId: 'c-rbac',
    origin: ORIGIN,
    method: ROTATE.method,
    pathAndQuery: ROTATE.path,
    pathTemplate: ROTATE.path,
    transport: 'rest',
    operationKey: `${ROTATE.method} ${ROTATE.path}`,
    isMutation: true,
    ownerPersona: 'org_a_owner',
    victimTenant: 'org-a',
    attackerPersona: 'org_a_member',
    attackerTenant: 'org-a',
    attackerRole: 'member',
    hostExchangeIds: { owner: 'k1', variant: 'k3', anon: 'k5' },
  } as unknown as AutorizeAnomaly
  const settle = async (phase0: readonly RecordedRequestExchange[]) => {
    const capture = new Plane1ExchangeCapture()
    const transcript = rbacTranscript(ROTATE.method, ROTATE.path, ROTATE.list)
    for (const ex of [...phase0, ...transcript]) capture.seed(ex)
    const seen: AdjudicateWithChoreographyInput[] = []
    const persisted: string[] = []
    const deps: VerifyPlane1AnomaliesDeps = {
      anomalies: [anomaly],
      capture,
      transport: async () => null,
      personas: PERSONAS,
      hostRolePremises: premisesFor(ROTATE.method, ROTATE.path),
      quiesce: testVerifyQuiesceCustody().custody,
      signal: new AbortController().signal,
      shouldStop: () => null,
      // Stand-in for choreography recording the readbacks: the full host transcript, Plane-1's own prior-run snapshot.
      adjudicate: async input => {
        seen.push(input)
        return adjudicateTranscript({ ...input, recordedExchanges: transcript })
      },
      persist: async out => {
        persisted.push(out.oracleId)
        return {
          findingId: 'f-1',
          origin: ORIGIN,
          method: 'POST',
          path: ROTATE.path,
          vulnClass: 'bfla',
        }
      },
    }
    const result = await verifyPlane1Anomalies(deps)
    capture.dispose()
    return { result, seen, persisted }
  }

  const clean = await settle([inertRunWide])
  assert.equal(clean.seen.length, 1)
  assert.deepEqual(
    clean.seen[0]!.priorRunExchanges?.map(ex => ex.exchangeId),
    ['sib_read', 'k1', 'k2', 'k3', 'k4', 'k5'],
    'the full stage capture rides as priorRunExchanges (the kernel drops proof copies by id)',
  )
  assert.equal(clean.result.confirmed.length, 1, clean.result.rejectedReasons.join(','))
  assert.deepEqual(clean.persisted, ['intra_tenant_rbac_bfla'])

  const poisoned = await settle([inertRunWide, ownerPromotesProber])
  assert.ok(poisoned.seen[0]!.priorRunExchanges?.some(ex => ex.exchangeId === 'sib_grant'))
  assert.equal(poisoned.result.confirmed.length, 0)
  assert.deepEqual(poisoned.persisted, [])
  assert.deepEqual(poisoned.result.rejectedReasons, [
    'intra_tenant_rbac_bfla:intervening_share_or_grant',
  ])
})
