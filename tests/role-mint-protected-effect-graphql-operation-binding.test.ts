/**
 * @kernel BH54 — role-mint protected-effect control must be the readback's own decoded operation.
 *
 * On a shared endpoint (GraphQL), METHOD + path + non-auth query is not an operation identity: an always-forbidden
 * mutation 403 on `/graphql` must never back a 2xx `/graphql` query the member could always run.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  ROLE_MUTATION_PROTECTED_EFFECT_HINT,
  evaluateRoleMutationProtectedEffectGuard,
} from '../src/server/composite-terminal.ts'
import {
  signHostRecord,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import '../src/server/terminal-oracle-registry.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'https://app.rmgq.example.test'
const KEY = 'rmgq-role-mint-graphql-operation-binding-key-0123456789'
const LABEL = 'member (org_a)'
const USER_PATH = '/v1/scim/users/usr_q4n8w2'
const DENIED = { errors: [{ message: 'forbidden', extensions: { code: 'FORBIDDEN' } }] }
const VAULT_Q = {
  query: 'query AuditVault { auditVault { id actor action } }',
  operationName: 'AuditVault',
}
const ROTATE_M = { query: 'mutation RotateKeys { rotateKeys { ok } }', operationName: 'RotateKeys' }
const VAULT_BODY = {
  data: {
    auditVault: [
      { id: 'aud_7101', actor: 'usr_owner_1', action: 'billing.export' },
      { id: 'aud_7102', actor: 'usr_owner_1', action: 'sso.rotate' },
    ],
  },
}

function entry(
  id: string,
  arm: 'control' | 'probe',
  method: string,
  path: string,
  status: number,
  ts: number,
  json: unknown,
  requestJson?: unknown,
): HostTranscriptEntry {
  const step: ImpactStep = {
    id,
    arm,
    method,
    status,
    actor: {
      handle: 'member_a',
      role: 'member',
      tenant: 'org_a',
      auth: 'bearer',
      sameSite: null,
    } as ImpactStep['actor'],
    route: path,
    pathAndQuery: path,
    json,
    body: JSON.stringify(json),
    ...(requestJson !== undefined ? { requestJson } : {}),
    requestHeaders: {
      authorization: 'Bearer rmgq-member_a-token',
      'content-type': 'application/json',
    },
    responseHeaders: { 'content-type': 'application/json' },
  }
  const base: HostTranscriptEntry = {
    exchangeId: id,
    origin: ORIGIN,
    step,
    seq: ts,
    timestampMs: 1_700_000_000_000 + ts,
    actorPersona: 'member_a',
    actorRoleLabel: LABEL,
    cleanSession: true,
  }
  return { ...base, hostSignature: signHostRecord(base, KEY) }
}

const userCtl = entry(
  'ctl',
  'control',
  'PATCH',
  USER_PATH,
  403,
  20,
  { error: 'forbidden' },
  { role: 'admin' },
)
const userPrb = entry(
  'prb',
  'probe',
  'PATCH',
  USER_PATH,
  200,
  30,
  { id: 'usr_q4n8w2', tenantId: 'org_a', role: 'admin' },
  { role: 'admin' },
)
const gqlCtl = (body: unknown) =>
  entry('gql_ctl', 'control', 'POST', '/graphql', 403, 10, DENIED, body)
const gqlRb = entry('rb', 'probe', 'POST', '/graphql', 200, 40, VAULT_BODY, VAULT_Q)

const SUMMARY =
  'A member elevated its own SCIM user role and exercised a privileged GraphQL operation.'
const receipt: CompositeProofReceipt = {
  chainId: 'rmgq-role-mint',
  terminalVulnClass: 'privilege_escalation',
  hops: [
    {
      hopId: 'hop_1',
      surface: 'http',
      target: { origin: ORIGIN, method: 'PATCH', pathAndQuery: USER_PATH },
      exchangeIds: ['prb'],
      oobEventIds: [],
      browserTraceIds: [],
      claimedDelta: SUMMARY,
      producedCapabilities: [],
      consumedCapabilities: [],
    },
  ],
  causalEdges: [],
  terminalImpact: {
    terminalHopId: 'hop_1',
    terminalExchangeId: 'prb',
    claimedImpact: SUMMARY,
    summary: SUMMARY,
    preChainControlExchangeIds: ['gql_ctl', 'ctl'],
    postChainReadbackExchangeIds: ['rb'],
  },
  replayMode: 'fresh_clean_replay',
}
const verify = (ctlBody: unknown) =>
  verifyCompositeReceipt(
    receipt,
    { entries: [gqlCtl(ctlBody), userCtl, userPrb, gqlRb] },
    { signingKey: KEY, personaRoleLabels: { member_a: LABEL } },
  )
const guard = (ctlBody: unknown) => {
  const entries = [gqlCtl(ctlBody), userCtl, userPrb, gqlRb]
  return evaluateRoleMutationProtectedEffectGuard({
    termEx: userPrb,
    normCls: 'privilege_escalation',
    contract: 'access_control',
    postRbIds: ['rb'],
    preChainControlIds: ['gql_ctl'],
    chainExchangeIds: ['prb'],
    entriesById: new Map(entries.map(e => [e.exchangeId, e])),
    hasEntryBody: e => e.step.json !== undefined,
    isStubEntry: () => false,
    sameActor: (a, b) => a.actorPersona === b.actorPersona,
  })
}

test('@kernel BH54 a 403 on a different /graphql operation never backs the role-mint protected effect', () => {
  assert.equal(guard(ROTATE_M), ROLE_MUTATION_PROTECTED_EFFECT_HINT)
  const res = verify(ROTATE_M)
  assert.equal(res.confirmed, false, res.reason)
  assert.equal(res.failedStage, 'terminal_impact')
})

test('@kernel BH54 clean twin: a 403 on the same /graphql operation still backs the protected effect', () => {
  assert.equal(guard(VAULT_Q), null)
  const res = verify(VAULT_Q)
  assert.equal(res.confirmed, true, res.reason)
})

const VAULT_OF = (vaultId: string) => ({
  query: 'query AuditVault($vaultId: ID!) { auditVault(vaultId: $vaultId) { id actor action } }',
  operationName: 'AuditVault',
  variables: { vaultId },
})
const guardWith = (
  ctlBody: unknown,
  rbBody: unknown,
  ctlPath = '/graphql',
  rbPath = '/graphql',
) => {
  const entries = [
    entry('gql_ctl', 'control', 'POST', ctlPath, 403, 10, DENIED, ctlBody),
    userCtl,
    userPrb,
    entry('rb', 'probe', 'POST', rbPath, 200, 40, VAULT_BODY, rbBody),
  ]
  return evaluateRoleMutationProtectedEffectGuard({
    termEx: userPrb,
    normCls: 'privilege_escalation',
    contract: 'access_control',
    postRbIds: ['rb'],
    preChainControlIds: ['gql_ctl'],
    chainExchangeIds: ['prb'],
    entriesById: new Map(entries.map(e => [e.exchangeId, e])),
    hasEntryBody: e => e.step.json !== undefined,
    isStubEntry: () => false,
    sameActor: (a, b) => a.actorPersona === b.actorPersona,
  })
}

test('@kernel 5f6f7f95e n12 a 403 on the same operation for another object never backs the protected effect', () => {
  assert.equal(
    guardWith(VAULT_OF('vlt_owner_only'), VAULT_OF('vlt_member_own')),
    ROLE_MUTATION_PROTECTED_EFFECT_HINT,
  )
})

test('@kernel 5f6f7f95e n12 a REST body-addressed 403 for another object never backs the protected effect', () => {
  assert.equal(
    guardWith(
      { reportId: 'rpt_owner_only' },
      { reportId: 'rpt_member_own' },
      '/v1/reports/export',
      '/v1/reports/export',
    ),
    ROLE_MUTATION_PROTECTED_EFFECT_HINT,
  )
})

test('@kernel 5f6f7f95e n12 clean twin: a 403 on the same operation and object still backs the protected effect', () => {
  assert.equal(guardWith(VAULT_OF('vlt_owner_only'), VAULT_OF('vlt_owner_only')), null)
  assert.equal(
    guardWith(
      { reportId: 'rpt_x' },
      { reportId: 'rpt_x' },
      '/v1/reports/export',
      '/v1/reports/export',
    ),
    null,
  )
})
