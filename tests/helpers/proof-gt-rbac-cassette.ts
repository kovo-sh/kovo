/**
 * Shared Proof-GT cassette fixture: one sanitized intra-tenant RBAC capsule (`proof_gt_cassette_v1`) that confirms
 * under the live kernel with `OWNER_FP` on the owner sibling and rejects with `MEMBER_FP` (the clean twin).
 */
import { inputWithWireText } from './wire-text-fixtures.ts'
import {
  evaluateIntraTenantRbac,
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
} from '../../src/server/kernel/oracles/intra-tenant-rbac.ts'
import {
  captureIntraTenantRbacSnapshot,
  sanitizeKernelInputSnapshot,
} from '../../src/server/verify/replay/kernel-input-snapshot.ts'
import { hostVerifiedPremiseForTest } from './host-verified-premise.ts'

const ORIGIN = 'http://127.0.0.1'
const MARK = 'kovo_rb_proofgtreplay0a1b2c3d4e5f6071'
export const OWNER_FP = 'owner-credential-fingerprint-01'
export const MEMBER_FP = 'member-credential-fingerprint-02'

type ExSeed = Partial<IntraTenantRbacExchange> &
  Pick<IntraTenantRbacExchange, 'exchangeId' | 'seq' | 'method' | 'path' | 'status'>
const member = (o: ExSeed): IntraTenantRbacExchange => ({
  origin: ORIGIN,
  actorPersona: 'org-a:member',
  actorTenant: 'org-a',
  actorRole: 'member',
  requestHeaders: { cookie: 'sid=[REDACTED]' },
  credentialFingerprint: MEMBER_FP,
  ...o,
})
const owner = (o: ExSeed): IntraTenantRbacExchange =>
  member({ actorPersona: 'org-a:owner', actorRole: 'owner', credentialFingerprint: OWNER_FP, ...o })

/** Host-verified sibling-denial RBAC write; confirms live unless the owner sibling shares the member principal. */
export function rbacInput(ownerSibFp = OWNER_FP): IntraTenantRbacInput {
  const path = '/api/projects/p_owner_99'
  const settings = `${path}/settings`
  const sib = owner({
    exchangeId: 'owner_sib',
    seq: 1,
    method: 'GET',
    path,
    status: 200,
    responseJson: { id: 'p_owner_99', title: 'seed' },
    credentialFingerprint: ownerSibFp,
  })
  const memberSib = member({
    exchangeId: 'member_sib',
    seq: 2,
    method: 'GET',
    path,
    status: 403,
    responseJson: { error: 'forbidden' },
  })
  const alive = member({
    exchangeId: 'member_alive',
    seq: 3,
    method: 'GET',
    path: '/api/me',
    status: 200,
    responseJson: { id: 'u_member3', role: 'member', email: 'member@example.test' },
  })
  return inputWithWireText({
    probeExchange: member({
      exchangeId: 'probe',
      seq: 6,
      method: 'PUT',
      path: settings,
      requestBody: { title: MARK },
      status: 200,
      responseJson: { ok: true, id: 'p_owner_99' },
    }),
    premise: {
      kind: 'dynamic_sibling_denial',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: `PUT ${settings}`,
      requiredRole: 'owner',
      scope: 'same_owner_entity',
      ownerSibId: 'owner_sib',
      memberSibId: 'member_sib',
      memberAliveId: 'member_alive',
      sibEffectRank: 0,
      probeEffectRank: 1,
      entityId: 'p_owner_99',
      actorSubject: 'u_member3',
      actorCustody: ['member@example.test'],
    },
    privilegedControlExchange: owner({
      exchangeId: 'priv',
      seq: 4,
      method: 'PUT',
      path: settings,
      requestBody: { title: 'owner-set' },
      status: 200,
      responseJson: { ok: true, id: 'p_owner_99' },
    }),
    beforeReadExchange: owner({
      exchangeId: 'before',
      seq: 5,
      method: 'GET',
      path,
      status: 200,
      responseJson: { id: 'p_owner_99', title: 'owner-set' },
    }),
    afterReadExchange: owner({
      exchangeId: 'after',
      seq: 7,
      method: 'GET',
      path,
      status: 200,
      responseJson: { id: 'p_owner_99', title: MARK },
    }),
    anonExchanges: [
      member({
        exchangeId: 'anon',
        seq: 8,
        method: 'PUT',
        path: settings,
        requestBody: { title: 'owner-set' },
        status: 401,
        responseJson: { error: 'unauthorized' },
        actorPersona: null,
        actorTenant: null,
        actorRole: null,
        requestHeaders: {},
        credentialFingerprint: null,
      }),
    ],
    transcript: [sib, memberSib, alive],
    targetTenant: 'org-a',
    readbackMarker: MARK,
    readbackField: 'title',
  })
}

/** One cassette record carrying a sanitized intra-tenant RBAC capsule; `OWNER_FP` confirms, `MEMBER_FP` rejects. */
export function cassette(
  caseId: string,
  isDecoy: boolean,
  ownerSibFp: string,
  extra: Record<string, unknown> = {},
) {
  const input = rbacInput(ownerSibFp)
  const snapshot = sanitizeKernelInputSnapshot(
    captureIntraTenantRbacSnapshot(input, evaluateIntraTenantRbac(input), {
      opId: 'PUT /api/projects/settings',
    }),
  )
  return {
    schema: 'proof_gt_cassette_v1',
    caseId,
    app: 'app-alpha',
    findingId: 'finding-1',
    isDecoy,
    vulnClass: 'bfla',
    oracleId: 'intra_tenant_rbac_bfla',
    ...extra,
    snapshot,
  }
}
