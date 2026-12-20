/**
 * GraphQL resolver mutation role premise through the untouched `intra_tenant_rbac_bfla` kernel: every resolver
 * operation is keyed on its own field (`POST /metadata#gql:mutation:<field>`), so a host-verified `scope: 'target'`
 * white-box guard premise on that field (an admin floor attested by admin-guarded sibling mutations) confirms a
 * member's default-role escalation through the unguarded mutation. 0-FP control: with no premise the kernel rejects.
 * The premise is a typed literal (production RBAC premises come from the live wire role-denial ledger; the static
 * source guard verifier is retired), so this pins the kernel contract only.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
  type IntraTenantRolePremise,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'

const RESOLVER_FILE = 'packages/server/src/engine/core-modules/workspace/workspace.resolver.ts'
const METADATA_KEY = 'POST /metadata#gql:mutation:updateWorkspace'

const admin = { actorPersona: 'org-a:admin', actorTenant: 'org-a', actorRole: 'admin' } as const
const member = { actorPersona: 'org-a:member', actorTenant: 'org-a', actorRole: 'member' } as const
const ex = (
  over: Partial<IntraTenantRbacExchange> & Pick<IntraTenantRbacExchange, 'exchangeId' | 'seq'>,
): IntraTenantRbacExchange => ({
  origin: 'http://127.0.0.1',
  method: 'POST',
  path: '/metadata',
  status: 200,
  actorPersona: null,
  actorTenant: null,
  actorRole: null,
  ...over,
})
const bearer = (who: string) => ({ requestHeaders: { authorization: `Bearer tok-${who}` } })
const setDefaultRole = (role: string) => ({
  query:
    'mutation UpdateWorkspace($data: UpdateWorkspaceInput!) { updateWorkspace(data: $data) { id defaultRole } }',
  variables: { data: { id: 'ws_1', defaultRole: role } },
})
const readWorkspace = { query: 'query CurrentWorkspace { currentWorkspace { id defaultRole } }' }
const workspaceState = (role: string, field = 'currentWorkspace') => ({
  data: { [field]: { id: 'ws_1', defaultRole: role } },
})
/** Mock BFLA: a member escalates the workspace default role via the unguarded `updateWorkspace` on `/metadata`. */
const updateWorkspaceBfla: Omit<IntraTenantRbacInput, 'premise'> = {
  privilegedControlExchange: ex({
    exchangeId: 'admin_control',
    seq: 1,
    ...admin,
    ...bearer('admin'),
    requestBody: setDefaultRole('admin'),
    responseJson: workspaceState('admin', 'updateWorkspace'),
  }),
  transcript: [
    ex({
      exchangeId: 'admin_reset',
      seq: 2,
      ...admin,
      ...bearer('admin'),
      requestBody: setDefaultRole('member'),
      responseJson: workspaceState('member', 'updateWorkspace'),
    }),
  ],
  beforeReadExchange: ex({
    exchangeId: 'before',
    seq: 3,
    ...admin,
    ...bearer('admin'),
    requestBody: readWorkspace,
    responseJson: workspaceState('member'),
  }),
  probeExchange: ex({
    exchangeId: 'member_probe',
    seq: 4,
    ...member,
    ...bearer('member'),
    requestBody: setDefaultRole('admin'),
    responseJson: workspaceState('admin', 'updateWorkspace'),
  }),
  afterReadExchange: ex({
    exchangeId: 'after',
    seq: 5,
    ...admin,
    ...bearer('admin'),
    requestBody: readWorkspace,
    responseJson: workspaceState('admin'),
  }),
  anonExchanges: [
    ex({
      exchangeId: 'anon',
      seq: 6,
      status: 401,
      requestBody: setDefaultRole('admin'),
      responseJson: { errors: [{ message: 'Unauthenticated' }] },
    }),
  ],
  targetTenant: 'org-a',
  readbackField: 'defaultRole',
}
const verdict = (
  premise: IntraTenantRolePremise | null,
  over: Partial<IntraTenantRbacInput> = {},
) => evaluateIntraTenantRbac({ ...updateWorkspaceBfla, premise, ...over })

/** The admin floor the same-file admin sibling mutations attest for the unguarded `updateWorkspace` field. */
const siblingAdminFloor: IntraTenantRolePremise = {
  kind: 'whitebox_guard',
  hostVerified: hostVerifiedPremiseForTest(),
  operationKey: METADATA_KEY,
  requiredRole: 'admin',
  scope: 'target',
  file: RESOLVER_FILE,
  line: 12,
  symbol: 'updateWorkspace',
  guardPattern:
    'resolver workspace sibling mutations (updateWorkspaceAllowedEmbeddingOrigins, ' +
    'updateWorkspaceIframeMediaPermissions, deleteCurrentWorkspace) require admin; updateWorkspace omits it',
}

test('a host-verified resolver-field guard premise confirms the member escalation via the untouched kernel', () => {
  const res = verdict(siblingAdminFloor)
  assert.equal(res.confirmed, true, `${res.rejectedBy} ${res.reason}`)
})

test('0 FP: the same round without a role premise never confirms', () => {
  assert.equal(verdict(null).confirmed, false)
})
