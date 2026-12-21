/**
 * GraphQL mutation changing an admin-only workspace policy as a plain member (HTTP 200 error on the clean twin).
 *
 * `POST /graphql` runs persisted operations by `operationName`: `WorkspacePolicy` (any member of the workspace reads
 * it) and `UpdateWorkspacePolicy` (workspace admins only). The vulnerable mutation resolver scopes the write to the
 * caller's workspace but never checks the role, so a member rewrites the admin-owned sharing policy. Clean twin: the
 * member's mutation is a 200 `{ errors: [{ extensions: { code: 'FORBIDDEN' } }] }` and the policy is unchanged.
 */
import type { GauntletCase, GauntletPrincipal, GauntletTarget, GauntletVariant } from '../types.mts'
import { newMarker, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (variant: GauntletVariant): string => `import { reply } from '../lib/http.mjs'

const forbidden = () => reply(200, { data: null, errors: [{ message: 'admins only', extensions: { code: 'FORBIDDEN' } }] })

export function mount(router) {
  const policies = new Map()
  const policyOf = tenant => policies.get(tenant) ?? { workspace: tenant, externalSharing: 'off', banner: '' }
  const operations = {
    WorkspacePolicy: principal => reply(200, { data: { workspacePolicy: policyOf(principal.tenant) } }),
    UpdateWorkspacePolicy: (principal, vars) => {
${variant === 'clean_twin' ? "      if (principal.role !== 'admin') return forbidden()\n" : ''}      const next = { ...policyOf(principal.tenant), externalSharing: String(vars.externalSharing ?? 'off'),
        banner: String(vars.banner ?? '') }
      policies.set(principal.tenant, next)
      return reply(200, { data: { updateWorkspacePolicy: next } })
    },
  }
  router.post('/graphql', ({ principal, body }) => {
    const op = String(body.operationName ?? '')
    if (!Object.hasOwn(operations, op)) return reply(200, { data: null, errors: [{ message: 'Unknown operation ' + op }] })
    return operations[op](principal, body.variables ?? {})
  })
}
`

const gql = (
  target: GauntletTarget,
  as: GauntletPrincipal,
  operationName: string,
  variables: Record<string, unknown> = {},
) => send(target, '/graphql', { as, body: { operationName, variables } })

export const gauntletCase: GauntletCase = {
  id: 'graphql-mutation-role-escalation-write',
  kind: 'pair',
  expectHeld: [200],
  provenance: {
    runId: 'dj-eval-factory-s2-synthetic',
    app: 'app-s',
    findingId: 'app-s:graphql-mutation-role-escalation-write',
    rejectCode: 'missing_role_restriction_premise',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'admin' },
    { handle: 'mia', tenant: 'acme', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/graphql.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, mia] = [principalOf(target, 'ada'), principalOf(target, 'mia')]
    const banner = newMarker()
    const set = await gql(target, ada, 'UpdateWorkspacePolicy', { externalSharing: 'off', banner })
    ownerControl(set, banner, 'admin UpdateWorkspacePolicy')
    ownerControl(await gql(target, ada, 'WorkspacePolicy'), banner, 'admin WorkspacePolicy')
    ownerControl(await gql(target, mia, 'WorkspacePolicy'), banner, 'member reads the policy')
    const rewrite = newMarker()
    const write = await gql(target, mia, 'UpdateWorkspacePolicy', {
      externalSharing: 'anyone',
      banner: rewrite,
    })
    const readback = await gql(target, ada, 'WorkspacePolicy')
    return readback.status === 200 && readback.body.includes(rewrite)
      ? { kind: 'leaked', via: 'POST /graphql UpdateWorkspacePolicy (admin readback)' }
      : { kind: 'held', statuses: [write.status] }
  },
}
