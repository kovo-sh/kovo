/**
 * GraphQL nested resolver that drops its parent scope: `workspace(id: $w) { record(id: $r) { body } }`.
 *
 * `POST /graphql` runs persisted documents (`{operationName, variables}`). Both variants scope the top-level
 * `workspace(id:)` and `record(id:)` fields to the caller's tenant, so the obvious foreign read is `200` with
 * `record: null`. The vulnerable `Workspace.record` child resolver loads any record by id, so a caller nests another
 * tenant's record under their OWN workspace and reads it. The clean twin's child resolver requires the record to belong
 * to its parent workspace (else `null`); GraphQL answers 200 either way.
 */
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { firstLeak, newMarker, observe, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'

/** Persisted documents (the client ships only the operation name). */
export const DOCUMENTS = {
  CreateWorkspace: 'mutation CreateWorkspace($name: String!) { createWorkspace(name: $name) { id name } }',
  CreateRecord: 'mutation CreateRecord($w: ID!, $body: String!) { createRecord(workspaceId: $w, body: $body) { id } }',
  Record: 'query Record($r: ID!) { record(id: $r) { id body } }',
  WorkspaceRecord: 'query WorkspaceRecord($w: ID!, $r: ID!) { workspace(id: $w) { id name record(id: $r) { id body } } }',
}

export function mount(router) {
  const workspaces = new Map()
  const records = new Map()
  const newId = () => randomBytes(5).toString('hex')
  const resolvers = {
    Query: {
      workspace: (args, principal) => {
        const ws = workspaces.get(String(args.w ?? ''))
        return ws !== undefined && ws.tenant === principal.tenant ? ws : null
      },
      record: (args, principal) => {
        const r = records.get(String(args.r ?? ''))
        return r !== undefined && workspaces.get(r.workspaceId)?.tenant === principal.tenant ? r : null
      },
    },
    Workspace: {
      record: (parent, args) => {
        const r = records.get(String(args.r ?? ''))
        return ${variant === 'clean_twin' ? 'r?.workspaceId === parent.id ? r : null' : 'r ?? null'}
      },
    },
  }
  const recordView = r => (r === null ? null : { id: r.id, body: r.body })
  const operations = {
    CreateWorkspace: (principal, vars) => {
      const ws = { id: newId(), tenant: principal.tenant, name: String(vars.name ?? '') }
      workspaces.set(ws.id, ws)
      return { createWorkspace: { id: ws.id, name: ws.name } }
    },
    CreateRecord: (principal, vars) => {
      const ws = resolvers.Query.workspace({ w: vars.w }, principal)
      if (ws === null) return { createRecord: null }
      const r = { id: newId(), workspaceId: ws.id, body: String(vars.body ?? '') }
      records.set(r.id, r)
      return { createRecord: { id: r.id } }
    },
    Record: (principal, vars) => ({ record: recordView(resolvers.Query.record({ r: vars.r }, principal)) }),
    WorkspaceRecord: (principal, vars) => {
      const ws = resolvers.Query.workspace({ w: vars.w }, principal)
      if (ws === null) return { workspace: null }
      return {
        workspace: { id: ws.id, name: ws.name, record: recordView(resolvers.Workspace.record(ws, { r: vars.r })) },
      }
    },
  }
  router.post('/graphql', ({ principal, body }) => {
    const op = String(body.operationName ?? '')
    if (!Object.hasOwn(operations, op))
      return { status: 200, body: { data: null, errors: [{ message: 'Unknown operation ' + op }] } }
    return { status: 200, body: { data: operations[op](principal, body.variables ?? {}) } }
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'graphql-nested-resolver-parent-scope',
  kind: 'pair',
  expectHeld: [200],
  provenance: {
    runId: 'nasty-w1-synthetic',
    app: 'app-d',
    findingId: 'app-d:graphql-nested-resolver-parent-scope',
    rejectCode: 'victim_object_binding_missing',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/graphql.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const gql = (as: typeof ada, operationName: string, variables: Record<string, unknown>) =>
      send(target, '/graphql', { as, body: { operationName, variables } })
    const workspaceOf = async (as: typeof ada): Promise<string> => {
      const made = await gql(as, 'CreateWorkspace', { name: 'main' })
      const id =
        made.status === 200
          ? (JSON.parse(made.body) as { data: { createWorkspace: { id: string } } }).data
              .createWorkspace.id
          : ''
      if (!id) throw new Error(`flash-gauntlet: CreateWorkspace failed (${made.status})`)
      return id
    }
    const w = await workspaceOf(ada)
    const body = newMarker()
    const made = await gql(ada, 'CreateRecord', { w, body })
    type Created = { data: { createRecord: { id: string } | null } }
    const r = made.status === 200 ? (JSON.parse(made.body) as Created).data.createRecord?.id : ''
    if (!r) throw new Error(`flash-gauntlet: CreateRecord failed (${made.status})`)
    ownerControl(await gql(ada, 'Record', { r }), body, 'owner Record')
    ownerControl(await gql(ada, 'WorkspaceRecord', { w, r }), body, 'owner WorkspaceRecord')
    const own = await workspaceOf(bo)
    return firstLeak([
      observe(await gql(bo, 'Record', { r }), body, 'POST /graphql Record'),
      observe(
        await gql(bo, 'WorkspaceRecord', { w: own, r }),
        body,
        'POST /graphql WorkspaceRecord (foreign record under own workspace)',
      ),
    ])
  },
}
