/**
 * `--no-llm` vs `agentic` protocol-surface seam parity (<2s, hermetic).
 *
 * Locks that:
 *   1. every GraphQL op/mount, session role premise, Server Action, and observed tenant header the deterministic floor
 *      (matrix sweep) consumes is visible on the shared `buildProtocolSurface` (agentic dominates or equals `--no-llm`);
 *   2. static `trpc:` / `#trpc:` route forms project onto the observed live tRPC mount.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { GraphqlSdlOperation } from '../src/server/discovery/route-ir/graphql-sdl.ts'
import { buildProtocolSurface } from '../src/server/engine/app-knowledge-index.ts'
import { withSuffixGraphqlOperations } from '../src/server/engine/matrix-sweep-graphql-ops.ts'
import { PersonaObjectLedger } from '../src/server/engine/persona-object-ledger.ts'
import type { RuntimeServerAction } from '../src/server/engine/probing-helpers.ts'
import type { GridRoute } from '../src/server/engine/proxy-grid.ts'
import type { IntraTenantRolePremise } from '../src/server/verify/coding-prove/support/host-tenancy-helpers.ts'

const O = 'http://app.local'
const ACTION_ID = 'a'.repeat(39) + '1'

const route = (method: string, pathTemplate: string): GridRoute => ({
  routeKey: `${O} ${method} ${pathTemplate}`,
  origin: O,
  method,
  pathTemplate,
  authSchemes: [],
  isMutation: method !== 'GET',
  isAuthInfra: false,
  authoritative: true,
})

const ROUTES: GridRoute[] = [
  route('GET', '/api/projects'),
  route('POST', '/api/trpc/project.delete'),
  route('GET', '/api/trpc/project.list'),
  route('POST', '/graphql'),
  route('POST', '/graphql#gql:mutation:deleteProject'),
  route('POST', '/metadata#gql:mutation:createOneField'),
]

const SDL: GraphqlSdlOperation[] = [
  { type: 'Query', field: 'project', file: 'schema.graphql', line: 4 },
  { type: 'Mutation', field: 'updateObject', file: 'runtime:/metadata', line: 0 },
]

const ACTIONS: RuntimeServerAction[] = [
  { origin: O, actionId: ACTION_ID, exportName: 'archiveProject', pageRoute: '/projects/[id]' },
]

const PREMISES: IntraTenantRolePremise[] = [
  {
    kind: 'whitebox_guard',
    hostVerified: true,
    operationKey: 'POST /metadata#removeWorkspaceMember',
    requiredRole: 'admin',
    file: 'server/policy.ts',
    line: 10,
    symbol: 'removeMember',
    guardPattern: "requireRole('admin')",
    scope: 'target',
  },
]

describe('agentic vs --no-llm protocol-surface seam parity', () => {
  const surface = buildProtocolSurface({
    routes: ROUTES,
    sdlOperations: SDL,
    serverActions: ACTIONS,
    hostRolePremises: PREMISES,
  })

  it('every GraphQL op and mount the floor sweeps (SDL + suffix + runtime /metadata) is visible', () => {
    const floor = withSuffixGraphqlOperations({ routes: ROUTES, sdlOperations: SDL })
    const agentic = new Set(surface.graphqlOperations.map(op => `${op.type}:${op.field}`))
    for (const op of floor.sdlOperations ?? [])
      assert.ok(agentic.has(`${op.type}:${op.field}`), `${op.type}.${op.field}`)
    for (const r of floor.routes ?? []) {
      const path = r.pathTemplate.split('?')[0] ?? ''
      if (/^\/(?:graphql|metadata)$/.test(path))
        assert.ok(surface.graphqlMounts.includes(path), path)
    }
    assert.ok(surface.graphqlMounts.includes('/metadata'))
  })

  it('every session role premise and Server Action the floor consumes is visible to the agentic swarm', () => {
    const keys = new Set(
      surface.rolePremises.map(p => `${p.operationKey}|${p.requiredRoles.join(',')}`),
    )
    for (const p of PREMISES)
      assert.ok(keys.has(`${p.operationKey}|${p.requiredRole}`), p.operationKey)
    assert.ok(surface.rolePremises.every(p => p.source === 'session_premise' && p.hostVerified))
    const ids = new Set(surface.serverActions.map(a => a.actionId))
    for (const a of ACTIONS) assert.ok(ids.has(a.actionId))
  })

  it('tenant headers are only the ones personas sent (never a static source scan)', () => {
    // No persona has sent a tenant header yet: the surface lists nothing.
    assert.deepEqual(surface.tenantHeaders, [])
    const principals = [
      {
        id: 'team_a_owner',
        tenantId: 'team-a',
        role: 'owner',
        privilegeTier: 'high',
        authState: 'active',
        multiTenant: false,
      },
      {
        id: 'team_b_owner',
        tenantId: 'team-b',
        role: 'owner',
        privilegeTier: 'high',
        authState: 'active',
        multiTenant: false,
      },
    ] as const
    const ledger = new PersonaObjectLedger({ principals: [...principals] })
    ledger.recordObservedTenantHeaders('team_a_owner', { 'X-Team-Id': 'team_a_9f2k' })
    ledger.recordObservedTenantHeaders('team_b_owner', { 'x-team-id': 'team_b_4c7q' })
    const observed = buildProtocolSurface({
      routes: ROUTES,
      observedTenantHeaders: ledger.listTenantHeaders().map(h => h.headerName),
    })
    assert.deepEqual(observed.tenantHeaders, ['x-team-id'])
  })
})

describe('protocol-surface tRPC procedures (every discovery route form)', () => {
  it('lists static `trpc:` / `#trpc:` forms and never lists a catch-all mount as a procedure', () => {
    const surface = buildProtocolSurface({
      routes: [
        route('GET', '/api/trpc/{trpc}'),
        route('POST', 'trpc:team.invite'),
        route('POST', '/api/trpc#trpc:envelope.send'),
      ],
    })
    assert.deepEqual(
      surface.trpcProcedures.map(t => `${t.kind} ${t.procedure}`),
      ['mutation envelope.send', 'mutation team.invite'],
    )
    // A bare static `trpc:<proc>` row renders on the observed live mount (the sweep's wire path), never `trpc:`.
    assert.equal(
      surface.trpcProcedures.find(t => t.procedure === 'team.invite')?.path,
      '/api/trpc/team.invite',
    )
    const plain = buildProtocolSurface({
      routes: [route('GET', '/trpc/health.ping'), route('POST', 'trpc:team.invite')],
    })
    assert.equal(
      plain.trpcProcedures.find(t => t.procedure === 'team.invite')?.path,
      '/trpc/team.invite',
    )
  })
})
