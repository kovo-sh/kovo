/**
 * `--no-llm` vs `agentic` protocol-surface seam parity (<2s, hermetic).
 *
 * Locks that:
 *   1. every GraphQL op/mount, bound role premise, Server Action, and tenant-header slot the deterministic floor
 *      (matrix sweep) consumes is visible on the shared `buildProtocolSurface` (agentic dominates or equals `--no-llm`);
 *   2. static `trpc:` / `#trpc:` route forms project onto the observed live tRPC mount;
 *   3. the authenticated Next.js Server Action harvest follows the landing redirect + chunk map and persists every action.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import type { GraphqlSdlOperation } from '../src/server/discovery/audit/data-access-obligations.ts'
import {
  extractNextChunkMapUrls,
  NextServerActionLedger,
} from '../src/server/discovery/nextjs-server-actions.ts'
import {
  bindServerActionsToPolicyLeads,
  type MissingRoleGuardLead,
} from '../src/server/discovery/audit/policy-model-extractor.ts'
import { buildProtocolSurface } from '../src/server/engine/app-knowledge-index.ts'
import { withSuffixGraphqlOperations } from '../src/server/engine/matrix-sweep-graphql-ops.ts'
import { resolveStaticTenantHeaderSurface } from '../src/server/engine/matrix-sweep-tenant-headers.ts'
import { mergeServerActions } from '../src/server/engine/next-action-hydrate.ts'
import { PersonaObjectLedger } from '../src/server/engine/persona-object-ledger.ts'
import type { RuntimeServerAction } from '../src/server/engine/probing-helpers.ts'
import type { GridRoute } from '../src/server/engine/proxy-grid.ts'
import { buildHostRolePremisesFromPolicy } from '../src/server/verify/inline/live-tenancy-verifier.ts'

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

const lead = (
  over: Partial<MissingRoleGuardLead> & Pick<MissingRoleGuardLead, 'id'>,
): MissingRoleGuardLead => {
  const operationHint = over.routeHint ?? over.operationHint ?? 'archiveProject'
  return {
    language: 'typescript',
    resource: 'workspace',
    file: 'server/policy.ts',
    line: 10,
    enclosingSymbol: 'archiveProject',
    operationHint,
    requiredRoles: ['admin'],
    guardedSiblings: ['deleteProject'],
    confidence: 'high',
    reason: 'privileged_sibling_divergence',
    rolePremise: {
      kind: 'whitebox_guard_premise',
      resource: 'workspace',
      operationHint,
      requiredRoles: ['admin'],
      file: 'server/policy.ts',
      line: 10,
      evidenceSummary: "requireRole('admin')",
    },
    ...over,
  } as MissingRoleGuardLead
}

const LEADS: MissingRoleGuardLead[] = [
  lead({
    id: 'lead-meta',
    enclosingSymbol: 'removeMember',
    routeHint: 'POST /metadata#removeWorkspaceMember',
  }),
  lead({ id: 'lead-action', confidence: 'medium', reason: 'role_defining_mutation' }),
]

const repoDir = mkdtempSync(join(tmpdir(), 'kovo-briefing-'))
mkdirSync(join(repoDir, 'server'), { recursive: true })
writeFileSync(
  join(repoDir, 'server', 'team-context.ts'),
  "export const teamOf = (req: any) => req.headers['x-team-id'] ?? fetchTeam('/api/projects')\n",
)
after(() => rmSync(repoDir, { recursive: true, force: true }))

describe('agentic vs --no-llm protocol-surface seam parity', () => {
  const surface = buildProtocolSurface({
    routes: ROUTES,
    policyLeads: LEADS,
    sdlOperations: SDL,
    serverActions: ACTIONS,
    repoDir,
  })

  it('every GraphQL op and mount the floor sweeps (SDL + suffix + policy-lead + runtime /metadata) is visible', () => {
    const floor = withSuffixGraphqlOperations({
      routes: ROUTES,
      sdlOperations: SDL,
      policyLeads: LEADS,
    })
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

  it('every bound role premise and Server Action the floor consumes is visible to the agentic swarm', () => {
    const merged = mergeServerActions(ACTIONS)
    const bound = bindServerActionsToPolicyLeads(LEADS, merged)
    const byLead = new Map(surface.rolePremises.map(p => [p.leadId, p] as const))
    for (const l of bound) {
      const p = byLead.get(l.id)
      assert.ok(p, `premise for ${l.id}`)
      assert.deepEqual(p.requiredRoles, l.requiredRoles)
    }
    const hostKeys = new Set(
      surface.rolePremises.filter(p => p.hostVerified).map(p => p.operationKey),
    )
    for (const hp of buildHostRolePremisesFromPolicy(bound.map(l => l.rolePremise)))
      assert.ok(hostKeys.has(hp.operationKey), `host premise ${hp.operationKey}`)
    const ids = new Set(surface.serverActions.map(a => a.actionId))
    for (const a of merged) assert.ok(ids.has(a.actionId))
  })

  it('every tenant-header slot the --no-llm planner builds is visible to the agentic swarm', () => {
    const statics = resolveStaticTenantHeaderSurface({ repoDir })
    const names = new Set(surface.tenantHeaders.map(h => h.headerName))
    assert.deepEqual(statics.headers, ['x-team-id'])
    for (const h of statics.headers) assert.ok(names.has(h))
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
    ledger.recordObservedTenantHeaders('team_a_owner', { 'x-team-id': 'team_a_9f2k' })
    ledger.recordObservedTenantHeaders('team_b_owner', { 'x-team-id': 'team_b_4c7q' })
    const hydrated = ledger.listTenantHeaders(undefined, { staticHeaderNames: statics.headers })
    assert.ok(hydrated.length >= 2, 'ledger hydrates tenant headers for both personas')
    for (const h of hydrated) assert.ok(names.has(h.headerName), h.headerName)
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

describe('authenticated Next.js Server Action harvest + static route/action knowledge index', () => {
  const nextRepo = mkdtempSync(join(tmpdir(), 'kovo-next-static-'))
  const files: Record<string, string> = {
    'app/(app)/scopes/[scopeId]/settings/actions.ts': [
      "'use server'",
      'export async function renameScopeAction(input: { scopeId: string; name: string }) {',
      '  return input',
      '}',
      'export const revokeScopeKeyAction = async (input: { keyId: string }) => input',
      '',
    ].join('\n'),
    'app/(app)/scopes/[scopeId]/settings/page.tsx': [
      "import { renameScopeAction, revokeScopeKeyAction } from './actions'",
      'export default function Page() {',
      '  return <form action={renameScopeAction}><button formAction={revokeScopeKeyAction} /></form>',
      '}',
      '',
    ].join('\n'),
    'app/api/v1/items/route.ts':
      'export async function GET() { return Response.json([]) }\nexport async function POST() { return Response.json({}) }\n',
    'app/api/v1/hooks/[hookId]/route.ts':
      'export async function DELETE() { return new Response(null) }\n',
  }
  for (const [rel, body] of Object.entries(files)) {
    mkdirSync(join(nextRepo, rel, '..'), { recursive: true })
    writeFileSync(join(nextRepo, rel), body)
  }
  after(() => rmSync(nextRepo, { recursive: true, force: true }))

  const hex = (n: number) => n.toString(16).padStart(40, '0')
  const ref = (id: string, name: string) =>
    `(0,n.createServerReference)("${id}",n.callServer,void 0,n.findSourceMapURL,"${name}")`
  const PUBLIC_ID = hex(1)
  const RENAME_ID = hex(2)
  const LAZY_ID = hex(3)

  it('follows the authenticated landing redirect + webpack chunk map to actions absent from the public page', async () => {
    // Anonymous landing page: one public action. Authenticated pages and their lazily loaded chunks hold the rest.
    const chunks: Record<string, string> = {
      '/_next/static/chunks/app/page-pub.js': ref(PUBLIC_ID, 'subscribeNewsletterAction'),
      '/_next/static/chunks/app/(app)/scopes/[scopeId]/settings/page-s1.js': ref(
        RENAME_ID,
        'renameScopeAction',
      ),
      '/_next/static/chunks/812.ab12cd34.js': ref(LAZY_ID, 'revokeScopeKeyAction'),
    }
    const runtime = 'r.u=e=>"static/chunks/"+({}[e]||e)+"."+{812:"ab12cd34"}[e]+".js"'
    const pages: Record<string, { redirect?: string; scripts: string[]; body: string }> = {
      '/': { redirect: '/scopes/sc-7/overview', scripts: [], body: '' },
      '/scopes/sc-7/settings': {
        scripts: ['/_next/static/chunks/app/(app)/scopes/[scopeId]/settings/page-s1.js'],
        body: `<script>${runtime}</script>`,
      },
    }
    const ledger = new NextServerActionLedger()
    const O2 = 'http://next.local'
    const publicChunk = '/_next/static/chunks/app/page-pub.js'
    ledger.add({ origin: O2, pageRoute: '/', chunkPath: publicChunk, code: chunks[publicChunk]! })
    const visited: string[] = []
    const n = await ledger.visitPageSeeds({
      origin: O2,
      origins: [O2],
      reposDir: nextRepo,
      scripts: ['/_next/static/chunks/main-app.js'],
      links: [],
      shouldStop: () => false,
      visit: async route => {
        visited.push(route)
        const page = pages[route]
        if (!page) return []
        const queued = [...page.scripts, ...extractNextChunkMapUrls(page.body)]
        for (const chunkPath of queued) {
          const code = chunks[chunkPath]
          if (code) ledger.add({ origin: O2, pageRoute: route, chunkPath, code })
        }
        return page.redirect ? [page.redirect] : [route]
      },
    })
    // `:scopeId` stayed unbound until the authenticated landing redirect supplied it; then the settings page was visited.
    assert.deepEqual(visited, ['/', '/scopes/sc-7/settings'])
    assert.equal(n, 2)
    const byName = new Map(ledger.hints().map(h => [h.exportName, h]))
    assert.equal(byName.get('renameScopeAction')?.actionId, RENAME_ID)
    assert.equal(byName.get('renameScopeAction')?.pageRoute, '/scopes/sc-7/settings')
    assert.equal(
      byName.get('revokeScopeKeyAction')?.actionId,
      LAZY_ID,
      'webpack chunk-map chunk harvested',
    )
    assert.equal(byName.get('revokeScopeKeyAction')?.pageRoute, '/scopes/sc-7/settings')
    assert.equal(ledger.hints().length, 3)
  })

  it('persists every ledger action in the fact (no 40-action slice) so the coordinator sees the full harvest', () => {
    const ledger = new NextServerActionLedger()
    const code = Array.from({ length: 30 }, (_, i) => ref(hex(100 + i), `act${i}Action`)).join(';')
    for (let c = 0; c < 2; c += 1) {
      ledger.add({ origin: O, code: code.replaceAll('"00000000', `"${c}0000000`) })
    }
    const facts: Array<{ data: { actions: unknown[] } }> = []
    const storage = {
      run: () => ({ id: 'run_1' }),
      worker: () => ({ id: 'w_1' }),
      addFact: (_r: unknown, _w: unknown, fact: { data: { actions: unknown[] } }) =>
        facts.push(fact),
      event: () => undefined,
    }
    assert.equal(ledger.flush(storage as never, 'run_1', 'w_1'), 1)
    assert.equal(facts[0]!.data.actions.length, 60)
  })
})
