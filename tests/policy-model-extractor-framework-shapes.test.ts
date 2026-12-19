/**
 * Polyglot Policy Model & Role-Restriction Premise Extractor: real twin apps (mechanism kit), the 1-guarded-sibling
 * rule, framework shapes from real targets (NestJS/GraphQL, tRPC object procedures, Next.js App Router, per-file tRPC
 * routers, long decorator stacks), Next.js Server Action binding, and `resolveVerifiedRolePremise` lookups.
 * Shared fixtures: `tests/helpers/policy-model-fixtures.ts`.
 */
import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import {
  bindServerActionsToPolicyLeads,
  type NextServerActionBinding,
  type PolicyModel,
} from '../src/server/discovery/audit/policy-model-extractor.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { buildHostRolePremisesFromPolicy } from '../src/server/verify/inline/role-premise-projection.ts'
import { resolveVerifiedRolePremise } from '../src/server/discovery/audit/sibling-role-attestation.ts'
import { canonicalRoleOperationKey } from '../src/server/discovery/audit/policy-schema-premises.ts'
import {
  type Files,
  NEST_GUARD_BODIES,
  TRPC_ROLE_BUILDERS,
  type Twin,
  usePolicySyntaxIndex,
} from './helpers/policy-model-fixtures.ts'

const { extractPolicyModel, modelOf, assertTwin } = usePolicySyntaxIndex()

const KIT = join(import.meta.dirname, 'fixtures', 'mechanism-kit-twins')

test(
  'mechanism kit: railforge (Rails before_action) and laradesk (Laravel Policy) twins',
  { skip: !existsSync(KIT) },
  () => {
    for (const [app, symbol, route] of [
      ['railforge', 'update_role', 'PATCH /memberships/:id/role'],
      ['laradesk', 'promote', 'POST /members/{member}/promote'],
    ] as const) {
      const vuln = extractPolicyModel({ repoRoot: join(KIT, app, 'vulnerable'), env: {} }),
        clean = extractPolicyModel({ repoRoot: join(KIT, app, 'clean'), env: {} })
      assert.ok(vuln.rules.length > 0 && clean.rules.length > 0, `${app}: policy rules extracted`)
      assert.deepEqual([...vuln.roleHierarchy], ['owner'])
      assert.deepEqual(
        vuln.missingGuardLeads.map(l => [l.enclosingSymbol, l.reason, l.confidence, l.routeHint]),
        [[symbol, 'role_defining_mutation', 'high', route]],
      )
      assert.equal(clean.missingGuardLeads.length, 0, `${app}: clean twin has zero leads`)
    }
  },
)

test(
  'mechanism kit: edgekit Next server actions flag deleteOrg via the 1-guarded-sibling rule; every clean twin stays at zero',
  { skip: !existsSync(KIT) },
  () => {
    const vuln = extractPolicyModel({ repoRoot: join(KIT, 'edgekit', 'vulnerable'), env: {} })
    assert.deepEqual(
      vuln.missingGuardLeads.map(l => [
        l.enclosingSymbol,
        l.file,
        l.reason,
        l.confidence,
        [...l.requiredRoles],
        [...l.guardedSiblings],
      ]),
      [
        [
          'deleteOrg',
          'server/actions.ts',
          'privileged_sibling_divergence',
          'medium',
          ['owner'],
          ['changeMemberRole'],
        ],
      ],
    )
    assert.equal(vuln.missingGuardLeads[0]!.rolePremise.kind, 'sibling_handler_premise')
    for (const app of ['edgekit', 'railforge', 'laradesk']) {
      assert.equal(
        extractPolicyModel({ repoRoot: join(KIT, app, 'clean'), env: {} }).missingGuardLeads.length,
        0,
        `${app}: clean twin has zero leads`,
      )
      assert.ok(
        extractPolicyModel({ repoRoot: join(KIT, app, 'vulnerable'), env: {} }).missingGuardLeads
          .length >= 1,
        `${app}: vulnerable twin has a lead`,
      )
    }
  },
)

test('1-guarded-sibling rule: only clearly privileged tenant-level actions next to a guarded sibling mutation become leads', () => {
  const ctl = (
    unguarded: readonly string[],
    guarded = 'updateSettings',
    guardedVerb = 'Patch',
  ): Files => ({
    'src/org/org.controller.ts': [
      `@Controller('org')`,
      `export class OrgController {`,
      `  @${guardedVerb}('${guarded}')`,
      `  @Roles('ADMIN')`,
      `  async ${guarded}() {`,
      `    return 1`,
      `  }`,
      ...unguarded.flatMap(n => [`  @Post('${n}')`, `  async ${n}() {`, `    return 1`, `  }`]),
      `}`,
    ].join('\n'),
  })
  for (const n of [
    'deleteWorkspace',
    'destroyOrganization',
    'transferOwnership',
    'rotateApiKey',
    'updateBillingPlan',
    'grantPermission',
    'disableSso',
  ]) {
    const leads = modelOf(ctl([n])).missingGuardLeads
    assert.deepEqual(
      leads.map(l => [l.enclosingSymbol, l.confidence, [...l.requiredRoles]]),
      [[n, 'medium', ['admin']]],
      `${n} is a tenant-level privileged action`,
    )
  }
  // Not tenant-level (member removal, invite), self-service, or reads: never a lead from a single guarded sibling.
  for (const n of [
    'removeTeamMember',
    'inviteMember',
    'leaveWorkspace',
    'deleteOwnAccount',
    'listWorkspaces',
    'archivePost',
  ]) {
    assert.deepEqual(
      modelOf(ctl([n])).missingGuardLeads.map(l => l.enclosingSymbol),
      [],
      `${n} is not a 1-sibling lead`,
    )
  }
  // The single guarded sibling must itself be a mutation: a guarded read does not establish the premise.
  assert.deepEqual(
    modelOf(ctl(['deleteWorkspace'], 'listAuditLog', 'Get')).missingGuardLeads.map(
      l => l.enclosingSymbol,
    ),
    [],
  )
})

// ---- Wave 4: NestJS/GraphQL (Twcrm), tRPC (Docapp), Next.js App Router (Formapp) ----------------------

test('TS NestJS/GraphQL (Twcrm): @Mutation/@Query route hints (/graphql & /metadata) + @UseGuards(PermissionGuard/AdminGuard)/WorkspacePermission', () => {
  const buildCore = (twin: Twin): Files => ({
    ...NEST_GUARD_BODIES,
    'src/engine/core-modules/workspace/workspace.resolver.ts': [
      `import { UseGuards } from '@nestjs/common'`,
      `import { Mutation, Query, Resolver } from '@nestjs/graphql'`,
      `@Resolver()`,
      `export class WorkspaceResolver {`,
      `  @Query(() => WorkspaceDTO)`,
      `  async currentWorkspace() {`,
      `    return this.svc.current()`,
      `  }`,
      `  @UseGuards(WorkspaceAuthGuard, SettingsPermissionGuard(PermissionFlagType.WORKSPACE))`,
      `  @Mutation(() => WorkspaceDTO, { name: 'updateWorkspaceSettings' })`,
      `  async updateWorkspace(`,
      `    @AuthWorkspace() workspace: Workspace,`,
      `  ): Promise<WorkspaceDTO> {`,
      `    return this.svc.update(workspace.id)`,
      `  }`,
      `  @UseGuards(AdminPanelGuard)`,
      `  @Mutation(() => Boolean)`,
      `  async rotateApiKey() {`,
      `    return this.svc.rotate()`,
      `  }`,
      `  @UseGuards(PermissionGuard(WorkspacePermission.MANAGE_BILLING))`,
      `  @Mutation(() => Boolean)`,
      `  async updateBillingPlan() {`,
      `    return this.svc.billing()`,
      `  }`,
      ...(twin === 'clean'
        ? [`  @UseGuards(SettingsPermissionGuard(PermissionFlagType.WORKSPACE))`]
        : []),
      `  @Mutation(() => Boolean, { name: 'deleteWorkspace' })`,
      `  async removeWorkspace(`,
      `    @AuthWorkspace() workspace: Workspace,`,
      `  ): Promise<boolean> {`,
      `    return this.svc.deleteWorkspace(workspace.id)`,
      `  }`,
      `}`,
    ].join('\n'),
  })
  const vulnCore = assertTwin('twcrm-graphql', buildCore, {
    symbol: 'removeWorkspace',
    roles: ['admin'],
    language: 'typescript',
  })
  assert.equal(
    vulnCore.missingGuardLeads[0]!.routeHint,
    'POST /graphql#gql:mutation:deleteWorkspace',
  )
  assert.ok(
    vulnCore.rolePremises.some(
      p =>
        p.kind === 'whitebox_guard_premise' &&
        p.operationHint === 'POST /graphql#gql:mutation:updateWorkspaceSettings',
    ),
  )
  assert.ok(
    vulnCore.rolePremises.some(
      p =>
        p.kind === 'whitebox_guard_premise' &&
        p.operationHint === 'POST /graphql#gql:mutation:rotateApiKey',
    ),
  )
  assert.ok(
    vulnCore.rolePremises.some(
      p =>
        p.kind === 'whitebox_guard_premise' &&
        p.operationHint === 'POST /graphql#gql:mutation:updateBillingPlan',
    ),
  )

  const meta = modelOf({
    ...NEST_GUARD_BODIES,
    'src/engine/metadata-modules/role/role.resolver.ts': [
      `@Resolver()`,
      `export class RoleResolver {`,
      `  @UseGuards(SettingsPermissionGuard(PermissionFlagType.ROLES))`,
      `  @Query(() => [RoleDTO])`,
      `  async getRoles() {`,
      `    return this.svc.findAll()`,
      `  }`,
      `  @UseGuards(SettingsPermissionGuard(PermissionFlagType.ROLES))`,
      `  @Mutation(() => RoleDTO)`,
      `  async updateOneRole() {`,
      `    return this.svc.updateRole()`,
      `  }`,
      `}`,
    ].join('\n'),
  })
  assert.ok(
    meta.rolePremises.some(
      p =>
        p.kind === 'whitebox_guard_premise' &&
        p.operationHint === 'POST /graphql#gql:query:getRoles',
    ),
  )
  assert.ok(
    meta.rolePremises.some(
      p =>
        p.kind === 'whitebox_guard_premise' &&
        p.operationHint === 'POST /graphql#gql:mutation:updateOneRole',
    ),
  )
})

test('TS tRPC (Docapp): object-property procedures, POST /api/trpc/<router>.<proc> hints, and role-comparison / role-call / role-list guards', () => {
  const buildTrpc = (twin: Twin): Files => ({
    'packages/trpc/server/team-router/router.ts': [
      `export const teamRouter = router({`,
      `  getTeam: authenticatedProcedure`,
      `    .input(z.object({ teamId: z.number() }))`,
      `    .query(async ({ ctx, input }) => {`,
      `      return getTeamById({ teamId: input.teamId, userId: ctx.user.id })`,
      `    }),`,
      `  updateTeam: authenticatedProcedure`,
      `    .meta({`,
      `      openapi: { method: 'POST', path: '/team/update' },`,
      `    })`,
      `    .input(z.object({ teamId: z.number(), name: z.string() }))`,
      `    .mutation(async ({ ctx, input }) => {`,
      `      if (ctx.member.role !== TeamMemberRole.ADMIN) throw new Error('denied')`,
      `      return updateTeam(input)`,
      `    }),`,
      `  updateOrganisationSettings: authenticatedProcedure`,
      `    .input(z.object({ orgId: z.string() }))`,
      `    .mutation(async ({ ctx, input }) => {`,
      `      await requireRole(ctx.member, OrganisationMemberRole.ADMIN)`,
      `      const org = await findOrg({ orgId: input.orgId })`,
      `      return updateOrg(org)`,
      `    }),`,
      `  archiveTeamBilling: authenticatedProcedure`,
      `    .input(z.object({ teamId: z.number() }))`,
      `    .mutation(async ({ ctx, input }) => {`,
      `      if (![TeamMemberRole.ADMIN].includes(ctx.member.role)) throw new Error('denied')`,
      `      const team = await findTeam({ teamId: input.teamId })`,
      `      return archiveBilling(team)`,
      `    }),`,
      `  deleteTeam: authenticatedProcedure`,
      `    .input(z.object({ teamId: z.number() }))`,
      `    .mutation(async ({ ctx, input }) => {`,
      ...(twin === 'clean'
        ? [`      if (ctx.member.role !== OrganisationMemberRole.ADMIN) throw new Error('denied')`]
        : []),
      `      return ctx.db.team.delete({ where: { id: input.teamId } })`,
      `    }),`,
      `})`,
    ].join('\n'),
  })
  const vuln = assertTwin('docapp-trpc', buildTrpc, {
    symbol: 'deleteTeam',
    roles: ['admin'],
    language: 'typescript',
  })
  assert.equal(vuln.missingGuardLeads[0]!.routeHint, 'POST /api/trpc/team.deleteTeam')
  assert.ok(
    vuln.rolePremises.some(
      p =>
        p.kind === 'whitebox_guard_premise' && p.operationHint === 'POST /api/trpc/team.updateTeam',
    ),
  )
  assert.ok(
    vuln.rolePremises.some(
      p =>
        p.kind === 'whitebox_guard_premise' &&
        p.operationHint === 'POST /api/trpc/team.updateOrganisationSettings',
    ),
  )
  assert.ok(
    vuln.rolePremises.some(
      p =>
        p.kind === 'whitebox_guard_premise' &&
        p.operationHint === 'POST /api/trpc/team.archiveTeamBilling',
    ),
  )
})

test('TS Next.js App Router (Formapp): dynamic [param] segments normalize to canonical :id routeHint', () => {
  const m = modelOf({
    'apps/web/app/api/v1/management/surveys/[surveyId]/route.ts': [
      `export async function DELETE(req: Request) {`,
      `  await requireOrgAdmin(req)`,
      `  return Response.json({ ok: true })`,
      `}`,
    ].join('\n'),
    'apps/web/app/(app)/api/v2/organizations/[organizationId]/members/[memberId]/route.ts': [
      `export async function PATCH(req: Request) {`,
      `  if (membership.role !== 'OWNER') return new Response(null, { status: 403 })`,
      `  return Response.json({ ok: true })`,
      `}`,
    ].join('\n'),
  })
  assert.ok(
    m.rolePremises.some(
      p =>
        p.kind === 'whitebox_guard_premise' &&
        p.operationHint === 'DELETE /api/v1/management/surveys/:id',
    ),
  )
  assert.ok(
    m.rolePremises.some(
      p =>
        p.kind === 'whitebox_guard_premise' &&
        p.operationHint === 'PATCH /api/v2/organizations/:id/members/:id',
    ),
  )
})

// ---- Wave 5: Cross-file tRPC router sibling grouping + 20-line NestJS decorator lookback ---------------------

test('Wave 5 TS tRPC: one-procedure-per-file router directories group siblings across files (*-router/, routers/<group>/, /trpc/<group>/)', () => {
  const buildTeamRouterDir = (twin: Twin): Files => ({
    'packages/trpc/server/team-router/create-team.ts': [
      `export const createTeamRoute = authenticatedProcedure`,
      `  .input(z.object({ name: z.string() }))`,
      `  .mutation(async ({ ctx, input }) => {`,
      `    if (ctx.member.role !== TeamMemberRole.ADMIN) throw new Error('denied')`,
      `    return createTeam(input)`,
      `  })`,
    ].join('\n'),
    'packages/trpc/server/team-router/invite-member.ts': [
      `export const inviteMemberRoute = authenticatedProcedure`,
      `  .input(z.object({ teamId: z.number(), email: z.string() }))`,
      `  .mutation(async ({ ctx, input }) => {`,
      `    await assertRole(ctx.member, TeamMemberRole.ADMIN)`,
      `    const team = await findTeam({ teamId: input.teamId })`,
      `    return inviteMember(team, input.email)`,
      `  })`,
    ].join('\n'),
    'packages/trpc/server/team-router/update-team-settings.ts': [
      `export const updateTeamSettingsRoute = authenticatedProcedure`,
      `  .input(z.object({ teamId: z.number(), name: z.string() }))`,
      `  .mutation(async ({ ctx, input }) => {`,
      `    if (![TeamMemberRole.ADMIN].includes(ctx.member.role)) throw new Error('denied')`,
      `    const team = await findTeam({ teamId: input.teamId })`,
      `    return updateTeam(team, input.name)`,
      `  })`,
    ].join('\n'),
    'packages/trpc/server/team-router/delete-team.ts': [
      `export const deleteTeamRoute = authenticatedProcedure`,
      `  .input(z.object({ teamId: z.number() }))`,
      `  .mutation(async ({ ctx, input }) => {`,
      ...(twin === 'clean'
        ? [`    if (ctx.member.role !== TeamMemberRole.ADMIN) throw new Error('denied')`]
        : []),
      `    return ctx.db.team.delete({ where: { id: input.teamId } })`,
      `  })`,
    ].join('\n'),
  })
  const vuln = assertTwin('trpc-cross-file-dir', buildTeamRouterDir, {
    symbol: 'deleteTeamRoute',
    roles: ['admin'],
    language: 'typescript',
  })
  assert.equal(vuln.missingGuardLeads[0]!.resource, 'team')
  assert.equal(vuln.missingGuardLeads[0]!.routeHint, 'POST /api/trpc/team.deleteTeam')
  assert.equal(vuln.missingGuardLeads[0]!.rolePremise.kind, 'sibling_handler_premise')
  assert.equal(
    vuln.missingGuardLeads[0]!.rolePremise.operationHint,
    'POST /api/trpc/team.deleteTeam',
  )

  // routers/<group>/*.ts also groups across files; flat /trpc/routers/<router>.ts files stay isolated by file.
  const routersGroup = modelOf({
    ...TRPC_ROLE_BUILDERS,
    'src/server/routers/billing/updatePlan.ts': `export const updatePlanProcedure = adminProcedure.mutation(async () => ({ ok: true }))\n`,
    'src/server/routers/billing/rotateApiKey.ts': `export const rotateApiKeyProcedure = protectedProcedure.mutation(async () => ({ ok: true }))\n`,
  })
  assert.equal(routersGroup.missingGuardLeads.length, 1)
  assert.equal(routersGroup.missingGuardLeads[0]!.routeHint, 'POST /api/trpc/billing.rotateApiKey')
  assert.equal(routersGroup.missingGuardLeads[0]!.resource, 'billing')

  const flatSeparateRouters = modelOf({
    ...TRPC_ROLE_BUILDERS,
    'src/server/trpc/routers/team.ts': `export const deleteTeam = adminProcedure.mutation(async () => ({ ok: true }))\n`,
    'src/server/trpc/routers/billing.ts': `export const deleteBilling = protectedProcedure.mutation(async () => ({ ok: true }))\n`,
  })
  assert.equal(
    flatSeparateRouters.missingGuardLeads.length,
    0,
    'distinct router files under /trpc/routers/ must never cross-group',
  )
})

test('Wave 5 TS NestJS: 20-line decorator stack above @Mutation retains @UseGuards without truncation', () => {
  const buildTall = (twin: Twin): Files => ({
    ...NEST_GUARD_BODIES,
    'src/engine/core-modules/workspace/workspace.resolver.ts': [
      `import { UseGuards } from '@nestjs/common'`,
      `import { Mutation, Resolver } from '@nestjs/graphql'`,
      `@Resolver()`,
      `export class WorkspaceResolver {`,
      `  @UseGuards(SettingsPermissionGuard(PermissionFlagType.WORKSPACE))`,
      `  @UseFilters(WorkspaceGraphqlApiExceptionFilter)`,
      `  // Tall decorator/comment stack (20 lines between @UseGuards and method signature)`,
      `  /**`,
      `   * Updates workspace settings for the authenticated tenant.`,
      `   * Line 1`,
      `   * Line 2`,
      `   * Line 3`,
      `   * Line 4`,
      `   * Line 5`,
      `   * Line 6`,
      `   * Line 7`,
      `   * Line 8`,
      `   * Line 9`,
      `   * Line 10`,
      `   */`,
      `  @Mutation(() => WorkspaceDTO, {`,
      `    name: 'updateWorkspaceSettings',`,
      `    nullable: true,`,
      `  })`,
      `  async updateWorkspaceSettings() {`,
      `    return this.svc.update()`,
      `  }`,
      ...(twin === 'clean'
        ? [`  @UseGuards(SettingsPermissionGuard(PermissionFlagType.WORKSPACE))`]
        : []),
      `  @Mutation(() => Boolean)`,
      `  async deleteWorkspace() {`,
      `    return this.svc.deleteWorkspace()`,
      `  }`,
      `}`,
    ].join('\n'),
  })
  const vuln = modelOf(buildTall('vulnerable'))
  assert.ok(
    vuln.rolePremises.some(
      p =>
        p.kind === 'whitebox_guard_premise' &&
        p.operationHint === 'POST /graphql#gql:mutation:updateWorkspaceSettings',
    ),
    'guard 20 lines above method signature must be captured',
  )
  assert.equal(vuln.missingGuardLeads.length, 1)
  assert.equal(vuln.missingGuardLeads[0]!.enclosingSymbol, 'deleteWorkspace')
  assert.equal(modelOf(buildTall('clean')).missingGuardLeads.length, 0)
})

test(
  'binds Phase-0 Next.js Server Actions onto use-server policyLeads & hostRolePremises (canonical POST <pageRoute>#next-action:<id>; 0 clean-twin leads)',
  { skip: !existsSync(KIT) },
  () => {
    const deleteId = 'a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2'
    const changeId = 'f6e5d4c3b2a1f6e5d4c3b2a1f6e5d4c3b2a1f6e5'
    const actions: readonly NextServerActionBinding[] = [
      {
        origin: 'http://127.0.0.1:4100',
        actionId: deleteId,
        exportName: 'deleteOrg',
        pageRoute: '/settings',
      },
      {
        origin: 'http://127.0.0.1:4100',
        actionId: changeId,
        exportName: 'changeMemberRole',
        pageRoute: '/settings',
      },
    ]
    const vuln = extractPolicyModel({
      repoRoot: join(KIT, 'edgekit', 'vulnerable'),
      env: {},
      runtimeServerActions: actions,
    })
    const clean = extractPolicyModel({
      repoRoot: join(KIT, 'edgekit', 'clean'),
      env: {},
      runtimeServerActions: actions,
    })

    assert.equal(
      clean.missingGuardLeads.length,
      0,
      'clean twin must still have zero leads when server actions are bound',
    )
    assert.equal(vuln.missingGuardLeads.length, 1)
    const lead = vuln.missingGuardLeads[0]!
    const expectedOpKey = `POST /settings#next-action:${deleteId}`
    assert.equal(lead.enclosingSymbol, 'deleteOrg')
    assert.equal(lead.routeHint, expectedOpKey)
    assert.equal(lead.operationHint, expectedOpKey)
    assert.equal(lead.nextActionId, deleteId)
    assert.equal(lead.rolePremise.operationHint, expectedOpKey)

    const decoded = decodeProtocolRequest({
      method: 'POST',
      path: '/settings',
      headers: { 'Next-Action': deleteId, Accept: 'text/x-component' },
      body: '[]',
    })
    const hostPremises = buildHostRolePremisesFromPolicy(vuln.rolePremises)
    // C72: `deleteOrg` writes `organization` (no role field), so the extractor types it `mutatesRole: false`; its sibling
    // premise mints no host role premise (no handler-name `org_delete` inference) but still binds the canonical key.
    assert.equal(decoded.operationKey, expectedOpKey)
    assert.equal(lead.rolePremise.kind, 'sibling_handler_premise')
    assert.equal(lead.rolePremise.targetHandler, 'deleteOrg')
    assert.equal(lead.rolePremise.mutatesRole, false)
    assert.ok(lead.rolePremise.requiredRoles.includes('owner'))
    assert.ok(
      !hostPremises.some(p => p.operationKey === decoded.operationKey),
      `untyped deleteOrg must mint no host premise, got ${JSON.stringify(hostPremises.map(p => p.operationKey))}`,
    )
    assert.ok(
      hostPremises.some(p => p.operationKey === `POST /settings#next-action:${changeId}`),
      'guarded server action sibling must also bind its canonical Next-Action operationKey',
    )

    // Post-extraction binding helper produces identical canonical bindings.
    const unbound = extractPolicyModel({ repoRoot: join(KIT, 'edgekit', 'vulnerable'), env: {} })
    const rebound = bindServerActionsToPolicyLeads(unbound.missingGuardLeads, actions)
    assert.equal(rebound[0]?.routeHint, expectedOpKey)
    assert.equal(rebound[0]?.nextActionId, deleteId)
  },
)

// ---- GraphQL mount equivalence + attested sibling premises in `resolveVerifiedRolePremise` ---------------------

/** Twcrm-shaped NestJS resolver: three role-guarded mutations beside one unguarded privileged mutation (vulnerable). */
const gqlWorkspaceResolver = (twin: Twin): Files => ({
  ...NEST_GUARD_BODIES,
  'src/engine/core-modules/workspace/workspace.resolver.ts': [
    `@Resolver()`,
    `export class WorkspaceResolver {`,
    `  @Query(() => WorkspaceDTO)`,
    `  async currentWorkspace() {`,
    `    return this.svc.current()`,
    `  }`,
    `  @UseGuards(WorkspaceAuthGuard, SettingsPermissionGuard(PermissionFlagType.WORKSPACE))`,
    `  @Mutation(() => WorkspaceDTO, { name: 'updateWorkspaceSettings' })`,
    `  async updateWorkspace(@AuthWorkspace() workspace: Workspace) {`,
    `    return this.svc.update(workspace.id)`,
    `  }`,
    `  @UseGuards(AdminPanelGuard)`,
    `  @Mutation(() => Boolean)`,
    `  async rotateApiKey() {`,
    `    return this.svc.rotate()`,
    `  }`,
    `  @UseGuards(PermissionGuard(WorkspacePermission.MANAGE_BILLING))`,
    `  @Mutation(() => Boolean)`,
    `  async updateBillingPlan() {`,
    `    return this.svc.billing()`,
    `  }`,
    ...(twin === 'clean'
      ? [`  @UseGuards(SettingsPermissionGuard(PermissionFlagType.WORKSPACE))`]
      : []),
    `  @Mutation(() => Boolean, { name: 'deleteWorkspace' })`,
    `  async removeWorkspace(@AuthWorkspace() workspace: Workspace) {`,
    `    return this.svc.deleteWorkspace(workspace.id)`,
    `  }`,
    `}`,
  ].join('\n'),
})

test('role premise lookup: any GraphQL transport mount resolves one #gql: operation (never a bare path)', () => {
  const vuln = modelOf(gqlWorkspaceResolver('vulnerable'))
  for (const mount of [
    '/graphql',
    '/metadata',
    '/api/metadata',
    '/metadata/graphql',
    '/v1/gql/:tenantId',
  ]) {
    const own = resolveVerifiedRolePremise(vuln, `POST ${mount}#gql:mutation:rotateApiKey`)
    assert.equal(own?.kind, 'whitebox_guard_premise', mount)
    assert.equal(
      own?.operationKey,
      canonicalRoleOperationKey(`POST ${mount}#gql:mutation:rotateApiKey`),
    )
  }
  for (const miss of [
    'POST /metadata#gql:mutation:unknownField',
    'POST /metadata#gql:query:rotateApiKey',
    'POST /metadata',
    'POST /graphql',
    'POST /metadata#rotateApiKey',
    'POST /metadata#trpc:rotateApiKey',
  ]) {
    assert.equal(resolveVerifiedRolePremise(vuln, miss), undefined, miss)
  }
  const clean = modelOf(gqlWorkspaceResolver('clean'))
  const guarded = resolveVerifiedRolePremise(clean, 'POST /metadata#gql:mutation:deleteWorkspace')
  assert.equal(
    guarded?.kind,
    'whitebox_guard_premise',
    'the clean twin resolves its OWN guard over /metadata',
  )
})

test('role premise lookup: a sibling premise without a verified same-scope guard of its tier never resolves (0 FP)', () => {
  const op = 'POST /graphql#gql:mutation:deleteWorkspace'
  const sibling: PolicyModel['rolePremises'][number] = {
    kind: 'sibling_handler_premise',
    resource: 'workspace',
    operationHint: op,
    requiredRoles: ['admin'],
    file: 'src/workspace/workspace.resolver.ts',
    line: 20,
    evidenceSummary:
      '1 sibling handler(s) on workspace (rotateApiKey) enforce admin; removeWorkspace enforces no role guard',
  }
  const guard = (
    over: Partial<PolicyModel['rolePremises'][number]>,
  ): PolicyModel['rolePremises'][number] => ({
    kind: 'whitebox_guard_premise',
    resource: 'workspace',
    operationHint: 'POST /graphql#gql:mutation:rotateApiKey',
    requiredRoles: ['admin'],
    file: 'src/workspace/workspace.resolver.ts',
    line: 10,
    evidenceSummary: 'role_decorator on rotateApiKey requires admin',
    ...over,
  })
  const lookup = (premises: PolicyModel['rolePremises'], key = op) =>
    resolveVerifiedRolePremise({ rolePremises: premises }, key)
  assert.equal(lookup([sibling, guard({})])?.requiredRole, 'admin', 'positive control')
  assert.equal(
    lookup([sibling, guard({})], 'POST /metadata#gql:mutation:deleteWorkspace')?.kind,
    'sibling_handler_premise',
  )
  assert.equal(lookup([sibling]), undefined, 'no guarded sibling')
  assert.equal(
    lookup([sibling, guard({ file: 'src/other/other.resolver.ts' })]),
    undefined,
    'guard in another scope',
  )
  assert.equal(
    lookup([sibling, guard({ resource: 'billing' })]),
    undefined,
    'guard on another resource',
  )
  assert.equal(
    lookup([sibling, guard({ requiredRoles: ['manager'] })]),
    undefined,
    'guard below the premise tier',
  )
  assert.equal(
    lookup([sibling, guard({ requiredRoles: ['member'] })]),
    undefined,
    'unprivileged guard',
  )
  assert.equal(
    lookup([sibling, guard({ kind: 'schema_role_annotation' })]),
    undefined,
    'only white-box guards attest',
  )
  const self = lookup([sibling, guard({ operationHint: op })])
  assert.equal(
    self?.kind,
    'whitebox_guard_premise',
    "the probed operation's own guard binds as itself, never as sibling attestation",
  )
  const read = { ...sibling, operationHint: 'POST /graphql#gql:query:workspaceAuditLog' }
  const readGuard = guard({ operationHint: 'POST /graphql#gql:query:workspaceSettings' })
  assert.equal(
    lookup([read, readGuard], read.operationHint),
    undefined,
    'a read never binds a sibling inference',
  )
  const restRead = { ...sibling, operationHint: 'GET /workspaces/:id/audit' }
  assert.equal(lookup([restRead, guard({})], 'GET /workspaces/:id/audit'), undefined)
})
