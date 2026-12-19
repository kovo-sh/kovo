/**
 * Polyglot Policy Model & Role-Restriction Premise Extractor: per-language vulnerable / clean twins (TS NestJS, tRPC,
 * Express; Python DRF / FastAPI; Ruby Rails; Go; PHP Laravel; Java Spring), boolean role predicates, the no-lead
 * cases, empty roots, and the lead-cap truncation telemetry. Shared fixtures: `tests/helpers/policy-model-fixtures.ts`.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import {
  type Files,
  TRPC_ROLE_BUILDERS,
  type Twin,
  usePolicySyntaxIndex,
} from './helpers/policy-model-fixtures.ts'

const { extractPolicyModel, modelOf, assertTwin } = usePolicySyntaxIndex()

// ---- TypeScript: NestJS decorators, tRPC procedures, Express route middleware --------------------------------

const nestController = (twin: Twin): string =>
  [
    `import { Controller, Delete, Get, Param, Post } from '@nestjs/common'`,
    `@Controller('projects')`,
    `export class ProjectsController {`,
    `  @Get()`,
    `  list() {`,
    `    return []`,
    `  }`,
    ...['remove', 'archive', 'transferOwnership'].flatMap(m => [
      `  @Post(':id/${m}')`,
      `  @Roles(Role.OWNER, Role.ADMIN)`,
      `  async ${m}(@Param('id') id: string) {`,
      `    return this.svc.${m}(id)`,
      `  }`,
    ]),
    `  @Delete(':id/keys')`,
    ...(twin === 'clean' ? [`  @Roles(Role.OWNER, Role.ADMIN)`] : []),
    `  async revokeApiKeys(@Param('id') id: string) {`,
    `    return this.svc.revokeApiKeys(id)`,
    `  }`,
    `}`,
  ].join('\n')

test('TS NestJS: @Roles sibling divergence on the same controller', () => {
  const m = assertTwin(
    'nest',
    twin => ({ 'src/projects/projects.controller.ts': nestController(twin) }),
    { symbol: 'revokeApiKeys', roles: ['owner', 'admin'], language: 'typescript' },
  )
  const lead = m.missingGuardLeads[0]!
  assert.equal(lead.reason, 'privileged_sibling_divergence')
  assert.equal(
    lead.routeHint,
    'DELETE /projects/:id/keys',
    'route hint joins @Controller prefix and method decorator',
  )
  assert.ok(
    m.rules.some(
      r =>
        r.guardKind === 'role_decorator' && r.role === 'owner' && r.enclosingSymbol === 'archive',
    ),
  )
  assert.deepEqual([...m.roleHierarchy], ['owner', 'admin'])
})

const trpcRouter = (twin: Twin): string =>
  [
    `export const teamRouter = createTRPCRouter({`,
    `  getTeam: protectedProcedure.input(z.object({ id: z.string() })).query(async ({ ctx, input }) => {`,
    `    return ctx.db.team.findUnique({ where: { id: input.id } })`,
    `  }),`,
    `  deleteTeam: adminProcedure.input(z.object({ id: z.string() })).mutation(async ({ ctx, input }) => {`,
    `    return ctx.db.team.delete({ where: { id: input.id } })`,
    `  }),`,
    `  updateMemberRole: ${twin === 'clean' ? 'adminProcedure' : 'protectedProcedure'}`,
    `    .input(z.object({ memberId: z.string(), role: z.enum(['ADMIN', 'MEMBER']) }))`,
    `    .mutation(async ({ ctx, input }) => {`,
    `      return ctx.db.member.update({ where: { id: input.memberId }, data: { role: input.role } })`,
    `    }),`,
    `  leaveTeam: protectedProcedure.mutation(async ({ ctx }) => {`,
    `    return ctx.db.member.delete({ where: { userId: ctx.user.id } })`,
    `  }),`,
    `})`,
  ].join('\n')

test('TS tRPC: role-defining mutation on protectedProcedure beside adminProcedure siblings', () => {
  const m = assertTwin(
    'trpc',
    twin => ({ ...TRPC_ROLE_BUILDERS, 'src/server/routers/team.router.ts': trpcRouter(twin) }),
    { symbol: 'updateMemberRole', roles: ['admin'], language: 'typescript' },
  )
  assert.equal(m.missingGuardLeads[0]!.reason, 'role_defining_mutation')
  assert.equal(m.missingGuardLeads[0]!.resource, 'team')
  assert.ok(
    m.rules.some(r => r.guardKind === 'role_procedure' && r.enclosingSymbol === 'deleteTeam'),
  )
})

test('TS Express: route-level requireRole middleware binds to controller handlers', () => {
  const build = (twin: Twin): Files => ({
    'src/routes/billing.ts': [
      `import { Router } from 'express'`,
      `export const router = Router()`,
      `router.get('/billing', showBilling)`,
      `router.post('/billing/plan', requireRole('owner'), changePlan)`,
      `router.delete('/billing/card', requireRole('owner'), removeCard)`,
      `router.delete('/billing/invoices/:id', requireRole('owner'), deleteInvoice)`,
      `router.post('/billing/transfer', ${twin === 'clean' ? "requireRole('owner'), " : ''}transferBilling)`,
    ].join('\n'),
    'src/controllers/billing.ts': [
      'showBilling',
      'changePlan',
      'removeCard',
      'deleteInvoice',
      'transferBilling',
    ]
      .map(h => `export async function ${h}(req, res) {\n  res.json(await svc.${h}(req.params))\n}`)
      .join('\n'),
  })
  const m = assertTwin('express', build, {
    symbol: 'transferBilling',
    roles: ['owner'],
    language: 'typescript',
  })
  assert.equal(m.missingGuardLeads[0]!.routeHint, 'POST /billing/transfer')
})

// ---- Python: Django REST Framework permission classes + FastAPI dependencies ---------------------------------

const drfViews = (twin: Twin): string =>
  [
    `from rest_framework import viewsets`,
    `from rest_framework.decorators import action`,
    `from rest_framework.permissions import BasePermission, IsAuthenticated`,
    ``,
    `class IsOrgAdmin(BasePermission):`,
    `    def has_permission(self, request, view):`,
    `        return request.user.membership.role in ('owner', 'admin')`,
    ``,
    `class ProjectViewSet(viewsets.ModelViewSet):`,
    `    permission_classes = [IsAuthenticated]`,
    ``,
    `    def list(self, request):`,
    `        return Response([])`,
    ...['archive', 'transfer_ownership', 'delete_environment'].flatMap(a => [
      ``,
      `    @action(detail=True, methods=['post'], permission_classes=[IsOrgAdmin])`,
      `    def ${a}(self, request, pk=None):`,
      `        return Response(status=204)`,
    ]),
    ``,
    `    @action(detail=True, methods=['post'], permission_classes=[${twin === 'clean' ? 'IsOrgAdmin' : 'IsAuthenticated'}])`,
    `    def revoke_access(self, request, pk=None):`,
    `        return Response(status=204)`,
  ].join('\n')

test('Python DRF: BasePermission subclass resolves to roles; IsAuthenticated-only sibling is the lead', () => {
  const m = assertTwin('drf', twin => ({ 'app/projects/views.py': drfViews(twin) }), {
    symbol: 'revoke_access',
    roles: ['owner', 'admin'],
    language: 'python',
  })
  assert.ok(
    m.rules.some(
      r =>
        r.guardKind === 'permission_class' && r.role === 'admin' && r.enclosingSymbol === 'archive',
    ),
  )
})

test('Python FastAPI: Depends(require_admin) and @user_passes_test are role guards', () => {
  const build = (twin: Twin): Files => ({
    'app/routers/workspaces.py': [
      `from fastapi import APIRouter, Depends`,
      `router = APIRouter()`,
      ``,
      `@router.get("/workspaces/{wid}")`,
      `def get_workspace(wid: int, user=Depends(get_current_user)):`,
      `    return {}`,
      ...['delete_workspace', 'archive_workspace', 'ban_member'].flatMap(f => [
        ``,
        `@router.post("/workspaces/{wid}/${f}")`,
        `def ${f}(wid: int, user=Depends(require_admin)):`,
        `    return {}`,
      ]),
      ``,
      `@router.post("/workspaces/{wid}/suspend")`,
      `def suspend_workspace(wid: int, user=Depends(${twin === 'clean' ? 'require_admin' : 'get_current_user'})):`,
      `    return {}`,
    ].join('\n'),
  })
  const m = assertTwin('fastapi', build, {
    symbol: 'suspend_workspace',
    roles: ['admin'],
    language: 'python',
  })
  assert.equal(m.missingGuardLeads[0]!.routeHint, 'POST /workspaces/{wid}/suspend')
  const django = modelOf({
    'app/admin_views.py': `@user_passes_test(lambda u: u.is_superuser)\ndef purge_all(request):\n    return None\n`,
  })
  assert.ok(
    django.rules.some(
      r => r.role === 'superadmin' && r.scope === 'global' && r.enclosingSymbol === 'purge_all',
    ),
  )
})

// ---- Ruby / Rails: Pundit policies, CanCanCan abilities, before_action ----------------------------------------

const railsFiles = (twin: Twin): Files => ({
  'app/controllers/projects_controller.rb': [
    `class ProjectsController < ApplicationController`,
    `  def index`,
    `    render json: policy_scope(Project)`,
    `  end`,
    ...['destroy', 'archive', 'transfer'].flatMap(a => [
      ``,
      `  def ${a}`,
      `    project = Project.find(params[:id])`,
      `    authorize project`,
      `    project.public_send(:${a})`,
      `    head :no_content`,
      `  end`,
    ]),
    ``,
    `  def purge`,
    `    project = Project.find(params[:id])`,
    ...(twin === 'clean' ? [`    authorize project`] : []),
    `    project.purge!`,
    `    head :no_content`,
    `  end`,
    `end`,
  ].join('\n'),
  'app/policies/project_policy.rb': [
    `class ProjectPolicy < ApplicationPolicy`,
    ...['destroy', 'archive', 'transfer', 'purge'].flatMap(a => [
      `  def ${a}?`,
      `    user.${a === 'transfer' ? 'owner' : 'admin'}?`,
      `  end`,
    ]),
    `end`,
  ].join('\n'),
  'app/models/ability.rb': [
    `class Ability`,
    `  include CanCan::Ability`,
    `  def initialize(user)`,
    `    can :read, Project`,
    `    if user.admin?`,
    `      can :manage, Project`,
    `    end`,
    `  end`,
    `end`,
  ].join('\n'),
})

test('Ruby Rails: Pundit authorize resolves through *Policy methods; CanCanCan rows become rules', () => {
  const m = assertTwin('rails', railsFiles, { symbol: 'purge', roles: ['admin'], language: 'ruby' })
  assert.ok(
    m.rules.some(
      r =>
        r.guardKind === 'policy_authorize' &&
        r.role === 'owner' &&
        r.enclosingSymbol === 'transfer',
    ),
  )
  assert.ok(
    m.rules.some(
      r =>
        r.guardKind === 'ability_check' &&
        r.role === 'admin' &&
        r.action === 'manage' &&
        r.objectType === 'Project',
    ),
  )
  assert.ok(
    m.rules.some(r => r.guardKind === 'ability_check' && r.role === 'user' && r.action === 'read'),
  )
})

// ---- Go: chi route middleware + in-handler claims.Role checks ------------------------------------------------

test('Go: RequireRole route middleware + claims.Role comparison', () => {
  const handler = (n: string, body = '\tw.WriteHeader(http.StatusNoContent)'): string =>
    `func (h *ProjectHandler) ${n}(w http.ResponseWriter, r *http.Request) {\n${body}\n}`
  const build = (twin: Twin): Files => ({
    'internal/handlers/project.go': [
      `package handlers`,
      `type ProjectHandler struct{}`,
      handler('List'),
      handler('DeleteProject'),
      handler('ArchiveProject'),
      handler('TransferProject'),
      handler(
        'RevokeTokens',
        twin === 'clean'
          ? `\tif claims(r).Role != "admin" {\n\t\thttp.Error(w, "denied", http.StatusForbidden)\n\t\treturn\n\t}\n\tw.WriteHeader(http.StatusNoContent)`
          : '\tw.WriteHeader(http.StatusNoContent)',
      ),
    ].join('\n'),
    'internal/server/routes.go': [
      `package server`,
      `func Routes(r chi.Router, h *handlers.ProjectHandler) {`,
      `\tr.Get("/projects", h.List)`,
      `\tr.With(RequireRole("admin")).Delete("/projects/{id}", h.DeleteProject)`,
      `\tr.With(RequireRole("admin")).Post("/projects/{id}/archive", h.ArchiveProject)`,
      `\tr.With(RequireRole("admin")).Post("/projects/{id}/transfer", h.TransferProject)`,
      `\tr.Post("/projects/{id}/tokens/revoke", h.RevokeTokens)`,
      `}`,
    ].join('\n'),
  })
  const m = assertTwin('go', build, { symbol: 'RevokeTokens', roles: ['admin'], language: 'go' })
  assert.equal(m.missingGuardLeads[0]!.resource, 'project')
  assert.equal(m.missingGuardLeads[0]!.routeHint, 'POST /projects/{id}/tokens/revoke')
})

// ---- boolean role predicates: a non-denying data-scoping branch is never a role guard ----------------------------

/** `[guardKind, role]` rules and whitebox premise roles for one handler body (route-mounted where the language needs it). */
function predicateGuards(files: Files): { rules: string[][]; premises: string[][] } {
  const m = modelOf(files)
  const premises = m.rolePremises
    .filter(p => p.kind === 'whitebox_guard_premise')
    .map(p => [...p.requiredRoles])
  return { rules: m.rules.map(r => [r.guardKind, r.role]), premises }
}
const goPluginList = (body: string): Files => ({
  'pkg/api/api.go': `package api\nfunc (hs *HTTPServer) registerRoutes() {\n\tapiRoute.Get("/plugins", routing.Wrap(hs.GetPluginList))\n}\n`,
  'pkg/api/plugins.go': `package api\nfunc (hs *HTTPServer) GetPluginList(c *models.ReqContext) response.Response {\n\tcoreFilter := "0"\n${body}\n\treturn response.JSON(200, coreFilter)\n}\n`,
})
const tsPluginList = (body: string): Files => ({
  'src/controllers/plugins.controller.ts': `export class PluginsController {\n  list(req, res) {\n    let filter = "all"\n${body}\n    return res.json(filter)\n  }\n}\n`,
})
const rbPluginIndex = (body: string): Files => ({
  'app/controllers/plugins_controller.rb': `class PluginsController < ApplicationController\n  def index\n    scope = Plugin.all\n${body}\n    render json: scope\n  end\nend\n`,
})

test('negated boolean role predicate with a data-scoping consequent emits 0 role guards (rejecting FP pin, all languages)', () => {
  const none = { rules: [], premises: [] }
  assert.deepEqual(
    predicateGuards(
      goPluginList(`\tif !c.HasRole(models.ROLE_ADMIN) {\n\t\tcoreFilter = "1"\n\t}`),
    ),
    none,
    'Go block scoping',
  )
  assert.deepEqual(
    predicateGuards(goPluginList(`\tif !c.HasRole(models.ROLE_ADMIN) { coreFilter = "1" }`)),
    none,
    'Go one-line block',
  )
  assert.deepEqual(
    predicateGuards(tsPluginList(`    if (!req.user.hasRole("admin")) { filter = "public"; }`)),
    none,
    'TS inline block',
  )
  assert.deepEqual(
    predicateGuards(
      tsPluginList(`    if (!req.user.hasRole("admin")) {\n      filter = "public"\n    }`),
    ),
    none,
    'TS multi-line block',
  )
  assert.deepEqual(
    predicateGuards(
      rbPluginIndex(
        `    unless current_user.has_role?(:admin)\n      scope = scope.where(core: true)\n    end`,
      ),
    ),
    none,
    'Ruby unless block',
  )
  assert.deepEqual(
    predicateGuards(
      rbPluginIndex(`    scope = scope.where(core: true) unless current_user.has_role?(:admin)`),
    ),
    none,
    'Ruby postfix unless',
  )
})

test('negated boolean role predicate with a denying consequent (or a guard-helper return) keeps its role guard (TP preserved)', () => {
  const admin = (files: Files, premise: boolean, label: string): void => {
    const got = predicateGuards(files)
    assert.deepEqual(got.rules, [['role_call', 'admin']], `${label}: role rule`)
    if (premise) assert.deepEqual(got.premises, [['admin']], `${label}: whitebox premise`)
  }
  admin(
    goPluginList(
      `\tif !c.HasRole(models.ROLE_ADMIN) {\n\t\treturn response.Error(403, "Forbidden", nil)\n\t}`,
    ),
    true,
    'Go response.Error',
  )
  admin(
    goPluginList(
      `\tif !c.HasRole(models.ROLE_ADMIN) {\n\t\tc.JsonApiErr(403, "Permission denied", nil)\n\t\treturn\n\t}`,
    ),
    true,
    'Go JsonApiErr',
  )
  admin(
    goPluginList(
      `\tif !c.HasRole(models.ROLE_ADMIN) {\n\t\tlog.Warn("denied")\n\t\thttp.Error(w, "denied", http.StatusForbidden)\n\t}`,
    ),
    true,
    'Go log then deny',
  )
  admin(
    tsPluginList(`    if (!req.user.hasRole("admin")) return res.status(403).end()`),
    true,
    'TS inline deny',
  )
  admin(
    tsPluginList(
      `    if (!req.user.hasRole("admin")) {\n      filter = "public"\n      throw new ForbiddenException()\n    }`,
    ),
    true,
    'TS assignment then deny',
  )
  admin(
    rbPluginIndex(`    head :forbidden unless current_user.has_role?(:admin)`),
    true,
    'Ruby postfix deny',
  )
  admin(
    rbPluginIndex(
      `    unless current_user.has_role?(:admin)\n      head :forbidden\n      return\n    end`,
    ),
    true,
    'Ruby unless deny block',
  )
  admin(
    {
      'src/policies/plugin.policy.ts': `export class PluginPolicy {\n  canManage(user) {\n    return user.hasRole("admin")\n  }\n}\n`,
    },
    false,
    'guard-helper return',
  )
})

// ---- PHP / Laravel: $this->authorize + Policy, Gate::define, route middleware ----------------------------------

test('PHP Laravel: Policy methods, Gate::define abilities, and role: route middleware', () => {
  const method = (n: string, guard = ''): string =>
    `    public function ${n}(Request $request, Workspace $workspace)\n    {\n${guard ? `        ${guard}\n` : ''}        return $workspace;\n    }`
  const build = (twin: Twin): Files => ({
    'app/Http/Controllers/WorkspaceController.php': [
      `<?php`,
      `namespace App\\Http\\Controllers;`,
      `class WorkspaceController extends Controller`,
      `{`,
      method('show'),
      method('destroy', `$this->authorize('delete', $workspace);`),
      method('archive', `Gate::authorize('archive-workspace', $workspace);`),
      method('transfer'),
      method('revokeInvites', twin === 'clean' ? `$this->authorize('delete', $workspace);` : ''),
      `}`,
    ].join('\n'),
    'routes/api.php': [
      `<?php`,
      `Route::get('/workspaces/{workspace}', [WorkspaceController::class, 'show']);`,
      `Route::post('/workspaces/{workspace}/transfer', [WorkspaceController::class, 'transfer'])->middleware('role:owner');`,
      `Route::delete('/workspaces/{workspace}/invites', [WorkspaceController::class, 'revokeInvites']);`,
    ].join('\n'),
    'app/Policies/WorkspacePolicy.php': [
      `<?php`,
      `class WorkspacePolicy`,
      `{`,
      `    public function delete(User $user, Workspace $workspace): bool`,
      `    {`,
      `        return $user->membership->role === 'admin';`,
      `    }`,
      `}`,
    ].join('\n'),
    'app/Providers/AuthServiceProvider.php': [
      `<?php`,
      `class AuthServiceProvider extends ServiceProvider`,
      `{`,
      `    public function boot(): void`,
      `    {`,
      `        Gate::define('archive-workspace', function (User $user) {`,
      `            return $user->membership->role === 'owner';`,
      `        });`,
      `    }`,
      `}`,
    ].join('\n'),
  })
  // Required roles are the majority among guarded siblings (owner x2: Gate + middleware; admin x1: Policy).
  const m = assertTwin('laravel', build, {
    symbol: 'revokeInvites',
    roles: ['owner'],
    language: 'php',
  })
  assert.equal(m.missingGuardLeads[0]!.routeHint, 'DELETE /workspaces/{workspace}/invites')
  assert.ok(
    m.rules.some(
      r => r.guardKind === 'middleware' && r.role === 'owner' && r.enclosingSymbol === 'transfer',
    ),
  )
  assert.ok(
    m.rules.some(
      r => r.guardKind === 'policy_method' && r.role === 'admin' && r.enclosingSymbol === 'delete',
    ),
  )
})

// ---- Java / Spring: @PreAuthorize, @Secured, @RolesAllowed ---------------------------------------------------

test('Java Spring: method security annotations', () => {
  const method = (verb: string, path: string, name: string, ann?: string): string =>
    [
      `    @${verb}Mapping("${path}")`,
      ...(ann ? [`    ${ann}`] : []),
      `    public void ${name}(@PathVariable Long id) {`,
      `        service.${name}(id);`,
      `    }`,
    ].join('\n')
  const build = (twin: Twin): Files => ({
    'src/main/java/com/acme/web/ProjectController.java': [
      `package com.acme.web;`,
      `@RestController`,
      `@RequestMapping("/api/projects")`,
      `public class ProjectController {`,
      method('Get', '/{id}', 'show'),
      method('Delete', '/{id}', 'delete', `@PreAuthorize("hasRole('ADMIN')")`),
      method('Post', '/{id}/archive', 'archive', `@Secured({"ROLE_ADMIN"})`),
      method('Post', '/{id}/transfer', 'transfer', `@RolesAllowed("ADMIN")`),
      method(
        'Post',
        '/{id}/revoke',
        'revokeAccess',
        twin === 'clean' ? `@PreAuthorize("hasAnyRole('ADMIN', 'OWNER')")` : undefined,
      ),
      `}`,
    ].join('\n'),
  })
  const m = assertTwin('spring', build, {
    symbol: 'revokeAccess',
    roles: ['admin'],
    language: 'java',
  })
  assert.equal(m.missingGuardLeads[0]!.routeHint, 'POST /api/projects/{id}/revoke')
})

// ---- conservative (0-FP) behavior ----------------------------------------------------------------------------

test('no lead without a role-guarded sibling, for self-service / read handlers, or when a deny signal is present', () => {
  const m = modelOf({
    'src/members/members.controller.ts': [
      `@Controller('members')`,
      `export class MembersController {`,
      ...['remove', 'promote', 'banMember'].flatMap(n => [
        `  @Post('${n}')`,
        `  @Roles('OWNER')`,
        `  async ${n}() {`,
        `    return 1`,
        `  }`,
      ]),
      `  @Get()`,
      `  async listMembers() {`,
      `    return []`,
      `  }`,
      `  @Post('accept-invite')`,
      `  async acceptInvite() {`,
      `    return 1`,
      `  }`,
      `  @Post('archive')`,
      `  async archiveMember() {`,
      `    if (!(await this.policy.check(user))) throw new ForbiddenException()`,
      `    return 1`,
      `  }`,
      `}`,
    ].join('\n'),
    'src/projects/projects.controller.ts': [
      `@Controller('projects')`,
      `export class ProjectsController {`,
      `  @Delete(':id')`,
      `  async remove() {`,
      `    return 1`,
      `  }`,
      `}`,
    ].join('\n'),
  })
  assert.deepEqual(
    m.missingGuardLeads.map(l => l.enclosingSymbol),
    [],
    'read, self-service, deny-signal, and unguarded-resource handlers are never leads',
  )
  assert.ok(m.resourcePolicies.some(r => r.resource === 'members' && r.guardedHandlers === 3))
})

test('empty / missing repo roots yield an empty, untruncated model', () => {
  const m = extractPolicyModel({
    repoRoot: join(tmpdir(), 'kovo-policy-model-does-not-exist'),
    env: {},
  })
  assert.deepEqual(
    {
      rules: m.rules.length,
      leads: m.missingGuardLeads.length,
      truncated: m.truncated,
      files: m.filesScanned,
    },
    { rules: 0, leads: 0, truncated: false, files: 0 },
  )
})

test('lead cap is enforced with structured truncation telemetry', () => {
  const files: Record<string, string> = {}
  for (let i = 0; i < 4; i += 1)
    files[`src/r${i}/r${i}.controller.ts`] = nestController('vulnerable')
  const root = mkdtempSync(join(tmpdir(), 'kovo-policy-model-cap-'))
  try {
    for (const [rel, text] of Object.entries(files)) {
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), text, 'utf8')
    }
    const capped = extractPolicyModel({ repoRoot: root, env: {}, limits: { maxLeads: 2 } })
    assert.equal(capped.missingGuardLeads.length, 2)
    assert.equal(capped.truncated, true)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})
