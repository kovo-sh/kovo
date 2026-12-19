/**
 * Defang before delete: guard-name trust never certifies a guard as enforced and never suppresses a lead.
 *
 * A guard is `proven_enforced` ONLY when its resolved live body has a deny exit (`throw`, `return false`, 401/403,
 * `next(err)`, or a falsifiable identity check returned as the verdict). A grant-only body is `vacuous`; an unknown call,
 * a body with no deny exit, or a guard with no body on disk is `unknown`. `ADMIN_GUARD_RE` / `TENANT_GUARD_RE` /
 * `ROLE_NAMED_GUARD_RE` name matches are rank hints at most: they never suppress `admin_route_missing_admin_guard` /
 * `tenant_param_without_scope` leads and never make a NestJS guard list restrictive.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { classifyGuardBody, collectVacuousGuardNames } from '../src/server/discovery/audit/guard-body-liveness.ts'
import { dropVacuousGuards, nestGuardShape } from '../src/server/discovery/audit/policy-callee-guards.ts'
import { extractPolicyModel } from '../src/server/discovery/audit/policy-model-extractor.ts'
import { AUTH_WIRING, WIRED_PRINCIPALS } from './helpers/guard-principal-wiring.ts'

const guardClass = (name: string, body: string): string =>
  `@Injectable()\nexport class ${name} implements CanActivate {\n  canActivate(ctx: ExecutionContext): boolean {\n    ${body}\n  }\n}\n`
const VACUOUS = 'return true'
const TAUTOLOGY = 'log(); return user || true'
const REAL_ADMIN = 'if (!ctx.user?.isAdmin) throw new ForbiddenException(); return true;'
const REAL_TENANT = "const req = ctx.switchToHttp().getRequest()\n    if (req.user?.tenantId !== req.params.tenantId) throw new ForbiddenException()\n    return true"

test('(a) AdminPanelGuard { canActivate() { return true } } is vacuous and never suppresses the admin lead', () => {
  assert.equal(classifyGuardBody(VACUOUS, WIRED_PRINCIPALS).verdict, 'vacuous')
  const index = collectVacuousGuardNames([{ content: AUTH_WIRING }, { content: guardClass('AdminPanelGuard', VACUOUS) }])
  assert.equal(index.verdicts.get('AdminPanelGuard')?.verdict, 'vacuous')
  assert.equal(nestGuardShape('AdminPanelGuard', index).restricts, false)
})

test('(b) a logged `user || true` tautology is never proven_enforced and never suppresses the admin lead', () => {
  const ev = classifyGuardBody(TAUTOLOGY, WIRED_PRINCIPALS)
  assert.notEqual(ev.verdict, 'proven_enforced')
  for (const body of ['return user || true', 'return (user.role === "admin") || true', 'return true || user.isAdmin', 'return (true)']) {
    assert.equal(classifyGuardBody(body, WIRED_PRINCIPALS).verdict, 'vacuous', body)
  }
  const index = collectVacuousGuardNames([{ content: AUTH_WIRING }, { content: guardClass('AdminPanelGuard', TAUTOLOGY) }])
  assert.notEqual(index.verdicts.get('AdminPanelGuard')?.verdict, 'proven_enforced')
  assert.equal(nestGuardShape('AdminPanelGuard', index).restricts, false)
})

test('(c) a real deny exit is proven_enforced from the body alone, even under an opaque name', () => {
  assert.deepEqual(classifyGuardBody(REAL_ADMIN, WIRED_PRINCIPALS), { verdict: 'proven_enforced', admin: true, tenant: false })
  for (const name of ['OpaqueGuard', 'G_7f3a']) {
    const index = collectVacuousGuardNames([{ content: AUTH_WIRING }, { content: guardClass(name, REAL_ADMIN) }])
    assert.equal(index.verdicts.get(name)?.verdict, 'proven_enforced', name)
    assert.equal(nestGuardShape(name, index).restricts, true, name)
  }
  // Other deny-exit shapes: 403 response, next(err), returned falsifiable identity check, guard factory (mixin) class.
  for (const body of [
    'if (!req.user?.isAdmin) return res.status(403).json({})\n next()',
    'if (!req.user?.roles.includes("admin")) return next(new ForbiddenError())\n next()',
    'const request = ctx.switchToHttp().getRequest()\n return (\n request.user?.role === "admin" &&\n !request.impersonating\n )',
  ]) assert.equal(classifyGuardBody(body, WIRED_PRINCIPALS).verdict, 'proven_enforced', body)
  const factory = 'export const ScopedPermissionGuard = (flag: Flag): Type<CanActivate> => {\n  class Mixin implements CanActivate {\n'
    + '    async canActivate(ctx: ExecutionContext): Promise<boolean> {\n      const ok = await this.svc.userHasPermission(ctx, flag)\n'
    + '      if (ok === true) return true\n      throw new PermissionsException()\n    }\n  }\n  return mixin(Mixin)\n}\n'
  // An opaque service verdict over the whole context proves nothing: no principal read reaches the check.
  const opaque = collectVacuousGuardNames([{ content: AUTH_WIRING }, { content: factory }])
  assert.equal(opaque.verdicts.get('ScopedPermissionGuard')?.verdict, 'unknown')
  const principalFactory = factory.replace('userHasPermission(ctx, flag)', 'userHasPermission(ctx.switchToHttp().getRequest().user, flag)')
  const fIndex = collectVacuousGuardNames([{ content: AUTH_WIRING }, { content: principalFactory }])
  assert.equal(fIndex.verdicts.get('ScopedPermissionGuard')?.verdict, 'proven_enforced')
  // Static-flag factory: admin needs the proven body AND a flag no member preset grants (structural predicate on the index).
  const scoped = 'ScopedPermissionGuard(Flag.WORKSPACE)'
  assert.equal(nestGuardShape(scoped, Object.assign(fIndex, { memberGranted: () => false })).adminDefault, true)
  assert.equal(nestGuardShape(scoped, Object.assign(fIndex, { memberGranted: () => true })).adminDefault, false)
  const noGrant = collectVacuousGuardNames([{ content: AUTH_WIRING }, { content: principalFactory }])
  assert.equal(nestGuardShape(scoped, noGrant).adminDefault, false, 'no grant predicate')
})

test('guard-class and flag-enum names never grant admin before a body verdict', () => {
  const none = collectVacuousGuardNames([])
  for (const index of [undefined, none]) {
    for (const list of ['WorkspaceAdminGuard', 'SuperAdminGuard', 'OwnerRoleGuard', 'PermissionGuard(WorkspacePermission.MANAGE_BILLING)']) {
      const shape = nestGuardShape(list, index)
      assert.equal(shape.adminDefault, false, list)
    }
    assert.equal(nestGuardShape('WorkspaceAdminGuard', index).restricts, false, 'role-shaped name alone never restricts')
  }
  // A role-shaped `*PermissionGuard(FLAG)` factory without a proven body never defaults to admin.
  assert.equal(nestGuardShape('AdminPermissionGuard(Flag.WORKSPACE)').adminDefault, false)
  // Clean twin: the same name with a proven deny body still restricts and defaults to admin.
  const real = collectVacuousGuardNames([{ content: AUTH_WIRING }, { content: guardClass('WorkspaceAdminGuard', REAL_ADMIN) }])
  assert.deepEqual(nestGuardShape('WorkspaceAdminGuard', real), { restricts: true, adminDefault: true, refs: [] })
})

test('(d) an unresolved guard (no body on disk) is unknown and never suppresses a lead', () => {
  const index = collectVacuousGuardNames([{ content: AUTH_WIRING }, { content: guardClass('SomeOtherGuard', REAL_ADMIN) }])
  assert.equal(index.verdicts.get('WorkspaceAdminGuard'), undefined, 'unresolved = unknown')
  assert.equal(nestGuardShape('WorkspaceAdminGuard', index).restricts, false, 'with body evidence an unresolved name never restricts')
  // An unknown call and no deny exit stay unknown (never vacuous, never proven).
  for (const body of ['return super.canActivate(ctx)', 'audit(ctx)\n return true', 'if (!this.enabled) throw new ForbiddenException("admin only")\n return true']) {
    assert.equal(classifyGuardBody(body, WIRED_PRINCIPALS).verdict, 'unknown', body)
  }
})

test('tenant scope: a tenant-named unresolved or vacuous guard never certifies; only a proven tenant body does', () => {
  assert.equal(collectVacuousGuardNames([]).verdicts.get('OrganizationMembershipGuard'), undefined, 'unresolved = unknown')
  const vacuous = collectVacuousGuardNames([{ content: AUTH_WIRING }, { content: guardClass('OrganizationMembershipGuard', VACUOUS) }])
  assert.equal(vacuous.verdicts.get('OrganizationMembershipGuard')?.verdict, 'vacuous')
  const proven = collectVacuousGuardNames([{ content: AUTH_WIRING }, { content: guardClass('T9', REAL_TENANT) }])
  assert.deepEqual(proven.verdicts.get('T9'), { verdict: 'proven_enforced', admin: false, tenant: true })
  // A proven admin-only (non-tenant) body does not certify tenant scope.
  const adminOnly = collectVacuousGuardNames([{ content: AUTH_WIRING }, { content: guardClass('T9', REAL_ADMIN) }])
  assert.equal(adminOnly.verdicts.get('T9')?.tenant, false)
})

test('dropVacuousGuards body-resolves name-only role guards; ambiguous definitions never certify', () => {
  const guards = [{ text: '@UseGuards(WorkspaceAdminGuard)' }, { text: "@Roles('admin')" }, { text: 'if (user.role !== "admin") throw new Forbidden()' }]
  const none = collectVacuousGuardNames([])
  assert.deepEqual(dropVacuousGuards(guards, none).map(g => g.text), guards.slice(1).map(g => g.text))
  const real = collectVacuousGuardNames([{ content: AUTH_WIRING }, { content: guardClass('WorkspaceAdminGuard', REAL_ADMIN) }])
  assert.equal(dropVacuousGuards(guards, real).length, 3)
  const ambiguous = collectVacuousGuardNames([
    { content: AUTH_WIRING },
    { content: guardClass('WorkspaceAdminGuard', REAL_ADMIN) },
    { content: guardClass('WorkspaceAdminGuard', 'audit(ctx)\n return true') },
  ])
  assert.equal(ambiguous.verdicts.get('WorkspaceAdminGuard')?.verdict, 'unknown')
  assert.equal(dropVacuousGuards(guards, ambiguous).length, 2)
})

const CONTROLLER = `import { Body, Controller, Delete, Param, Post, UseGuards } from '@nestjs/common'
import { WorkspaceAdminGuard } from './workspace-admin.guard'
@Controller('workspace')
export class WorkspaceController {
  @Post('members/:id/role')
  @UseGuards(WorkspaceAdminGuard)
  async updateMemberRole(@Param('id') id: string, @Body() body: { role: string }) {
    return this.members.update(id, { role: body.role })
  }

  @Post('billing/plan')
  @Roles('admin')
  async updatePlan(@Body() body: unknown) {
    return this.billing.updatePlan(body)
  }

  @Post('settings/sso')
  @Roles('admin')
  async updateSso(@Body() body: unknown) {
    return this.settings.updateSso(body)
  }
}
`
function policyLeads(guardSource: string | null): string[] {
  const root = mkdtempSync(join(tmpdir(), 'kovo-defang-guards-'))
  try {
    mkdirSync(join(root, 'src', 'workspace'), { recursive: true })
    writeFileSync(join(root, 'package.json'), '{"name":"x"}')
    if (guardSource !== null) writeFileSync(join(root, 'src', 'workspace', 'workspace-admin.guard.ts'), guardSource)
    writeFileSync(join(root, 'src', 'workspace', 'jwt-auth.guard.ts'), AUTH_WIRING)
    writeFileSync(join(root, 'src', 'workspace', 'workspace.controller.ts'), CONTROLLER)
    return extractPolicyModel({ repoRoot: root }).missingGuardLeads.map(l => l.enclosingSymbol).sort()
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}

test('policy extractor: only a proven guard body suppresses the missing-guard lead (end to end)', () => {
  assert.deepEqual(policyLeads(guardClass('WorkspaceAdminGuard', REAL_ADMIN)), [], 'clean twin: proven body guards the handler')
  assert.deepEqual(policyLeads(null), ['updateMemberRole'], 'unresolved guard (no body on disk) never suppresses')
  assert.deepEqual(policyLeads(guardClass('WorkspaceAdminGuard', TAUTOLOGY)), ['updateMemberRole'], 'tautology body never suppresses')
})

test('deny subject (admin / tenant) is read from check structure, not vocabulary', () => {
  const subject = (body: string): string => {
    const ev = classifyGuardBody(body, WIRED_PRINCIPALS)
    return ev.verdict === 'proven_enforced' ? `${ev.admin ? 'A' : '-'}${ev.tenant ? 'T' : '-'}` : ev.verdict
  }
  // Privilege: the principal is partitioned by a fixed value, whatever that value is called.
  for (const body of [
    'if (req.user.tier !== Tier.GOLD) throw new Error()\n return true',
    'if (Tier.GOLD !== req.user.tier) throw new Error()\n return true',
    'if (!["x", "y"].includes(req.user.tier)) throw new Error()\n return true',
    'if (!req.user.tiers.includes(TIER_X)) throw new Error()\n return true',
    'const ability = this.abilities.createForUser(req.user)\n if (!ability.can("a", "b")) throw new Error()\n return true',
    'if (!this.svc.hasFlag(req.user, flag)) throw new Error()\n return true',
    'return userIsGold(request.user)',
    'if (!ctx.user?.isGold) throw new Error()\n return true',
  ]) assert.equal(subject(body), 'A-', body)
  // Authentication only: presence / credential checks never certify a privilege.
  for (const body of [
    'if (!req.user) throw new Error()\n return true',
  ]) assert.equal(subject(body), '--', body)
  // No principal provenance (a credential read off the request, a framework probe, a free local): never certified.
  for (const body of [
    'const token = this.extract(req)\n if (!this.isValid(token)) throw new Error()\n return true',
    'if (!req.isAuthenticated()) return res.status(401).end()\n next()',
    'if (!token || token.length === 0) throw new Error()\n return true',
  ]) assert.equal(subject(body), 'unknown', body)
  // Tenant: an identity check bound to a caller-supplied selector (directly or via a destructured local).
  for (const body of [
    'const { orgId } = req.params\n if (!req.user.orgIds.includes(orgId)) throw new Error()\n return true',
    'const m = await this.repo.find(req.user.id, req.params.orgId)\n if (!m) throw new Error()\n return true',
  ]) assert.equal(subject(body), '-T', body)
  // A selector presence check plus a separate authn check binds nothing.
  assert.equal(subject('if (!req.params.tenantId) throw new Error()\n if (!req.user) throw new Error()\n return true'), '--')
  // A symbolic status is never resolved by name: the exit is not a proven deny.
  assert.equal(subject('if (!req.user) return res.status(HttpStatus.X).end()\n next()'), 'unknown')
})
