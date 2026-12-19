/**
 * C# / ASP.NET Core attribute grammar of the policy model: `[Authorize]` (bare = authn only), `[Authorize(Roles = ..)]`
 * allow sets, `[Authorize(Policy = ..)]` bound to the repo's own `AddPolicy(.., p => p.RequireRole(..))`, class-chain
 * inheritance, `[Http*]` / `[Route]` route hints, and the strict 0-FP pin: `[AllowAnonymous]` on an action (or its
 * class) bypasses every `[Authorize]`, so an anonymous action is never role-restricted.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import {
  extractPolicyModel,
  type PolicyModel,
} from '../src/server/discovery/audit/policy-model-extractor.ts'

type Files = Readonly<Record<string, string>>

const modelOf = (files: Files): PolicyModel =>
  extractPolicyModel({
    index: {
      files: Object.entries(files).map(([rel, text]) => ({ rel, ext: '.cs', text })),
      truncated: false,
      bytesRead: 0,
    },
    env: {},
  })

const premiseRoles = (m: PolicyModel, symbolOrHint: string): string[] | undefined =>
  m.rolePremises
    .find(p => p.kind === 'whitebox_guard_premise' && p.operationHint === symbolOrHint)
    ?.requiredRoles.slice()

const controller = (
  classAttrs: string,
  body: string,
  name = 'UsersController',
  base = 'ControllerBase',
): string =>
  [
    'using Microsoft.AspNetCore.Authorization;',
    'using Microsoft.AspNetCore.Mvc;',
    '',
    'namespace App.Controllers',
    '{',
    '    [ApiController]',
    '    [Route("api/[controller]")]',
    classAttrs,
    `    public class ${name} : ${base}`,
    '    {',
    body,
    '    }',
    '}',
  ].join('\n')

const action = (attrs: readonly string[], sig: string, stmt = 'return Ok();'): string =>
  [
    ...attrs.map(a => `        ${a}`),
    `        public IActionResult ${sig}`,
    '        {',
    `            ${stmt}`,
    '        }',
  ].join('\n')

test('controller [Authorize(Roles)] restricts every action; action [AllowAnonymous] overrides it (0-FP pin)', () => {
  const m = modelOf({
    'Controllers/UsersController.cs': controller(
      '    [Authorize(Roles = "Admin")]',
      [
        action(['[HttpGet]'], 'List()'),
        action(['[HttpDelete("{id:int}")]'], 'Delete(int id)'),
        action(['[AllowAnonymous]', '[HttpGet("stats")]'], 'PublicStats()'),
        action(['[HttpPost("{id}/reset")]', '[AllowAnonymous]'], 'ResetPassword(int id)'),
      ].join('\n'),
    ),
  })
  assert.deepEqual(premiseRoles(m, 'GET /api/Users'), ['admin'])
  assert.deepEqual(premiseRoles(m, 'DELETE /api/Users/:id'), ['admin'])
  // `[AllowAnonymous]` bypasses the controller-level `[Authorize]`: never role-restricted, never a rule or premise.
  for (const sym of ['PublicStats', 'ResetPassword']) {
    assert.equal(
      m.rules.some(r => r.enclosingSymbol === sym),
      false,
      sym,
    )
    assert.equal(
      m.rolePremises.some(p => /stats|reset/.test(p.operationHint)),
      false,
      sym,
    )
  }
  assert.ok(m.unguardedOperations?.includes('GET /api/Users/stats'))
  const del = m.rules.find(r => r.enclosingSymbol === 'Delete')
  assert.equal(del?.language, 'csharp')
  assert.equal(del?.guardKind, 'role_decorator')
  assert.equal(del?.role, 'admin')
})

test('class-level [AllowAnonymous] also bypasses an action-level [Authorize(Roles)]', () => {
  const m = modelOf({
    'Controllers/DocsController.cs': controller(
      '    [AllowAnonymous]',
      [action(['[Authorize(Roles = "Admin")]', '[HttpDelete("{id}")]'], 'Purge(int id)')].join(
        '\n',
      ),
      'DocsController',
    ),
  })
  assert.deepEqual(m.rolePremises, [])
  assert.equal(m.rules.length, 0)
})

test('bare [Authorize] is authentication only; stacked attributes and allow sets resolve like ASP.NET', () => {
  const m = modelOf({
    'Controllers/TeamsController.cs': controller(
      '    [Authorize]',
      [
        action(['[HttpGet]'], 'List()'),
        action(
          ['[Authorize(Roles = "Owner,Admin")]', '[HttpDelete("{id}")]'],
          'DeleteTeam(int id)',
        ),
        action(['[Authorize(Roles = "User,Admin")]', '[HttpPut("{id}")]'], 'Rename(int id)'),
        action(
          ['[Authorize(Roles = Roles.Admin)]', '[HttpPut("{id}/plan")]'],
          'ChangePlan(int id)',
        ),
      ].join('\n'),
      'TeamsController',
    ),
  })
  assert.equal(premiseRoles(m, 'GET /api/Teams'), undefined) // authn only: no role premise
  assert.deepEqual(premiseRoles(m, 'DELETE /api/Teams/:id'), ['owner', 'admin'])
  assert.deepEqual(premiseRoles(m, 'PUT /api/Teams/:id/plan'), ['admin'])
  // A member-tier token in the allow set yields no role premise, yet the action is still restricted (never "unguarded").
  assert.equal(premiseRoles(m, 'PUT /api/Teams/:id'), undefined)
  assert.equal(m.unguardedOperations?.includes('PUT /api/Teams/:id'), false)
  assert.ok(m.unguardedOperations?.includes('GET /api/Teams'))
})

test('[Authorize(Policy)] binds AddPolicy RequireRole; an unresolved policy stays an opaque restriction', () => {
  const program = [
    'builder.Services.AddAuthorization(options =>',
    '{',
    '    options.AddPolicy("RequireOwner", policy => policy.RequireRole("Owner"));',
    '    options.AddPolicy(Policies.Staff, policy =>',
    '    {',
    '        policy.RequireAuthenticatedUser();',
    '        policy.RequireRole("Admin", "Manager");',
    '    });',
    '    options.AddPolicy("Verified", policy => policy.RequireClaim("email_verified", "true"));',
    '});',
  ].join('\n')
  const m = modelOf({
    'Program.cs': program,
    'Controllers/BillingController.cs': controller(
      '',
      [
        action(['[Authorize(Policy = "RequireOwner")]', '[HttpDelete("{id}")]'], 'Cancel(int id)'),
        action(['[Authorize(Policies.Staff)]', '[HttpPost]'], 'Refund()'),
        action(['[Authorize(Policy = "Verified")]', '[HttpPut("{id}")]'], 'Update(int id)'),
      ].join('\n'),
      'BillingController',
    ),
  })
  assert.deepEqual(premiseRoles(m, 'DELETE /api/Billing/:id'), ['owner'])
  assert.deepEqual(premiseRoles(m, 'POST /api/Billing'), ['admin', 'manager'])
  assert.equal(premiseRoles(m, 'PUT /api/Billing/:id'), undefined)
  assert.equal(m.unguardedOperations?.includes('PUT /api/Billing/:id'), false)
  assert.ok(
    m.rules.some(r => r.enclosingSymbol === 'Update' && r.guardKind === 'permission_decorator'),
  )
})

test('attributes inherit through in-repo base controllers; comments never count', () => {
  const m = modelOf({
    'Controllers/AdminControllerBase.cs': [
      '[Authorize(Roles = "Admin")]',
      '[Route("admin/[controller]")]',
      'public abstract class AdminControllerBase : ControllerBase',
      '{',
      '}',
    ].join('\n'),
    'Controllers/SettingsController.cs': [
      'public class SettingsController : AdminControllerBase',
      '{',
      '    [HttpPut]',
      '    public async Task<ActionResult<SettingsDto>> Save([FromBody] SettingsDto dto)',
      '    {',
      '        return Ok(dto);',
      '    }',
      '}',
      '// [Authorize(Roles = "Owner")]',
      'public class AuditController : ControllerBase',
      '{',
      '    /* [Authorize(Roles = "Owner")] */',
      '    [HttpGet("audit")]',
      '    public IActionResult Log() => Ok("[Authorize(Roles = \\"Owner\\")]");',
      '}',
    ].join('\n'),
  })
  assert.deepEqual(premiseRoles(m, 'PUT /admin/Settings'), ['admin'])
  assert.equal(
    m.rules.some(r => r.enclosingSymbol === 'Log'),
    false,
  )
  assert.ok(m.unguardedOperations?.includes('GET /audit'))
})

test('sibling divergence: an unguarded privileged action beside role-guarded siblings is a lead; body IsInRole counts', () => {
  const m = modelOf({
    'Controllers/MembersController.cs': controller(
      '',
      [
        action(['[Authorize(Roles = "Admin")]', '[HttpDelete("{id}")]'], 'DeleteTeam(int id)'),
        action(['[Authorize(Roles = "Admin")]', '[HttpPut("{id}/role")]'], 'ChangeRole(int id)'),
        action(
          ['[HttpPost("{id}/ban")]'],
          'BanMember(int id)',
          'if (!User.IsInRole("Admin")) { return Forbid(); } return Ok();',
        ),
        action(['[HttpDelete("{id}/members/{userId}")]'], 'RemoveMember(int id, int userId)'),
      ].join('\n'),
      'MembersController',
    ),
  })
  const lead = m.missingGuardLeads.find(l => l.enclosingSymbol === 'RemoveMember')
  assert.ok(lead, JSON.stringify(m.missingGuardLeads.map(l => l.enclosingSymbol)))
  assert.deepEqual(lead.requiredRoles, ['admin'])
  assert.equal(lead.routeHint, 'DELETE /api/Members/:id/members/:userId')
  assert.equal(
    m.missingGuardLeads.some(l => l.enclosingSymbol === 'BanMember'),
    false,
  )
  assert.deepEqual(premiseRoles(m, 'POST /api/Members/:id/ban'), ['admin'])
})

test('the policy source walk indexes .cs files from a repo root', () => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-policy-cs-'))
  try {
    const rel = 'src/Api/Controllers/UsersController.cs'
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(
      join(root, rel),
      controller(
        '    [Authorize(Roles = "Admin")]',
        action(['[HttpDelete("{id}")]'], 'Delete(int id)'),
      ),
    )
    const m = extractPolicyModel({ repoRoot: root, env: {} })
    assert.deepEqual(premiseRoles(m, 'DELETE /api/Users/:id'), ['admin'])
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('role-defining mutation uses the shared exact `.role =` predicate: a member merely ending in "role" is not one', () => {
  const m = modelOf({
    'Controllers/GroupsController.cs': controller(
      '',
      [
        action(['[Authorize(Roles = "Admin")]', '[HttpDelete("{id}")]'], 'DeleteGroup(int id)'),
        action(['[Authorize(Roles = "Admin")]', '[HttpPut("{id}")]'], 'RenameGroup(int id)'),
        action(
          ['[HttpPost("{id}/label")]'],
          'Relabel(int id)',
          'group.ParentRole = "x"; _db.SaveChanges(); return Ok();',
        ),
        action(
          ['[HttpPost("{id}/grant")]'],
          'Grant(int id)',
          'member.Role = "Admin"; _db.Update(member); return Ok();',
        ),
      ].join('\n'),
      'GroupsController',
    ),
  })
  const reasonOf = (sym: string): string | undefined =>
    m.missingGuardLeads.find(l => l.enclosingSymbol === sym)?.reason
  assert.notEqual(reasonOf('Relabel'), 'role_defining_mutation')
  const grant = m.missingGuardLeads.find(l => l.enclosingSymbol === 'Grant')
  assert.ok(grant, JSON.stringify(m.missingGuardLeads.map(l => l.enclosingSymbol)))
  assert.equal(grant.reason, 'role_defining_mutation')
  assert.equal(grant.confidence, 'high')
})

test('custom AuthorizeAttribute subclass: only its own Roles / Policy inputs override use-site arguments', () => {
  const attribute = (name: string, members: readonly string[]): string =>
    [
      'using Microsoft.AspNetCore.Authorization;',
      'namespace App.Auth',
      '{',
      `    public class ${name}Attribute : AuthorizeAttribute`,
      '    {',
      ...members.map(l => `        ${l}`),
      '    }',
      '}',
    ].join('\n')
  const m = modelOf({
    // Unrelated member state is never an authorization input: the use-site `Roles` still applies.
    'Auth/GateAttribute.cs': attribute('Gate', [
      'private readonly int _depth = 1;',
      'public string Label { get; set; } = "gate";',
      'public GateAttribute() { Label = "x"; }',
    ]),
    'Auth/OwnerOnlyAttribute.cs': attribute('OwnerOnly', [
      'private readonly int _depth = 1;',
      'public OwnerOnlyAttribute() { Roles = "Owner"; }',
    ]),
    'Controllers/TeamsController.cs': controller(
      '',
      [
        action(['[Gate(Roles = "Admin")]', '[HttpDelete("{id}")]'], 'Remove(int id)'),
        action(['[OwnerOnly(Roles = "Admin")]', '[HttpPost("{id}/transfer")]'], 'Transfer(int id)'),
      ].join('\n'),
      'TeamsController',
    ),
  })
  assert.deepEqual(premiseRoles(m, 'DELETE /api/Teams/:id'), ['admin'])
  assert.deepEqual(premiseRoles(m, 'POST /api/Teams/:id/transfer'), ['owner'])
})
