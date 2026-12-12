/**
 * Compound role attribute names (hermetic, <5s): the policy extractor reads `role` as a whole attribute name or its
 * snake / camel suffix word (`self.access_role == RoleChoices.ADMIN`, `user.org_role in (...)`,
 * `member.accessRole === 'ADMIN'`) as a `role_comparison` guard, never an embedded substring (`payroll`, `control`).
 * The guard-anchor verifier never host-verifies a polyglot guard whose condition joins an entity / ownership operand
 * with the role check (`owner == user or access_role == ADMIN`) as a role requirement (0-FP pin), while a true
 * owner-only role guard still verifies.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import { verifyCamGuardAnchor } from '../src/server/discovery/audit/cam-guard-anchor-verifier.ts'
import { extractPolicyModel } from '../src/server/discovery/audit/policy-model-extractor.ts'

const FILES: Readonly<Record<string, readonly string[]>> = {
  'app/views.py': [
    'from app.models import Role, RoleChoices',
    '',
    'def remove_member(request, pk): # @py-access-role',
    '    if request.user.access_role != RoleChoices.ADMIN: # @py-access-role-guard',
    '        raise PermissionDenied()',
    '    return Response(status=204)',
    '',
    'def rotate_keys(request, pk): # @py-org-role-in',
    '    if request.user.org_role not in (Role.ADMIN, Role.OWNER): # @py-org-role-in-guard',
    '        raise PermissionDenied()',
    '    return Response(status=204)',
    '',
    'def close_ledger(request, pk): # @py-payroll',
    '    if request.user.payroll == Role.ADMIN: # @py-payroll-guard',
    '        raise PermissionDenied()',
    '    return Response(status=204)',
    '',
    'def lock_panel(request, pk): # @py-control',
    '    if request.item.control == Role.ADMIN: # @py-control-guard',
    '        raise PermissionDenied()',
    '    return Response(status=204)',
    '',
    'def transfer_project(request, pk): # @py-owner-only',
    '    if request.user.access_role != RoleChoices.OWNER: # @py-owner-only-guard',
    '        raise PermissionDenied()',
    '    return Response(status=204)',
    '',
    'def update_project(request, pk): # @py-owner-or-admin',
    '    project = Project.objects.get(pk=pk)',
    '    if not (project.owner == request.user or request.user.access_role == RoleChoices.ADMIN): # @py-owner-or-admin-guard',
    '        raise PermissionDenied()',
    '    return Response(status=204)',
    '',
    'def delete_project(request, pk): # @py-is-owner-or-roles',
    '    project = Project.objects.get(pk=pk)',
    '    if not (is_owner(project, request.user) or request.user.access_role in (Role.ADMIN, Role.OWNER)): # @py-is-owner-or-roles-guard',
    '        raise PermissionDenied()',
    '    return Response(status=204)',
    '',
    'def rename_project(request, pk): # @py-demorgan',
    '    if request.user.access_role != RoleChoices.ADMIN and not is_owner(pk, request.user): # @py-demorgan-guard',
    '        raise PermissionDenied()',
    '    return Response(status=204)',
    '',
    'def archive_project(request, pk): # @py-multiline',
    '    project = Project.objects.get(pk=pk)',
    '    if not (project.owner == request.user or',
    '            request.user.access_role == RoleChoices.ADMIN): # @py-multiline-guard',
    '        raise PermissionDenied()',
    '    return Response(status=204)',
    '',
  ],
  'src/api/members.controller.ts': [
    'export function promoteMember(member: { accessRole: string }) {',
    "  if (member.accessRole !== 'ADMIN') throw new Error('forbidden') // @ts-camel",
    '  return 1',
    '}',
    '',
  ],
}

const disposers: Array<() => void> = []
after(() => {
  for (const fn of disposers.reverse()) fn()
})

function fixtureRepo(): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-access-role-'))
  disposers.push(() => rmSync(root, { recursive: true, force: true }))
  for (const [rel, lines] of Object.entries(FILES)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), lines.join('\n'))
  }
  return root
}

/** `[file, line]` of the unique fixture line ending with `@marker`. */
function at(marker: string): [string, number] {
  for (const [rel, lines] of Object.entries(FILES)) {
    const i = lines.findIndex(l => l.endsWith(`@${marker}`))
    if (i >= 0) return [rel, i + 1]
  }
  throw new Error(`no fixture marker ${marker}`)
}

describe('compound role attribute names: extraction and owner-or-role guard verification', () => {
  const root = fixtureRepo()
  const model = extractPolicyModel({ repoRoot: root, env: {} })
  const rolesAt = (marker: string): string[] => {
    const [file, line] = at(marker)
    return model.rules
      .filter(r => r.file === file && r.line === line && r.guardKind === 'role_comparison')
      .map(r => r.role)
      .sort()
  }
  const verify = (marker: string) => {
    const [file, line] = at(marker)
    return verifyCamGuardAnchor(root, {
      anchor: `${file}:${line}`,
      operationKey: 'DELETE /api/x',
      scope: 'sibling',
    })
  }

  it('extracts snake_case and camelCase role attributes as role_comparison guards', () => {
    assert.deepEqual(rolesAt('py-access-role-guard'), ['admin'])
    assert.deepEqual(rolesAt('py-org-role-in-guard'), ['admin', 'owner'])
    assert.deepEqual(rolesAt('ts-camel'), ['admin'])
  })

  it('never extracts a role from attributes that merely embed the letters (payroll, control)', () => {
    assert.deepEqual(rolesAt('py-payroll-guard'), [])
    assert.deepEqual(rolesAt('py-control-guard'), [])
  })

  it('verifies a sole compound-attribute role guard, owner-only included', () => {
    const admin = verify('py-access-role')
    assert.ok(admin.verified, JSON.stringify(admin))
    assert.equal(admin.requiredRole, 'admin')
    const owner = verify('py-owner-only-guard')
    assert.ok(owner.verified, JSON.stringify(owner))
    assert.equal(owner.requiredRole, 'owner')
  })

  it('never host-verifies an owner-or-role guard as a role requirement (entity_binding_guard)', () => {
    for (const marker of [
      'py-owner-or-admin',
      'py-owner-or-admin-guard',
      'py-is-owner-or-roles',
      'py-is-owner-or-roles-guard',
      'py-demorgan-guard',
      'py-multiline',
      'py-multiline-guard',
    ])
      assert.deepEqual(verify(marker), { verified: false, reason: 'entity_binding_guard' }, marker)
  })
})
