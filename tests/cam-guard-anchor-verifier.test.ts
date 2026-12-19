/**
 * Guard-anchor verifier (hermetic, <5s): the guard NEAREST the anchor line names the role (never a file-wide lowest
 * pick); a composite entity + role condition yields its role only when both are required, and the reject reason is
 * the anchored guard's; polyglot role literals bind through the in-repo callee's parameter (DRF `permission_classes`,
 * Go `EvalPermission` predicates, Go middleware factory chains); non-role and vacuous guards never verify.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import { verifyCamGuardAnchor } from '../src/server/discovery/audit/cam-guard-anchor-verifier.ts'

const disposers: Array<() => void> = []
after(() => {
  for (const fn of disposers.reverse()) fn()
})

const FILES: Readonly<Record<string, readonly string[]>> = {
  'src/teams.ts': [
    'export async function updateTeam(user: { role: string }) {',
    "  if (user.role !== 'member') throw new Error('forbidden') // @member-gate",
    "  if (user.role !== 'admin') throw new Error('forbidden') // @admin-gate",
    '  return 1',
    '}',
    'export async function editDoc(user: { id: string; role: string }, doc: { ownerId: string }) {',
    "  if (doc.ownerId !== user.id || user.role !== 'admin') throw new Error('forbidden') // @owner-and-admin",
    '  return 1',
    '}',
    'export async function shareDoc(user: { id: string; role: string }, doc: { ownerId: string }) {',
    '  if (false) { throw new Error("dead") } // @dead',
    "  if (doc.ownerId !== user.id && user.role !== 'admin') throw new Error('forbidden') // @owner-or-admin",
    '  return 1',
    '}',
    '',
  ],
  'app/permissions.py': [
    'from rest_framework.permissions import BasePermission',
    '',
    'class IsTenantAdmin(BasePermission):',
    '    def has_permission(self, request, view):',
    '        return request.user.role == "admin"',
    '',
    'class IsTenantStaff(BasePermission):',
    '    def has_permission(self, request, view):',
    '        return request.user.role == "admin" or request.user.is_owner',
    '',
    'def check_role(user, role):',
    '    return user.role == role',
    '',
  ],
  'app/views.py': [
    'from rest_framework import viewsets',
    'from app.permissions import IsTenantAdmin, IsTenantStaff, check_role',
    '',
    'class MemberViewSet(viewsets.ModelViewSet):',
    '    permission_classes = [IsTenantAdmin]',
    '',
    '    def destroy(self, request, pk=None): # @drf-destroy',
    '        return Response(status=204)',
    '',
    'class InviteViewSet(viewsets.ModelViewSet):',
    '    permission_classes = [IsTenantStaff]',
    '',
    '    def destroy(self, request, pk=None): # @drf-disjunctive',
    '        return Response(status=204)',
    '',
    'def remove_member(request, pk): # @py-predicate',
    '    if not check_role(request.user, "admin"):',
    '        raise PermissionDenied()',
    '    return Response(status=204)',
    '',
  ],
  'internal/handlers/teams.go': [
    'package handlers',
    '',
    'func DeleteTeam(w http.ResponseWriter, r *http.Request) { // @go-eval',
    '\tif !auth.EvalPermission(r, "admin") {',
    '\t\thttp.Error(w, "forbidden", 403)',
    '\t\treturn',
    '\t}',
    '\tw.WriteHeader(204)',
    '}',
    '',
    'func RenameTeam(w http.ResponseWriter, r *http.Request) { // @go-action-literal',
    '\tif !auth.EvalPermission(r, "teams:write") {',
    '\t\thttp.Error(w, "forbidden", 403)',
    '\t\treturn',
    '\t}',
    '\tw.WriteHeader(204)',
    '}',
    '',
    'func PinTeam(w http.ResponseWriter, r *http.Request) { // @go-vacuous-predicate',
    '\tif !auth.EvalAlways(r, "admin") {',
    '\t\thttp.Error(w, "forbidden", 403)',
    '\t\treturn',
    '\t}',
    '\tw.WriteHeader(204)',
    '}',
    '',
    'func TagTeam(w http.ResponseWriter, r *http.Request) { // @go-inverted-predicate',
    '\tif !auth.EvalExcept(r, "admin") {',
    '\t\thttp.Error(w, "forbidden", 403)',
    '\t\treturn',
    '\t}',
    '\tw.WriteHeader(204)',
    '}',
    '',
    'func ListTeams(w http.ResponseWriter, r *http.Request) { // @go-authn-only',
    '\tif !auth.LoggedIn(r) {',
    '\t\thttp.Error(w, "unauthorized", 401)',
    '\t\treturn',
    '\t}',
    '\tw.WriteHeader(200)',
    '}',
    '',
    'func ArchiveTeam(w http.ResponseWriter, r *http.Request) { // @go-factory',
    '\tw.WriteHeader(204)',
    '}',
    '',
    'func LockTeam(w http.ResponseWriter, r *http.Request) { // @go-noop-factory',
    '\tw.WriteHeader(204)',
    '}',
    '',
    'func Routes(r chi.Router) {',
    '\tr.Delete("/teams/{id}", DeleteTeam)',
    '\tr.With(RequireRole("admin")).Post("/teams/{id}/archive", ArchiveTeam)',
    '\tr.With(RequireAnyRole("admin")).Post("/teams/{id}/lock", LockTeam)',
    '}',
    '',
  ],
  'internal/auth/perm.go': [
    'package auth',
    '',
    'func EvalPermission(r *http.Request, role string) bool {',
    '\treturn RoleOf(r) == role',
    '}',
    '',
    'func EvalAlways(r *http.Request, role string) bool {',
    '\treturn true',
    '}',
    '',
    'func EvalExcept(r *http.Request, role string) bool {',
    '\treturn RoleOf(r) != role',
    '}',
    '',
    'func RequireRole(role string) func(http.Handler) http.Handler {',
    '\treturn func(next http.Handler) http.Handler {',
    '\t\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {',
    '\t\t\tif UserFrom(r).Role != role {',
    '\t\t\t\thttp.Error(w, "forbidden", 403)',
    '\t\t\t\treturn',
    '\t\t\t}',
    '\t\t\tnext.ServeHTTP(w, r)',
    '\t\t})',
    '\t}',
    '}',
    '',
    'func RequireAnyRole(role string) func(http.Handler) http.Handler {',
    '\treturn func(next http.Handler) http.Handler {',
    '\t\treturn next',
    '\t}',
    '}',
    '',
  ],
}

function fixtureRepo(): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-cam-guard-anchor-'))
  disposers.push(() => rmSync(root, { recursive: true, force: true }))
  for (const [rel, lines] of Object.entries(FILES)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), lines.join('\n'))
  }
  return root
}

/** `file:line` of the unique fixture line carrying `@marker`. */
function anchorOf(marker: string): string {
  for (const [rel, lines] of Object.entries(FILES)) {
    const at = lines.findIndex(l => l.includes(`@${marker}`))
    if (at >= 0) return `${rel}:${at + 1}`
  }
  throw new Error(`no fixture marker ${marker}`)
}

describe('guard-anchor verifier: line-nearest role, composite guards, polyglot linkage', () => {
  const root = fixtureRepo()
  const verify = (marker: string, requiredRole?: string) =>
    verifyCamGuardAnchor(root, {
      anchor: anchorOf(marker),
      operationKey: 'DELETE /api/x',
      // Role extraction only: `sibling` skips the target operation binding (kernel-rbac-guard-anchor-route-binding-fp).
      scope: 'sibling',
      ...(requiredRole ? { requiredRole } : {}),
    })
  const verifiedRole = (marker: string, requiredRole?: string) => {
    const res = verify(marker, requiredRole)
    assert.ok(res.verified, `${marker}: ${JSON.stringify(res)}`)
    return res
  }

  it('selects the role of the guard nearest the anchor line, not the lowest role in the handler', () => {
    assert.equal(verifiedRole('admin-gate').requiredRole, 'admin')
    assert.equal(verifiedRole('admin-gate').line, Number(anchorOf('admin-gate').split(':')[1]))
    assert.equal(verifiedRole('member-gate').requiredRole, 'member')
    // A caller-named role binds to the nearest guard that admits it, anywhere in the enclosing handler.
    const named = verifiedRole('admin-gate', 'member')
    assert.equal(named.requiredRole, 'member')
    assert.equal(named.line, Number(anchorOf('member-gate').split(':')[1]))
  })

  it('extracts the role of a conjunctive owner + role guard; an owner bypass rejects as entity_binding_guard', () => {
    const both = verifiedRole('owner-and-admin')
    assert.equal(both.requiredRole, 'admin')
    assert.match(both.guardPattern, /ownerId !== user\.id \|\| user\.role !== 'admin'/)
    assert.deepEqual(verify('owner-or-admin'), { verified: false, reason: 'entity_binding_guard' })
    // The dead branch elsewhere in the same handler reports only when it is the anchored guard.
    assert.deepEqual(verify('dead'), { verified: false, reason: 'vacuous_guard' })
  })

  it('binds a DRF permission_classes role through the permission class definition', () => {
    const drf = verifiedRole('drf-destroy')
    assert.equal(drf.requiredRole, 'admin')
    assert.match(
      drf.guardPattern,
      /permission_classes = \[IsTenantAdmin\] -> app\/permissions\.py:5/,
    )
    assert.equal(drf.premise.symbol, 'destroy')
    assert.deepEqual(verify('drf-disjunctive'), {
      verified: false,
      reason: 'cross_file_policy_unverified',
    })
    const predicate = verifiedRole('py-predicate')
    assert.equal(predicate.requiredRole, 'admin')
    assert.match(
      predicate.guardPattern,
      /check_role\(request\.user, "admin"\):? -> app\/permissions\.py:12/,
    )
  })

  it('binds a Go EvalPermission predicate and a middleware factory chain through the bound parameter', () => {
    const eval_ = verifiedRole('go-eval')
    assert.equal(eval_.requiredRole, 'admin')
    assert.equal(eval_.symbol, 'DeleteTeam')
    assert.match(
      eval_.guardPattern,
      /EvalPermission\(r, "admin"\) .* -> internal\/auth\/perm\.go:4/,
    )
    const chain = verifiedRole('go-factory')
    assert.equal(chain.requiredRole, 'admin')
    assert.equal(chain.symbol, 'ArchiveTeam')
    assert.match(chain.guardPattern, /RequireRole\("admin"\).* -> internal\/auth\/perm\.go:18/)
  })

  it('rejects non-role, vacuous, inverted and authn-only guards (a role literal never confers the role)', () => {
    const cases: Array<[string, string]> = [
      ['go-action-literal', 'no_role_guard_ast'],
      ['go-vacuous-predicate', 'no_role_guard_ast'],
      ['go-inverted-predicate', 'no_role_guard_ast'],
      ['go-authn-only', 'no_role_guard_ast'],
      ['go-noop-factory', 'cross_file_policy_unverified'],
    ]
    for (const [marker, reason] of cases)
      assert.deepEqual(verify(marker), { verified: false, reason }, marker)
  })
})
