/**
 * Polyglot guard linkage read from the Tree-sitter syntax IR (hermetic, <5s): Go route / `Use` / middleware-factory
 * statements, Python decorators, wrapper guards and literal-role call sites bind through parsed structure, never source
 * text. A trailing comment carrying a quote no longer hides a route statement; a call spelled inside a string literal,
 * a factory-call decorator, a middleware mounted under a branch, a local (non-package) factory qualifier and an `if`
 * with an init statement all fail closed (0 FP).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import { verifyCamGuardAnchor } from '../src/server/discovery/audit/cam-guard-anchor-verifier.ts'

const factory = (name: string, cond: string): string[] => [
  `func ${name}(p models.Permission) echo.MiddlewareFunc {`,
  '\treturn func(next echo.HandlerFunc) echo.HandlerFunc {',
  '\t\treturn func(c echo.Context) error {',
  '\t\t\tu := c.Get("user").(*models.User)',
  `\t\t\tif ${cond} {`,
  '\t\t\t\treturn echo.NewHTTPError(http.StatusForbidden, "denied")',
  '\t\t\t}',
  '\t\t\treturn next(c)',
  '\t\t}',
  '\t}',
  '}',
]

const decorator = (name: string): string[] => [
  `def ${name}(func):`,
  '    @wraps(func)',
  '    def wrapper(request, *args, **kwargs):',
  '        if not request.user.has_role(request.ctx, "admin"):',
  '            raise PermissionDenied',
  '        return func(request, *args, **kwargs)',
  '',
  '    return wrapper',
  '',
]

const FILES: Readonly<Record<string, readonly string[]>> = {
  'internal/web/routes.go': [
    'package web',
    'func adminOnly(next http.Handler) http.Handler {',
    '\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {',
    '\t\tu := currentUser(r)',
    '\t\tif u.Role != "admin" {',
    '\t\t\thttp.Error(w, "forbidden", http.StatusForbidden)',
    '\t\t\treturn',
    '\t\t}',
    '\t\tnext.ServeHTTP(w, r)',
    '\t})',
    '}',
    'func QuotedRoutes(r chi.Router) {',
    '\tr.Use(adminOnly)',
    '\tr.Post("/api/quoted", handle) // see "docs" @go-quoted',
    '}',
    'func BranchRoutes(r chi.Router, on bool) {',
    '\tif on {',
    '\t\tr.Use(adminOnly)',
    '\t}',
    '\tr.Post("/api/branch", handle) // @go-branch-use',
    '}',
    ...factory('perm', '!u.HasPerm(p)'),
    ...factory('initPerm', 'ok := true; !u.HasPerm(p)'),
    'func PermRoutes(g *echo.Group) {',
    '\tg.DELETE("/api/users/:id", deleteUser, perm(models.PermUsersManage)) // @go-perm',
    '\tg.DELETE("/api/init/:id", deleteUser, initPerm(models.PermUsersManage)) // @go-init',
    '}',
    'func LocalPermRoutes(g *echo.Group, models Catalog) {',
    '\tg.DELETE("/api/local/:id", deleteUser, perm(models.PermUsersManage)) // @go-local',
    '}',
  ],
  'models/perms.go': [
    'package models',
    'func (u *User) HasPerm(p Permission) bool {',
    '\t_, ok := u.PermissionsMap[p]',
    '\treturn ok',
    '}',
  ],
  'app/security.py': [
    'from functools import wraps',
    '',
    '',
    ...decorator('admin_gate'),
    'def spelled_gate(func):',
    '    @wraps(func)',
    '    def wrapper(request, *args, **kwargs):',
    '        audit("require_role(request.user, \'admin\')")',
    '        return func(request, *args, **kwargs)',
    '',
    '    return wrapper',
    '',
    '',
    'def require_role(user, role):',
    '    if user.role != role:',
    '        raise PermissionDenied',
    '',
  ],
  'app/models.py': [
    'class Account(models.Model):',
    '    def has_role(self, ctx, role):',
    '        return self.role_in(ctx) == role',
    '',
  ],
  'app/views.py': [
    'from app import security',
    '',
    '',
    '@admin_gate  # see "docs"',
    'def bare_view(request):  # @py-bare',
    '    return render(request, "a.html")',
    '',
    '',
    '@admin_gate()',
    'def factory_view(request):  # @py-factory',
    '    return render(request, "a.html")',
    '',
    '',
    'def asserted_view(request):  # @py-asserted',
    '    require_role(request.user, "admin")',
    '    return render(request, "a.html")',
    '',
    '',
    '@spelled_gate',
    'def spelled_view(request):  # @py-spelled',
    '    return render(request, "a.html")',
    '',
  ],
}

const roots: string[] = []
after(() => {
  for (const root of roots) rmSync(root, { recursive: true, force: true })
})

function repo(): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-polyglot-linkage-ast-'))
  roots.push(root)
  for (const [rel, lines] of Object.entries(FILES)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), `${lines.join('\n')}\n`)
  }
  return root
}

function anchorOf(marker: string): string {
  for (const [rel, lines] of Object.entries(FILES)) {
    const i = lines.findIndex(l => l.endsWith(marker))
    if (i >= 0) return `${rel}:${i + 1}`
  }
  throw new Error(`marker ${marker}`)
}

describe('polyglot guard linkage over the syntax IR', () => {
  const root = repo()
  const verify = (marker: string, operationKey: string) =>
    verifyCamGuardAnchor(root, { anchor: anchorOf(marker), operationKey, scope: 'sibling' })

  it('a Go route statement whose trailing comment carries a quote still binds its r.Use middleware', () => {
    const v = verify('@go-quoted', 'POST /api/quoted')
    assert.equal(v.verified && v.requiredRole, 'admin', JSON.stringify(v))
    assert.match(
      v.verified ? v.guardPattern : '',
      /r\.Use\(adminOnly\) -> internal\/web\/routes\.go:5/,
    )
  })

  it('a Go middleware factory call binds its constant through the parsed negated predicate guard', () => {
    const v = verify('@go-perm', 'DELETE /api/users/{id}')
    assert.equal(v.verified && v.requiredRole, 'permusersmanage', JSON.stringify(v))
  })

  it('branch-mounted, local-qualifier and init-statement Go guards fail closed', () => {
    for (const [marker, op] of [
      ['@go-branch-use', 'POST /api/branch'],
      ['@go-init', 'DELETE /api/init/{id}'],
      ['@go-local', 'DELETE /api/local/{id}'],
    ] as const)
      assert.equal(verify(marker, op).verified, false, marker)
  })

  it('a bare Python decorator binds; a trailing quoted comment does not hide it', () => {
    const v = verify('@py-bare', 'POST /api/x')
    assert.equal(v.verified && v.requiredRole, 'admin', JSON.stringify(v))
  })

  it('a factory-call decorator never binds the role its bare form would', () => {
    assert.equal(verify('@py-factory', 'POST /api/x').verified, false)
  })

  it('a literal-role call binds only as a parsed call, never spelled inside a string literal', () => {
    const asserted = verify('@py-asserted', 'POST /api/x')
    assert.equal(asserted.verified && asserted.requiredRole, 'admin', JSON.stringify(asserted))
    assert.equal(verify('@py-spelled', 'POST /api/x').verified, false)
  })
})
