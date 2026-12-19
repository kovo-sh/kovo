/**
 * Polyglot guard linkage of handler wrappers and decorator factories (hermetic, <5s): a Go route whose handler slot is
 * an in-repo wrapper `pm(models.PermX, handleX)` binds the constant through the wrapper's parsed negated predicate
 * guard, and a parameterized Python decorator `@has_journal_role("editor")` binds the literal through its factory's
 * wrapper guard. Fail closed (0 FP): a non-gating or handler-first wrapper, a plain handler in the slot, a
 * non-denying or non-literal factory, and an out-of-repo factory never verify.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import { verifyCamGuardAnchor } from '../src/server/discovery/audit/cam-guard-anchor-verifier.ts'

const goWrapper = (name: string, body: readonly string[]): string[] => [
  `func ${name}(p models.Permission, next echo.HandlerFunc) echo.HandlerFunc {`,
  '\treturn func(c echo.Context) error {',
  '\t\tu := c.Get("user").(*models.User)',
  ...body.map(l => `\t\t${l}`),
  '\t}',
  '}',
]
const DENY = [
  'if !u.HasPerm(p) {',
  '\treturn echo.NewHTTPError(http.StatusForbidden, "denied")',
  '}',
]

const pyFactory = (name: string, arm: string): string[] => [
  `def ${name}(role):`,
  '    def decorator(func):',
  '        @wraps(func)',
  '        def wrapper(request, *args, **kwargs):',
  '            if not request.user.has_role(request.journal, role):',
  `                ${arm}`,
  '            return func(request, *args, **kwargs)',
  '',
  '        return wrapper',
  '',
  '    return decorator',
  '',
]

const pyView = (decorator: string, marker: string): string[] => [
  decorator,
  `def view_${marker.slice(4).replaceAll('-', '_')}(request):  # ${marker}`,
  '    return render(request, "a.html")',
  '',
]

const FILES: Readonly<Record<string, readonly string[]>> = {
  'cmd/handlers.go': [
    'package main',
    ...goWrapper('pm', [...DENY, 'return next(c)']),
    ...goWrapper('logged', ['log.Println(u, p)', 'return next(c)']),
    ...goWrapper('early', ['_ = next(c)', ...DENY, 'return nil']),
    'func dropped(p models.Permission, next echo.HandlerFunc) echo.HandlerFunc {',
    '\treturn func(c echo.Context) error {',
    '\t\tif !auth.HasPerm(p) {',
    '\t\t\treturn echo.NewHTTPError(http.StatusForbidden, "denied")',
    '\t\t}',
    '\t\treturn c.String(http.StatusOK, "ok")',
    '\t}',
    '}',
    'func handleGetLists(c echo.Context) error {',
    '\tu := c.Get("user").(*models.User)',
    ...DENY.map(l => `\t${l}`.replace('(p)', '(models.PermListsManage)')),
    '\treturn c.JSON(http.StatusOK, lists)',
    '}',
    'func Routes(g *echo.Group) {',
    '\tg.GET("/api/lists", pm(models.PermListsManage, handleGetLists)) // @go-wrap',
    '\tg.GET("/api/logged", logged(models.PermListsManage, handleGetLists)) // @go-logged',
    '\tg.GET("/api/early", early(models.PermListsManage, handleGetLists)) // @go-early',
    '\tg.GET("/api/dropped", dropped(models.PermListsManage, handleGetLists)) // @go-dropped',
    '\tg.GET("/api/swapped", pm(handleGetLists, models.PermListsManage)) // @go-swapped',
    '\tg.GET("/api/plain", handleGetLists) // @go-plain',
    '}',
  ],
  'models/perms.go': [
    'package models',
    'func (u *User) HasPerm(p Permission) bool {',
    '\t_, ok := u.PermissionsMap[p]',
    '\treturn ok',
    '}',
  ],
  'security/decorators.py': [
    'from functools import wraps',
    '',
    '',
    ...pyFactory('has_journal_role', 'raise PermissionDenied'),
    ...pyFactory('logged_journal_role', 'log.info("denied")'),
  ],
  'core/models.py': [
    'class Account(models.Model):',
    '    def has_role(self, journal, role):',
    '        return self.role_in(journal) == role',
    '',
  ],
  'review/views.py': [
    'from security.decorators import has_journal_role, logged_journal_role',
    'from django.contrib.auth.decorators import permission_required, user_passes_test',
    '',
    '',
    ...pyView('@has_journal_role("editor")', '@py-factory'),
    ...pyView('@logged_journal_role("editor")', '@py-logged'),
    ...pyView('@has_journal_role(EDITOR_ROLE)', '@py-nonliteral'),
    ...pyView('@permission_required("editor")', '@py-external'),
    ...pyView('@user_passes_test(lambda u: u.is_staff)', '@py-lambda'),
  ],
}

const roots: string[] = []
after(() => {
  for (const root of roots) rmSync(root, { recursive: true, force: true })
})

function repo(): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-go-wrapper-py-factory-'))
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

describe('Go handler wrappers and parameterized Python decorators bind through the syntax IR', () => {
  const root = repo()
  const verify = (marker: string, operationKey: string) =>
    verifyCamGuardAnchor(root, { anchor: anchorOf(marker), operationKey, scope: 'sibling' })

  it('a Go handler-slot wrapper pm(models.PermX, handler) binds its constant through the wrapper guard', () => {
    const v = verify('@go-wrap', 'GET /api/lists')
    assert.equal(v.verified && v.requiredRole, 'permlistsmanage', JSON.stringify(v))
    assert.ok(v.verified && v.guardPattern.includes('-> cmd/handlers.go:'), JSON.stringify(v))
  })

  it('a Go wrapper binds (target scope) only the route statement it sits in', () => {
    const target = (operationKey: string) =>
      verifyCamGuardAnchor(root, { anchor: anchorOf('@go-wrap'), operationKey, scope: 'target' })
    const v = target('GET /api/lists')
    assert.equal(v.verified && v.requiredRole, 'permlistsmanage', JSON.stringify(v))
    assert.equal(target('GET /api/other').verified, false)
  })

  it('non-gating, handler-before-guard, handler-dropping, handler-first wrappers and a plain handler fail closed', () => {
    for (const [marker, op] of [
      ['@go-logged', 'GET /api/logged'],
      ['@go-early', 'GET /api/early'],
      ['@go-dropped', 'GET /api/dropped'],
      ['@go-swapped', 'GET /api/swapped'],
      ['@go-plain', 'GET /api/plain'],
    ] as const) {
      const v = verify(marker, op)
      assert.equal(v.verified, false, `${marker}: ${JSON.stringify(v)}`)
    }
  })

  it('a parameterized Python decorator factory binds its literal through the wrapper guard', () => {
    const v = verify('@py-factory', 'POST /review/x')
    assert.equal(v.verified && v.requiredRole, 'editor', JSON.stringify(v))
    assert.ok(v.verified && v.guardPattern.includes('security/decorators.py:'), JSON.stringify(v))
  })

  it('non-denying, non-literal and out-of-repo decorator factories fail closed', () => {
    for (const marker of ['@py-logged', '@py-nonliteral', '@py-external', '@py-lambda']) {
      const v = verify(marker, 'POST /review/x')
      assert.equal(v.verified, false, `${marker}: ${JSON.stringify(v)}`)
    }
  })
})
