/**
 * Cross-file boolean accessor getters + Go package-constant gate wrappers (hermetic, <5s):
 *
 *   - a plain property read in a deny branch (`if (!req.user.isAdminOrUp) return res.sendStatus(403)`) resolves the
 *     `get isAdminOrUp()` accessor declared in ANOTHER file (`models/User.js`) in both the role-operand analysis
 *     (`repoRoleAnalyzer` over a shared getter index) and the policy model (`whitebox_guard_premise`);
 *   - every getter is evaluated once through the run-scoped ledger: mutual (`a -> b -> a`) and self recursion
 *     terminate immediately and fail closed, and a dense getter graph (exponential path count) stays linear;
 *   - disagreeing duplicate getters and vacuous / non-role getters fail closed;
 *   - a Go gate wrapper whose permission is an imported package constant (`pm(hasID(a.X), auth.PermRolesManage)`)
 *     through a local wrapper alias (`pm := a.auth.Perm`) yields the opaque permission token through the shared
 *     wrapper check; a parameter / receiver member (`a.permX`) and a logging wrapper confer nothing.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import ts from 'typescript-v6'
import { verifyCamGuardAnchor } from '../src/server/discovery/audit/cam-guard-anchor-verifier.ts'
import { repoGetterRoles } from '../src/server/discovery/audit/cam-guard-repo-getters.ts'
import {
  getterLedger,
  repoRoleAnalyzer,
  roleAnalyzer,
  type GetterIndex,
  type RoleAnalyzer,
} from '../src/server/discovery/audit/cam-guard-role-operands.ts'
import {
  extractPolicyModel,
  type PolicyModel,
} from '../src/server/discovery/audit/policy-model-extractor.ts'
import { cpuTimed } from './helpers/cpu-time.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type Files = Readonly<Record<string, readonly string[]>>
const CONTROLLER = 'server/controllers/users.ts'
const controller = (read: string): string[] => [
  "import { Router } from 'express'",
  'const router = Router()',
  "router.post('/api/users/role', updateRole)",
  'export async function updateRole(req, res) {',
  `  if (!req.user.${read}) return res.sendStatus(403)`,
  '  return res.json(await store.update(req.body))',
  '}',
]
const USER_MODEL = [
  'class User {',
  "  get isRoot() { return this.type === 'root' }",
  "  get isAdmin() { return this.type === 'admin' }",
  '  get isAdminOrUp() { return this.isAdmin || this.isRoot }',
  '}',
  'module.exports = User',
]
const textOf = (files: Files) =>
  Object.entries(files).map(([rel, lines]) => ({ rel, text: lines.join('\n') }))
const modelOf = (files: Files): PolicyModel =>
  extractPolicyModel({
    index: {
      files: textOf(files).map(f => ({ ...f, ext: f.rel.slice(f.rel.lastIndexOf('.')) })),
      truncated: false,
      bytesRead: 0,
    },
    env: {},
  })
const premiseRoles = (m: PolicyModel, hint: string): string[][] =>
  m.rolePremises
    .filter(p => p.kind === 'whitebox_guard_premise' && p.operationHint === hint)
    .map(p => [...p.requiredRoles])
const sorted = (xs: readonly string[]): string[] => [...xs].sort()

/** Requirement of the controller's deny branch through a getter index shared by analyzers of every file. */
function controllerRequirement(files: Files) {
  const analyzers = new Map<string, RoleAnalyzer>()
  const index: GetterIndex = {
    candidates: name => [...analyzers.values()].flatMap(a => a.getterGuards(name)),
    ledger: getterLedger(),
  }
  const imports = { importedGuard: () => undefined }
  let ctrl: ts.SourceFile | undefined
  for (const { rel, text } of textOf(files)) {
    const sf = ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, true)
    if (rel === CONTROLLER) ctrl = sf
    analyzers.set(rel, repoRoleAnalyzer(sf, imports, index))
  }
  const fn = ctrl!.statements.find(ts.isFunctionDeclaration)!
  const branch = fn.body!.statements.find(ts.isIfStatement)!
  const ra = analyzers.get(CONTROLLER)!
  const fileOnly = roleAnalyzer(ctrl!, new Set(), imports)
  return {
    repo: ra.branchRequirement(branch, ra.rootScope(fn.body!)),
    fileOnly: fileOnly.branchRequirement(branch, fileOnly.rootScope(fn.body!)),
  }
}

describe('cross-file boolean accessor getters', () => {
  const files: Files = {
    [CONTROLLER]: controller('isAdminOrUp'),
    'server/models/User.js': USER_MODEL,
  }

  it('role operands resolve a getter declared in another file (the file-only analyzer sees none)', () => {
    const { repo, fileOnly } = controllerRequirement(files)
    assert.deepEqual(sorted(repo!.roles), ['admin', 'root'])
    assert.equal(repo!.entity, false)
    assert.deepEqual(fileOnly!.roles, [])
  })

  it('the policy model emits the getter requirement as a whitebox_guard_premise', () => {
    const canonical: Files = {
      [CONTROLLER]: controller('isAdminOrUp'),
      'server/models/User.js': USER_MODEL.map(l => l.replace("'root'", "'superadmin'")),
    }
    assert.deepEqual(premiseRoles(modelOf(canonical), 'POST /api/users/role'), [
      ['superadmin', 'admin'],
    ])
    assert.deepEqual(
      premiseRoles(modelOf({ [CONTROLLER]: files[CONTROLLER]! }), 'POST /api/users/role'),
      [],
    )
  })

  it('an opaque getter constant outside the role ladder is never aliased to a tier (pmr-641f8512cebd)', () => {
    // `this.type === 'root'` stays an opaque constant: the allow-set veto drops the whole set, no guessed superadmin.
    assert.deepEqual(sorted(repoGetterRoles(textOf(files))('isAdminOrUp')), ['admin', 'root'])
    assert.deepEqual(premiseRoles(modelOf(files), 'POST /api/users/role'), [])
  })

  it('mutual and self recursion across files terminate in <100ms and fail closed', () => {
    const cyclic: Files = {
      [CONTROLLER]: controller('isA'),
      'server/models/A.js': ["class A { get isA() { return this.isB && this.type === 'admin' } }"],
      'server/models/B.js': ['class B { get isB() { return this.isA } }'],
      'server/models/C.js': ['class C { get isSelf() { return this.isSelf } }'],
    }
    const { cpuMs } = cpuTimed(() => {
      const roles = repoGetterRoles(textOf(cyclic))
      assert.deepEqual(roles('isA'), [])
      assert.deepEqual(roles('isB'), [])
      assert.deepEqual(roles('isSelf'), [])
      assert.deepEqual(controllerRequirement(cyclic).repo!.roles, [])
    })
    assert.ok(cpuMs < 100, `cycle resolution took ${cpuMs}ms CPU`)
    assert.deepEqual(premiseRoles(modelOf(cyclic), 'POST /api/users/role'), [])
  })

  it('a dense getter graph (every getter reads every other, one per file) is evaluated once per getter', () => {
    const n = 16
    const names = Array.from({ length: n }, (_, i) => `isG${i}`)
    const dense: Files = Object.fromEntries(
      names.map((g, i) => [
        `server/models/G${i}.js`,
        [
          `class G${i} { get ${g}() { return ${names.map(o => `this.${o}`).join(' && ')} && this.type === 'admin' } }`,
        ],
      ]),
    )
    const { cpuMs } = cpuTimed(() => assert.deepEqual(repoGetterRoles(textOf(dense))('isG0'), []))
    assert.ok(cpuMs < 1000, `dense graph took ${cpuMs}ms CPU`)
  })

  it('disagreeing duplicates and vacuous / non-role getters fail closed', () => {
    const dup: Files = {
      [CONTROLLER]: controller('isAdminOrUp'),
      'server/models/User.js': USER_MODEL,
      'server/models/Org.js': [
        "class Org { get isAdminOrUp() { return this.plan === 'pro' || this.plan === 'free' } }",
      ],
    }
    const vacuous: Files = {
      [CONTROLLER]: controller('isAdminOrUp'),
      'server/models/User.js': ['class User { get isAdminOrUp() { return true } }'],
    }
    const dynamic: Files = {
      [CONTROLLER]: controller('isAdminOrUp'),
      'server/models/User.js': ['class User { get isAdminOrUp() { return this.flags.enabled } }'],
    }
    for (const fs of [dup, vacuous, dynamic]) {
      assert.deepEqual(repoGetterRoles(textOf(fs))('isAdminOrUp'), [])
      assert.deepEqual(controllerRequirement(fs).repo!.roles, [])
      assert.deepEqual(premiseRoles(modelOf(fs), 'POST /api/users/role'), [])
    }
  })
})

// ---- Go package-constant gate wrappers --------------------------------------------------------------------------

const roots: string[] = []
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})
function repoOf(files: Files): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-go-pkg-const-gate-'))
  roots.push(root)
  for (const [rel, lines] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), `${lines.join('\n')}\n`, 'utf8')
  }
  return root
}
const ROUTER = 'cmd/handlers.go'
const GO: Files = {
  [ROUTER]: [
    'package main',
    'import (',
    '\t"example.com/app/internal/auth"',
    ')',
    'func initHTTPHandlers(e *echo.Echo, a *App) {',
    '\tpm := a.auth.Perm',
    '\tg := e.Group("")',
    '\tg.PUT("/api/users/roles/:id", pm(hasID(a.UpdateUserRole), auth.PermRolesManage)) // @const',
    '\tg.GET("/api/users/logs", logged(a.GetLogs, auth.PermRolesManage)) // @logged',
    '\tg.DELETE("/api/users/:id", pm(hasID(a.DeleteUser), a.permDelete)) // @param',
    '}',
    'func logged(h echo.HandlerFunc, label string) echo.HandlerFunc {',
    '\treturn func(c echo.Context) error {',
    '\t\tlog.Println(label)',
    '\t\treturn h(c)',
    '\t}',
    '}',
  ],
  'cmd/users.go': [
    'package main',
    'func (a *App) UpdateUserRole(c echo.Context) error {',
    '\treturn a.core.UpdateUserRole(c.Param("id"))',
    '}',
    'func (a *App) GetLogs(c echo.Context) error {',
    '\treturn a.core.Logs()',
    '}',
    'func (a *App) DeleteUser(c echo.Context) error {',
    '\treturn a.core.DeleteUser(c.Param("id"))',
    '}',
  ],
  'internal/auth/auth.go': [
    'package auth',
    'const PermRolesManage = "roles:manage"',
    'func (o *Auth) Perm(next echo.HandlerFunc, perms ...string) echo.HandlerFunc {',
    '\treturn func(c echo.Context) error {',
    '\t\tif !o.hasPerms(c, perms) {',
    '\t\t\treturn echo.ErrForbidden',
    '\t\t}',
    '\t\treturn next(c)',
    '\t}',
    '}',
  ],
}

describe('Go gate wrapper: imported package constant through a local wrapper alias', () => {
  const root = repoOf(GO)
  const at = (marker: string): number => GO[ROUTER]!.findIndex(l => l.includes(marker)) + 1
  const verify = (marker: string, operationKey: string) =>
    verifyCamGuardAnchor(root, { anchor: `${ROUTER}:${at(marker)}`, operationKey })

  it('the shared wrapper check verifies the package constant as the opaque permission token', () => {
    const v = verify('@const', 'PUT /api/users/roles/7')
    assert.equal(v.verified && v.requiredRole, 'permrolesmanage', JSON.stringify(v))
  })

  it('fails closed: a logging wrapper and a parameter / receiver member confer nothing', () => {
    for (const [marker, op] of [
      ['@logged', 'GET /api/users/logs'],
      ['@param', 'DELETE /api/users/7'],
    ] as const) {
      const v = verify(marker, op)
      assert.equal(v.verified, false, `${marker}: ${JSON.stringify(v)}`)
    }
  })
})
