/**
 * Go capability guards fail closed on unlowered syntax (hermetic, <5s). Go `switch` / `select` lower to an `Opaque`
 * statement and a tree-sitter `ERROR` subtree to an `Opaque` statement plus a parse-error span; no IR walk sees inside
 * either, so each may hide an exit, a continuation call or a rebinding:
 *
 *   - capability-flag middleware factory: an unlowered region before or inside the deny `if` (a continuation call in a
 *     `switch` / `select` arm, a `switch` in the deny branch, a parse error) never verifies;
 *   - route receiver: an unlowered statement between `R.Use(..)` and the route may rebind `R`;
 *   - gate wrapper through a function-local alias: an unlowered statement before the route may rebind the alias.
 *   - held predicate (`func (r Role) Can(p) bool`): a parse error inside its body attests nothing.
 *
 * Recall twins: an unlowered statement strictly AFTER the guard (or before the `Use`, or with a wrapper reached through
 * no local alias) still verifies.
 */
import assert from 'node:assert/strict'
import { after, describe, it } from 'node:test'
import {
  capabilitySourceIndexOf,
  goCapabilityRouteGuards,
  goRouteCapabilityHits,
  type GoCapabilityContext,
} from '../src/server/discovery/audit/cam-guard-go-capability.ts'
import type { RepoSourceFile } from '../src/server/discovery/audit/data-access-obligations.ts'
import {
  openPolicySyntaxPhase,
  policySyntaxDeadlineAtMs,
  policySyntaxOf,
  syntaxFileOf,
} from '../src/server/discovery/audit/policy-syntax-phase.ts'

const phase = openPolicySyntaxPhase(process.cwd(), policySyntaxDeadlineAtMs())
after(() => phase.close())

type Files = Readonly<Record<string, readonly string[]>>
const repoFiles = (files: Files): RepoSourceFile[] =>
  Object.entries(files).map(([rel, lines]) => ({
    rel,
    ext: rel.slice(rel.lastIndexOf('.')),
    text: lines.join('\n'),
  }))
const contextOf = (files: Files): GoCapabilityContext => ({
  ...capabilitySourceIndexOf(repoFiles(files)),
  syntax: phase.source,
  irOf: (rel, lines) => {
    const sf = syntaxFileOf(phase.source, rel, lines.join('\n'))
    return sf.kind === 'parsed' ? sf : null
  },
})

/** A middleware factory `name(perm)` whose request closure runs `body` before `next.ServeHTTP(w, r)`. */
const factory = (name: string, body: readonly string[]): string[] => [
  `func ${name}(perm db.Permission) mux.MiddlewareFunc {`,
  '\treturn func(next http.Handler) http.Handler {',
  '\t\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {',
  ...[...body, 'next.ServeHTTP(w, r)'].map(l => `\t\t\t${l}`),
  '\t\t})',
  '\t}',
  '}',
  '',
]
const ROLE = 'myRole := roleOf(r)'
const deny = (exit: readonly string[] = ['w.WriteHeader(403)', 'return']): string[] => [
  'if !myRole.Can(perm) {',
  ...exit.map(l => `\t${l}`),
  '}',
]
/** A `switch` whose `OPTIONS` arm passes straight through to the continuation. */
const SWITCH_PASS = [
  'switch r.Method {',
  'case "OPTIONS":',
  '\tnext.ServeHTTP(w, r)',
  '\treturn',
  '}',
]
const PARSE_ERROR = 'x := := 1'

const MIDDLEWARE: readonly string[] = [
  'package projects',
  '',
  ...factory('Clean', [ROLE, ...deny()]),
  ...factory('SwitchBefore', [ROLE, ...SWITCH_PASS, ...deny()]),
  ...factory('SelectBefore', [
    ROLE,
    'select {',
    'case <-r.Context().Done():',
    '\tnext.ServeHTTP(w, r)',
    '\treturn',
    'default:',
    '}',
    ...deny(),
  ]),
  ...factory('SwitchInDeny', [
    ROLE,
    ...deny([
      ...SWITCH_PASS.map(l => l.replace('return', 'log.Println(r)')),
      'w.WriteHeader(403)',
      'return',
    ]),
  ]),
  ...factory('ErrorBefore', [ROLE, PARSE_ERROR, ...deny()]),
  ...factory('ErrorInDeny', [ROLE, ...deny([PARSE_ERROR, 'w.WriteHeader(403)', 'return'])]),
  ...factory('SwitchAfter', [
    ROLE,
    ...deny(),
    'switch r.Method {',
    'case "GET":',
    '\tlog.Println(r)',
    '}',
  ]),
]

const PERMS: readonly string[] = [
  'package db',
  '',
  'func (r Role) Can(p Permission) bool {',
  '\treturn (rolePermissions[r] & p) == p',
  '}',
]

/** One subrouter block per case: `<name>API.Use(<Factory>(db.CanManage))`, `extra`, then the marked registration. */
const block = (
  name: string,
  mw: string,
  extra: readonly string[] = [],
  pre: readonly string[] = [],
): string[] => [
  `\t${name}API := r.PathPrefix("/${name}").Subrouter()`,
  ...pre.map(l => `\t${l}`),
  `\t${name}API.Use(projects.${mw}(db.CanManage))`,
  ...extra.map(l => `\t${l}`),
  `\t${name}API.Methods("PUT").HandlerFunc(projects.Update${name}) // @${name}`,
]
const ROUTER: readonly string[] = [
  'package api',
  '',
  'func Route(store db.Store) *mux.Router {',
  '\tr := mux.NewRouter()',
  ...block('clean', 'Clean'),
  ...block('switchBefore', 'SwitchBefore'),
  ...block('selectBefore', 'SelectBefore'),
  ...block('switchInDeny', 'SwitchInDeny'),
  ...block('errorBefore', 'ErrorBefore'),
  ...block('errorInDeny', 'ErrorInDeny'),
  ...block('switchAfter', 'SwitchAfter'),
  ...block('switchRebound', 'Clean', [
    'switch store.Mode {',
    'case "alt":',
    '\tswitchReboundAPI = r.PathPrefix("/alt").Subrouter()',
    '}',
  ]),
  ...block('errorRebound', 'Clean', [PARSE_ERROR]),
  ...block(
    'switchBeforeUse',
    'Clean',
    [],
    [
      'switch store.Mode {',
      'case "alt":',
      '\tswitchBeforeUseAPI = r.PathPrefix("/alt").Subrouter()',
      '}',
    ],
  ),
  '\treturn r',
  '}',
  '',
]

const FILES: Files = {
  'api/router.go': ROUTER,
  'projects/mw.go': MIDDLEWARE,
  'db/perms.go': PERMS,
}

/** Gate wrapper routes: `pm := a.auth.Perm` aliased (or called directly) with `pre` before the registrations. */
const wrapperRouter = (pre: readonly string[], post: readonly string[] = []): string[] => [
  'package main',
  'import (',
  '\t"example.com/app/internal/auth"',
  ')',
  'func initHTTPHandlers(e *echo.Echo, a *App, mode string) {',
  '\tpm := a.auth.Perm',
  ...pre.map(l => `\t${l}`),
  '\te.PUT("/api/users/roles/:id", pm(a.UpdateUserRole, auth.PermRolesManage)) // @alias',
  '\te.PUT("/api/users/name/:id", a.auth.Perm(a.UpdateUserName, auth.PermRolesManage)) // @direct',
  ...post.map(l => `\t${l}`),
  '}',
]
const AUTH: readonly string[] = [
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
]
const LOGGED: readonly string[] = [
  'package main',
  'func logged(h echo.HandlerFunc, label string) echo.HandlerFunc {',
  '\treturn func(c echo.Context) error {',
  '\t\tlog.Println(label)',
  '\t\treturn h(c)',
  '\t}',
  '}',
]
const SWITCH_REBIND = ['switch mode {', 'case "dev":', '\tpm = logged', '}']

const rolesIn = (files: Files, marker: string, method = 'PUT'): string[] => {
  const [rel, lines] = Object.entries(files).find(([, ls]) =>
    ls.some(l => l.endsWith(`@${marker}`)),
  )!
  const line = lines.findIndex(l => l.endsWith(`@${marker}`)) + 1
  return goRouteCapabilityHits(contextOf(files), { rel, lines }, line, method).flatMap(h => h.roles)
}

describe('Go capability-flag middleware: unlowered syntax fails closed', () => {
  it('a switch / select / parse error before or inside the deny `if` never verifies (0 FP)', () => {
    for (const marker of [
      'switchBefore',
      'selectBefore',
      'switchInDeny',
      'errorBefore',
      'errorInDeny',
    ])
      assert.deepEqual(rolesIn(FILES, marker), [], marker)
  })

  it('recall: a clean factory and an unlowered statement strictly after the guard still verify', () => {
    for (const marker of ['clean', 'switchAfter'])
      assert.deepEqual(rolesIn(FILES, marker), ['canmanage'], marker)
  })

  it('an unlowered statement between `R.Use(..)` and the route may rebind the receiver: fail closed', () => {
    assert.deepEqual(rolesIn(FILES, 'switchRebound'), [])
    assert.deepEqual(rolesIn(FILES, 'errorRebound'), [])
  })

  it('recall: an unlowered statement before the `Use` leaves it attached', () => {
    assert.deepEqual(rolesIn(FILES, 'switchBeforeUse'), ['canmanage'])
  })

  it('the producer binds exactly the verifier-verified registrations', () => {
    const files = repoFiles(FILES)
    const names = [
      'clean',
      'switchAfter',
      'switchBefore',
      'switchInDeny',
      'errorBefore',
      'switchRebound',
    ]
    const units = names.map(n => ({ name: `Update${n}`, lang: 'go', routeHint: `PUT /${n}` }))
    const guards = goCapabilityRouteGuards(
      units,
      files,
      policySyntaxOf(phase.source),
      capabilitySourceIndexOf(files),
    )
    const bound = Object.fromEntries(
      units.map(u => [u.name, (guards.get(u) ?? []).flatMap(g => g.roles)]),
    )
    assert.deepEqual(bound, {
      Updateclean: ['canmanage'],
      UpdateswitchAfter: ['canmanage'],
      UpdateswitchBefore: [],
      UpdateswitchInDeny: [],
      UpdateerrorBefore: [],
      UpdateswitchRebound: [],
    })
  })
})

describe('Go gate wrapper: unlowered syntax before a local-alias route fails closed', () => {
  const filesWith = (router: readonly string[]): Files => ({
    'cmd/handlers.go': router,
    'cmd/logged.go': LOGGED,
    'internal/auth/auth.go': AUTH,
  })

  it('baseline: the aliased and the direct wrapper both verify', () => {
    const files = filesWith(wrapperRouter([]))
    assert.deepEqual(rolesIn(files, 'alias'), ['permrolesmanage'])
    assert.deepEqual(rolesIn(files, 'direct'), ['permrolesmanage'])
  })

  it('a switch that may rebind the alias fails the aliased route closed; the direct route keeps recall', () => {
    const files = filesWith(wrapperRouter(SWITCH_REBIND))
    assert.deepEqual(rolesIn(files, 'alias'), [])
    assert.deepEqual(rolesIn(files, 'direct'), ['permrolesmanage'])
  })

  it('a parse error before the route fails every wrapper route closed', () => {
    const files = filesWith(wrapperRouter([PARSE_ERROR]))
    assert.deepEqual(rolesIn(files, 'alias'), [])
    assert.deepEqual(rolesIn(files, 'direct'), [])
  })

  it('recall: a switch strictly after the routes leaves the alias verified', () => {
    const files = filesWith(wrapperRouter([], SWITCH_REBIND))
    assert.deepEqual(rolesIn(files, 'alias'), ['permrolesmanage'])
  })
})

describe('Go capability predicate: unlowered syntax inside the held test fails closed', () => {
  const withPerms = (perms: readonly string[]): Files => ({ ...FILES, 'db/perms.go': perms })
  const canWith = (inner: readonly string[], after: readonly string[] = []): string[] => [
    'package db',
    '',
    'func (r Role) Can(p Permission) bool {',
    ...inner.map(l => `\t${l}`),
    '\treturn (rolePermissions[r] & p) == p',
    '}',
    ...after,
  ]

  it('a parse error inside the predicate attests nothing (0 FP)', () => {
    assert.deepEqual(rolesIn(withPerms(canWith([PARSE_ERROR])), 'clean'), [])
  })

  it('recall: a parse error outside the predicate leaves it a held test', () => {
    assert.deepEqual(rolesIn(withPerms(canWith([], ['', PARSE_ERROR])), 'clean'), ['canmanage'])
  })
})
