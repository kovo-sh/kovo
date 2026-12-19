/**
 * Go handler-wrapper roles fail closed (QA 9f2b16c94 n3): a wrapper call's string-literal arguments (`"admin"`,
 * `"superuser"`) confer a role only when the wrapper's in-repo definition is a structural authorization gate over
 * them. Logging / metrics / description wrappers, unresolved (external) wrappers, input-validation early returns,
 * literals nested in a non-literal argument and ambiguous names never mark an unguarded handler as guarded; real
 * permission gates (deny branch, allow-then-fall-through-deny loop, forwarding alias to a gate method) still do.
 */
import assert from 'node:assert/strict'
import { after, test } from 'node:test'

import type { RepoSourceFile } from '../src/server/discovery/audit/data-access-obligations.ts'
import { collectGoRouteTable } from '../src/server/discovery/audit/policy-go-routes.ts'
import {
  openPolicySyntaxPhase,
  policySyntaxDeadlineAtMs,
  policySyntaxOf,
} from '../src/server/discovery/audit/policy-syntax-phase.ts'

const phase = openPolicySyntaxPhase('/', policySyntaxDeadlineAtMs())
after(() => phase.close())
const syntaxOf = policySyntaxOf(phase.source)

/** Test role vocabulary: an `Admin...` identifier or a quoted `"admin"` / `"superuser"` argument is privileged. */
const ROLES_OF = (ids: readonly string[], argText: string): string[] => [
  ...(ids.some(i => /^Admin/.test(i)) || /"admin"/.test(argText) ? ['admin'] : []),
  ...(/"superuser"/.test(argText) ? ['superadmin'] : []),
]
const LOWER_ROLE = (w: string): boolean => /^(?:Member|Viewer)$/.test(w)
const goFile = (rel: string, lines: readonly string[]): RepoSourceFile => ({
  rel,
  ext: '.go',
  text: lines.join('\n'),
})
/** `METHOD path symbol [roles]` of every resolved route of a router body plus extra (non-route) Go files. */
const routesOf = (
  body: readonly string[],
  defs: readonly string[] = [],
  extra: RepoSourceFile[] = [],
): string[] =>
  collectGoRouteTable(
    [
      goFile('cmd/handlers.go', [
        `package main`,
        ...defs,
        `func initHTTPHandlers(e *echo.Echo, a *App) {`,
        `\tg := e.Group("")`,
        ...body.map(l => `\t${l}`),
        `}`,
      ]),
      ...extra,
    ],
    syntaxOf,
    ROLES_OF,
    LOWER_ROLE,
  )
    .filter(b => b.resolved)
    .map(b => `${b.method} ${b.path} ${b.symbol} [${b.roles.join('|')}]`)
    .sort()

const LOGGED = [
  `func logged(h echo.HandlerFunc, label string) echo.HandlerFunc {`,
  `\treturn func(c echo.Context) error {`,
  `\t\tif label == "" {`,
  `\t\t\treturn h(c)`,
  `\t\t}`,
  `\t\tlog.Println(label)`,
  `\t\treturn h(c)`,
  `\t}`,
  `}`,
]
const PM_DENY = [
  `func pm(next echo.HandlerFunc, perms ...string) echo.HandlerFunc {`,
  `\treturn func(c echo.Context) error {`,
  `\t\tif !hasPerms(c, perms) {`,
  `\t\t\treturn echo.ErrForbidden`,
  `\t\t}`,
  `\t\treturn next(c)`,
  `\t}`,
  `}`,
]

test('wrapper roles: an in-repo logging wrapper carrying "admin" / "superuser" literals is not a guard', () => {
  const routes = routesOf(
    [
      `g.GET("/api/stats", logged(handleStats, "admin"))`,
      `g.GET("/api/report", logged(handleReport, "superuser"))`,
    ],
    LOGGED,
  )
  assert.deepEqual(routes, ['GET /api/report handleReport []', 'GET /api/stats handleStats []'])
})

test('wrapper roles: an unresolved (external) metrics / description wrapper never credits its literals', () => {
  const routes = routesOf([
    `g.GET("/api/stats", metrics.Instrument(handleStats, "admin"))`,
    `g.GET("/api/users", describe(handleUsers, "admin users listing", "superuser"))`,
  ])
  assert.deepEqual(routes, ['GET /api/stats handleStats []', 'GET /api/users handleUsers []'])
})

test('wrapper roles: an input-validation early return or a handler-invoking branch is no authorization gate', () => {
  const routes = routesOf(
    [`g.GET("/api/a", named(handleA, "admin"))`, `g.GET("/api/b", traced(handleB, "admin"))`],
    [
      `func named(h echo.HandlerFunc, name string) echo.HandlerFunc {`,
      `\tif name == "" {`,
      `\t\treturn nil`,
      `\t}`,
      `\treturn func(c echo.Context) error { return h(c) }`,
      `}`,
      `func traced(h http.HandlerFunc, span string) http.HandlerFunc {`,
      `\treturn func(w http.ResponseWriter, r *http.Request) {`,
      `\t\tif span == "" {`,
      `\t\t\th(w, r)`,
      `\t\t\treturn`,
      `\t\t}`,
      `\t\ttrace.Start(span)`,
      `\t\th(w, r)`,
      `\t}`,
      `}`,
    ],
  )
  assert.deepEqual(routes, ['GET /api/a handleA []', 'GET /api/b handleB []'])
})

test('wrapper roles: a literal nested inside a non-literal argument of a non-gate wrapper confers nothing', () => {
  const routes = routesOf([`g.GET("/api/stats", logged(handleStats, prefix + "admin"))`], LOGGED)
  assert.deepEqual(routes, ['GET /api/stats handleStats []'])
})

test('wrapper roles: an ambiguous wrapper name with any non-gate definition fails closed', () => {
  const routes = routesOf(
    [`g.DELETE("/api/items/:id", a.mw.Wrap(handleDelete, "admin"))`],
    [],
    [
      goFile('internal/auth/auth.go', [
        `package auth`,
        `func (o *Auth) Wrap(next echo.HandlerFunc, role string) echo.HandlerFunc {`,
        `\treturn func(c echo.Context) error {`,
        `\t\tif !o.has(c, role) {`,
        `\t\t\treturn echo.ErrForbidden`,
        `\t\t}`,
        `\t\treturn next(c)`,
        `\t}`,
        `}`,
      ]),
      goFile('internal/obs/obs.go', [
        `package obs`,
        `func (o *Obs) Wrap(next echo.HandlerFunc, label string) echo.HandlerFunc {`,
        `\treturn func(c echo.Context) error { o.count(label); return next(c) }`,
        `}`,
      ]),
    ],
  )
  assert.deepEqual(routes, ['DELETE /api/items/:id handleDelete []'])
})

test('wrapper roles: a real permission gate wrapper still guards its route with the literal role', () => {
  const routes = routesOf(
    [
      `g.DELETE("/api/items/:id", pm(handleDelete, "items:manage", "admin"))`,
      `g.GET("/api/items", pm(handleList, "items:read"))`,
      `g.PUT("/api/items/:id", perm(handleUpdate, "superuser"))`,
    ],
    [
      ...PM_DENY,
      `func perm(h http.HandlerFunc, role string) http.HandlerFunc {`,
      `\treturn func(w http.ResponseWriter, r *http.Request) {`,
      `\t\tif !can(r, role) {`,
      `\t\t\thttp.Error(w, "forbidden", http.StatusForbidden)`,
      `\t\t\treturn`,
      `\t\t}`,
      `\t\th(w, r)`,
      `\t}`,
      `}`,
    ],
  )
  assert.deepEqual(routes, [
    'DELETE /api/items/:id handleDelete [admin]',
    'GET /api/items handleList []',
    'PUT /api/items/:id handleUpdate [superadmin]',
  ])
})

test('wrapper roles: a local alias forwarding to an allow-loop gate method (pm := a.auth.Perm) still guards', () => {
  const routes = routesOf(
    [
      `pm := a.auth.Perm`,
      `g.DELETE("/api/lists/:id", pm(hasID(a.DeleteList), "lists:manage", "admin"))`,
    ],
    [],
    [
      goFile('internal/auth/auth.go', [
        `package auth`,
        `func (o *Auth) Perm(next echo.HandlerFunc, perms ...string) echo.HandlerFunc {`,
        `\treturn o.check(next, perms...)`,
        `}`,
        `func (o *Auth) check(next echo.HandlerFunc, perms ...string) echo.HandlerFunc {`,
        `\treturn func(c echo.Context) error {`,
        `\t\tu := o.user(c)`,
        `\t\tfor _, p := range perms {`,
        `\t\t\tif _, ok := u.PermissionsMap[p]; ok {`,
        `\t\t\t\treturn next(c)`,
        `\t\t\t}`,
        `\t\t}`,
        `\t\treturn echo.NewHTTPError(http.StatusForbidden, "denied")`,
        `\t}`,
        `}`,
      ]),
    ],
  )
  assert.deepEqual(routes, ['DELETE /api/lists/:id DeleteList [admin]'])
})

test('wrapper roles: a literal behind a local / package alias of a non-gate wrapper argument confers nothing', () => {
  const routes = routesOf(
    [
      `desc := describe("admin")`,
      `g.GET("/api/stats", instrument(desc, handleStats))`,
      `g.GET("/api/report", loggedN(handleReport, label, 2))`,
    ],
    [
      `var label = metrics.Name("superuser")`,
      `func loggedN(h echo.HandlerFunc, label string, n int) echo.HandlerFunc {`,
      `\treturn func(c echo.Context) error { log.Println(label, n); return h(c) }`,
      `}`,
    ],
  )
  assert.deepEqual(routes, ['GET /api/report handleReport []', 'GET /api/stats handleStats []'])
})

test('wrapper roles: a gate wrapper still credits a role literal resolved through a named variable', () => {
  const routes = routesOf(
    [`role := roleName("admin")`, `g.DELETE("/api/items/:id", guard(role, handleDelete))`],
    [
      `func guard(role string, next echo.HandlerFunc) echo.HandlerFunc {`,
      `\treturn func(c echo.Context) error {`,
      `\t\tif !has(c, role) {`,
      `\t\t\treturn echo.ErrForbidden`,
      `\t\t}`,
      `\t\treturn next(c)`,
      `\t}`,
      `}`,
    ],
  )
  assert.deepEqual(routes, ['DELETE /api/items/:id handleDelete [admin]'])
})
