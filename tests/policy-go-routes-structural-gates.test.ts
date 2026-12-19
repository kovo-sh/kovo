/**
 * Go route middleware roles go through ONE gate-verified literal view (QA 365d135ed n7): a string literal (`"admin"`,
 * `"superuser"`) in ANY middleware position (`Use`, `With`, group / route middleware arguments, local aliases) or
 * handler wrapper confers a role only when the middleware / wrapper resolves to a verified in-repo authorization gate.
 * Logging / metrics / label middleware and unresolved (external) middleware fail closed; a verified middleware factory
 * (`requireRole("admin")` returning `func(next http.Handler) http.Handler`) and a gate wrapper `pm(h, "perm")` still
 * guard. Identifier roles (callee names, `models.RoleAdmin` operands) are untouched by the literal view.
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

/** Test role vocabulary: an `Admin...` identifier or an `admin` / `superuser` argument token is privileged. */
const ROLES_OF = (ids: readonly string[], argText: string): string[] => [
  ...(ids.some(i => /^Admin/.test(i)) || /\badmin\b|RoleAdmin/.test(argText) ? ['admin'] : []),
  ...(/\bsuperuser\b/.test(argText) ? ['superadmin'] : []),
]
const LOWER_ROLE = (w: string): boolean => /^(?:Member|Viewer)$/.test(w)
const goFile = (rel: string, lines: readonly string[]): RepoSourceFile => ({
  rel,
  ext: '.go',
  text: lines.join('\n'),
})
/** `METHOD path symbol [roles]` of every resolved route of a chi router body plus in-file definitions. */
const routesOf = (body: readonly string[], defs: readonly string[] = []): string[] =>
  collectGoRouteTable(
    [
      goFile('cmd/routes.go', [
        `package main`,
        ...defs,
        `func routes(r chi.Router) {`,
        ...body.map(l => `\t${l}`),
        `}`,
      ]),
    ],
    syntaxOf,
    ROLES_OF,
    LOWER_ROLE,
  )
    .filter(b => b.resolved)
    .map(b => `${b.method} ${b.path} ${b.symbol} [${b.roles.join('|')}]`)
    .sort()

/** Non-gate middleware factories: they log / count their label and always call through. */
const OBSERVERS = [
  `func logger(label string) func(http.Handler) http.Handler {`,
  `\treturn func(next http.Handler) http.Handler {`,
  `\t\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {`,
  `\t\t\tif label != "" {`,
  `\t\t\t\tlog.Println(label)`,
  `\t\t\t}`,
  `\t\t\tnext.ServeHTTP(w, r)`,
  `\t\t})`,
  `\t}`,
  `}`,
  `func metrics(name string) func(http.Handler) http.Handler {`,
  `\treturn func(next http.Handler) http.Handler {`,
  `\t\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {`,
  `\t\t\tcount(name)`,
  `\t\t\tnext.ServeHTTP(w, r)`,
  `\t\t})`,
  `\t}`,
  `}`,
]
/** A verified middleware factory: denies unless the request holds the factory's role. */
const REQUIRE_ROLE = [
  `func requireRole(role string) func(http.Handler) http.Handler {`,
  `\treturn func(next http.Handler) http.Handler {`,
  `\t\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {`,
  `\t\t\tif !hasRole(r, role) {`,
  `\t\t\t\thttp.Error(w, "forbidden", http.StatusForbidden)`,
  `\t\t\t\treturn`,
  `\t\t\t}`,
  `\t\t\tnext.ServeHTTP(w, r)`,
  `\t\t})`,
  `\t}`,
  `}`,
]

test('structural gates: Use / With / group middleware carrying privileged literals but never gating is no guard', () => {
  const routes = routesOf(
    [
      `r.Use(logger("admin"))`,
      `r.Get("/api/stats", handleStats)`,
      `r.With(metrics("superuser")).Get("/api/report", handleReport)`,
      `r.Route("/api/audit", func(r chi.Router) {`,
      `\tr.Use(logger("superuser"))`,
      `\tr.Get("/", handleAudit)`,
      `})`,
    ],
    OBSERVERS,
  )
  assert.deepEqual(routes, [
    'GET /api/audit handleAudit []',
    'GET /api/report handleReport []',
    'GET /api/stats handleStats []',
  ])
})

test('structural gates: unresolved (external) middleware, route arguments and aliases never credit literals', () => {
  const routes = routesOf([
    `tag := otel.Label("admin")`,
    `r.With(tag).Delete("/api/items/{id}", handleDelete)`,
    `r.With(middleware.Describe("superuser")).Put("/api/items/{id}", handleUpdate)`,
    `r.Group(func(r chi.Router) {`,
    `\tr.Use(prom.Instrument("admin"))`,
    `\tr.Post("/api/items", handleCreate)`,
    `})`,
  ])
  assert.deepEqual(routes, [
    'DELETE /api/items/{id} handleDelete []',
    'POST /api/items handleCreate []',
    'PUT /api/items/{id} handleUpdate []',
  ])
})

test('structural gates: a verified in-repo middleware factory still guards via Use / With / alias', () => {
  const routes = routesOf(
    [
      `adminOnly := requireRole("admin")`,
      `r.With(adminOnly).Delete("/api/items/{id}", handleDelete)`,
      `r.With(requireRole("superuser")).Put("/api/items/{id}", handleUpdate)`,
      `r.Group(func(r chi.Router) {`,
      `\tr.Use(requireRole("admin"))`,
      `\tr.Post("/api/items", handleCreate)`,
      `})`,
      `r.Get("/api/items", handleList)`,
    ],
    REQUIRE_ROLE,
  )
  assert.deepEqual(routes, [
    'DELETE /api/items/{id} handleDelete [admin]',
    'GET /api/items handleList []',
    'POST /api/items handleCreate [admin]',
    'PUT /api/items/{id} handleUpdate [superadmin]',
  ])
})

test('structural gates: a gate wrapper pm(h, "perm") still guards; identifier role operands are untouched', () => {
  const routes = routesOf(
    [
      `r.Delete("/api/lists/{id}", pm(handleDelete, "lists:manage", "admin"))`,
      `r.With(logger(models.RoleAdmin)).Put("/api/lists/{id}", handleUpdate)`,
    ],
    [
      ...OBSERVERS,
      `func pm(next http.HandlerFunc, perms ...string) http.HandlerFunc {`,
      `\treturn func(w http.ResponseWriter, r *http.Request) {`,
      `\t\tif !hasPerms(r, perms) {`,
      `\t\t\thttp.Error(w, "forbidden", http.StatusForbidden)`,
      `\t\t\treturn`,
      `\t\t}`,
      `\t\tnext(w, r)`,
      `\t}`,
      `}`,
    ],
  )
  assert.deepEqual(routes, [
    'DELETE /api/lists/{id} handleDelete [admin]',
    'PUT /api/lists/{id} handleUpdate [admin]',
  ])
})

test('structural gates: a factory with one gating and one non-gating definition of its name fails closed', () => {
  const routes = collectGoRouteTable(
    [
      goFile('cmd/routes.go', [
        `package main`,
        `func routes(r chi.Router) {`,
        `\tr.With(mw.Require("admin")).Delete("/api/items/{id}", handleDelete)`,
        `}`,
      ]),
      goFile('internal/auth/auth.go', [
        `package auth`,
        ...REQUIRE_ROLE.map(l => l.replace('func requireRole(', 'func (a *Auth) Require(')),
      ]),
      goFile('internal/obs/obs.go', [
        `package obs`,
        ...OBSERVERS.slice(0, 10).map(l => l.replace('func logger(', 'func (o *Obs) Require(')),
      ]),
    ],
    syntaxOf,
    ROLES_OF,
    LOWER_ROLE,
  ).map(b => `${b.symbol} [${b.roles.join('|')}]`)
  assert.deepEqual(routes, ['handleDelete []'])
})
