/**
 * Go permission-wrapper route registrations in the Go route table (polyglot syntax IR): a handler wrapped in a
 * permission call whose trailing arguments are permission literals (`pm(handleX, "items:read")`, Go variadic options
 * trail the handler) binds the wrapped handler, and the wrapper call (callee + non-handler arguments) joins the route's
 * guard roles when the wrapper's in-repo definition is an authorization gate (`PM_GATE`). The wrapped handler's own
 * name never confers a role (0-FP), and the classic `mw..., h` / `wrap(mw, h)` shapes keep binding their last argument.
 */
import assert from 'node:assert/strict'
import { after, test } from 'node:test'

import type { RepoSourceFile } from '../src/server/discovery/audit/data-access-obligations.ts'
import {
  applyGoRouteTable,
  collectGoRouteTable,
  type GoUnitShape,
} from '../src/server/discovery/audit/policy-go-routes.ts'
import {
  openPolicySyntaxPhase,
  policySyntaxDeadlineAtMs,
  policySyntaxOf,
} from '../src/server/discovery/audit/policy-syntax-phase.ts'

const phase = openPolicySyntaxPhase('/', policySyntaxDeadlineAtMs())
after(() => phase.close())
const syntaxOf = policySyntaxOf(phase.source)

/** Test role vocabulary: an `Admin...` identifier or a quoted `"admin"` argument implies `admin`; calls are recorded. */
const seen: string[] = []
const ROLES_OF = (ids: readonly string[], argText: string): string[] => {
  seen.push(`${ids.join('.')}${argText}`)
  return ids.some(i => /^Admin/.test(i)) || /"admin"/.test(argText) ? ['admin'] : []
}
const LOWER_ROLE = (w: string): boolean => /^(?:Member|Viewer)$/.test(w)
const goFile = (lines: readonly string[]): RepoSourceFile => ({
  rel: 'cmd/handlers.go',
  ext: '.go',
  text: lines.join('\n'),
})
const routesOf = (lines: readonly string[]): string[] =>
  collectGoRouteTable([goFile(lines)], syntaxOf, ROLES_OF, LOWER_ROLE)
    .filter(b => b.resolved)
    .map(
      b =>
        `${b.method} ${b.path} ${b.qualifier ? `${b.qualifier}.` : ''}${b.symbol} [${b.roles.join('|')}]`,
    )
    .sort()

/** In-repo permission gate: denies unless the principal holds the literal permissions, else invokes the handler. */
const PM_GATE = [
  `func pm(next echo.HandlerFunc, perms ...string) echo.HandlerFunc {`,
  `\treturn func(c echo.Context) error {`,
  `\t\tif !hasPerms(c, perms) {`,
  `\t\t\treturn echo.ErrForbidden`,
  `\t\t}`,
  `\t\treturn next(c)`,
  `\t}`,
  `}`,
]
const ROUTER = [
  `package main`,
  ...PM_GATE,
  `func initHTTPHandlers(e *echo.Echo, a *App) {`,
  `\tg := e.Group("")`,
  `\tg.GET("/api/items", pm(handleGetItems, "items:read"))`,
  `\tg.DELETE("/api/items/:id", pm(hasID(a.DeleteItem), "items:read", "admin"))`,
  `\tg.GET("/api/stats", pm(AdminStats, "items:read"))`,
  `\tg.POST("/api/items", AdminOnly, handleCreateItem)`,
  `\tg.PUT("/api/items/:id", wrap(AdminOnly, handleUpdateItem))`,
  `\tg.GET("/api/inline", pm(func(c echo.Context) error { return nil }, "items:read"))`,
  `}`,
]

test('perm wrapper: pm(handler, "perm") binds the wrapped handler and passes the wrapper to the role vocabulary', () => {
  seen.length = 0
  const routes = routesOf(ROUTER)
  assert.ok(routes.includes('GET /api/items handleGetItems []'), routes.join('\n'))
  assert.ok(
    seen.includes('pm("items:read")'),
    `the wrapper callee + its permission literal reach rolesOf: ${seen.join(' ; ')}`,
  )
  assert.ok(
    routes.includes('DELETE /api/items/:id a.DeleteItem [admin]'),
    'nested wrappers descend to the selector handler; a wrapper role literal guards the route',
  )
})

test('perm wrapper: the wrapped handler name never confers a role; an inline func literal binds nothing (0-FP)', () => {
  const routes = routesOf(ROUTER)
  assert.ok(routes.includes('GET /api/stats AdminStats []'), routes.join('\n'))
  assert.ok(!routes.some(r => r.includes('/api/inline')))
})

test('perm wrapper: classic `mw..., h` and `wrap(mw, h)` registrations keep binding their last argument', () => {
  const routes = routesOf(ROUTER)
  assert.ok(routes.includes('POST /api/items handleCreateItem [admin]'), routes.join('\n'))
  assert.ok(routes.includes('PUT /api/items/:id handleUpdateItem [admin]'))
})

test('perm wrapper: gorilla/mux HandleFunc(path, pm(h, "perm")).Methods(...) binds the wrapped handler', () => {
  const routes = routesOf([
    `package api`,
    ...PM_GATE,
    `func Route(r *mux.Router) {`,
    `\tapi := r.PathPrefix("/api").Subrouter()`,
    `\tapi.HandleFunc("/items", pm(listItems, "admin")).Methods("GET")`,
    `\tapi.Path("/items/{id}").HandlerFunc(pm(getItem, "items:read")).Methods("GET")`,
    `}`,
  ])
  assert.deepEqual(routes, ['GET /api/items listItems [admin]', 'GET /api/items/{id} getItem []'])
})

test('perm wrapper: the bound handler unit carries the route hint and the wrapper middleware guard', () => {
  const handlers: RepoSourceFile = {
    rel: 'cmd/items.go',
    ext: '.go',
    text: [
      `package main`,
      `func handleGetItems(c echo.Context) error { return nil }`,
      `func (a *App) DeleteItem(c echo.Context) error { return nil }`,
    ].join('\n'),
  }
  const unit = (name: string, start: number): GoUnitShape => ({
    name,
    lang: 'go',
    file: handlers.rel,
    start,
    handlerLike: false,
    guards: [],
  })
  const units = [unit('handleGetItems', 2), unit('DeleteItem', 3)]
  const bound = applyGoRouteTable(units, [goFile(ROUTER), handlers], syntaxOf, ROLES_OF, LOWER_ROLE)
  const [list, del] = units
  assert.equal(bound.size, 2)
  assert.equal(list!.routeHint, 'GET /api/items')
  assert.deepEqual(list!.guards, [], 'a role-free permission wrapper adds no role premise')
  assert.equal(del!.routeHint, 'DELETE /api/items/:id')
  assert.equal(del!.guards.length, 1)
  assert.equal(del!.guards[0]!.kind, 'middleware')
  assert.deepEqual(del!.guards[0]!.roles, ['admin'])
  assert.match(del!.guards[0]!.text, /pm\(hasID\(a\.DeleteItem\)/)
})
