/**
 * C61 Wave 2b: the Go route-group table and the JAX-RS resource table read the polyglot syntax IR (call / closure
 * trees, type / member declarations) instead of masked source text. Pins the IR-native contracts: lexical closure-
 * parameter receiver shadowing, parameterless (Macaron) group closures, block-scoped `Use`, comment / string immunity,
 * struct-field method binding through IR struct declarations, and JAX-RS interface / constant / Allman resolution.
 */
import assert from 'node:assert/strict'
import { after, test } from 'node:test'

import type { RepoSourceFile } from '../src/server/discovery/audit/data-access-obligations.ts'
import {
  applyGoRouteTable,
  collectGoRouteTable,
  type GoUnitShape,
} from '../src/server/discovery/audit/policy-go-routes.ts'
import { collectJaxRsRoutes } from '../src/server/discovery/audit/policy-java-routes.ts'
import {
  openPolicySyntaxPhase,
  policySyntaxDeadlineAtMs,
  policySyntaxOf,
} from '../src/server/discovery/audit/policy-syntax-phase.ts'

const phase = openPolicySyntaxPhase('/', policySyntaxDeadlineAtMs())
after(() => phase.close())
const syntaxOf = policySyntaxOf(phase.source)

const ADMIN_ROLES = (ids: readonly string[]): string[] =>
  ids.some(i => /Admin/.test(i)) ? ['admin'] : []
const LOWER_ROLE = (w: string): boolean => /^(?:Editor|Member|Viewer)$/.test(w)
const goFile = (rel: string, lines: readonly string[]): RepoSourceFile => ({
  rel,
  ext: '.go',
  text: lines.join('\n'),
})
const hintsOf = (lines: readonly string[]): Record<string, string> =>
  Object.fromEntries(
    collectGoRouteTable(
      [goFile('internal/http/routes.go', lines)],
      syntaxOf,
      ADMIN_ROLES,
      LOWER_ROLE,
    )
      .filter(b => b.resolved)
      .map(b => [b.symbol, `${b.method} ${b.path} [${b.roles.join('|')}]`]),
  )

test('Go: an outer receiver inside a group closure never inherits the group (closure-parameter shadowing)', () => {
  const h = hintsOf([
    `package http`,
    `func Mount(r chi.Router, h *Handlers) {`,
    `\tr.Group("/admin", func(sub Router) {`,
    `\t\tr.Get("/leak", h.Leak)`,
    `\t\tsub.Get("/in", h.In)`,
    `\t\tsub.Route("/nested", func(r chi.Router) {`,
    `\t\t\tr.Delete("/{id}", h.Nested)`,
    `\t\t})`,
    `\t}, mw.RequireAdmin())`,
    `}`,
  ])
  assert.equal(h.Leak, 'GET /leak []', 'the outer `r` stays the unguarded root router')
  assert.equal(h.In, 'GET /admin/in [admin]')
  assert.equal(
    h.Nested,
    'DELETE /admin/nested/{id} [admin]',
    'the closure param `r` shadows outer r',
  )
})

test('Go: a parameterless (Macaron) group closure re-binds its own receiver only inside the body', () => {
  const h = hintsOf([
    `package routes`,
    `func RegisterRoutes(m *macaron.Macaron) {`,
    `\treqAdmin := context.ReqAdmin()`,
    `\tm.Group("/admin", func() {`,
    `\t\tm.Get("/dash", admin.Dashboard)`,
    `\t\tm.Post("/users/:id/delete", admin.DeleteUser)`,
    `\t}, reqAdmin)`,
    `\tm.Get("/explore", home.Explore)`,
    `}`,
  ])
  assert.equal(h.Dashboard, 'GET /admin/dash [admin]')
  assert.equal(h.DeleteUser, 'POST /admin/users/:id/delete [admin]')
  assert.equal(h.Explore, 'GET /explore []', 'group middleware must not leak past the closure')
})

test('Go: routes spelled in comments or string literals never bind; a Use inside an if block stays in it', () => {
  const h = hintsOf([
    `package http`,
    `// r.Get("/fake-comment", h.FakeComment)`,
    `/* r.Get("/fake-block", h.FakeBlock) */`,
    `func Mount(r chi.Router, h *Handlers, cfg Config) {`,
    `\tdoc := "r.Get(\\"/fake-string\\", h.FakeString)"`,
    `\t_ = doc`,
    `\tif cfg.Strict {`,
    `\t\tr.Use(RequireAdmin)`,
    `\t\tr.Get("/strict", h.Strict)`,
    `\t}`,
    `\tr.Get("/open", h.Open)`,
    `}`,
  ])
  assert.deepEqual(Object.keys(h).sort(), ['Open', 'Strict'])
  assert.equal(h.Strict, 'GET /strict [admin]')
  assert.equal(h.Open, 'GET /open []', 'a conditional Use never leaks to later siblings')
})

test('Go: an assigned With router and a package-level alias carry their middleware onto later routes', () => {
  const h = hintsOf([
    `package http`,
    `var superOnly = mw.RequireSuperAdmin()`,
    `func Mount(r chi.Router, h *Handlers) {`,
    `\tadm := r.With(superOnly)`,
    `\tvar ops = r.Group("/ops", mw.RequireAdmin())`,
    `\tops.Post("/purge", h.Purge)`,
    `\tadm.Delete("/orgs/{id}", h.DeleteOrg)`,
    `\tr.Get("/orgs", h.ListOrgs)`,
    `\tr.Get("/lookup", mw.OrgAdminFolderAdminOrTeamAdmin, h.Lookup)`,
    `}`,
  ])
  assert.equal(h.DeleteOrg, 'DELETE /orgs/{id} [admin]')
  assert.equal(h.ListOrgs, 'GET /orgs []')
  assert.equal(h.Purge, 'POST /ops/purge [admin]', 'a `var` group declaration binds like `:=`')
  assert.equal(h.Lookup, 'GET /lookup []', 'a scoped-disjunct compound middleware proves no role')
})

interface Unit extends GoUnitShape {
  readonly name: string
}
const unit = (name: string, file: string, start: number): Unit => ({
  name,
  lang: 'go',
  file,
  start,
  handlerLike: false,
  guards: [],
})

test('Go: a struct-field method expression binds through the IR struct field type, never by bare name', () => {
  const files = [
    goFile('pkg/api/api.go', [
      `package api`,
      `type HTTPServer struct {`,
      `\tpushGateway *pushhttp.Gateway \`inject:""\``,
      `\tName, Other string`,
      `}`,
      `func (hs *HTTPServer) registerRoutes(r Router) {`,
      `\tr.Post("/api/push", mw.ReqOrgAdmin, hs.pushGateway.Handle)`,
      `}`,
    ]),
    goFile('pkg/pushhttp/gateway.go', [
      `package pushhttp`,
      `func (g *Gateway) Handle(c *Ctx) Response {`,
      `\treturn nil`,
      `}`,
    ]),
    goFile('pkg/other/other.go', [
      `package other`,
      `func (o *Other) Handle(c *Ctx) Response {`,
      `\treturn nil`,
      `}`,
    ]),
  ]
  const units = [
    unit('Handle', 'pkg/pushhttp/gateway.go', 2),
    unit('Handle', 'pkg/other/other.go', 2),
  ]
  const bound = applyGoRouteTable(units, files, syntaxOf, ADMIN_ROLES, LOWER_ROLE)
  assert.deepEqual([...bound], [units[0]])
  assert.equal(units[0]!.routeHint, 'POST /api/push')
  assert.deepEqual(
    units[0]!.guards.map(g => [g.kind, g.roles]),
    [['middleware', ['admin']]],
  )
  assert.equal(units[1]!.routeHint, undefined)
})

const javaFile = (rel: string, lines: readonly string[]): RepoSourceFile => ({
  rel,
  ext: '.java',
  text: lines.join('\n'),
})

test('JAX-RS: interface resources bind Allman implementing bodies; constants resolve, unresolvable paths never guess', () => {
  const files = [
    javaFile('src/main/java/api/ItemsApi.java', [
      `package api;`,
      `// @Path("/commented-out")`,
      `@Path("/api/" + Paths.BASE + "/items")`,
      `public interface ItemsApi {`,
      `  @GET`,
      `  @Path("{id: [0-9]+}")`,
      `  Response get(@PathParam("id") String id);`,
      ``,
      `  @DELETE`,
      `  @Path(Unknown.SEGMENT)`,
      `  Response remove(String id);`,
      `}`,
    ]),
    javaFile('src/main/java/api/Paths.java', [
      `package api;`,
      `public final class Paths {`,
      `  public static final String BASE = "v2";`,
      `}`,
    ]),
    javaFile('src/main/java/impl/ItemsResource.java', [
      `package impl;`,
      `public class ItemsResource extends Base implements ItemsApi`,
      `{`,
      `  @Override`,
      `  public Response get(String id)`,
      `  {`,
      `    return null;`,
      `  }`,
      `  public Response remove(String id) { return null; }`,
      `}`,
    ]),
  ]
  const routes = collectJaxRsRoutes(files, syntaxOf)
  assert.deepEqual(
    routes.map(r => [
      r.method,
      r.path,
      r.cls,
      r.symbol,
      r.file,
      r.classLine,
      r.deco,
      r.start,
      r.end,
    ]),
    [
      [
        'GET',
        '/api/v2/items/{id}',
        'ItemsResource',
        'get',
        'src/main/java/impl/ItemsResource.java',
        2,
        4,
        5,
        8,
      ],
    ],
    JSON.stringify(routes),
  )
  const withoutConsts = files.filter(f => !f.rel.endsWith('/Paths.java'))
  assert.deepEqual(
    collectJaxRsRoutes(withoutConsts, syntaxOf),
    [],
    'an unresolvable resource @Path binds no route',
  )
})
