/**
 * gorilla/mux route-builder chains in the Go route table (polyglot syntax IR): `PathPrefix(...).Subrouter()` child
 * routers inherit the parent prefix + middleware, `sub.Use(mw...)` guards only routes on `sub` (and its later child
 * subrouters), and `Path(...).HandlerFunc(h).Methods(...)` / `HandleFunc(p, h).Methods(...)` bind one route per verb.
 * Negative control: a sibling subrouter without `Use` never inherits the guarded sibling's middleware.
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

/** Test role vocabulary: a `MustCan...` factory call with a manage-flag argument implies the `manager` role. */
const ROLES_OF = (ids: readonly string[], argText: string): string[] => [
  ...(ids.some(i => /^Admin/.test(i)) ? ['admin'] : []),
  ...(ids.some(i => /MustCan/.test(i)) && /CanManage/.test(argText) ? ['manager'] : []),
]
const LOWER_ROLE = (w: string): boolean => /^(?:Member|Viewer)$/.test(w)
const goFile = (lines: readonly string[]): RepoSourceFile => ({
  rel: 'api/router.go',
  ext: '.go',
  text: lines.join('\n'),
})
const routesOf = (lines: readonly string[]): string[] =>
  collectGoRouteTable([goFile(lines)], syntaxOf, ROLES_OF, LOWER_ROLE)
    .filter(b => b.resolved)
    .map(b => `${b.method} ${b.path} ${b.symbol} [${b.roles.join('|')}]`)
    .sort()
const unresolvedOf = (lines: readonly string[]): string[] =>
  collectGoRouteTable([goFile(lines)], syntaxOf, ROLES_OF, LOWER_ROLE)
    .filter(b => !b.resolved)
    .map(b => b.symbol)
    .sort()

const ROUTER = [
  `package api`,
  `func Route() *mux.Router {`,
  `\tr := mux.NewRouter()`,
  `\tauthenticated := r.PathPrefix(webPath + "api").Subrouter()`,
  `\tauthenticated.Use(JSONMiddleware, authentication)`,
  `\tadminAPI := authenticated.NewRoute().Subrouter()`,
  `\tadminAPI.Use(AdminMiddleware)`,
  `\tadminAPI.Path("/options").HandlerFunc(setOption).Methods("POST")`,
  `\tmanaged := authenticated.PathPrefix("/project/{project_id}").Subrouter()`,
  `\tmanaged.Use(projects.ProjectMiddleware, projects.GetMustCanMiddleware(db.CanManageProjectResources))`,
  `\tmanaged.Path("/cache").HandlerFunc(projects.ClearCache).Methods("DELETE")`,
  `\tmanaged.HandleFunc("/keys", projects.AddKey).Methods("DELETE", "POST")`,
  `\tnested := managed.Path("/environment").Subrouter()`,
  `\tnested.Methods("PUT").HandlerFunc(projects.UpdateEnvironment)`,
  `\tuserAPI := authenticated.PathPrefix("/project/{project_id}").Subrouter()`,
  `\tuserAPI.Use(projects.ProjectMiddleware)`,
  `\tuserAPI.Path("/role").HandlerFunc(projects.GetUserRole).Methods("GET", "HEAD")`,
  `\tuserAPI.HandleFunc("/events", projects.GetEvents)`,
  `\treturn r`,
  `}`,
]

test('gorilla/mux: PathPrefix(...).Subrouter() + Use(factoryMw(flag)) + Path(...).HandlerFunc(h).Methods binds route + guard', () => {
  const routes = routesOf(ROUTER)
  assert.ok(
    routes.includes('DELETE /api/project/{project_id}/cache ClearCache [manager]'),
    routes.join('\n'),
  )
  assert.ok(routes.includes('DELETE /api/project/{project_id}/keys AddKey [manager]'))
  assert.ok(routes.includes('POST /api/project/{project_id}/keys AddKey [manager]'))
  assert.ok(
    routes.includes('PUT /api/project/{project_id}/environment UpdateEnvironment [manager]'),
    'a child subrouter created after the parent Use inherits its middleware; Methods before HandlerFunc binds',
  )
  assert.ok(
    routes.includes('POST /api/options setOption [admin]'),
    'NewRoute().Subrouter() keeps the prefix',
  )
})

test('gorilla/mux: a sibling subrouter without the guarded Use never inherits it (0-FP negative control)', () => {
  const routes = routesOf(ROUTER)
  assert.ok(routes.includes('GET /api/project/{project_id}/role GetUserRole []'), routes.join('\n'))
  assert.ok(routes.includes('HEAD /api/project/{project_id}/role GetUserRole []'))
  assert.ok(
    routes.includes('ANY /api/project/{project_id}/events GetEvents []'),
    'a HandleFunc without Methods binds ANY',
  )
  assert.equal(routes.filter(r => r.includes('GetUserRole') || r.includes('GetEvents')).length, 3)
  assert.ok(!routes.some(r => r.includes('setOption') && r.includes('manager')))
})

test('gorilla/mux: a child subrouter Use never guards its parent; HandlerFunc without a route step never binds', () => {
  const routes = routesOf([
    `package api`,
    `func Route(r *mux.Router, s *Server) {`,
    `\tpub := r.PathPrefix("/api").Subrouter()`,
    `\tadm := pub.PathPrefix("/admin").Subrouter()`,
    `\tadm.Use(AdminOnly)`,
    `\tpub.HandleFunc("/ping", s.Ping).Methods("GET")`,
    `\tadm.Path("/users/{id}").Handler(http.HandlerFunc(s.DeleteUser)).Methods("DELETE")`,
    `\ts.HandlerFunc(s.NotARoute)`,
    `}`,
  ])
  assert.deepEqual(routes, [
    'DELETE /api/admin/users/{id} DeleteUser [admin]',
    'GET /api/ping Ping []',
  ])
})

interface Unit extends GoUnitShape {
  readonly id: string
}
test('gorilla/mux: bound handler units carry the mux route hint and the subrouter middleware guard', () => {
  const file = goFile(ROUTER)
  const projects: RepoSourceFile = {
    rel: 'api/projects/handlers.go',
    ext: '.go',
    text: [
      `package projects`,
      `func ClearCache(w http.ResponseWriter, r *http.Request) {}`,
      `func GetUserRole(w http.ResponseWriter, r *http.Request) {}`,
    ].join('\n'),
  }
  const unit = (name: string, start: number): Unit => ({
    id: name,
    name,
    lang: 'go',
    file: projects.rel,
    start,
    handlerLike: false,
    guards: [],
  })
  const units = [unit('ClearCache', 2), unit('GetUserRole', 3)]
  const bound = applyGoRouteTable(units, [file, projects], syntaxOf, ROLES_OF, LOWER_ROLE)
  assert.equal(bound.size, 2)
  assert.equal(units[0]!.routeHint, 'DELETE /api/project/{project_id}/cache')
  assert.deepEqual(
    units[0]!.guards.map(g => g.roles),
    [['manager']],
  )
  assert.equal(units[1]!.routeHint, 'GET /api/project/{project_id}/role')
  assert.deepEqual(units[1]!.guards, [])
})

test('gorilla/mux: unresolved Path/PathPrefix matchers bind no route; subrouter Methods narrow child verbs', () => {
  const lines = [
    `package api`,
    `func Route(r *mux.Router, s *Server) {`,
    `\tbase := r.PathPrefix("/api").Subrouter()`,
    `\tbase.Path(routeVar).HandlerFunc(s.Dyn).Methods("GET")`,
    `\tbase.PathPrefix(prefixOf()).HandlerFunc(s.DynPrefix)`,
    `\tdyn := base.PathPrefix(seg).Subrouter()`,
    `\tdyn.HandleFunc("/y", s.UnderDyn)`,
    `\tro := base.PathPrefix("/x").Methods("GET").Subrouter()`,
    `\tro.HandleFunc("/y", s.ReadY)`,
    `\tro.HandleFunc("/z", s.ReadZ).Methods("GET", "POST")`,
    `\tro.HandleFunc("/w", s.Never).Methods("DELETE")`,
    `\tbase.HandleFunc("/c", s.Const).Methods(http.MethodPut, http.MethodPatch)`,
    `\tbase.HandleFunc("/v", s.VarVerb).Methods(verb)`,
    `}`,
  ]
  // Unresolved registrations stay in the table (they join the handler's guard intersection), never as routes.
  assert.deepEqual(unresolvedOf(lines), ['Dyn', 'DynPrefix', 'UnderDyn', 'VarVerb'])
  assert.deepEqual(routesOf(lines), [
    'GET /api/x/y ReadY []',
    'GET /api/x/z ReadZ []',
    'PATCH /api/c Const []',
    'PUT /api/c Const []',
  ])
})
