/**
 * Opaque capability guards: producer and verifier share one structural check (hermetic, <5s), plus digest facts.
 *   - Go `R.Use(Factory(pkg.Flag))` over a held-bit predicate and a gate wrapper `pm(h, "perm")` yield a
 *     `whitebox_guard_premise` with the opaque flag / permission token, anchored at the route statement, and the
 *     guard-anchor verifier verifies that exact anchor (a group-prefixed statement binds through the model's route).
 *     A logging wrapper carrying the same literal and a pass-through factory yield nothing (fail closed).
 *   - Java in-body `context.authenticatedUser().validateHasPermissionTo("CREATE_X")` over an in-repo checker that
 *     throws yields the opaque token; a non-throwing checker, an earlier return or a computed argument yields nothing.
 *   - The digest's friction summary keeps the missing-premise veto's `unresolved=` / `denialWitnessCount=` facts.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import { verifyCamGuardAnchor } from '../src/server/discovery/audit/cam-guard-anchor-verifier.ts'
import {
  extractPolicyModel,
  type PolicyModel,
} from '../src/server/discovery/audit/policy-model-extractor.ts'
import { classifyBashCall } from '../scripts/lib/bench-trajectory-dispatch.mts'
import { createSdkFrictionCollector } from '../scripts/lib/bench-trajectory-friction.mts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type Files = Readonly<Record<string, readonly string[]>>
const roots: string[] = []
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})
function repoOf(files: Files): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-capability-guards-'))
  roots.push(root)
  for (const [rel, lines] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), `${lines.join('\n')}\n`, 'utf8')
  }
  return root
}
const lineOf = (files: Files, rel: string, marker: string): number =>
  files[rel]!.findIndex(l => l.includes(marker)) + 1
const premisesOf = (model: PolicyModel) =>
  model.rolePremises
    .filter(p => p.kind === 'whitebox_guard_premise')
    .map(p => `${p.operationHint} ${p.requiredRoles.join('|')} @${p.file}:${p.line}`)
    .sort()

// ---- Go -------------------------------------------------------------------------------------------------------

const factory = (name: string, body: readonly string[]): string[] => [
  `func ${name}(p db.Permission) func(http.Handler) http.Handler {`,
  '\treturn func(next http.Handler) http.Handler {',
  '\t\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {',
  '\t\t\trole := roleOf(r)',
  ...body.map(l => `\t\t\t${l}`),
  '\t\t\tnext.ServeHTTP(w, r)',
  '\t\t})',
  '\t}',
  '}',
]
const ROUTER = 'internal/api/router.go'
const GO: Files = {
  [ROUTER]: [
    'package api',
    'func ProjectRoutes(r chi.Router) {',
    '\tr.Use(projects.MustCan(db.CanManageProject))',
    '\tr.Delete("/api/project/items/{id}", items.DeleteItem) // @flag',
    '}',
    'func OpenRoutes(r chi.Router) {',
    '\tr.Use(projects.MustLog(db.CanManageProject))',
    '\tr.Delete("/api/open/{id}", items.DeleteOpen) // @log-factory',
    '}',
    'func Route() *mux.Router {',
    '\tr := mux.NewRouter()',
    '\tapi := r.PathPrefix("/api").Subrouter()',
    '\tadminAPI := api.PathPrefix("/project/{project_id}").Subrouter()',
    '\tadminAPI.Use(projects.ProjectMiddleware, projects.MustCan(db.CanManageProject))',
    '\tadminAPI.Path("/keys").HandlerFunc(items.AddKey).Methods("POST") // @gorilla',
    '\treturn r',
    '}',
    'func ListRoutes(e *echo.Echo) {',
    '\tg := e.Group("/api")',
    '\tg.DELETE("/lists/:id", pm(DeleteList, "lists:manage")) // @wrapper',
    '\tg.PUT("/lists/:id", logged(UpdateList, "lists:manage")) // @logged',
    '\tg.POST("/lists", pm(CreateList, "lists:manage", "lists:create")) // @any-of',
    '}',
    'func pm(next echo.HandlerFunc, perms ...string) echo.HandlerFunc {',
    '\treturn func(c echo.Context) error {',
    '\t\tif !hasPerms(c, perms) {',
    '\t\t\treturn echo.ErrForbidden',
    '\t\t}',
    '\t\treturn next(c)',
    '\t}',
    '}',
    'func logged(h echo.HandlerFunc, label string) echo.HandlerFunc {',
    '\treturn func(c echo.Context) error {',
    '\t\tlog.Println(label)',
    '\t\treturn h(c)',
    '\t}',
    '}',
  ],
  'internal/projects/middleware.go': [
    'package projects',
    ...factory('MustCan', [
      'if !role.Can(p) {',
      '\thttp.Error(w, "forbidden", http.StatusForbidden)',
      '\treturn',
      '}',
    ]),
    ...factory('MustLog', ['log.Println(role, p)']),
    'func ProjectMiddleware(next http.Handler) http.Handler {',
    '\treturn next',
    '}',
  ],
  'internal/db/role.go': [
    'package db',
    'func (r Role) Can(p Permission) bool {',
    '\treturn (rolePermissions[r] & p) == p',
    '}',
  ],
  'internal/items/handlers.go': [
    'package items',
    'func DeleteItem(w http.ResponseWriter, r *http.Request) {',
    '\tstore.Delete(chi.URLParam(r, "id"))',
    '}',
    'func AddKey(w http.ResponseWriter, r *http.Request) {',
    '\tstore.Add(chi.URLParam(r, "project_id"))',
    '}',
    'func DeleteOpen(w http.ResponseWriter, r *http.Request) {',
    '\tstore.Delete(chi.URLParam(r, "id"))',
    '}',
  ],
  'internal/lists/handlers.go': [
    'package lists',
    'func DeleteList(c echo.Context) error {',
    '\treturn store.Delete(c.Param("id"))',
    '}',
    'func CreateList(c echo.Context) error {',
    '\treturn store.Create(c)',
    '}',
    'func UpdateList(c echo.Context) error {',
    '\treturn store.Update(c.Param("id"))',
    '}',
  ],
}

describe('Go capability guards: producer and verifier share one check', () => {
  const root = repoOf(GO)
  const model = extractPolicyModel({ repoRoot: root, env: {} })
  const flag = lineOf(GO, ROUTER, '@flag'),
    wrapper = lineOf(GO, ROUTER, '@wrapper'),
    gorilla = lineOf(GO, ROUTER, '@gorilla')

  it('emits opaque flag / permission tokens anchored at the route statement; logging / any-of wrappers and factories add none', () => {
    assert.deepEqual(premisesOf(model), [
      `DELETE /api/lists/:id lists_manage @${ROUTER}:${wrapper}`,
      `DELETE /api/project/items/{id} canmanageproject @${ROUTER}:${flag}`,
      `POST /api/project/{project_id}/keys canmanageproject @${ROUTER}:${gorilla}`,
    ])
  })

  it('the verifier verifies the produced anchors (group prefix bound through the model route)', () => {
    const items = verifyCamGuardAnchor(root, {
      anchor: `${ROUTER}:${flag}`,
      operationKey: 'DELETE /api/project/items/7',
    })
    assert.equal(items.verified && items.requiredRole, 'canmanageproject', JSON.stringify(items))
    const lists = verifyCamGuardAnchor(root, {
      anchor: `${ROUTER}:${wrapper}`,
      operationKey: 'DELETE /api/lists/7',
    })
    assert.equal(lists.verified && lists.requiredRole, 'lists_manage', JSON.stringify(lists))
    const keys = verifyCamGuardAnchor(root, {
      anchor: `${ROUTER}:${gorilla}`,
      operationKey: 'POST /api/project/3/keys',
    })
    assert.equal(keys.verified && keys.requiredRole, 'canmanageproject', JSON.stringify(keys))
  })

  it('fails closed: logging wrapper, pass-through factory and an unrouted operation never verify', () => {
    for (const [marker, op] of [
      ['@logged', 'PUT /api/lists/7'],
      ['@any-of', 'POST /api/lists'],
      ['@log-factory', 'DELETE /api/open/7'],
      ['@wrapper', 'DELETE /api/other/7'],
    ] as const) {
      const v = verifyCamGuardAnchor(root, {
        anchor: `${ROUTER}:${lineOf(GO, ROUTER, marker)}`,
        operationKey: op,
      })
      assert.equal(v.verified, false, `${marker}: ${JSON.stringify(v)}`)
    }
  })
})

// ---- Java -----------------------------------------------------------------------------------------------------

const USER = 'src/main/java/org/acme/AppUser.java'
const RES = 'src/main/java/org/acme/ClientsApiResource.java'
const JAVA: Files = {
  [USER]: [
    'package org.acme;',
    '',
    'public class AppUser {',
    '',
    '    public void validateHasPermissionTo(final String function) {',
    '        if (hasNotPermissionTo(function)) {',
    '            throw new NoAuthorizationException("no authority: " + function);',
    '        }',
    '    }',
    '',
    '    public void logPermission(final String function) {',
    '        if (hasNotPermissionTo(function)) {',
    '            log.warn("missing " + function);',
    '        }',
    '    }',
    '',
    '    private boolean hasNotPermissionTo(final String permissionCode) {',
    '        return !hasPermissionTo(permissionCode);',
    '    }',
    '',
    '    private boolean hasPermissionTo(final String permissionCode) {',
    '        boolean has = false;',
    '        for (final Role role : this.roles) {',
    '            if (role.hasPermissionTo(permissionCode)) {',
    '                has = true;',
    '            }',
    '        }',
    '        return has;',
    '    }',
    '}',
  ],
  [RES]: [
    'package org.acme;',
    '',
    '@Path("/v1/clients")',
    'public class ClientsApiResource {',
    '',
    '    private static final String DELETE_PERMISSION = "DELETE_CLIENT";',
    '',
    '    @POST',
    '    public String create(final String body) {',
    '        this.context.authenticatedUser().validateHasPermissionTo("CREATE_CLIENT"); // @create',
    '        return this.service.create(body);',
    '    }',
    '',
    '    @DELETE',
    '    @Path("{clientId}")',
    '    public String delete(@PathParam("clientId") final Long clientId) {',
    '        this.context.authenticatedUser().validateHasPermissionTo(DELETE_PERMISSION); // @delete',
    '        return this.service.delete(clientId);',
    '    }',
    '',
    '    @PUT',
    '    @Path("{clientId}")',
    '    public String update(@PathParam("clientId") final Long clientId, final String body) {',
    '        if (body == null) {',
    '            return null;',
    '        }',
    '        this.context.authenticatedUser().validateHasPermissionTo("UPDATE_CLIENT"); // @early-return',
    '        return this.service.update(clientId, body);',
    '    }',
    '',
    '    @PATCH',
    '    @Path("{clientId}")',
    '    public String patch(@PathParam("clientId") final Long clientId, final String body) {',
    '        this.context.authenticatedUser().logPermission("PATCH_CLIENT"); // @no-throw',
    '        return this.service.patch(clientId, body);',
    '    }',
    '',
    '    @GET',
    '    public String list(final String kind) {',
    '        this.context.authenticatedUser().validateHasPermissionTo(kind); // @computed',
    '        return this.service.list(kind);',
    '    }',
    '}',
  ],
}

describe('Java in-body permission-check calls', () => {
  const root = repoOf(JAVA)
  const model = extractPolicyModel({ repoRoot: root, env: {} })
  const roleRules = (marker: string) =>
    model.rules.filter(r => r.file === RES && r.line === lineOf(JAVA, RES, marker)).map(r => r.role)

  it('a throwing in-repo checker over a literal / final constant yields the opaque permission token', () => {
    assert.deepEqual(roleRules('@create'), ['create_client'])
    assert.deepEqual(roleRules('@delete'), ['delete_client'])
    const premised = model.rolePremises
      .filter(p => p.file === RES)
      .map(p => p.requiredRoles.join('|'))
    assert.ok(premised.includes('create_client'), JSON.stringify(model.rolePremises))
  })

  it('fails closed: earlier return, non-throwing checker, computed argument', () => {
    for (const marker of ['@early-return', '@no-throw', '@computed'])
      assert.deepEqual(roleRules(marker), [], marker)
  })

  it('the verifier verifies the in-body call through the same check, and rejects the non-throwing one', () => {
    const v = verifyCamGuardAnchor(root, {
      anchor: `${RES}:${lineOf(JAVA, RES, '@create')}`,
      operationKey: 'POST /v1/clients',
      scope: 'sibling',
    })
    assert.equal(v.verified && v.requiredRole, 'create_client', JSON.stringify(v))
    const n = verifyCamGuardAnchor(root, {
      anchor: `${RES}:${lineOf(JAVA, RES, '@no-throw')}`,
      operationKey: 'PATCH /v1/clients/1',
      scope: 'sibling',
    })
    assert.equal(n.verified, false, JSON.stringify(n))
  })
})

// ---- Digest friction ------------------------------------------------------------------------------------------

describe('digest friction keeps missing-premise facts', () => {
  it('retains unresolved= and denialWitnessCount= beside the reject code', () => {
    const code = (v: unknown): string | null =>
      v === null || v === undefined
        ? null
        : /^[\w.:-]{1,64}$/.test(String(v))
          ? String(v)
          : 'redacted'
    const command = "kovo-run --prove intra_tenant_rbac_bfla <<'EOF'\nx\nEOF"
    const hint =
      'rbac veto=missing_role_restriction_premise probe=DELETE /api/lists/{id} status=200 typedDenial=false ' +
      'denialWitnessCount=0 unresolved=no_denial_witness auto_guard_anchor_unresolved=no_verified_route_guard'
    const body = JSON.stringify(
      { confirmed: false, reasonCode: 'missing_role_premise', hint },
      null,
      2,
    )
    const result = { exit: 0, isError: false, body }
    const routed = classifyBashCall(command, undefined, result)
    const c = createSdkFrictionCollector(code)
    c.observe({ turnId: 'w1#1', command, parsed: routed.parsed, kovoRun: routed.kovoRun, result })
    assert.deepEqual(
      c.summary().proveResult.byReason.map(r => r.reason),
      [
        'missing_role_premise auto_guard_anchor_unresolved=no_verified_route_guard',
        'missing_role_premise denialWitnessCount=0',
        'missing_role_premise unresolved=no_denial_witness',
      ],
    )
  })
})
