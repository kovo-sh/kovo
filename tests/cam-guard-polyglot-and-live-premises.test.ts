/**
 * Polyglot guard-anchor route binding (host-only; the kernel is untouched):
 *   - Go router-group middleware binds a `target` guard only to the `METHOD /path` the shared Go route table resolves
 *     for the anchored statement (group / subrouter prefix applied): Echo `e.Group("/p", mw)` arguments, Echo / gorilla
 *     `g.Use(mw)`, gorilla `.Methods(...)` matcher chains, and method-less registrations (`ANY` serves every verb).
 *     The unprefixed literal path of a grouped statement binds nothing (it is another operation: clean-twin FP pin), and
 *     a sibling group without the middleware never links.
 *   - Java in-body permission calls resolve a `this.FIELD` argument like a bare same-file `FIELD` constant (exactly one
 *     `final String` declaration); an ambiguous field fails closed. An anchor on the method declaration head binds the
 *     call of that method's own body (no earlier return), never a call of another method.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import { verifyCamGuardAnchor } from '../src/server/discovery/audit/cam-guard-anchor-verifier.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type Files = Readonly<Record<string, readonly string[]>>
const roots: string[] = []
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})
function repoOf(files: Files): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-polyglot-premises-'))
  roots.push(root)
  for (const [rel, lines] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), `${lines.join('\n')}\n`, 'utf8')
  }
  return root
}
const lineOf = (files: Files, rel: string, marker: string): number =>
  files[rel]!.findIndex(l => l.includes(marker)) + 1

function verdictOf(
  root: string,
  files: Files,
  rel: string,
  marker: string,
  operationKey: string,
  scope: 'target' | 'sibling' = 'target',
): string {
  const v = verifyCamGuardAnchor(root, {
    anchor: `${rel}:${lineOf(files, rel, marker)}`,
    operationKey,
    scope,
  })
  return v.verified ? `verified:${v.requiredRole}` : v.reason
}

// ---- Go router-group middleware -------------------------------------------------------------------------------

const echoMw = (name: string): string[] => [
  `func ${name}(next echo.HandlerFunc) echo.HandlerFunc {`,
  '\treturn func(c echo.Context) error {',
  '\t\tu := c.Get("user").(*models.User)',
  '\t\tif u.Role != "admin" {',
  '\t\t\treturn echo.NewHTTPError(http.StatusForbidden, "denied")',
  '\t\t}',
  '\t\treturn next(c)',
  '\t}',
  '}',
]
const httpMw = (name: string): string[] => [
  `func ${name}(next http.Handler) http.Handler {`,
  '\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {',
  '\t\tu := currentUser(r)',
  '\t\tif u.Role != "admin" {',
  '\t\t\thttp.Error(w, "forbidden", http.StatusForbidden)',
  '\t\t\treturn',
  '\t\t}',
  '\t\tnext.ServeHTTP(w, r)',
  '\t})',
  '}',
]

const ECHO = 'api/routes.go'
const GORILLA = 'api/router.go'
const NET = 'web/main.go'
const GO: Files = {
  [ECHO]: [
    'package api',
    ...echoMw('requireAdmin'),
    'func Routes(e *echo.Echo, h *Handler) {',
    '\tg := e.Group("/api", requireAdmin)',
    '\tg.GET("/lists/:id", h.getList) // @group-arg',
    '\tu := e.Group("/admin")',
    '\tu.Use(requireAdmin)',
    '\tu.GET("/lists/:id", h.getList) // @group-use',
    '\to := e.Group("/ops")',
    '\to.GET("/runs/:id", h.getRun, requireAdmin) // @route-mw',
    '\tp := e.Group("/pub")',
    '\tp.GET("/lists/:id", h.getList) // @group-open',
    '}',
  ],
  [GORILLA]: [
    'package api',
    ...httpMw('adminOnly'),
    'func Route(h *Handler) *mux.Router {',
    '\tr := mux.NewRouter()',
    '\ts := r.PathPrefix("/admin").Subrouter()',
    '\ts.Use(adminOnly)',
    '\ts.HandleFunc("/users/{id}", h.getUser).Methods("GET") // @sub-methods',
    '\ts.HandleFunc("/teams/{id}", h.getTeam) // @sub-any',
    '\tp := r.PathPrefix("/pub").Subrouter()',
    '\tp.HandleFunc("/users/{id}", h.getUser).Methods("GET") // @sub-open',
    '\treturn r',
    '}',
  ],
  [NET]: [
    'package web',
    'func requireRole(role string, next http.Handler) http.Handler {',
    '\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {',
    '\t\tu := currentUser(r)',
    '\t\tif u.Role != role {',
    '\t\t\thttp.Error(w, "forbidden", http.StatusForbidden)',
    '\t\t\treturn',
    '\t\t}',
    '\t\tnext.ServeHTTP(w, r)',
    '\t})',
    '}',
    'func Mount(mux *http.ServeMux) {',
    '\tmux.Handle("/settings", requireRole("admin", http.HandlerFunc(h))) // @net-wrap',
    '\tmux.Handle("/status", http.HandlerFunc(h)) // @net-open',
    '}',
  ],
}

describe('Go router-group middleware binds the route-table operation', () => {
  const root = repoOf(GO)
  const v = (rel: string, marker: string, op: string, scope?: 'target' | 'sibling') =>
    verdictOf(root, GO, rel, marker, op, scope)

  it('Echo group-constructor middleware and g.Use bind the prefixed operation', () => {
    assert.equal(v(ECHO, '@group-arg', 'GET /api/lists/7'), 'verified:admin')
    assert.equal(v(ECHO, '@group-use', 'GET /admin/lists/7'), 'verified:admin')
    assert.equal(v(ECHO, '@route-mw', 'GET /ops/runs/7'), 'verified:admin')
  })

  it('the unprefixed literal path of a grouped statement is another operation (clean-twin FP pin)', () => {
    assert.equal(v(ECHO, '@group-use', 'GET /lists/7'), 'operation_unbound')
    assert.equal(v(ECHO, '@route-mw', 'GET /runs/7'), 'operation_unbound')
    assert.equal(v(ECHO, '@group-arg', 'GET /lists/7'), 'operation_unbound')
  })

  it('gorilla subrouter Use binds a .Methods chain and a method-less registration (ANY)', () => {
    assert.equal(v(GORILLA, '@sub-methods', 'GET /admin/users/7'), 'verified:admin')
    assert.equal(v(GORILLA, '@sub-methods', 'GET /users/7'), 'operation_unbound')
    assert.equal(v(GORILLA, '@sub-any', 'DELETE /admin/teams/7'), 'verified:admin')
  })

  it('a net/http wrapper on a method-less pattern serves every verb of that path only', () => {
    assert.equal(v(NET, '@net-wrap', 'GET /settings'), 'verified:admin')
    assert.equal(v(NET, '@net-wrap', 'POST /settings'), 'verified:admin')
    assert.equal(v(NET, '@net-wrap', 'GET /status'), 'operation_unbound')
  })

  it('negative controls: a sibling group / route without the middleware never links', () => {
    for (const scope of ['target', 'sibling'] as const) {
      assert.equal(v(ECHO, '@group-open', 'GET /pub/lists/7', scope), 'no_role_guard_ast', scope)
      assert.equal(v(GORILLA, '@sub-open', 'GET /pub/users/7', scope), 'no_role_guard_ast', scope)
      assert.equal(v(NET, '@net-open', 'GET /status', scope), 'no_role_guard_ast', scope)
    }
  })
})

// ---- Java in-body permission call over a `this.FIELD` argument -------------------------------------------------

const USER = 'src/main/java/org/acme/AppUser.java'
const RES = 'src/main/java/org/acme/LoansApiResource.java'
const DUP = 'src/main/java/org/acme/ChargesApiResource.java'
const appUser = [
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
]
const JAVA: Files = {
  [USER]: appUser,
  [RES]: [
    'package org.acme;',
    '',
    '@Path("/v1/loans")',
    'public class LoansApiResource {',
    '',
    '    private final String resourceNameForPermissions = "APPROVE_LOAN";',
    '',
    '    @POST',
    '    @Path("{loanId}/approve")',
    '    public String approve(@PathParam("loanId") final Long loanId, final String body) { // @approve-head',
    '        this.context.authenticatedUser().validateHasPermissionTo(this.resourceNameForPermissions); // @this-field',
    '        return this.service.approve(loanId, body);',
    '    }',
    '',
    '    @POST',
    '    @Path("{loanId}/undo")',
    '    public String undo(@PathParam("loanId") final Long loanId) { // @undo-head',
    '        if (loanId == null) {',
    '            return null;',
    '        }',
    '        this.context.authenticatedUser().validateHasPermissionTo("UNDO_LOAN");',
    '        return this.service.undo(loanId);',
    '    }',
    '',
    '    @GET',
    '    @Path("{loanId}")',
    '    public String read(@PathParam("loanId") final Long loanId) { // @read-head',
    '        return this.service.read(loanId);',
    '    }',
    '}',
  ],
  [DUP]: [
    'package org.acme;',
    '',
    '@Path("/v1/charges")',
    'public class ChargesApiResource {',
    '',
    '    private final String permission = "WAIVE_CHARGE";',
    '',
    '    static class Legacy {',
    '        private final String permission = "READ_CHARGE";',
    '    }',
    '',
    '    @POST',
    '    @Path("{chargeId}/waive")',
    '    public String waive(@PathParam("chargeId") final Long chargeId) {',
    '        this.context.authenticatedUser().validateHasPermissionTo(this.permission); // @this-ambiguous',
    '        return this.service.waive(chargeId);',
    '    }',
    '}',
  ],
}

describe('Java in-body permission call over this.FIELD', () => {
  const root = repoOf(JAVA)

  it('resolves the enclosing class field literal as the opaque permission token', () => {
    const v = verdictOf(root, JAVA, RES, '@this-field', 'POST /v1/loans/7/approve', 'sibling')
    assert.equal(v, 'verified:approve_loan')
  })

  it('an anchor on the method declaration head binds the permission call of that method body only', () => {
    const v = verdictOf(root, JAVA, RES, '@approve-head', 'POST /v1/loans/7/approve', 'sibling')
    assert.equal(v, 'verified:approve_loan')
    // An earlier return before the call, and a method with no call, stay unverified.
    for (const marker of ['@undo-head', '@read-head']) {
      const n = verdictOf(root, JAVA, RES, marker, 'POST /v1/loans/7/undo', 'sibling')
      assert.equal(n.startsWith('verified'), false, `${marker}: ${n}`)
    }
  })

  it('an ambiguous same-file field (nested class redeclares it) fails closed', () => {
    const v = verdictOf(root, JAVA, DUP, '@this-ambiguous', 'POST /v1/charges/7/waive', 'sibling')
    assert.notEqual(v.startsWith('verified'), true, v)
  })
})
