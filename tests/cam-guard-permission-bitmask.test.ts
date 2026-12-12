/**
 * Guard-anchor verifier, permission-bitmask / capability-flag guards (hermetic, <5s): a route receiver's
 * `R.Use(Factory(pkg.Flag))` middleware binds the flag (the opaque role) only through the in-repo factory's verified
 * deny-unless-held body; TS bitwise `(perms & FLAG)` tests are role operands; an unguarded receiver, a logging-only
 * middleware, a literal mask, a waived method and a non-denying factory never verify (0 FP).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import { verifyCamGuardAnchor } from '../src/server/discovery/audit/cam-guard-anchor-verifier.ts'

const disposers: Array<() => void> = []
after(() => {
  for (const fn of disposers.reverse()) fn()
})

const FILES: Readonly<Record<string, readonly string[]>> = {
  'api/router.go': [
    'package api',
    '',
    'func Route() *mux.Router {',
    '\tr := mux.NewRouter()',
    '\tprojectAdminAPI := r.PathPrefix("/project/{project_id}").Subrouter()',
    '\tprojectAdminAPI.Use(projects.ProjectMiddleware, projects.GetMustCanMiddleware(db.CanManageProjectResources))',
    '\tprojectAdminAPI.Path("/keys").HandlerFunc(projects.AddKey).Methods("POST") // @go-must-can',
    '',
    '\tflagAPI := r.PathPrefix("/flags").Subrouter()',
    '\tflagAPI.Use(projects.RequireBit(db.CanUpdateProject))',
    '\tflagAPI.Path("/x").HandlerFunc(projects.UpdateFlag).Methods("PUT") // @go-bitwise',
    '',
    '\topenAPI := r.PathPrefix("/open").Subrouter()',
    '\topenAPI.Path("/keys").HandlerFunc(projects.AddKey).Methods("POST") // @go-unguarded',
    '',
    '\tloggedAPI := r.PathPrefix("/logged").Subrouter()',
    '\tloggedAPI.Use(projects.WithLogLevel(logs.Debug))',
    '\tloggedAPI.Path("/keys").HandlerFunc(projects.AddKey).Methods("POST") // @go-logging',
    '',
    '\tpassAPI := r.PathPrefix("/pass").Subrouter()',
    '\tpassAPI.Use(projects.PassThenCheck(db.CanManageProjectResources))',
    '\tpassAPI.Path("/keys").HandlerFunc(projects.AddKey).Methods("POST") // @go-pass-through',
    '',
    '\tauditAPI := r.PathPrefix("/audit").Subrouter()',
    '\tauditAPI.Use(projects.GetMustCanMiddleware(db.CanManageProjectResources))',
    '\tauditAPI = r.PathPrefix("/audit2").Subrouter()',
    '\tauditAPI.Path("/keys").HandlerFunc(projects.AddKey).Methods("POST") // @go-rebound',
    '',
    '\tnestAPI := r.PathPrefix("/nest").Subrouter()',
    '\tnestAPI.Use(projects.GetMustCanMiddleware(db.CanManageProjectResources))',
    '\tif cfg.Alt {',
    '\t\tnestAPI = r.PathPrefix("/alt").Subrouter()',
    '\t}',
    '\tnestAPI.Path("/keys").HandlerFunc(projects.AddKey).Methods("POST") // @go-nested-rebound',
    '',
    '\treqAPI := r.PathPrefix("/req").Subrouter()',
    '\treqAPI.Use(projects.RequestBypass(db.CanManageProjectResources))',
    '\treqAPI.Path("/keys").HandlerFunc(projects.AddKey).Methods("POST") // @go-request-bypass',
    '\treturn r',
    '}',
    '',
  ],
  'api/projects/middleware.go': [
    'package projects',
    '',
    '// GetMustCanMiddleware ensures that the user holds the permission',
    'func GetMustCanMiddleware(permissions db.ProjectUserPermission) mux.MiddlewareFunc {',
    '\treturn func(next http.Handler) http.Handler {',
    '\t\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {',
    '\t\t\tme := helpers.GetFromContext(r, "user").(*db.User)',
    '\t\t\tmyRole := helpers.GetFromContext(r, "projectUserRole").(db.ProjectUserRole)',
    '',
    '\t\t\tif !me.Admin && r.Method != "GET" && r.Method != "HEAD" && !myRole.Can(permissions) {',
    '\t\t\t\tw.WriteHeader(http.StatusForbidden)',
    '\t\t\t\treturn',
    '\t\t\t}',
    '',
    '\t\t\tnext.ServeHTTP(w, r)',
    '\t\t})',
    '\t}',
    '}',
    '',
    'func RequireBit(perm db.ProjectUserPermission) mux.MiddlewareFunc {',
    '\treturn func(next http.Handler) http.Handler {',
    '\t\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {',
    '\t\t\tif UserFrom(r).Perms&perm == 0 {',
    '\t\t\t\thttp.Error(w, "forbidden", 403)',
    '\t\t\t\treturn',
    '\t\t\t}',
    '\t\t\tnext.ServeHTTP(w, r)',
    '\t\t})',
    '\t}',
    '}',
    '',
    'func WithLogLevel(level logs.Level) mux.MiddlewareFunc {',
    '\treturn func(next http.Handler) http.Handler {',
    '\t\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {',
    '\t\t\tlogs.SetLevel(level)',
    '\t\t\tnext.ServeHTTP(w, r)',
    '\t\t})',
    '\t}',
    '}',
    '',
    'func PassThenCheck(perm db.ProjectUserPermission) mux.MiddlewareFunc {',
    '\treturn func(next http.Handler) http.Handler {',
    '\t\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {',
    '\t\t\tif UserFrom(r).Perms&perm == 0 {',
    '\t\t\t\tnext.ServeHTTP(w, r)',
    '\t\t\t\treturn',
    '\t\t\t}',
    '\t\t\tnext.ServeHTTP(w, r)',
    '\t\t})',
    '\t}',
    '}',
    '',
    'func RequestBypass(perm db.ProjectUserPermission) mux.MiddlewareFunc {',
    '\treturn func(next http.Handler) http.Handler {',
    '\t\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {',
    '\t\t\tmyRole := helpers.GetFromContext(r, "projectUserRole").(db.ProjectUserRole)',
    '\t\t\tif !r.Form.Skip && !myRole.Can(perm) {',
    '\t\t\t\tw.WriteHeader(http.StatusForbidden)',
    '\t\t\t\treturn',
    '\t\t\t}',
    '\t\t\tnext.ServeHTTP(w, r)',
    '\t\t})',
    '\t}',
    '}',
    '',
  ],
  'db/ProjectUser.go': [
    'package db',
    '',
    'type ProjectUserPermission int',
    '',
    'const (',
    '\tCanRunProjectTasks ProjectUserPermission = 1 << iota',
    '\tCanUpdateProject',
    '\tCanManageProjectResources',
    ')',
    '',
    'func (r ProjectUserRole) Can(permissions ProjectUserPermission) bool {',
    '\treturn (rolePermissions[r] & permissions) == permissions',
    '}',
    '',
  ],
  'src/projects.ts': [
    'enum Perm {',
    '  READ = 1,',
    '  MANAGE = 4,',
    '}',
    'const PUBLISH = 1 << 3',
    'function requireFlag(flag: number) {',
    '  return (req: any, res: any, next: () => void) => {',
    '    if ((req.user.perms & flag) === 0) return res.status(403).end()',
    '    next()',
    '  }',
    '}',
    'export const router = Router()',
    "router.post('/projects/:id/keys', requireFlag(Perm.MANAGE), (req: any, res: any) => res.end()) // @ts-router-flag",
    'export async function deleteProject(user: { perms: number }) {',
    "  if ((user.perms & Perm.MANAGE) === 0) throw new Error('forbidden') // @ts-cleared",
    '  return 1',
    '}',
    'export async function renameProject(user: { perms: number }) {',
    '  if ((user.perms & Perm.MANAGE) != 0) { // @ts-held-else-deny',
    '    return true',
    '  } else {',
    "    throw new Error('forbidden')",
    '  }',
    '}',
    'export async function publishProject(user: { perms: number }) {',
    "  if (!(user.perms & PUBLISH)) throw new Error('forbidden') // @ts-negated-const",
    '  return 1',
    '}',
    'export async function pinProject(user: { perms: number }) {',
    "  if ((user.perms & 4) === 0) throw new Error('forbidden') // @ts-literal-mask",
    '  return 1',
    '}',
    'export async function hideProject(user: { perms: number }) {',
    "  if (user.perms & Perm.MANAGE) throw new Error('forbidden') // @ts-denies-holder",
    '  return 1',
    '}',
    'export async function tagProject(user: { perms: number }) {',
    '  if ((user.perms & Perm.MANAGE) === 0) { // @ts-admits-cleared',
    '    return true',
    '  } else {',
    "    throw new Error('forbidden')",
    '  }',
    '}',
    '',
  ],
}

function fixtureRepo(): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-cam-guard-bitmask-'))
  disposers.push(() => rmSync(root, { recursive: true, force: true }))
  for (const [rel, lines] of Object.entries(FILES)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), lines.join('\n'))
  }
  return root
}

/** `file:line` of the unique fixture line carrying `@marker`. */
function anchorOf(marker: string): string {
  for (const [rel, lines] of Object.entries(FILES)) {
    const at = lines.findIndex(l => l.includes(`@${marker}`))
    if (at >= 0) return `${rel}:${at + 1}`
  }
  throw new Error(`no fixture marker ${marker}`)
}

describe('guard-anchor verifier: permission-bitmask / capability-flag guards', () => {
  const root = fixtureRepo()
  const verify = (marker: string, operationKey = 'POST /project/1/keys') =>
    verifyCamGuardAnchor(root, { anchor: anchorOf(marker), operationKey, scope: 'sibling' })
  const verified = (marker: string, operationKey?: string) => {
    const res = verify(marker, operationKey)
    assert.ok(res.verified, `${marker}: ${JSON.stringify(res)}`)
    return res
  }

  it('binds a Go Subrouter.Use(GetMustCanMiddleware(db.Flag)) through the factory and its bitmask predicate', () => {
    const res = verified('go-must-can')
    assert.equal(res.requiredRole, 'canmanageprojectresources')
    assert.equal(res.symbol, 'Route')
    assert.equal(res.line, Number(anchorOf('go-must-can').split(':')[1]) - 1)
    assert.ok(res.guardPattern.includes('-> api/projects/middleware.go:10'), res.guardPattern)
    const bitwise = verified('go-bitwise', 'PUT /flags/x')
    assert.equal(bitwise.requiredRole, 'canupdateproject')
    assert.ok(
      bitwise.guardPattern.includes('-> api/projects/middleware.go:23'),
      bitwise.guardPattern,
    )
  })

  it('binds TS bitwise flag tests on a principal value (cleared-deny, held-admit, const / bound masks)', () => {
    assert.equal(verified('ts-cleared').requiredRole, 'manage')
    assert.equal(verified('ts-held-else-deny').requiredRole, 'manage')
    assert.equal(verified('ts-negated-const').requiredRole, 'publish')
    // A middleware factory's mask parameter binds the call-site flag constant.
    assert.equal(verified('ts-router-flag', 'POST /projects/1/keys').requiredRole, 'manage')
  })

  it('rejects unguarded, logging-only, pass-through, rebound, waived and non-restrictive flag guards (0 FP)', () => {
    const cases: Array<[string, string, string?]> = [
      ['go-unguarded', 'no_role_guard_ast'],
      ['go-logging', 'no_role_guard_ast'],
      ['go-pass-through', 'no_role_guard_ast'],
      ['go-rebound', 'no_role_guard_ast'],
      ['go-nested-rebound', 'no_role_guard_ast'],
      ['go-request-bypass', 'no_role_guard_ast'],
      // An unknown operation method cannot clear the factory's method exemptions.
      ['go-must-can', 'no_role_guard_ast', '/project/1/keys'],
      // The factory exempts reads: a GET operation on the guarded receiver is not gated.
      ['go-must-can', 'no_role_guard_ast', 'GET /project/1/keys'],
      ['ts-literal-mask', 'no_role_guard_ast'],
      ['ts-denies-holder', 'vacuous_guard'],
      ['ts-admits-cleared', 'no_role_guard_ast'],
    ]
    for (const [marker, reason, op] of cases)
      assert.deepEqual(verify(marker, op), { verified: false, reason }, `${marker} ${op ?? ''}`)
  })
})
