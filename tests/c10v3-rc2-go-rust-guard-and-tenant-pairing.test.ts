/**
 * Go / Rust guard-anchor linkage and same-tenant superior witness pairing (hermetic, <5s):
 *   - A Go route statement binds the guard of its receiver's `r.Use(mw)` middleware or its own middleware argument
 *     (`perm(models.PermX)`) only when the unique in-repo middleware denies with an explicit 401 / 403 and exits before
 *     its continuation; logging, external, pass-through, status-less, nested or rebound middleware fails closed.
 *   - A Rust `?`-propagated helper binds only when its body verifies: an earlier pass-through allow path refutes it
 *     (the helper's name never confers the role).
 *   - A same-tenant superior 2xx + lower-rank 403 witness pairs into a live premise even when cross-tenant witnesses
 *     (or a cross-tenant owner in the probe tenant's slot) lead the ledger; cross-tenant witnesses alone pair nothing.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import { createPersonaRankPort } from '../src/server/core/auth/persona-rank.ts'
import type { RecordedRequestExchange } from '../src/server/core/ports/recorded-exchange.ts'
import { verifyCamGuardAnchor } from '../src/server/discovery/audit/cam-guard-anchor-verifier.ts'
import type { IntraTenantRbacExchange } from '../src/server/kernel/index.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import {
  resolveLiveDynamicRolePremise,
  type LiveDynamicDenialWitness,
} from '../src/server/verify/inline/live-dynamic-role-premises.ts'

const goMiddleware = (name: string, body: readonly string[]): string[] => [
  `func ${name}(next http.Handler) http.Handler {`,
  '\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {',
  '\t\tu := currentUser(r)',
  ...body.map(l => `\t\t${l}`),
  '\t})',
  '}',
]
const ROLE_CHECK = 'if u.Role != "admin" {'
const FORBID = ['\thttp.Error(w, "forbidden", http.StatusForbidden)', '\treturn', '}']
const NEXT = 'next.ServeHTTP(w, r)'
const mount = (fn: string, mw: string, path: string, marker: string): string[] => [
  `func ${fn}(r chi.Router) {`,
  `\tr.Use(${mw})`,
  `\tr.Post("${path}", handle) // ${marker}`,
  '}',
]
const factory = (name: string, cond: string, deny: string): string[] => [
  `func ${name}(p models.Permission) echo.MiddlewareFunc {`,
  '\treturn func(next echo.HandlerFunc) echo.HandlerFunc {',
  '\t\treturn func(c echo.Context) error {',
  '\t\t\tu := c.Get("user").(*models.User)',
  `\t\t\tif ${cond} {`,
  `\t\t\t\t${deny}`,
  '\t\t\t}',
  '\t\t\treturn next(c)',
  '\t\t}',
  '\t}',
  '}',
]
const FORBIDDEN = 'return echo.NewHTTPError(http.StatusForbidden, "denied")'

const FILES: Readonly<Record<string, readonly string[]>> = {
  'internal/web/routes.go': [
    'package web',
    ...goMiddleware('adminOnly', [ROLE_CHECK, ...FORBID, NEXT]),
    ...goMiddleware('logRequests', ['log.Println(u.ID)', NEXT]),
    ...goMiddleware('previewThenAdmin', [
      'if r.URL.Query().Get("preview") != "" {',
      `\t${NEXT}`,
      '\treturn',
      '}',
      ROLE_CHECK,
      ...FORBID,
      NEXT,
    ]),
    ...goMiddleware('adminSilent', [ROLE_CHECK, '\treturn', '}', NEXT]),
    ...goMiddleware('adminAfterNext', [NEXT, ROLE_CHECK, ...FORBID]),
    ...goMiddleware('adminOnWrites', [
      'if r.Method != "GET" {',
      `\t${ROLE_CHECK}`,
      ...FORBID.map(l => `\t${l}`),
      '}',
      NEXT,
    ]),
    ...mount('AdminRoutes', 'adminOnly', '/api/users', '@go-use'),
    ...mount('LoggedRoutes', 'logRequests', '/api/notes', '@go-logged'),
    ...mount('PreviewRoutes', 'previewThenAdmin', '/api/preview', '@go-pass'),
    ...mount('SilentRoutes', 'adminSilent', '/api/silent', '@go-silent'),
    ...mount('LateRoutes', 'adminAfterNext', '/api/late', '@go-late'),
    ...mount('WriteRoutes', 'adminOnWrites', '/api/writes', '@go-nested'),
    'func ExternalRoutes(r chi.Router) {',
    '\tr.Use(middleware.RequireRole("admin"))',
    '\tr.Post("/api/external", handle) // @go-external',
    '}',
    'func ReboundRoutes(r chi.Router) {',
    '\tr.Use(adminOnly)',
    '\tr = chi.NewRouter()',
    '\tr.Post("/api/rebound", handle) // @go-rebound',
    '}',
    ...factory('perm', '!u.HasPerm(p)', FORBIDDEN),
    ...factory('aclPerm', '!acl.Allowed(u, p)', FORBIDDEN),
    ...factory('loosePerm', '!u.Grants(p)', FORBIDDEN),
    ...factory('leakyPerm', '!u.HasPerm(p)', 'return next(c)'),
    ...factory('viewPerm', '!u.HasPerm(p)', 'return c.JSON(http.StatusOK, nil)'),
    'func PermRoutes(g *echo.Group) {',
    '\tg.DELETE("/api/users/:id", deleteUser, perm(models.PermUsersManage)) // @go-perm',
    '\tg.DELETE("/api/acl/:id", deleteACL, aclPerm(models.PermUsersManage)) // @go-acl',
    '\tg.DELETE("/api/loose/:id", deleteLoose, loosePerm(models.PermUsersManage)) // @go-loose',
    '\tg.DELETE("/api/leaky/:id", deleteLeaky, leakyPerm(models.PermUsersManage)) // @go-leaky',
    '\tg.DELETE("/api/view/:id", deleteView, viewPerm(models.PermUsersManage)) // @go-view',
    '}',
  ],
  'models/perms.go': [
    'package models',
    'func (u *User) HasPerm(p Permission) bool {',
    '\t_, ok := u.PermissionsMap[p]',
    '\treturn ok',
    '}',
    'func (u *User) Grants(p Permission) bool {',
    '\treturn true',
    '}',
  ],
  'src/api/users.rs': [
    'pub fn check_admin(user: &User) -> Result<(), ApiError> {',
    '    if !user.is_admin() {',
    '        return Err(ApiError::Forbidden);',
    '    }',
    '    Ok(())',
    '}',
    'pub async fn delete_user(user: User) -> Result<HttpResponse, ApiError> {',
    '    check_admin(&user)?; // @rust-q',
    '    Ok(HttpResponse::NoContent().finish())',
    '}',
    'pub fn audit(user: &User) -> Result<(), ApiError> {',
    '    log::info!("{}", user.id);',
    '    Ok(())',
    '}',
    'pub async fn list_users(user: User) -> Result<HttpResponse, ApiError> {',
    '    audit(&user)?; // @rust-benign',
    '    Ok(HttpResponse::Ok().finish())',
    '}',
    'pub fn check_admin_preview(user: &User, preview: bool) -> Result<(), ApiError> {',
    '    if preview {',
    '        return Ok(());',
    '    }',
    '    if !user.is_admin() {',
    '        return Err(ApiError::Forbidden);',
    '    }',
    '    Ok(())',
    '}',
    'pub async fn purge_users(user: User, preview: bool) -> Result<HttpResponse, ApiError> {',
    '    check_admin_preview(&user, preview)?; // @rust-pass',
    '    Ok(HttpResponse::NoContent().finish())',
    '}',
  ],
}

const roots: string[] = []
after(() => {
  for (const root of roots) rmSync(root, { recursive: true, force: true })
})

function repo(): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-go-rust-guard-'))
  roots.push(root)
  for (const [rel, lines] of Object.entries(FILES)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), `${lines.join('\n')}\n`)
  }
  return root
}

function anchorOf(marker: string): string {
  for (const [rel, lines] of Object.entries(FILES)) {
    const i = lines.findIndex(l => l.endsWith(`// ${marker}`))
    if (i >= 0) return `${rel}:${i + 1}`
  }
  throw new Error(`marker ${marker}`)
}

describe('Go / Rust guard-anchor linkage', () => {
  const root = repo()
  const verify = (marker: string, operationKey: string) =>
    verifyCamGuardAnchor(root, { anchor: anchorOf(marker), operationKey })

  it('Go r.Use(middleware) and perm(models.PermX) with a verified 403 deny exit bind hostVerified', () => {
    const use = verify('@go-use', 'POST /api/users')
    assert.equal(use.verified && use.premise.hostVerified, true, JSON.stringify(use))
    assert.equal(use.verified && use.requiredRole, 'admin')
    assert.match(
      use.verified ? use.guardPattern : '',
      /r\.Use\(adminOnly\) -> internal\/web\/routes\.go:\d+/,
    )
    const perm = verify('@go-perm', 'DELETE /api/users/{id}')
    assert.equal(perm.verified && perm.premise.hostVerified, true, JSON.stringify(perm))
    assert.equal(perm.verified && perm.requiredRole, 'permusersmanage')
  })

  it('a target Go middleware guard never lends itself to another operation', () => {
    assert.deepEqual(verify('@go-use', 'POST /api/notes'), {
      verified: false,
      reason: 'operation_unbound',
    })
  })

  it('Rust ?-propagated admin helper returning Err(Forbidden) binds hostVerified', () => {
    const v = verify('@rust-q', 'DELETE /api/users')
    assert.equal(v.verified && v.premise.hostVerified, true, JSON.stringify(v))
    assert.equal(v.verified && v.requiredRole, 'admin')
  })

  it('benign, external, pass-through, status-less, late, nested or rebound Go middleware fails closed', () => {
    for (const [marker, op] of [
      ['@go-logged', 'POST /api/notes'],
      ['@go-pass', 'POST /api/preview'],
      ['@go-silent', 'POST /api/silent'],
      ['@go-late', 'POST /api/late'],
      ['@go-nested', 'POST /api/writes'],
      ['@go-external', 'POST /api/external'],
      ['@go-rebound', 'POST /api/rebound'],
      ['@go-acl', 'DELETE /api/acl/{id}'],
      ['@go-loose', 'DELETE /api/loose/{id}'],
      ['@go-leaky', 'DELETE /api/leaky/{id}'],
      ['@go-view', 'DELETE /api/view/{id}'],
    ] as const)
      assert.deepEqual(verify(marker, op), { verified: false, reason: 'no_role_guard_ast' }, marker)
  })

  it('a benign Rust helper or one with an earlier pass-through allow path fails closed', () => {
    assert.equal(verify('@rust-benign', 'GET /api/users').verified, false)
    assert.deepEqual(verify('@rust-pass', 'DELETE /api/users'), {
      verified: false,
      reason: 'cross_file_policy_unverified',
    })
  })
})

const ORIGIN = 'http://127.0.0.1:4100'
const PROBE_PATH = '/api/projects/prj_8f3a2c91/archive'
const SIBLING_PATH = '/api/projects/prj_8f3a2c91'
const DECLARED: Readonly<Record<string, { role: string; tenant: string }>> = {
  'admin-a': { role: 'admin', tenant: 'tenant-a' },
  'member-a': { role: 'member', tenant: 'tenant-a' },
  'peer-a': { role: 'member', tenant: 'tenant-a' },
  'admin-b': { role: 'admin', tenant: 'tenant-b' },
  'member-b': { role: 'member', tenant: 'tenant-b' },
}

const rec = (
  id: string,
  persona: string,
  over: Partial<RecordedRequestExchange>,
): RecordedRequestExchange => ({
  exchangeId: id,
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: SIBLING_PATH,
  persona,
  status: 200,
  responseHeaders: { 'content-type': 'application/json' },
  responseJson: { name: 'settings' },
  timestampMs: 1,
  ...over,
})

const witness = (
  tag: string,
  tenant: string,
  owner: string,
  member: string,
  at: number,
): LiveDynamicDenialWitness => ({
  kind: 'operation_denial',
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: SIBLING_PATH,
  tenant,
  ownerExchange: rec(`${tag}-owner`, owner, { timestampMs: at }),
  memberExchange: rec(`${tag}-member`, member, {
    status: 403,
    responseJson: { error: 'forbidden' },
    timestampMs: at + 1,
  }),
  memberAliveExchange: rec(`${tag}-alive`, member, {
    pathAndQuery: '/api/me',
    responseJson: { userId: `u_${member}_7` },
    timestampMs: at + 2,
  }),
  memberCustody: [`u_${member}_7`],
  attestedAuthHeaders: [],
  aliveSameGeneration: true,
})

const probe: IntraTenantRbacExchange = {
  exchangeId: 'probe',
  origin: ORIGIN,
  method: 'POST',
  path: PROBE_PATH,
  requestHeaders: { 'content-type': 'application/json' },
  requestBody: '{}',
  status: 200,
  responseJson: { ok: true },
  actorPersona: 'member-a',
  actorTenant: 'tenant-a',
  actorRole: 'member',
}

/** The prove host's wiring (`resolveProbeLivePremise`): rank relative to the probe from the whole-ledger rank port. */
function resolve(witnesses: readonly LiveDynamicDenialWitness[]) {
  const order = createPersonaRankPort({ roleOf: p => DECLARED[p]?.role ?? null, witnesses })
  return resolveLiveDynamicRolePremise({
    probe,
    probeReq: decodeProtocolRequest({
      origin: ORIGIN,
      method: probe.method,
      path: probe.path,
      headers: { 'content-type': 'application/json' },
      body: probe.requestBody,
    }),
    allExchanges: [probe],
    witnesses,
    roleOf: p => {
      const info = p ? DECLARED[p] : undefined
      if (!p || !info) return undefined
      const roleRank = order.outranks(p, 'member-a', 'tenant-a') ? 1 : 0
      return { role: info.role, roleRank, tenant: info.tenant }
    },
    probeRank: 0,
    tenant: 'tenant-a',
  })
}

describe('same-tenant superior witness pairing', () => {
  const sameTenant = witness('same', 'tenant-a', 'admin-a', 'member-a', 10)
  // Fresher windows: the resolver tries them first.
  const crossTenant = witness('cross', 'tenant-b', 'admin-b', 'member-b', 50)
  const crossOwner = witness('cross-owner', 'tenant-a', 'admin-b', 'member-a', 40)

  it('same-tenant admin 2xx + member 403 pairs even when cross-tenant witnesses lead the ledger', () => {
    for (const ws of [
      [crossTenant, crossOwner, sameTenant],
      [sameTenant, crossOwner, crossTenant],
    ]) {
      const out = resolve(ws)
      assert.equal(out.unresolved, null, JSON.stringify(out.unresolved))
      assert.equal(out.premise?.kind, 'dynamic_sibling_denial')
      assert.equal(out.premise?.requiredRole, 'admin')
      assert.deepEqual(
        out.injectedExchanges.map(e => e.exchangeId),
        ['same-owner', 'same-member', 'same-alive'],
      )
    }
  })

  it('cross-tenant witnesses or a same-rank peer alone never pair (fail closed)', () => {
    assert.equal(resolve([crossTenant, crossOwner]).premise, null)
    assert.equal(resolve([crossTenant, crossOwner]).unresolved, 'owner_does_not_outrank_probe')
    const peer = witness('peer', 'tenant-a', 'peer-a', 'member-a', 60)
    assert.deepEqual(
      [resolve([peer]).premise, resolve([peer]).unresolved],
      [null, 'owner_does_not_outrank_probe'],
    )
  })
})
