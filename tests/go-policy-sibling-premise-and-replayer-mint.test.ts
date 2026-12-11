/**
 * Structural policy guards (vulnerable + clean twins, 0 FP):
 *   1. Go struct-field method handlers (`hs.svc.Handle`) bind through the field's declared type to their unit and keep
 *      the group / route middleware role premise; an interface-typed field or an unguarded registration binds nothing.
 *   2. A concrete non-digit path segment (slug / channel) binds the unique most specific `:param` route template; an
 *      exact static route always wins and an ambiguous tie fails closed.
 *   3. An attested router sibling guard the kernel can never accept (read probe, 1–2 char subject, sub-admin role)
 *      does not shadow the operation's own verified premise.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import {
  extractPolicyModel,
  type PolicyModel,
} from '../src/server/discovery/audit/policy-model-extractor.ts'
import {
  routerSiblingPremiseEligible,
  slotResolvedRouteKey,
} from '../src/server/discovery/audit/sibling-premise-eligibility.ts'
import { resolveVerifiedRolePremise } from '../src/server/discovery/audit/sibling-role-attestation.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type Files = Readonly<Record<string, string>>

function repoOf(files: Files): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-go-sibling-'))
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text, 'utf8')
  }
  return root
}
function modelOf(files: Files): PolicyModel {
  const root = repoOf(files)
  try {
    return extractPolicyModel({ repoRoot: root, env: {} })
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}

// ---- 1. Go struct-field method handlers ------------------------------------------------------------------------

const goServer = (fieldType: string): string =>
  [
    'package api',
    'type HTTPServer struct {',
    `\tPushGateway ${fieldType} \`json:"-"\``,
    '\tstore Store',
    '}',
  ].join('\n')
const goRoutes = (groupMw: string): string =>
  [
    'package api',
    'func (hs *HTTPServer) registerRoutes(r Router) {',
    '\treqAdmin := mw.ReqOrgAdmin',
    '\treqSignedIn := mw.ReqSignedIn',
    '\tr.Group("/api/live", func(live RouteRegister) {',
    '\t\tlive.Post("/push/:streamId", hs.PushGateway.Handle)',
    `\t}, ${groupMw})`,
    '}',
  ].join('\n')
const goHandler = (pkg: string, recv: string): string =>
  [
    `package ${pkg}`,
    `func (g *${recv}) Handle(c *Ctx) Response {`,
    '\tg.store.Push(c.Params(":streamId"))',
    '\treturn JSON(200, nil)',
    '}',
  ].join('\n')
const goFiles = (fieldType: string, groupMw: string): Files => ({
  'pkg/api/http_server.go': goServer(fieldType),
  'pkg/api/api.go': goRoutes(groupMw),
  // Two units share the method name `Handle`: only the field's declared type disambiguates them.
  'pkg/services/live/pushhttp/handler.go': goHandler('pushhttp', 'Gateway'),
  'pkg/services/other/handler.go': goHandler('other', 'Other'),
})
const PUSH_KEY = 'POST /api/live/push/:streamId'

test('Go struct-field handler `hs.X.Handle` binds to its typed unit and keeps the middleware role premise', () => {
  const m = modelOf(goFiles('*pushhttp.Gateway', 'reqAdmin'))
  const p = m.rolePremises.find(
    x => x.kind === 'whitebox_guard_premise' && x.operationHint === PUSH_KEY,
  )
  assert.ok(p, JSON.stringify(m.rolePremises))
  assert.deepEqual(p.requiredRoles, ['admin'])
  assert.equal(p.file, 'pkg/services/live/pushhttp/handler.go')
  assert.ok(
    m.rules.every(r => r.file !== 'pkg/services/other/handler.go'),
    'the same-named method never binds',
  )
})

test('0-FP: unguarded struct-field registration and interface-typed fields bind no role premise', () => {
  assert.deepEqual(modelOf(goFiles('*pushhttp.Gateway', 'reqSignedIn')).rolePremises, [])
  // An interface-typed field names no receiver type: the ambiguous `Handle` symbol stays unbound.
  assert.deepEqual(modelOf(goFiles('PushService', 'reqAdmin')).rolePremises, [])
})

// ---- 2. Non-digit parameterized route segments --------------------------------------------------------------------

const premise = (operationHint: string): PolicyModel['rolePremises'][number] => ({
  kind: 'whitebox_guard_premise',
  resource: 'push',
  operationHint,
  requiredRoles: ['admin'],
  file: 'pkg/api/push.go',
  line: 3,
  evidenceSummary: 'middleware on Handle requires admin',
})
const staticRule = (routeHint: string) =>
  ({
    routeHint,
    role: 'member',
    file: 'pkg/api/status.go',
    line: 2,
    enclosingSymbol: 'Status',
  }) as never

test('a non-digit concrete segment binds the `:param` route template premise', () => {
  const model = { rolePremises: [premise(PUSH_KEY)] }
  const hit = resolveVerifiedRolePremise(model, 'POST /api/live/push/probealpha')
  assert.equal(hit?.requiredRole, 'admin', JSON.stringify(hit))
  assert.equal(hit?.operationKey, PUSH_KEY)
  // `{param}` templates and another verb never cross-bind.
  const braces = { rolePremises: [premise('POST /api/live/push/{channel}')] }
  assert.equal(
    resolveVerifiedRolePremise(braces, 'POST /api/live/push/probealpha')?.requiredRole,
    'admin',
  )
  assert.equal(resolveVerifiedRolePremise(model, 'DELETE /api/live/push/probealpha'), undefined)
  assert.equal(resolveVerifiedRolePremise(model, 'POST /api/live/push/probealpha/extra'), undefined)
})

test('0-FP: an exact static route wins over `:param`; an ambiguous best-specificity tie binds nothing', () => {
  const withStatic = {
    rolePremises: [premise(PUSH_KEY)],
    rules: [staticRule('POST /api/live/push/status')],
  }
  assert.equal(resolveVerifiedRolePremise(withStatic, 'POST /api/live/push/status'), undefined)
  assert.equal(
    resolveVerifiedRolePremise(withStatic, 'POST /api/live/push/probealpha')?.requiredRole,
    'admin',
  )
  const tie = { rolePremises: [premise(PUSH_KEY), premise('POST /api/live/:kind/probealpha')] }
  assert.equal(resolveVerifiedRolePremise(tie, 'POST /api/live/push/probealpha'), undefined)
  // The most specific template wins over a looser one.
  assert.equal(
    slotResolvedRouteKey('GET /a/b/c', ['GET /a/:x/:y', 'GET /a/b/:y'], () => false),
    'GET /a/b/:y',
  )
})

test('Go struct-field premise binds a non-digit concrete probe key end to end', () => {
  const m = modelOf(goFiles('*pushhttp.Gateway', 'reqAdmin'))
  assert.equal(
    resolveVerifiedRolePremise(m, 'POST /api/live/push/probealpha')?.requiredRole,
    'admin',
  )
  assert.equal(
    resolveVerifiedRolePremise(
      modelOf(goFiles('*pushhttp.Gateway', 'reqSignedIn')),
      'POST /api/live/push/probealpha',
    ),
    undefined,
  )
})

test('router sibling eligibility mirrors the kernel structural rules (read, role tier, subject entropy, self)', () => {
  const probes = [
    { pathTemplate: '/api/teams/:id/members', concretePath: '/api/teams/48213/members' },
  ]
  const base = {
    operationKey: 'POST /api/teams/:id/members',
    requiredRole: 'owner',
    actorSubject: 'org_member',
    probes,
  }
  assert.equal(routerSiblingPremiseEligible(base), true)
  assert.equal(
    routerSiblingPremiseEligible({ ...base, operationKey: 'GET /api/teams/:id/members' }),
    false,
  )
  assert.equal(routerSiblingPremiseEligible({ ...base, requiredRole: 'manager' }), false)
  assert.equal(routerSiblingPremiseEligible({ ...base, actorSubject: undefined }), false)
  assert.equal(routerSiblingPremiseEligible({ ...base, probes: [] }), false)
  const shortId = [
    { pathTemplate: '/api/teams/:id/members', concretePath: '/api/teams/42/members' },
  ]
  assert.equal(routerSiblingPremiseEligible({ ...base, probes: shortId }), false)
  const selfOnly = [{ pathTemplate: '/api/users/:id', concretePath: '/api/users/org_member' }]
  assert.equal(routerSiblingPremiseEligible({ ...base, probes: selfOnly }), false)
  const lowEntropy = [{ pathTemplate: '/api/teams/{slug}', concretePath: '/api/teams/abcdef' }]
  assert.equal(routerSiblingPremiseEligible({ ...base, probes: lowEntropy }), false)
})
