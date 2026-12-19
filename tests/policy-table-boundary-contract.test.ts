/**
 * Rung-1 (<5s, `$0`, loopback-free) pins for the C62-W3 policy-table boundary:
 *   - M5: an attested sibling guard is never relabeled as the `target` guard of a READ operation (strictly FP-reducing):
 *     a write probe beside guarded siblings still binds the AST-verified sibling guard; an attested unguarded read
 *     sibling never resolves (the REST attestation refuses it upstream, the verifier bans the relabel for every source);
 *   - M6: `indexWireObservedOpenApiOps` indexes `operationId -> CanonicalOperationKey` ONLY for wire-observed REST
 *     operation keys (unobserved spec operations, specificity ties and multiplexed keys are never indexed; the most
 *     specific slot-exact template wins, via the shared `routeSlotSpecificity`).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { camGuardAnchorPortOf } from '../src/server/discovery/audit/cam-guard-anchor-verifier.ts'
import { indexWireObservedOpenApiOps } from '../src/server/discovery/audit/policy-openapi-dispatch.ts'
import { resolvePolicyModelScanBudget } from '../src/server/run-safety-budgets.ts'

function repo(t: TestContext, files: Readonly<Record<string, string>>): string {
  const root = mkdtempSync(join(tmpdir(), 'policy-table-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(join(root, rel, '..'), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return root
}

/** Express admin router: guarded siblings + one unguarded route of the same resource (`method`). */
const adminRouter = (method: 'post' | 'get'): string =>
  [
    `import { Router } from 'express'`,
    `export const router = Router()`,
    `function requireAdmin(req, res, next) {`,
    `  if (req.user.role !== 'admin') return res.status(403).json({ error: 'forbidden' })`,
    `  next()`,
    `}`,
    `export async function listUsers(req, res) { res.json([]) }`,
    `export async function deleteUser(req, res) { res.json({ ok: true }) }`,
    `export async function settings(req, res) { res.json({ ok: true }) }`,
    `router.get('/api/admin/users', requireAdmin, listUsers)`,
    `router.delete('/api/admin/users/:id', requireAdmin, deleteUser)`,
    `router.${method}('/api/admin/settings', settings)`,
  ].join('\n')

describe('M5: sibling-guard relabel ban on read operations', () => {
  it('write probe beside guarded siblings binds the verified sibling guard as target', t => {
    const port = camGuardAnchorPortOf(
      repo(t, { 'src/routes/admin.ts': adminRouter('post') }),
      () => {},
    )
    assert.equal(port.kind, 'mounted')
    if (port.kind !== 'mounted') return
    const res = port.resolve({ operationKey: 'POST /api/admin/settings' })
    assert.equal(res.kind, 'resolved', JSON.stringify(res))
  })

  it("read twin: an attested unguarded Go read sibling never takes the guarded mutations' guard as target", t => {
    const handler = (name: string, body: string): string =>
      [`func (s *Server) ${name}(c *Ctx) Response {`, body, `\treturn JSON(200, nil)`, `}`].join(
        '\n',
      )
    const adminCheck = [
      `\tif err := s.guardian.CanAdmin(c.Ctx, c.OrgID, c.ParamsInt(":id")); err != nil {`,
      `\t\treturn Error(403, "not allowed", err)`,
      `\t}`,
    ].join('\n')
    const list = `\tmembers := s.store.List(c.Ctx, c.ParamsInt(":id"))\n\t_ = members`
    const root = repo(t, {
      'pkg/api/api.go': [
        `package api`,
        `func (s *Server) registerRoutes(r Router) {`,
        `\treqSignedIn := mw.ReqSignedIn`,
        `\tr.Group("/api", func(api RouteRegister) {`,
        `\t\tapi.Group("/items", func(sub RouteRegister) {`,
        `\t\t\tsub.Get("/:id/members", wrap(s.GetMembers))`,
        `\t\t\tsub.Post("/:id/members", wrap(s.AddMember))`,
        `\t\t\tsub.Delete("/:id/members/:userId", wrap(s.RemoveMember))`,
        `\t\t}, reqSignedIn)`,
        `\t}, reqSignedIn)`,
        `}`,
      ].join('\n'),
      'pkg/api/members.go': [
        `package api`,
        handler('GetMembers', list),
        handler('AddMember', adminCheck),
        handler('RemoveMember', adminCheck),
      ].join('\n'),
    })
    const port = camGuardAnchorPortOf(root, () => {})
    if (port.kind !== 'mounted') return assert.fail('port not mounted')
    const res = port.resolve({ operationKey: 'GET /api/items/:id/members' })
    assert.equal(res.kind, 'unresolved', JSON.stringify(res))
    if (res.kind === 'unresolved')
      assert.ok(
        ['sibling_guard_read_relabel_banned', 'no_verified_route_guard'].includes(res.reason),
        res.reason,
      )
    // The guarded sibling mutation itself still resolves (the ban is read-only, never a blanket veto).
    assert.equal(port.resolve({ operationKey: 'POST /api/items/:id/members' }).kind, 'resolved')
  })
})

const SPEC = [
  'openapi: 3.0.0',
  'paths:',
  '  /api/teams/{teamId}:',
  '    get:',
  '      operationId: getTeam',
  '    delete:',
  '      operationId: deleteTeam',
  '  /api/teams/{teamId}/members/{memberId}:',
  '    put:',
  '      operationId: updateMember',
].join('\n')

describe('M6: wire-observed OpenAPI operation index', () => {
  const walk = resolvePolicyModelScanBudget().walk

  it('indexes only wire-observed operation keys', t => {
    const root = repo(t, { 'docs/openapi.yaml': SPEC })
    const idx = indexWireObservedOpenApiOps(
      root,
      walk,
      new Set(['GET /api/teams/t-1', 'POST /graphql#gql:query:me']),
    )
    assert.equal(idx.truncated, false)
    assert.deepEqual([...idx.byWireKey.keys()], ['GET /api/teams/t-1'])
    const fact = idx.byWireKey.get('GET /api/teams/t-1')!
    assert.equal(fact.operationId, 'getTeam')
    assert.equal(fact.declaredOperationKey, 'GET /api/teams/{teamId}')
    assert.equal(fact.specFile, 'docs/openapi.yaml')
    assert.equal(
      [...idx.byWireKey.values()].some(
        f => f.operationId === 'deleteTeam' || f.operationId === 'updateMember',
      ),
      false,
      'unobserved spec operations are never indexed',
    )
  })

  it('segment-exact matching: a parent / sub-path never matches; no observation reads nothing', t => {
    const root = repo(t, { 'openapi.yaml': SPEC })
    const idx = indexWireObservedOpenApiOps(
      root,
      walk,
      new Set(['GET /api/teams', 'GET /api/teams/t-1/members']),
    )
    assert.equal(idx.byWireKey.size, 0)
    assert.equal(indexWireObservedOpenApiOps(root, walk, new Set()).byWireKey.size, 0)
  })

  it('the most specific slot-exact template wins over a fully parameterized one', t => {
    const spec = `${SPEC}\n  /api/teams/{teamId}/members/me:\n    put:\n      operationId: updateSelf`
    const root = repo(t, { 'openapi.yaml': spec })
    const idx = indexWireObservedOpenApiOps(root, walk, new Set(['PUT /api/teams/t-1/members/me']))
    assert.equal(idx.byWireKey.get('PUT /api/teams/t-1/members/me')?.operationId, 'updateSelf')
  })

  it('an ambiguous template match is dropped, never guessed', t => {
    const other = SPEC.replace('getTeam', 'getTeamV2')
    const root = repo(t, { 'openapi.yaml': SPEC, 'v2/openapi.yaml': other })
    const idx = indexWireObservedOpenApiOps(root, walk, new Set(['GET /api/teams/t-1']))
    assert.equal(idx.byWireKey.size, 0)
  })

  it('the mounted guard port consults the index without changing an unrelated miss', t => {
    const root = repo(t, { 'openapi.yaml': SPEC, 'src/app.ts': 'export const x = 1\n' })
    const counters: string[] = []
    const port = camGuardAnchorPortOf(root, c => void counters.push(c))
    if (port.kind !== 'mounted') return assert.fail('port not mounted')
    const res = port.resolve({ operationKey: 'GET /api/teams/t-1' })
    assert.deepEqual(res, { kind: 'unresolved', reason: 'no_verified_route_guard' })
    assert.equal(counters.includes('rbac.cam_guard_anchor.openapi_spec_walk_truncated'), false)
  })
})
