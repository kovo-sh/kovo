/**
 * Behavioral ratchet for the retired static policy-pyramid duplicates (Council #50 Move 6 Wave-1):
 *   - OpenAPI / SDL `schema_role_annotation` premises are advisory targeting only on the prove host's guard-anchor port:
 *     a schema annotation on the SAME operation as a verified white-box route guard (with a lower privileged role) never
 *     shadows / blocks its auto-resolution, and a schema-only operation never auto-binds (vulnerable + clean twin);
 *   - `maskDeadCode` is served by its `dead-code-mask.ts` leaf only (no re-export from `guard-body-liveness.ts`);
 *   - no process-global session policy registry (`attachSessionPolicySurface`) for premise resolution.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { camGuardAnchorPortOf } from '../src/server/discovery/audit/cam-guard-anchor-verifier.ts'
import * as deadCodeMask from '../src/server/discovery/audit/dead-code-mask.ts'
import * as guardBodyLiveness from '../src/server/discovery/audit/guard-body-liveness.ts'
import { extractPolicyModel } from '../src/server/discovery/audit/policy-model-extractor.ts'
import * as verifyFindingPremises from '../src/server/engine/tools/verify-finding-premises.ts'

const DELETE_USER = 'DELETE /api/admin/users/:id'

/** Express admin router with a same-file `requireAdmin` deny-exit guard, plus an OpenAPI spec annotating the routes. */
function repoWithSpec(t: TestContext, twin: 'guarded' | 'schema_only'): string {
  const root = mkdtempSync(join(tmpdir(), 'policy-pyramid-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  mkdirSync(join(root, 'src/routes'), { recursive: true })
  const guard = twin === 'guarded' ? 'requireAdmin, ' : ''
  writeFileSync(
    join(root, 'src/routes/admin.ts'),
    [
      `import { Router } from 'express'`,
      `export const router = Router()`,
      `function requireAdmin(req, res, next) {`,
      `  if (req.user.role !== 'admin') return res.status(403).json({ error: 'forbidden' })`,
      `  next()`,
      `}`,
      `export async function deleteUser(req, res) { res.json({ ok: true }) }`,
      `router.delete('/api/admin/users/:id', ${guard}deleteUser)`,
    ].join('\n'),
  )
  writeFileSync(
    join(root, 'openapi.yaml'),
    [
      'openapi: 3.0.0',
      'info:',
      '  title: t',
      '  version: 1.0.0',
      'paths:',
      '  /api/admin/users/{id}:',
      '    delete:',
      '      x-roles: [manager]',
      '      responses:',
      "        '200':",
      '          description: ok',
    ].join('\n'),
  )
  return root
}

describe('advisory OpenAPI / SDL premises never license or block guard-anchor confirmation', () => {
  it('a lower-role schema annotation on the guarded operation does not shadow its verified white-box guard', t => {
    const root = repoWithSpec(t, 'guarded')
    const kinds = extractPolicyModel({ repoRoot: root }).rolePremises.map(p => p.kind)
    assert.ok(kinds.includes('schema_role_annotation'), 'fixture must carry the OpenAPI premise')
    assert.ok(
      kinds.includes('whitebox_guard_premise'),
      'fixture must carry the route guard premise',
    )
    const port = camGuardAnchorPortOf(root, () => {})
    assert.equal(port.kind, 'mounted')
    if (port.kind !== 'mounted') return
    const res = port.resolve({ operationKey: DELETE_USER })
    assert.equal(res.kind, 'resolved', JSON.stringify(res))
  })

  it('clean twin: a schema-only operation (no route guard) never auto-binds', t => {
    const root = repoWithSpec(t, 'schema_only')
    const port = camGuardAnchorPortOf(root, () => {})
    if (port.kind !== 'mounted') return assert.fail('expected a mounted port')
    const res = port.resolve({ operationKey: DELETE_USER })
    assert.deepEqual(res, { kind: 'unresolved', reason: 'no_verified_route_guard' })
  })
})

describe('retired policy-pyramid duplicates stay retired (module surfaces)', () => {
  it('maskDeadCode is served only by its dead-code-mask leaf (no guard-body-liveness re-export)', () => {
    assert.equal('maskDeadCode' in guardBodyLiveness, false)
    const masked = deadCodeMask.maskDeadCode('if (false) { throw new Error() }\nreturn 1')
    assert.equal(masked.split('\n').length, 2, 'line-preserving')
    assert.ok(!masked.includes('throw'), 'constant-false branch blanked')
  })

  it('no process-global session policy registry is exported for premise resolution', () => {
    assert.equal('attachSessionPolicySurface' in verifyFindingPremises, false)
    assert.equal(typeof verifyFindingPremises.autoResolvedRolePremises, 'function')
  })
})
