/**
 * Rung-1 (<5s, `$0`) pins: the guard-anchor verifier resolves a cross-file TS guard through the run's SHARED
 * `ImportGraph` (`RepoPolicyContext.importGraph`, the resolver policy callee guards attest with), never a second module
 * resolver. A guard the policy model binds through an in-repo workspace package (`@scope/pkg` -> its `package.json`
 * entry) verifies here too, both answer the same module, and an over-deep re-export chain or an external package binds
 * nothing (fail closed).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import {
  CAM_GUARD_CROSS_FILE_POLICY_VERIFIED,
  camGuardAnchorPortOf,
  verifyCamGuardAnchor,
  type CamGuardAnchorCounter,
} from '../src/server/discovery/audit/cam-guard-anchor-verifier.ts'
import { repoPolicyContextOf } from '../src/server/discovery/audit/cam-guard-polyglot-linkage.ts'
import {
  type PolicySyntaxPhase,
  openPolicySyntaxPhase,
  policySyntaxDeadlineAtMs,
} from '../src/server/discovery/audit/policy-syntax-phase.ts'
import { MAX_IMPORT_RESOLVE_DEPTH } from '../src/server/discovery/route-ir/import-graph.ts'

function repo(t: TestContext, files: Readonly<Record<string, readonly string[]>>): string {
  const root = mkdtempSync(join(tmpdir(), 'cam-shared-graph-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  for (const [rel, lines] of Object.entries(files)) {
    mkdirSync(join(root, dirname(rel)), { recursive: true })
    writeFileSync(join(root, rel), `${lines.join('\n')}\n`)
  }
  return root
}

/** One bounded syntax phase per test, closed when the test ends. */
function phaseOf(t: TestContext, root: string): PolicySyntaxPhase {
  const phase = openPolicySyntaxPhase(root, policySyntaxDeadlineAtMs())
  t.after(() => phase.close())
  return phase
}

const ROUTE = 'apps/api/src/admin.ts'
const routeFile = (spec: string): readonly string[] => [
  `import { Router } from 'express'`,
  `import { requireAdmin } from '${spec}'`,
  `export const router = Router()`,
  `router.post('/api/admin/settings', requireAdmin, (req, res) => res.json({ ok: true }))`, // 4
]
const DENYING_GUARD = [
  `export function requireAdmin(req: any, res: any, next: () => void) {`,
  `  if (req.user.role !== 'admin') return res.status(403).json({ error: 'forbidden' })`,
  `  next()`,
  `}`,
]
const WORKSPACE: Readonly<Record<string, readonly string[]>> = {
  'package.json': [
    JSON.stringify({ name: 'mono', private: true, workspaces: ['apps/*', 'packages/*'] }),
  ],
  'packages/authz/package.json': [JSON.stringify({ name: '@scope/authz', main: 'dist/index.js' })],
  'packages/authz/src/index.ts': [`export { requireAdmin } from './guards'`],
  'packages/authz/src/guards.ts': DENYING_GUARD,
  [ROUTE]: routeFile('@scope/authz'),
}

function verify(root: string) {
  const counters: CamGuardAnchorCounter[] = []
  const port = camGuardAnchorPortOf(root, c => void counters.push(c))
  if (port.kind !== 'mounted') throw new Error('port not mounted')
  const res = port.verify({
    anchor: `${ROUTE}:4`,
    operationKey: 'POST /api/admin/settings',
    scope: 'target',
  })
  return { res, counters }
}

describe('guard-anchor cross-file TS guards bind through the shared ImportGraph', () => {
  it('an in-repo workspace package import (`@scope/pkg`) verifies, as the policy import graph binds it', t => {
    const root = repo(t, WORKSPACE)
    const graph = repoPolicyContextOf(root, phaseOf(t, root).source).importGraph()
    assert.equal(graph.resolveModule(ROUTE, '@scope/authz'), 'packages/authz/src/index.ts')
    const { res, counters } = verify(root)
    assert.ok(res.verified, JSON.stringify(res))
    assert.equal(res.requiredRole, 'admin')
    assert.ok(counters.includes(CAM_GUARD_CROSS_FILE_POLICY_VERIFIED), counters.join(','))
  })

  it('a one-off verification without a run cache resolves through the same graph', t => {
    const res = verifyCamGuardAnchor(repo(t, WORKSPACE), {
      anchor: `${ROUTE}:4`,
      operationKey: 'POST /api/admin/settings',
    })
    assert.ok(res.verified, JSON.stringify(res))
  })

  it('a same-file guard never extracts the whole-repo policy context', t => {
    const root = repo(t, {
      [ROUTE]: [
        `import { Router } from 'express'`,
        `export const router = Router()`,
        ...DENYING_GUARD.map(l => l.replace(/^export /, '')),
        `router.post('/api/admin/settings', requireAdmin, (req, res) => res.json({ ok: true }))`, // 7
      ],
    })
    let extracted = 0
    const res = verifyCamGuardAnchor(
      root,
      { anchor: `${ROUTE}:7`, operationKey: 'POST /api/admin/settings' },
      { policyContext: () => (extracted++, repoPolicyContextOf(root, phaseOf(t, root).source)) },
    )
    assert.ok(res.verified, JSON.stringify(res))
    assert.equal(extracted, 0)
  })

  it('an external node_modules package binds nothing (never walked, never trusted)', t => {
    const { res, counters } = verify(
      repo(t, {
        [ROUTE]: routeFile('authz-kit'),
        'node_modules/authz-kit/package.json': [
          JSON.stringify({ name: 'authz-kit', main: 'index.js' }),
        ],
        'node_modules/authz-kit/index.js': DENYING_GUARD,
      }),
    )
    assert.deepEqual(res, { verified: false, reason: 'no_role_guard_ast' })
    assert.ok(!counters.includes(CAM_GUARD_CROSS_FILE_POLICY_VERIFIED))
  })

  const chain = (hops: number): Record<string, readonly string[]> => {
    const files: Record<string, readonly string[]> = { [ROUTE]: routeFile('./b0') }
    for (let i = 0; i < hops; i += 1)
      files[`apps/api/src/b${i}.ts`] = [`export { requireAdmin } from './b${i + 1}'`]
    files[`apps/api/src/b${hops}.ts`] = DENYING_GUARD
    return files
  }
  it('a re-export chain within the shared depth ceiling verifies', t => {
    assert.ok(verify(repo(t, chain(MAX_IMPORT_RESOLVE_DEPTH - 1))).res.verified)
  })
  it('a re-export chain past the shared depth ceiling binds nothing (fail closed)', t => {
    const { res } = verify(repo(t, chain(MAX_IMPORT_RESOLVE_DEPTH + 2)))
    assert.deepEqual(res, { verified: false, reason: 'no_role_guard_ast' })
  })
})
