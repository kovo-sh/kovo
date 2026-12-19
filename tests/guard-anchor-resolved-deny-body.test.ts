/**
 * Guard-anchor verifier: a guard's NAME never confers a role (Rung 1, hermetic). `requireAdmin` / `adminProcedure` /
 * `isAdmin` that do not resolve to a same-file body with a live deny exit are rejected; the clean twin whose guards
 * resolve to denying role checks (role arguments bound to parameters) verifies.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import { verifyCamGuardAnchor } from '../src/server/discovery/audit/cam-guard-anchor-verifier.ts'

const roots: string[] = []
after(() => {
  for (const root of roots) rmSync(root, { recursive: true, force: true })
})

function repoWith(files: Readonly<Record<string, string>>): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-guard-body-'))
  roots.push(root)
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return root
}

/** Same handlers in both twins; only the guard definitions differ (lines 1-21 are identical). */
const HANDLERS = [
  "import { router, t } from './trpc'", // 1
  "router.post('/api/a', requireAdmin, (req, res) => res.json({}))", // 2
  'export async function stmt(user: unknown) {', // 3
  '  requireAdmin(user)',
  '  return 1',
  '}',
  "router.post('/api/b', requireRole('admin'), (req, res) => res.json({}))", // 7
  'export const appRouter = router({', // 8
  '  wipe: adminProcedure.mutation(async () => 1),', // 9
  '})',
  'export async function predicate(user: { role: string }) {', // 11
  "  if (!isAdmin(user)) throw new Error('forbidden')",
  '  return 1',
  '}',
  'export async function member(user: unknown) {', // 15
  '  auth.requireAdmin(user)',
  '  return 1',
  '}',
  'export async function inverted(user: { role: string }) {', // 19
  "  if (!isNotAdmin(user)) throw new Error('forbidden')",
  '}',
]

const NAME_ONLY = [
  ...HANDLERS,
  "import { requireAdmin, requireRole, adminProcedure, isAdmin, isNotAdmin } from './auth'",
  '',
].join('\n')

const RESOLVED = [
  ...HANDLERS,
  'function requireAdmin(req: any, res?: any) {',
  "  if (req.user.role !== 'admin') return res.status(403).end()",
  '}',
  'function requireRole(...roles: string[]) {',
  '  return (req: any, res: any, next: () => void) => {',
  '    if (!roles.includes(req.user.role)) return res.status(403).end()',
  '    next()',
  '  }',
  '}',
  'const adminProcedure = t.procedure.use(({ ctx, next }: any) => {',
  "  if (ctx.user.role !== 'admin') throw new Error('FORBIDDEN')",
  '  return next()',
  '})',
  "const isAdmin = (u: { role: string }) => u.role === 'admin'",
  "const isNotAdmin = (u: { role: string }) => u.role !== 'admin'",
  '',
].join('\n')

const DEFANGED = [
  ...HANDLERS,
  'function requireAdmin(user: unknown) {',
  '  console.log(user)',
  '}',
  'function requireRole(role: string) {',
  '  return (req: any, res: any, next: () => void) => {',
  '    if (!req.user) return res.status(401).end() // authn only: no role',
  '    next()',
  '  }',
  '}',
  '',
].join('\n')

describe('guard-anchor verifier requires a resolved deny-exit body', () => {
  const root = repoWith({
    'src/name-only.ts': NAME_ONLY,
    'src/resolved.ts': RESOLVED,
    'src/defanged.ts': DEFANGED,
  })
  // Role extraction only (`sibling` skips the target operation binding pinned in kernel-rbac-guard-anchor-route-binding-fp).
  const verify = (anchor: string) =>
    verifyCamGuardAnchor(root, { anchor, operationKey: 'POST /api/x', scope: 'sibling' })

  it('rejects name-only requireAdmin / requireRole / adminProcedure / isAdmin guards with no resolved body', () => {
    for (const line of [2, 3, 7, 9, 11, 15, 19]) {
      const anchor = `src/name-only.ts:${line}`
      assert.deepEqual(verify(anchor), { verified: false, reason: 'no_role_guard_ast' }, anchor)
    }
  })

  it('rejects a resolved guard without a live deny exit and an authn-only body', () => {
    assert.deepEqual(verify('src/defanged.ts:3'), { verified: false, reason: 'vacuous_guard' })
    assert.deepEqual(verify('src/defanged.ts:2'), { verified: false, reason: 'vacuous_guard' })
    assert.deepEqual(verify('src/defanged.ts:7'), { verified: false, reason: 'no_role_guard_ast' })
  })

  it('verifies the clean twin whose guards resolve to denying role checks', () => {
    for (const line of [2, 3, 7, 9, 11]) {
      const anchor = `src/resolved.ts:${line}`
      const res = verify(anchor)
      assert.ok(res.verified, `${anchor}: ${JSON.stringify(res)}`)
      assert.equal(res.requiredRole, 'admin', anchor)
    }
  })

  it('never resolves a member callee to a same-named local guard, nor an inverted predicate', () => {
    assert.deepEqual(verify('src/resolved.ts:15'), { verified: false, reason: 'no_role_guard_ast' })
    assert.deepEqual(verify('src/resolved.ts:19'), { verified: false, reason: 'no_role_guard_ast' })
  })
})
