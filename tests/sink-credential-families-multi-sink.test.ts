/**
 * Credential-state families (`step_up_factor_omission`, `unverified_identity_merge`) bind EVERY unverified sink a route
 * reaches, not just the first one: two credential writes in one handler yield two hypotheses at distinct lines, and the
 * clean twin (a dominating crypto-library verification) yields none. Hermetic, < 5s.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import { compileSinkHypotheses } from '../src/server/discovery/audit/sink-hypothesis-compiler.ts'
import type { RouteGuardIRRecord } from '../src/server/discovery/route-ir/types.ts'

const roots: string[] = []
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})
function repo(files: Readonly<Record<string, readonly string[]>>): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-credential-sinks-'))
  roots.push(root)
  for (const [rel, lines] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), `${lines.join('\n')}\n`)
  }
  return root
}
const FILE = 'src/routes/account.ts'
const rec = (line: number): RouteGuardIRRecord => ({
  opKey: 'http:POST /account/credentials',
  protocol: 'http',
  framework: 'express',
  method: 'POST',
  pathTemplate: '/account/credentials',
  sourceFile: FILE,
  line,
  mountChain: [],
  guardChain: [],
  paramSlots: [],
  handler: { file: FILE, line },
  provenance: 'proven',
  confidence: 1,
})
const source = (verified: boolean): string[] => [
  "import bcrypt from 'bcrypt'",
  "import { prisma } from '../db'",
  'export async function rotateCredentials(req: any, res: any) {',
  ...(verified
    ? [
        '  const ok = await bcrypt.compare(req.body.current, req.user.passwordHash)',
        "  if (!ok) return res.status(403).json({ error: 'denied' })",
      ]
    : []),
  '  await prisma.user.update({ where: { id: req.user.id }, data: { passwordHash: req.body.hash } })',
  '  await prisma.session.deleteMany({ where: { userId: req.user.id } })',
  '  res.json({ ok: true })',
  '}',
]
function stepUpLines(verified: boolean): number[] {
  const files = { 'src/db.ts': ['export const prisma: any = {}'], [FILE]: source(verified) }
  const out = compileSinkHypotheses({ repoDir: repo(files), routeIr: [rec(3)] })
  return out.hypotheses
    .filter(h => h.kind === 'step_up_factor_omission' && h.file === FILE)
    .map(h => h.line)
    .sort((a, b) => a - b)
}

describe('credential-state sink families', () => {
  it('binds every unverified credential sink on one route', () => {
    assert.deepEqual(stepUpLines(false), [4, 5])
  })
  it('clean twin: a dominating crypto verification binds nothing', () => {
    assert.deepEqual(stepUpLines(true), [])
  })
})
