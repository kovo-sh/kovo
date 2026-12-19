// @kernel @fixes R4-H-15, R4-H-16
/**
 * WS-11 (`R4-H-15` & `R4-H-16`) fast static-lint & regression guards:
 * 1. R4-H-15: the host-side `search_repo` worker tool (`searchRepoHostInWorker` / `buildWorkerTools`)
 *    was deleted with the v5–v8 worker loop (KILL-DEAD-ENGINE Tier A); its stress cases were retired.
 * 2. R4-H-16: the Program-Graph / invariant-synthesizer post-graph scanners (and their off-host worker
 *    tasks) were deleted with the bitter-lesson purge; GraphQL SDL operation routes remain the only
 *    static repo route source and are pinned below.
 * 3. Static lint extending R3-H-12: bans `.slice(0, ...).split('\n')` on repo content in
 *    the Phase-0 repo scanners (`phase0/static-routes.ts`, `phase0/repo-files.ts`) and keeps `agent-session.ts` free of
 *    dynamic `new RegExp()` calls.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { extractStaticSdlRoutes } from '../src/server/discovery/providers/phase0/static-routes.ts'
import { loadRepoMoveLedger, resolveCanonicalPath } from '../scripts/lib/path-aliases.ts'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const SERVER_DIR = join(REPO_ROOT, 'src', 'server')

describe('WS-11 static lint (R4-H-15 & R4-H-16)', () => {
  test('bans per-match .slice(0, ...).split(\\n) in phase0 repo scanners and dynamic RegExp in agent-session', () => {
    const scannedFiles = ['discovery/providers/phase0/static-routes.ts', 'discovery/providers/phase0/repo-files.ts'] as const

    const sliceSplitViolations: string[] = []
    const sliceSplitRe = /\.slice\s*\(\s*0\s*,[^)\n]{1,120}\)\s*\.split\s*\(\s*(?:['"`]\\n['"`]|\/\\r\?\\n\/)\s*\)/
    for (const file of scannedFiles) {
      const src = readFileSync(join(SERVER_DIR, file), 'utf8')
      const lines = src.split('\n')
      for (let i = 0; i < lines.length; i += 1) {
        const codePart = lines[i]!.replace(/\/\/.*$/, '').replace(/^\s*\*.*$/, '')
        if (sliceSplitRe.test(codePart)) {
          sliceSplitViolations.push(`src/server/${file}:${i + 1}: ${lines[i]!.trim()}`)
        }
      }
    }
    assert.deepEqual(
      sliceSplitViolations,
      [],
      `Found forbidden quadratic per-match .slice(0, ...).split('\\n') patterns:\n${sliceSplitViolations.join('\n')}`,
    )

    // Verify `agent-session.ts` stays free of dynamic RegExp construction
    const sessionSrc = readFileSync(join(REPO_ROOT, resolveCanonicalPath('src/server/agent-session.ts', loadRepoMoveLedger(REPO_ROOT))), 'utf8')
    assert.equal(
      /\bnew\s+RegExp\s*\(/.test(sessionSrc),
      false,
      'agent-session.ts must contain zero dynamic new RegExp() calls',
    )
  })
})

describe('R4-H-16: GraphQL SDL static routes', () => {
  test('GraphQL SDL operation routes are extracted from a mounted repo', t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-r4-h16-sdl-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    mkdirSync(join(dir, 'acme', 'api'), { recursive: true })
    const sdl = 'type Query {\n  orders(first: Int): [Order]\n}\ntype Mutation {\n  refundOrder(id: ID!): Order\n}\n'
    writeFileSync(join(dir, 'acme', 'api', 'schema.graphql'), sdl, 'utf8')
    const extracted = extractStaticSdlRoutes(dir)
    const paths = extracted.routes.map(route => route.pathTemplate).sort()
    assert.deepEqual(paths, ['/graphql', '/graphql#gql:mutation:refundOrder', '/graphql#gql:query:orders'])
    assert.deepEqual(extracted.frameworks, ['graphql'])
  })
})
