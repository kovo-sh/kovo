// @kernel @fixes R4-H-15, R4-H-16
/**
 * WS-11 (`R4-H-15` & `R4-H-16`) fast class-level stress & static-lint regression guards:
 * 1. R4-H-15: the host-side `search_repo` worker tool (`searchRepoHostInWorker` / `buildWorkerTools`)
 *    was deleted with the v5–v8 worker loop (KILL-DEAD-ENGINE Tier A); its stress cases were retired.
 * 2. R4-H-16: Shared O(n) `buildLineIndex` / `lineAtOffset` / `extractLineRange` helper; linear
 *    `< 250ms` adversarial scaling across `buildGuardAsymmetryMatrix`, `buildTrustBoundaryGraph`,
 *    `synthesizeInvariants`, and Dockerfile `EXPOSE` (`mapServicesToOrigins`); plus off-host worker APIs
 *    (`synthesizeInvariantsInWorker`, `mapServicesToOriginsInWorker`, `extractStaticSdlRoutesInWorker`).
 * 3. Static lint extending R3-H-12: bans `.slice(0, ...).split('\n')` on repo content across
 *    `src/server/{invariant-synthesizer,program-graph,phase0-recon}.ts`, bans multiline `/^\s*EXPOSE/`,
 *    and keeps `agent-session.ts` free of
 *    dynamic `new RegExp()` calls.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { performance } from 'node:perf_hooks'
import { describe, test } from 'node:test'
import {
  buildGuardAsymmetryMatrix,
  buildTrustBoundaryGraph,
  synthesizeInvariants,
} from '../src/server/invariant-synthesizer.ts'
import { extractStaticSdlRoutes } from '../src/server/discovery/providers/phase0-recon.ts'
import {
  buildLineIndex,
  extractLineRange,
  extractProgramGraph,
  lineAtOffset,
  mapServicesToOrigins,
} from '../src/server/discovery/graph/program-graph.ts'
import { closeSharedUntrustedComputePool } from '../src/server/runtime/sandbox/untrusted-compute-pool.ts'
import {
  extractStaticSdlRoutesInWorker,
  mapServicesToOriginsInWorker,
  synthesizeInvariantsInWorker,
} from '../src/server/discovery/providers/phase0/untrusted-tasks.ts'
import { loadRepoMoveLedger, resolveCanonicalPath } from '../scripts/lib/path-aliases.ts'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const SERVER_DIR = join(REPO_ROOT, 'src', 'server')

function measureMs(fn: () => void): number {
  const start = performance.now()
  fn()
  return performance.now() - start
}

function makeRepeatChunk(header: string, chunk: string, targetBytes: number): string {
  const remaining = Math.max(0, targetBytes - header.length)
  const count = Math.ceil(remaining / chunk.length)
  return header + chunk.repeat(count).slice(0, remaining)
}

describe('WS-11 static lint (R4-H-15 & R4-H-16)', () => {
  test('bans per-match .slice(0, ...).split(\\n) in post-graph repo scanners and verifies worker/budget wiring', () => {
    const postGraphFiles = [
      'invariant-synthesizer.ts',
      'discovery/graph/program-graph.ts',
      'discovery/providers/phase0-recon.ts',
    ] as const

    const sliceSplitViolations: string[] = []
    const sliceSplitRe = /\.slice\s*\(\s*0\s*,[^)\n]{1,120}\)\s*\.split\s*\(\s*(?:['"`]\\n['"`]|\/\\r\?\\n\/)\s*\)/
    for (const file of postGraphFiles) {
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

    // Verify `invariant-synthesizer.ts` imports and uses the shared `buildLineIndex` / `lineAtOffset` helper
    const synthSrc = readFileSync(join(SERVER_DIR, 'invariant-synthesizer.ts'), 'utf8')
    assert.match(synthSrc, /\bbuildLineIndex\b/, 'invariant-synthesizer.ts must use shared buildLineIndex')
    assert.match(synthSrc, /\blineAtOffset\b/, 'invariant-synthesizer.ts must use shared lineAtOffset')
    assert.match(synthSrc, /\bextractLineRange\b/, 'invariant-synthesizer.ts must use shared extractLineRange')

    // Verify `program-graph.ts` no longer uses multiline-anchored /^\s*EXPOSE/ regex
    const graphSrc = readFileSync(join(SERVER_DIR, 'discovery', 'graph', 'program-graph.ts'), 'utf8')
    assert.equal(
      /\/\^\\s\*EXPOSE/.test(graphSrc),
      false,
      'program-graph.ts must not use multiline-anchored /^\\s*EXPOSE/ regex',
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

describe('R4-H-16: linear O(n) post-graph repo-content scanners & off-host worker pipeline', () => {
  test('shared buildLineIndex / lineAtOffset / extractLineRange matches exact line numbers and bounds single-line windows', () => {
    const sample = 'line1\nline2\nline3\r\nline4\n'
    const idx = buildLineIndex(sample)
    for (let offset = 0; offset <= sample.length; offset += 1) {
      const expected = sample.slice(0, offset).split('\n').length
      assert.equal(lineAtOffset(idx, offset), expected, `lineAtOffset mismatch at offset ${offset}`)
    }
    assert.equal(extractLineRange(sample, idx, 2, 4), 'line2\nline3\r')

    // Single-line 128 KB minified file extracts bounded window in O(1)
    const hugeOneLine = `${'x'.repeat(64_000)}MARKER_TARGET${'y'.repeat(64_000)}`
    const oneLineIdx = buildLineIndex(hugeOneLine)
    const win = extractLineRange(hugeOneLine, oneLineIdx, 1, 10, 1024, 64_000)
    assert.ok(win.length <= 1024)
    assert.ok(win.includes('MARKER_TARGET'))
  })

  test('128 KB adversarial file through buildGuardAsymmetryMatrix, buildTrustBoundaryGraph & synthesizeInvariants finishes < 250ms', async t => {
    t.after(() => closeSharedUntrustedComputePool())

    const validHeader = [
      "const app = express()",
      "app.get('/api/orders/:id', requireAuth, requireTenant, getOrder)",
      "app.post('/api/orders/bulk', bulkOrders)",
      "ws.on('orders:sync', (msg) => { db.query(msg) })",
      "fetch('http://billing.internal/charge', { headers: { 'x-user-id': req.user } })",
    ].join('\n') + '\n'

    // 128 KB packed with thousands of auxiliary WS/GraphQL/outbound matches (worst case for quadratic slice/split)
    const adversarialContent = makeRepeatChunk(
      validHeader,
      "ws.on('order_evt', () => { fetch('http://billing.internal/ping') })\n",
      128 * 1024,
    )
    const singleLineAdversarial = makeRepeatChunk(
      "ws.on('order_sync', () => { db.query(x) }); ",
      "ws.on('order_evt', () => { fetch('http://billing.internal/ping') }); ",
      128 * 1024,
    )

    const graph = extractProgramGraph({
      files: [{ path: 'services/api/routes.ts', content: validHeader }],
    })
    const sourceFiles = [
      { path: 'services/api/routes.ts', content: adversarialContent },
      { path: 'services/api/minified.ts', content: singleLineAdversarial },
    ]
    const services = [
      { name: 'api', root: 'services/api' },
      { name: 'billing', root: 'services/billing' },
    ]

    let matrixRes!: ReturnType<typeof buildGuardAsymmetryMatrix>
    const matrixMs = measureMs(() => {
      matrixRes = buildGuardAsymmetryMatrix(graph, { sourceFiles })
    })
    assert.ok(matrixMs < 250, `buildGuardAsymmetryMatrix on 2x128 KB adversarial files took ${matrixMs.toFixed(1)}ms (expected < 250ms)`)
    assert.ok(matrixRes.hypotheses.length >= 1, 'guard asymmetry hypotheses must still be detected')

    let boundaryRes!: ReturnType<typeof buildTrustBoundaryGraph>
    const boundaryMs = measureMs(() => {
      boundaryRes = buildTrustBoundaryGraph(graph, { sourceFiles, services })
    })
    assert.ok(boundaryMs < 250, `buildTrustBoundaryGraph on 2x128 KB adversarial files took ${boundaryMs.toFixed(1)}ms (expected < 250ms)`)
    assert.ok(boundaryRes.edges.length >= 1, 'trust boundary edges must still be detected')

    let synthRes!: ReturnType<typeof synthesizeInvariants>
    const synthMs = measureMs(() => {
      synthRes = synthesizeInvariants({ mode: 'white-box', graph, sourceFiles, services })
    })
    assert.ok(synthMs < 250, `synthesizeInvariants on 2x128 KB adversarial files took ${synthMs.toFixed(1)}ms (expected < 250ms)`)
    assert.ok(synthRes.hypotheses.length >= 1)

    // Worker-offloaded `synthesizeInvariantsInWorker` (WS-10 API) produces matching results off-host
    const workerSynth = await synthesizeInvariantsInWorker(
      { mode: 'white-box', graph, sourceFiles, services },
      { timeoutMs: 5_000 },
    )
    assert.equal(workerSynth.hypotheses.length, synthRes.hypotheses.length)
    assert.equal(workerSynth.capabilitySeeds.length, synthRes.capabilitySeeds.length)
  })

  test('256 KB adversarial Dockerfile EXPOSE scan finishes < 250ms synchronously and in worker', async t => {
    t.after(() => closeSharedUntrustedComputePool())

    // Classic multiline /^\s*EXPOSE/ ReDoS input: 256+ KB of alternating newlines and spaces + real EXPOSE at EOF
    const evilDockerfile = `${'\n   \t  '.repeat(40_000)}\n  EXPOSE   8080/tcp 8443\n`
    assert.ok(evilDockerfile.length >= 256 * 1024)

    const input = {
      services: [{ name: 'api', root: 'services/api' }],
      origins: ['http://127.0.0.1:8080', 'https://127.0.0.1:8443'],
      dockerfiles: [{ path: 'services/api/Dockerfile', content: evilDockerfile }],
    }

    let mappings!: ReturnType<typeof mapServicesToOrigins>
    const exposeMs = measureMs(() => {
      mappings = mapServicesToOrigins(input)
    })
    assert.ok(exposeMs < 250, `256 KB adversarial Dockerfile EXPOSE scan took ${exposeMs.toFixed(1)}ms (expected < 250ms)`)
    assert.equal(mappings[0]?.origin, 'http://127.0.0.1:8080')
    assert.equal(mappings[0]?.confidence, 'port')

    // Worker-offloaded `mapServicesToOriginsInWorker` produces identical mapping
    const workerMappings = await mapServicesToOriginsInWorker(input, { timeoutMs: 5_000 })
    assert.deepEqual(workerMappings, mappings)
  })

  test('GraphQL SDL operation routes match synchronously and in the worker', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-r4-h16-sdl-'))
    t.after(async () => {
      await closeSharedUntrustedComputePool()
      rmSync(dir, { recursive: true, force: true })
    })
    mkdirSync(join(dir, 'acme', 'api'), { recursive: true })
    const sdl = 'type Query {\n  orders(first: Int): [Order]\n}\ntype Mutation {\n  refundOrder(id: ID!): Order\n}\n'
    writeFileSync(join(dir, 'acme', 'api', 'schema.graphql'), sdl, 'utf8')
    const extracted = extractStaticSdlRoutes(dir)
    const paths = extracted.routes.map(route => route.pathTemplate).sort()
    assert.deepEqual(paths, ['/graphql', '/graphql#gql:mutation:refundOrder', '/graphql#gql:query:orders'])
    assert.deepEqual(extracted.frameworks, ['graphql'])
    const workerExtracted = await extractStaticSdlRoutesInWorker({ reposDir: dir }, { timeoutMs: 5_000 })
    assert.deepEqual(workerExtracted, extracted)
  })
})
