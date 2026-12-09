/**
 * Rung 1: the `$0` universal repo topology digest and its ONE surface spine across the hosted projector and
 * the live execution seam.
 *
 *   1. `buildRepoTopologyDigest` lists every non-binary text file — code AND executable templates / XML / schemas —
 *      keeping parenthesized route-group directories verbatim, and excludes secrets (`.env`), gitignored paths,
 *      vendored trees, binaries and symlinks; ceiling drops are counted, never silent;
 *   2. the hosted projector writes `repo-files.txt` + `repo-tree.md` beside the other `/surface/` docs;
 *   3. the production seam bridge wires a non-null surface: `read()` serves the live wire templates, and the first
 *      workspace seeds the same topology docs into the read-only `/kovo-shared` plane (released at `close()`); a
 *      black-box seam seeds nothing.
 *
 * Hermetic (temp repos, in-memory transport, fake REPL backend), < 5s.
 */
import assert from 'node:assert/strict'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import { projectCodingSurface } from '../src/server/app/coding-surface-projector.ts'
import { buildRepoTopologyDigest } from '../src/server/discovery/repo-topology.ts'
import { buildCodingSwarmRuntimeFromSeam } from '../src/server/engine/coding-swarm/index.ts'
import type {
  EngineHttpRequest,
  EngineHttpResponse,
} from '../src/server/engine/engine-contracts.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'
import { createSandboxReplPool } from '../src/server/engine/sandbox-repl.ts'
import type { ExploreRpcServer } from '../src/server/verify/rpc/explore-rpc.ts'

const ORIGIN = 'http://app.test:8080'
const TARGETS = [
  'apps/web/app/(app)/summary/actions.ts',
  'apps/remix/server/api/files.ts',
  'src/main/resources/Main/SolrSearch.xml',
]
const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})
const tempDir = (prefix: string): string => {
  const d = mkdtempSync(join(tmpdir(), prefix))
  dirs.push(d)
  return d
}

function fixtureRepo(): string {
  const root = join(tempDir('c44-topology-'), 'repo')
  const files: Record<string, string | Buffer> = {
    [TARGETS[0]!]: "'use server'\nexport async function save() {}\n",
    [TARGETS[1]!]: 'export const loader = () => null\n',
    [TARGETS[2]!]: '<config><requestHandler name="/search" class="solr.SearchHandler"/></config>\n',
    '.env': 'SECRET_TOKEN=c44-never-listed\n',
    '.gitignore': 'generated/\n',
    'generated/out.ts': 'export {}\n',
    'node_modules/dep/index.js': 'module.exports = 1\n',
    'assets/logo.png': Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x00, 0x01]),
  }
  for (const [rel, body] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), body)
  }
  symlinkSync(join(root, '.env'), join(root, 'env-link.txt'))
  return root
}

describe('repo topology digest', () => {
  it('lists code + template/XML files verbatim and filters secrets, ignores, vendored, binary, symlinks', () => {
    const digest = buildRepoTopologyDigest(fixtureRepo())
    const listed = digest.repoFiles.trim().split('\n')
    for (const target of TARGETS) assert.ok(listed.includes(target), target)
    assert.ok(listed.includes('.gitignore'))
    for (const gone of [
      '.env',
      'generated/out.ts',
      'node_modules/dep/index.js',
      'assets/logo.png',
      'env-link.txt',
    ])
      assert.ok(!listed.includes(gone), gone)
    assert.ok(!digest.repoFiles.includes('c44-never-listed'))
    assert.deepEqual(digest.telemetry, { files: listed.length, nonCodeFiles: 1, truncated: 0 })
    for (const dir of [
      'apps/web/app/(app)/summary/',
      'apps/remix/server/api/',
      'src/main/resources/Main/',
    ])
      assert.ok(digest.repoTree.includes(`\`${dir}\``), dir)
    assert.match(digest.repoTree, /\.xml×1/)
  })

  it('counts file-ceiling and depth-ceiling drops instead of dropping silently', () => {
    const repo = fixtureRepo()
    assert.equal(buildRepoTopologyDigest(repo, { maxFiles: 1, maxDepth: 24 }).telemetry.files, 1)
    assert.ok(buildRepoTopologyDigest(repo, { maxFiles: 1, maxDepth: 24 }).telemetry.truncated > 0)
    const shallow = buildRepoTopologyDigest(repo, { maxFiles: 100, maxDepth: 1 })
    assert.ok(shallow.telemetry.truncated > 0)
    assert.ok(!shallow.repoFiles.includes('apps/web/app/'))
  })

  it('fails fast on an unreadable repository root', () => {
    assert.throws(
      () => buildRepoTopologyDigest(join(tmpdir(), 'c44-missing-repo-root')),
      /not readable/,
    )
  })

  it('the hosted projector writes repo-files.txt + repo-tree.md into /surface/', async () => {
    const outDir = join(tempDir('c44-surface-'), 'surface')
    const res = await projectCodingSurface({
      outDir,
      targetUrl: `${ORIGIN}/`,
      allowedOrigins: [],
      personas: [],
      repoDir: fixtureRepo(),
      mode: 'minimal',
      capturedWireTemplates: [],
      readRoleDenials: () => [],
      variantLeadsPath: '',
    })
    assert.ok(
      res.filesWritten.includes('repo-files.txt') && res.filesWritten.includes('repo-tree.md'),
    )
    assert.equal(res.repoTopology?.nonCodeFiles, 1)
    const listed = readFileSync(join(outDir, 'repo-files.txt'), 'utf8')
    for (const target of TARGETS) assert.ok(listed.includes(target), target)
    assert.ok(!listed.includes('.env'))
  })
})

function seamFor(repoDir: string | null) {
  const root = tempDir('c44-seam-')
  const mounts: { sharedDir?: string; listed?: string | null }[] = []
  const pool = createSandboxReplPool({
    assignmentId: 'a1',
    runId: 'run-c44',
    capacity: 1,
    createServer: slot => {
      const hostDir = join(root, `rpc-${slot}`)
      const server = {
        hostDir,
        start: async () => void mkdirSync(hostDir, { mode: 0o700 }),
        close: async () => rmSync(hostDir, { recursive: true, force: true }),
      }
      return server as unknown as ExploreRpcServer
    },
    backend: {
      async openSession(_id, _signal, options) {
        const sharedDir = options.sharedDir
        const docs = sharedDir === undefined ? null : join(sharedDir, 'repo-files.txt')
        mounts.push(
          sharedDir === undefined
            ? {}
            : { sharedDir, listed: existsSync(docs!) ? readFileSync(docs!, 'utf8') : null },
        )
        return {
          verifyScript: async () => ({
            exitCode: 0,
            result: null,
            stdout: '',
            stderr: '',
            durationMs: 0,
            timedOut: false,
          }),
          close: async () => {},
        }
      },
    },
  })
  const transport = async (_req: EngineHttpRequest): Promise<EngineHttpResponse> => ({
    status: 200,
    exchangeId: 'ex-1',
    headers: {},
    bodyText: 'ok',
  })
  const seam = {
    storage: {
      event: () => {},
      listEndpoints: () => [],
      run: (id: string) => ({ id, approvedPersonaIds: ['victim'], budgetUsd: 5, spentUsd: 0 }),
    },
    v9Transport: transport,
    allowedOrigins: [ORIGIN],
    hostRolePremises: [],
    routes: [{ method: 'GET', pathTemplate: '/api/files' }],
    principals: [
      {
        id: 'victim',
        tenantId: 't-a',
        role: 'admin',
        privilegeTier: 'high',
        authState: 'active',
        multiTenant: false,
      },
    ],
    v9RepoDir: repoDir,
    swarmRuntime: {
      factLog: { size: 0, orderedExchanges: () => [], getExchange: () => undefined },
      personas: new Map([['victim', {}]]),
      verifyFinding: async () => ({
        verified: false,
        failureCode: 'x',
        rejectedBy: 'k',
        offendingKey: null,
      }),
      hostBreaker: { check: () => ({ quarantined: false }) },
      sandboxReplPool: pool,
    },
    browser: null,
    transcript: { directory: root, sessionId: 'session-c44' },
  }
  return { seam: seam as unknown as V9Option7ExecutionSeam, mounts }
}

describe('live seam surface binding', () => {
  it('white-box: non-null surface, topology telemetry, docs seeded into the shared plane, released at close', async () => {
    const { seam, mounts } = seamFor(fixtureRepo())
    const bridge = buildCodingSwarmRuntimeFromSeam(seam, { id: 'run-c44' })
    const snap = bridge.runtime.surface.read()
    assert.ok(snap, 'the seam surface is never the null stub')
    assert.deepEqual(snap.templates, [{ method: 'GET', pathTemplate: '/api/files', sources: [] }])
    assert.equal(bridge.snapshot().counters['surface.repo_topology.non_code_files'], 1)
    await bridge.runtime.openWorkspace!('w1', new AbortController().signal).then(
      ws => ws.sandbox.execBash({ command: 'true' }).catch(() => undefined), // fake session: no shell
    )
    const mounted = mounts.find(m => m.listed)
    assert.ok(mounted, `workspace mounted the seeded shared plane: ${JSON.stringify(mounts)}`)
    for (const target of TARGETS) assert.ok(mounted.listed!.includes(target), target)
    assert.ok(!mounted.listed!.includes('.env'))
    await bridge.close()
    assert.ok(!existsSync(mounted.sharedDir!), 'ephemeral shared plane removed at close')
  })

  it('black-box: non-null surface read, no topology docs seeded', async () => {
    const { seam, mounts } = seamFor(null)
    const bridge = buildCodingSwarmRuntimeFromSeam(seam, { id: 'run-c44-bb' })
    assert.ok(bridge.runtime.surface.read())
    assert.equal(bridge.snapshot().counters['surface.repo_topology.files'], undefined)
    await bridge.runtime.openWorkspace!('w1', new AbortController().signal).then(
      ws => ws.sandbox.execBash({ command: 'true' }).catch(() => undefined), // fake session: no shell
    )
    assert.ok(
      mounts.every(m => !m.listed),
      JSON.stringify(mounts),
    )
    await bridge.close()
  })
})
