/**
 * Run-shared `/kovo-shared` plane readability under a host umask 0077 (Rung-1, hermetic, < 1s).
 *
 * Live failure class: a `kovo-worker` host running with umask 0077 wrote `repo-files.txt` / `repo-tree.md` with a bare
 * `writeFileSync` (=> 0600, host uid), so every container (uid 10001) read of `/kovo-shared/repo-*.{txt,md}` failed
 * with EACCES. Every host writer into the plane must go through the umask-immune `core/scratch/shared-plane-files.ts`
 * primitive: each host-created directory below the plane root ends `0o755`, each host-written file `0o644`. The root
 * itself keeps its private mount mode (`prepareRunSharedDir`: other bits cleared), so the test leaves it untouched.
 *
 * Writers driven: the live seam seeder (`createSeamSurface().seedSharedPlane` -> `writeRepoTopologyDocs`), a topology
 * reseed in place, `publishObservedSurface` / `publishRepoTree`, the page-bundle archive
 * (`bundles/<sha12>.{html,js}`) and the browser wire index (`wire-index.jsonl`, into a not-yet-existing nested plane).
 *
 * Defensive QA verification only: temp dirs, benign canary contents, no network.
 */
import assert from 'node:assert/strict'
import {
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, relative } from 'node:path'
import { test } from 'node:test'
import { UNRECORDED_TURN0 } from '../src/server/observability/turn0-timeline.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { openBrowserScratchVisit } from '../src/server/boundary/browser/har-scratch-sink.ts'
import {
  buildRepoTopologyDigest,
  writeRepoTopologyDocs,
} from '../src/server/discovery/repo-topology.ts'
import { createSeamSurface } from '../src/server/engine/coding-swarm/seam-surface.ts'
import {
  publishObservedSurface,
  publishRepoTree,
} from '../src/server/engine/coding-swarm/shared-plane-surface.ts'
import { openPageBundleArchive } from '../src/server/verify/coding-prove/prove-shared-plane.ts'
import { codeGraphSettled } from './helpers/code-graph-settled.ts'

function walk(root: string): { dirs: string[]; files: string[] } {
  const dirs: string[] = []
  const files: string[] = []
  for (const entry of readdirSync(root, { withFileTypes: true, recursive: true })) {
    const path = join(entry.parentPath, entry.name)
    if (entry.isDirectory()) dirs.push(path)
    else files.push(path)
  }
  return { dirs, files }
}

function makeRepo(root: string): string {
  const repo = join(root, 'repo')
  mkdirSync(join(repo, 'src', 'views'), { recursive: true })
  writeFileSync(join(repo, 'src', 'index.ts'), 'export const canary = 1\n')
  writeFileSync(join(repo, 'src', 'views', 'page.html'), '<p>canary</p>\n')
  return repo
}

test('every host-written /kovo-shared file and subdir is container-readable under umask 0077', async t => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-shared-umask-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = makeRepo(root)
  const prior = process.umask(0o077)
  try {
    // Private plane root (as `prepareRunSharedDir` leaves it); everything below it is host-written by the writers.
    const shared = join(root, 'shared')
    mkdirSync(shared, { mode: 0o750 })
    const plane = { hostDir: shared, mountedAt: '/kovo-shared' }

    assert.equal(publishRepoTree(plane, '# canary tree\n'), '/kovo-shared/repo-tree.md')
    await createSeamSurface({
      timeline: UNRECORDED_TURN0,
      runtime: liveHostRuntime,
      repoRoot: repo,
      origins: ['http://127.0.0.1:9'],
      externalReport: null,
      runtimeSpecRows: [],
      listTemplates: () => [],
      rolePairs: () => [],
      bump: () => {},
    }).seedSharedPlane(shared, new AbortController().signal)
    await codeGraphSettled(shared)
    writeRepoTopologyDocs(buildRepoTopologyDigest(repo), shared) // a topology reseed overwrites in place
    // The captured and role-denial ObservedSurfaceLine arms (wire template, projected template, role denial) in one publish.
    const observedAt = publishObservedSurface(plane, [
      {
        protocol: 'rest',
        record: { source: 'wire', method: 'GET', pathTemplate: '/canary', provenance: 'captured' },
      },
      {
        protocol: 'graphql',
        record: {
          source: 'surface',
          method: 'POST',
          pathTemplate: '/graphql',
          opId: 'gql:query:canary',
          sources: ['captured'],
          provenance: 'captured',
        },
      },
      {
        protocol: 'rest',
        record: {
          source: 'role_denial',
          method: 'GET',
          path: '/canary/1',
          allowedPersona: 'alice',
          deniedPersona: 'bob',
          deniedStatus: 403,
        },
      },
    ])
    assert.equal(observedAt, '/kovo-shared/observed-surface.jsonl')
    assert.deepEqual(
      readFileSync(join(shared, 'observed-surface.jsonl'), 'utf8')
        .trimEnd()
        .split('\n')
        .map(l => (JSON.parse(l) as { source: string; protocol: string }).source),
      ['wire', 'surface', 'role_denial'],
    )
    const archive = openPageBundleArchive({
      shared: { dir: shared, containerDir: '/kovo-shared' },
      scrub: text => text,
      onCounter: undefined,
    })
    const page = { url: '/', persona: 'alice', upstreamTruncated: false }
    const saved = archive.save({ kind: 'html', body: '<html>canary</html>', ...page })
    assert.match(saved.path, /^\/kovo-shared\/bundles\//)
    archive.save({ kind: 'js', body: 'console.log("canary")', ...page, url: '/app.js' })

    // Wire index into a not-yet-existing nested plane: every ancestor the sink creates is widened too.
    const nestedPlane = join(shared, 'nested', 'plane')
    const visit = openBrowserScratchVisit(
      {
        dir: join(root, 'scratch', 'browser'),
        containerDir: '/kovo-scratch/browser',
        shared: { dir: nestedPlane, containerDir: '/kovo-shared/nested/plane' },
      },
      { scrub: text => text },
    )
    visit.close([])

    const { dirs, files } = walk(shared)
    const rel = (p: string) => relative(shared, p)
    assert.deepEqual(dirs.map(rel).sort(), ['bundles', 'nested', 'nested/plane'])
    assert.deepEqual(
      files
        .map(rel)
        .filter(f => !f.startsWith('bundles/'))
        .sort(),
      [
        'code-graph-heads.tsv',
        'code-graph.md', // the seed awaits the code-graph build: both files are on the plane when it resolves
        'code-graph.sqlite',
        'nested/plane/wire-index.jsonl',
        'observed-surface.jsonl',
        'openapi-routes.jsonl',
        'repo-files.txt',
        'repo-tree.md',
      ],
    )
    // Two content-addressed bodies + the append-only `bundles/index.jsonl`, all world-readable.
    assert.equal(files.filter(f => rel(f).startsWith('bundles/')).length, 3)
    for (const dir of dirs) {
      assert.equal(statSync(dir).mode & 0o755, 0o755, `dir ${rel(dir)} traversable by uid 10001`)
    }
    for (const file of files) {
      const mode = statSync(file).mode & 0o777
      if (rel(file) === 'code-graph.sqlite') {
        assert.equal(mode, 0o444, 'the published graph is immutable and readable by every uid')
        continue
      }
      assert.equal(mode & 0o644, 0o644, `file ${rel(file)} readable by uid 10001`)
      assert.equal(mode & 0o022, 0, `file ${rel(file)} never group/world-writable`)
    }
    assert.equal(statSync(shared).mode & 0o007, 0, 'plane root keeps its private mount mode')
    assert.equal(
      readdirSync(shared).filter(f => f.endsWith('.tmp')).length,
      0,
      'atomic writes leave no temp files',
    )
  } finally {
    process.umask(prior)
  }
})
