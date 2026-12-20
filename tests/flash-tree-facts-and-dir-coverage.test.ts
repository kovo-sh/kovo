/**
 * Flash discovery scaling wave 1 (`$0`, hermetic, < 5s):
 *   - `repo-tree.md` folds single-child directory chains into one path line with raw whole-subtree file counts and,
 *     once the plane holds the entrypoint-sink index, raw entrypoint counts (no framework / language knowledge);
 *   - the byte budget admits the shallowest rows first, so a late top-level subtree is never hidden behind one deep one;
 *   - `source_modules` telemetry counts directories at bind and each first directory touch as raw run counters;
 *   - the Root brief keeps the audit-worker host mechanics out of the optional class-balance cue.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { REPO_TOPOLOGY_TREE_MAX_BYTES } from '../src/server/core/budgets/run-safety-budgets-repo-topology.ts'
import {
  renderRepoTree,
  REPO_FILES_DOC,
  REPO_TREE_DOC,
  repoTreeTelemetry,
} from '../src/server/discovery/repo-topology.ts'
import { ENTRYPOINT_SINK_INDEX_DOC } from '../src/server/discovery/surface-entrypoint-sink-index.ts'
import { createSourceModulesTelemetry } from '../src/server/engine/coding-swarm/coordinator-coverage-facts.ts'
import { renderRootBrief } from '../src/server/engine/coding-swarm/coordinator-prompts.ts'
import {
  buildRootOrientationCard,
  publishRepoTree,
} from '../src/server/engine/coding-swarm/shared-plane-surface.ts'

const DEEP = 'core/src/main/java/org/acme/'
const FILES = [
  'README.md',
  `${DEEP}api/AccountController.java`,
  `${DEEP}api/LoanController.java`,
  `${DEEP}service/LoanService.java`,
  'web/app/page.tsx',
]
const TELEMETRY = { files: FILES.length, truncated: 2 }

const dirRows = (tree: string): string[] => tree.split('\n').filter(l => l.startsWith('- `'))

describe('folded repo-tree.md', () => {
  test('single-child chains fold into one path line with raw subtree file and entrypoint counts', () => {
    const byFile = new Map([
      [`${DEEP}api/AccountController.java`, 2],
      [`${DEEP}api/LoanController.java`, 3],
      ['web/app/page.tsx', 1],
    ])
    const tree = renderRepoTree(FILES, TELEMETRY, { kind: 'indexed', byFile })
    assert.deepEqual(dirRows(tree), [
      '- `./` files=5 entrypoints=6 · .md×1',
      `- \`${DEEP}\` files=3 entrypoints=5`,
      `- \`${DEEP}api/\` files=2 entrypoints=5 · .java×2`,
      `- \`${DEEP}service/\` files=1 entrypoints=0 · .java×1`,
      '- `web/app/` files=1 entrypoints=1 · .tsx×1',
    ])
    for (const folded of ['`core/`', '`core/src/`', '`core/src/main/java/`', '`web/`'])
      assert.equal(tree.includes(folded), false, folded)
    assert.match(tree, /directories: 5 · entrypoints: 6 \(entrypoint index rows\)/)
    assert.deepEqual(repoTreeTelemetry(tree), TELEMETRY)
  })

  test('without an index the rows carry file counts only and say so', () => {
    const tree = renderRepoTree(FILES, TELEMETRY, { kind: 'absent' })
    assert.match(tree, /entrypoints: not indexed/)
    assert.ok(dirRows(tree).every(r => !r.includes('entrypoints=')))
    assert.ok(dirRows(tree).includes(`- \`${DEEP}api/\` files=2 · .java×2`))
  })

  test('the byte budget keeps every shallow row before any deep one and counts the omissions', () => {
    const deep = Array.from({ length: 4000 }, (_, n) => `a/deep/d${n}/x/F${n}.java`)
    const files = [...deep, 'z-late/app.ts']
    const tree = renderRepoTree(files, { files: files.length, truncated: 0 }, { kind: 'absent' })
    assert.ok(Buffer.byteLength(tree) <= REPO_TOPOLOGY_TREE_MAX_BYTES)
    assert.ok(tree.includes('- `a/deep/` files=4000'))
    assert.ok(
      tree.includes('- `z-late/` files=1 · .ts×1'),
      'a late top-level dir survives the budget',
    )
    const shown = dirRows(tree).length
    assert.match(tree, new RegExp(`_${4003 - shown} deeper directory row\\(s\\) omitted`))
  })

  test('a malformed summary line fails closed instead of guessing the walk telemetry', () => {
    assert.throws(() => repoTreeTelemetry('# canary tree\n'), /missing or malformed/)
  })

  test('the plane tree and the Root card re-render with entrypoint counts once the index is published', () => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-flash-tree-'))
    try {
      const walkTree = renderRepoTree(FILES, TELEMETRY, { kind: 'absent' })
      const plane = { hostDir: dir, mountedAt: '/kovo-shared' }
      publishRepoTree(plane, walkTree)
      assert.equal(readFileSync(join(dir, REPO_TREE_DOC), 'utf8'), walkTree, 'no index yet')
      writeFileSync(join(dir, REPO_FILES_DOC), FILES.map(f => `${f}\n`).join(''))
      const row = (file: string, line: number) =>
        `${JSON.stringify({ kind: 'entrypoint', at: `${file}:${line}`, symbol: 'h' })}\n`
      const sink = `${JSON.stringify({ kind: 'sink', at: `${DEEP}api/LoanController.java:9` })}\n`
      writeFileSync(
        join(dir, ENTRYPOINT_SINK_INDEX_DOC),
        row(`${DEEP}api/LoanController.java`, 4) + row(`${DEEP}api/LoanController.java`, 8) + sink,
      )
      publishRepoTree(plane, walkTree)
      const published = readFileSync(join(dir, REPO_TREE_DOC), 'utf8')
      assert.ok(published.includes(`- \`${DEEP}api/\` files=2 entrypoints=2 · .java×2`), published)
      assert.ok(published.includes('files: 5 · truncated: 2'))
      const card = buildRootOrientationCard({
        repoTree: walkTree,
        planeHostDir: dir,
        observed: [],
        floorSummary: 'floor ok',
        repoMap: { kind: 'skipped', reason: 'no_workspace' },
        maxBytes: 64 * 1024,
      })
      assert.ok(card.text.includes(`- \`${DEEP}\` files=3 entrypoints=2`), card.text)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe('per-directory source read telemetry', () => {
  test('dirs_total at bind and one dirs_touched per first directory touch', () => {
    const counts = new Map<string, number>()
    const bump = (name: string, delta = 1): void =>
      void counts.set(name, (counts.get(name) ?? 0) + delta)
    const t = createSourceModulesTelemetry(FILES, bump)
    assert.equal(counts.get('coding_swarm.source_modules.dirs_total'), 4)
    assert.equal(counts.get('coding_swarm.source_modules.dirs_touched'), undefined)
    t.observeRead(`/repos/app/${DEEP}api/AccountController.java`)
    t.observeRead(`${DEEP}api/LoanController.java`)
    assert.equal(counts.get('coding_swarm.source_modules.dirs_touched'), 1)
    t.observeRead('README.md')
    t.observeRead('not/admitted.ts')
    assert.equal(counts.get('coding_swarm.source_modules.dirs_touched'), 2)
    assert.deepEqual(t.progress(), { inspected: 3, total: 5, dirsTouched: 2, dirsTotal: 4 })
    t.dispose()
    assert.deepEqual(t.progress(), { inspected: 0, total: 0, dirsTouched: 0, dirsTotal: 0 })
  })
})

describe('Root brief audit lanes', () => {
  test('the Root brief carries no separate audit-worker host facts line (stated once, on spawn_worker)', () => {
    const origin = 'http://127.0.0.1:9'
    const brief = renderRootBrief({
      target: origin,
      targetMode: { kind: 'whitebox', repoRoot: '/repos', liveBaseUrl: origin },
      orientationCard: 'card',
      maxChildren: 4,
      wireIndex: { path: '/kovo-shared/wire-index.jsonl' },
    })
    const lines = brief.split('\n')
    assert.equal(
      lines.some(l => l.startsWith('Audit workers (mode=audit)')),
      false,
    )
    const optional = lines.find(l => l.startsWith('Optional:')) ?? ''
    assert.equal(optional.includes('Audit workers'), false)
  })
})
