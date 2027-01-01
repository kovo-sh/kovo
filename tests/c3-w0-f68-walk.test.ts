/**
 * Discovery cut / skip honesty (`$0`, unmocked, < 5s):
 *   - `*Test.java` / `*Test.php` files stay excluded while `Latest.java` / `Contest.php` are indexed;
 *   - the code-graph overview names every directory that holds an indexed file;
 *   - directories skipped by name are listed in `repo-tree.md` and never become `coverage_gaps` rows.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, test } from 'node:test'
import { UNRECORDED_TURN0 } from '../src/server/observability/turn0-timeline.ts'
import { REPO_TOPOLOGY_TREE_MAX_BYTES } from '../src/server/core/budgets/run-safety-budgets-repo-topology.ts'
import { buildCodeGraph } from '../src/server/discovery/code-graph/index.ts'
import { renderOverview } from '../src/server/discovery/code-graph/overview.ts'
import { buildRepoTopologyDigest, renderRepoTree } from '../src/server/discovery/repo-topology.ts'

const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})
function repo(files: Readonly<Record<string, string>>): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-c3-f68-'))
  dirs.push(root)
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return root
}

/** Build the real graph of `files` and read it back: indexed paths, `coverage_gaps` rows and the overview text. */
async function graph(files: Readonly<Record<string, string>>) {
  const dbPath = join(repo({}), 'graph.sqlite')
  await buildCodeGraph(repo(files), dbPath, null, UNRECORDED_TURN0)
  const db = new DatabaseSync(dbPath, { readOnly: true })
  try {
    return {
      paths: db
        .prepare('SELECT path FROM files ORDER BY path')
        .all()
        .map(r => r['path']),
      gaps: db.prepare('SELECT path FROM coverage_gaps').all().length,
      overview: renderOverview(db),
    }
  } finally {
    db.close()
  }
}

const modules = (n: number): Record<string, string> =>
  Object.fromEntries(
    Array.from({ length: n }, (_, i) => [`d${i}/m.ts`, `export function f${i}() {}\n`]),
  )

describe('code graph walk and overview', () => {
  test('Latest.java / Contest.php are indexed, *Test files are not, and name-pruned trees are no gap', async () => {
    const g = await graph({
      'src/Latest.java': 'class Latest {}\n',
      'src/OrderTest.java': 'class OrderTest {}\n',
      'src/Contest.php': '<?php class Contest {}\n',
      'src/OrderTest.php': '<?php class OrderTest {}\n',
      'node_modules/lib/a.php': '<?php class A {}\n',
      'web/.next/b.ts': 'export const b = 1\n',
    })
    assert.deepEqual(g.paths, ['src/Contest.php', 'src/Latest.java'])
    assert.equal(g.gaps, 0)
    assert.equal(g.overview.includes('PARTIAL'), false)
  })

  test('the dirs line names every directory', async () => {
    const dirsLine = (text: string) => text.split('\n').find(l => /^dirs\s/.test(l)) ?? ''
    for (const n of [8, 11])
      assert.deepEqual(
        dirsLine((await graph(modules(n))).overview).match(/d\d+ \(1f\/1d\)/g),
        Object.keys(modules(n))
          .map(path => `${dirname(path)} (1f/1d)`)
          .sort(),
      )
  })
})

describe('repo-tree.md name-pruned directories', () => {
  test('lists every skipped tree without admitting its files', () => {
    const digest = buildRepoTopologyDigest(
      repo({
        'app/a.ts': '1\n',
        'node_modules/v.js': '1\n',
        'web/.next/b.js': '1\n',
        'web/c.ts': '1\n',
      }),
    )
    assert.equal(digest.repoFiles, 'app/a.ts\nweb/c.ts\n')
    const section = digest.repoTree.split('## Not walked: 2 ')[1] ?? ''
    assert.deepEqual(
      section.split('\n').filter(l => l.startsWith('- ')),
      ['- `node_modules/`', '- `web/.next/`'],
    )
    assert.equal(digest.telemetry.truncated, 0)
    const clean = buildRepoTopologyDigest(repo({ 'app/a.ts': '1\n' }))
    assert.equal(clean.repoTree.includes('Not walked'), false)
  })

  test('skipped rows share the byte budget: source rows at the same depth come first, omissions are counted', () => {
    const pruned = Array.from({ length: 6000 }, (_, n) => `packages/p${n}/node_modules/`)
    const tree = renderRepoTree(['app/a.ts'], { files: 1, truncated: 0 }, ['.git/', ...pruned])
    assert.ok(Buffer.byteLength(tree) <= REPO_TOPOLOGY_TREE_MAX_BYTES)
    assert.ok(tree.includes('- `app/` files=1'))
    assert.ok(tree.includes('- `.git/`\n'))
    const shown = tree.split('\n').filter(l => l.endsWith('node_modules/`')).length
    assert.ok(shown > 0)
    assert.ok(tree.includes(`_${6000 - shown} skipped directory row(s) omitted`))
  })
})
