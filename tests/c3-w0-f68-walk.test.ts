/**
 * Discovery cut / skip honesty (`$0`, unmocked, < 5s):
 *   - `*Test.java` / `*Test.php` files stay excluded while `Latest.java` / `Contest.php` are indexed;
 *   - the code-graph overview states how many directories its bounded line leaves out;
 *   - directories skipped by name are listed in `repo-tree.md` and never become `coverage_gaps` rows;
 *   - a quoted `|` in a search pattern does not hide the file a shell read inspected.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, test } from 'node:test'
import { REPO_TOPOLOGY_TREE_MAX_BYTES } from '../src/server/core/budgets/run-safety-budgets-repo-topology.ts'
import type { RuntimeSandboxPort } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { buildCodeGraph } from '../src/server/discovery/code-graph/index.ts'
import { renderOverview } from '../src/server/discovery/code-graph/overview.ts'
import { buildRepoTopologyDigest, renderRepoTree } from '../src/server/discovery/repo-topology.ts'
import {
  createRuntimeCoverageBinding,
  shellReadPaths,
} from '../src/server/engine/runtime-coverage-binding.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'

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
  await buildCodeGraph(repo(files), dbPath, null)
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
      'vendor/lib/a.php': '<?php class A {}\n',
      'web/dist/b.ts': 'export const b = 1\n',
    })
    assert.deepEqual(g.paths, ['src/Contest.php', 'src/Latest.java'])
    assert.equal(g.gaps, 0)
    assert.equal(g.overview.includes('PARTIAL'), false)
  })

  test('the top-dirs line counts the directories beyond its bound', async () => {
    const dirsLine = (text: string) => text.split('\n').find(l => l.startsWith('top dirs')) ?? ''
    assert.match(dirsLine((await graph(modules(11))).overview), / \(\+3 more\)$/)
    assert.equal(dirsLine((await graph(modules(8))).overview).includes('more)'), false)
  })
})

describe('repo-tree.md name-pruned directories', () => {
  test('lists every skipped tree without admitting its files', () => {
    const digest = buildRepoTopologyDigest(
      repo({ 'app/a.ts': '1\n', 'vendor/v.php': '1\n', 'web/dist/b.js': '1\n', 'web/c.ts': '1\n' }),
    )
    assert.equal(digest.repoFiles, 'app/a.ts\nweb/c.ts\n')
    const section = digest.repoTree.split('## Not walked: 2 ')[1] ?? ''
    assert.deepEqual(
      section.split('\n').filter(l => l.startsWith('- ')),
      ['- `vendor/`', '- `web/dist/`'],
    )
    assert.equal(digest.telemetry.truncated, 0)
    const clean = buildRepoTopologyDigest(repo({ 'app/a.ts': '1\n' }))
    assert.equal(clean.repoTree.includes('Not walked'), false)
  })

  test('skipped rows share the byte budget: source rows at the same depth come first, omissions are counted', () => {
    const pruned = Array.from({ length: 6000 }, (_, n) => `packages/p${n}/node_modules/`)
    const tree = renderRepoTree(['app/a.ts'], { files: 1, truncated: 0 }, ['vendor/', ...pruned])
    assert.ok(Buffer.byteLength(tree) <= REPO_TOPOLOGY_TREE_MAX_BYTES)
    assert.ok(tree.includes('- `app/` files=1'))
    assert.ok(tree.includes('- `vendor/`\n'))
    const shown = tree.split('\n').filter(l => l.endsWith('node_modules/`')).length
    assert.ok(shown > 0)
    assert.ok(tree.includes(`_${6000 - shown} skipped directory row(s) omitted`))
  })
})

describe('shell read credit', () => {
  test('operators split only outside quotes', () => {
    const last = (command: string) => shellReadPaths(command, '/repos').at(-1)
    assert.deepEqual(shellReadPaths('rg "a|b" /repos/app/views'), ['a|b', '/repos/app/views'])
    assert.equal(last(`rg 'a;b && c' x.ts | head -5`), '/repos/x.ts')
    assert.equal(last(String.raw`grep -E "say \"a|b\"" x.ts 2>/dev/null`), '/repos/x.ts')
    assert.equal(last('LC_ALL=C timeout 20 cat x.ts'), '/repos/x.ts')
    assert.equal(last('bash -lc "cd /repos && cat x.ts | head"'), '/repos/x.ts')
    assert.deepEqual(shellReadPaths('cat a.ts; echo "cat b.ts" && sed -n 1,5p c.ts'), [
      'a.ts',
      '1,5p',
      'c.ts',
    ])
    assert.deepEqual(shellReadPaths(`python3 - <<'EOF'\ncat x.ts # don't\nEOF\ncat y.ts`), ['y.ts'])
  })

  test('a successful rg "a|b" credits dirs_touched through the production binding; a failed one does not', async () => {
    const binding = createRuntimeCoverageBinding({
      personas: [{ id: 'alice', authenticated: true }],
      whiteBox: true,
      factLog: new HostFactLog(),
      bump: () => undefined,
    })
    after(() => binding.dispose())
    const facts = { ext: '.ts', score: 1, routeRegistrations: 0, pathLiteralCalls: 0 }
    binding.seedSourceModules([
      { rel: 'app/x.ts', ...facts },
      { rel: 'lib/y.ts', ...facts },
    ])
    let exitCode = 2
    const inner: RuntimeSandboxPort = {
      execBash: async () => ({ exitCode, stdout: '', stderr: '' }),
    }
    const { sandbox } = binding.observeSandbox({ sandbox: inner })
    const touched = () => binding.port.getSummary().sourceModules.dirsTouched
    await sandbox!.execBash({ command: 'rg "a|b" /repos/app/x.ts' })
    assert.equal(touched(), 0)
    exitCode = 0
    await sandbox!.execBash({ command: 'rg "a|b" /repos/app/x.ts' })
    assert.equal(touched(), 1)
  })
})
