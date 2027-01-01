/**
 * The one set of links between files (`scripts/lib/test-impact-links.mts`), on the real files of this repository:
 *   - a test that the repo rule scan takes off the always-run list, because it bounded every path the test reads or starts,
 *     has a link to each of those files;
 *   - whatever the picker follows or chooses, the search for the guilty change follows or reaches too;
 * and on a small fixture, the links that are neither a plain import nor a name in a test.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { before, describe, test } from 'node:test'
import { isCodeFile } from '../scripts/lib/test-impact-code-file.mts'
import type { ChangeLinks } from '../scripts/lib/test-impact-links.mts'
import { reachedTests } from '../scripts/lib/test-impact-reach.mts'
import type { RepoGuardScan } from '../scripts/lib/test-impact-session.ts'
import { computeImpactedTests, importGraphSession, linksFor } from '../scripts/lib/test-impact.ts'
import { REPO_ROOT, scoped, T, write } from './helpers/test-impact-fixture.ts'

describe('the links of this repository', () => {
  const graphs = importGraphSession()
  let links: ChangeLinks
  let scan: RepoGuardScan
  before(() => {
    // Reads (never writes) what this host's gates already derived for the same content.
    const host = process.env.KOVO_HOST_CACHE_DIR
    if (host) process.env.KOVO_TEST_IMPACT_READ_CACHE_DIR = host
    links = linksFor(REPO_ROOT, [], graphs)
    scan = graphs.guards(REPO_ROOT)
    delete process.env.KOVO_TEST_IMPACT_READ_CACHE_DIR
  })

  test('a test that does not always run has a link to each file that the scan bounded for it', () => {
    const always = new Set(scan.tests)
    const files = [...links.graph.forward.keys()]
    const noticedBy = new Map<string, ReadonlySet<string>>()
    const missing: string[] = []
    let checked = 0
    for (const [suite, edges] of scan.edges) {
      if (always.has(suite)) continue
      for (const [path, kind] of edges) {
        // A folder bounds what is in it and what will be. A program that does not exist is no file yet.
        const bounded =
          kind === 'directory'
            ? [
                `${path}/new.json`,
                `${path}/deep/new.ts`,
                ...files.filter(f => f.startsWith(`${path}/`)),
              ]
            : !isCodeFile(path) || links.graph.forward.has(path)
              ? [path]
              : []
        for (const file of bounded) {
          let by = noticedBy.get(file)
          if (!by) noticedBy.set(file, (by = new Set(links.sure(file, true))))
          checked++
          if (file !== suite && !by.has(suite)) missing.push(`${suite} -> ${file}`)
        }
      }
    }
    assert.ok(checked > scan.edges.size, `${checked} links checked`)
    assert.deepEqual(missing, [])
  })

  test('the search for the guilty change follows each link that the picker follows', () => {
    const files = new Set([...links.graph.forward].flatMap(([from, to]) => [from, ...to.keys()]))
    for (const file of files)
      for (const changed of [true, false]) {
        const possible = new Set(links.possible(file, changed))
        const extra = links.sure(file, changed).filter(by => !possible.has(by))
        assert.deepEqual(extra, [], file)
      }
  })

  for (const file of [
    'scripts/lib/test-impact-links.mts',
    'scripts/merge-stream.sh',
    'scripts/kernel-manifest.json',
    'src/server/kernel/support/write-held.ts',
  ])
    test(`each test that the picker chooses for ${file} is reached`, () => {
      const pick = computeImpactedTests(REPO_ROOT, [file], { env: {}, graphs })
      const reach = reachedTests(REPO_ROOT, [file], graphs)
      assert.deepEqual([pick.mode, reach.mode], ['scoped', 'scoped'], pick.reason)
      const reached = new Set<string>(reach.closureTests)
      assert.deepEqual(
        pick.closureTests.filter(t => !reached.has(t)),
        [],
      )
    })

  for (const [file, own] of [
    // Its path is put together from a constant folder.
    ['scripts/stale-script-sweep.mts', 'tests/stale-script-sweep.test.ts'],
    // A shell part runs it, and the test names only the script that sources the part.
    ['scripts/lib/merge-stream-sweep-mark.mts', 'tests/r3-01-main-guard.test.ts'],
  ] as const)
    test(`an edit to ${file} runs ${own}`, () => {
      const { closureTests, reason } = computeImpactedTests(REPO_ROOT, [file], { env: {}, graphs })
      assert.ok(closureTests.includes(own), reason)
    })
})

test('a program that another program starts, a module chosen at run time, and a folder that a test names', t => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-ti-links-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  for (const [file, text] of Object.entries({
    'src/outer.ts':
      "import { spawn } from 'node:child_process'\nexport const run = () => spawn('node', ['src/inner.ts'])\n",
    'src/inner.ts': "import './deep.ts'\n",
    'src/deep.ts': '',
    'tests/outer.test.ts': T("import '../src/outer.ts'"),
    'src/list.ts': "export const all = ['src/inner.ts']\n",
    'tests/list.test.ts': T("import '../src/list.ts'"),
    'src/parts/a.ts': "import '../part-of-a.ts'\n",
    'src/part-of-a.ts': '',
    'tests/helpers/load.ts':
      'export const load = (name: string) => import(`../../src/parts/${name}.ts`)\n',
    'tests/part.test.ts': T("import './helpers/load.ts'"),
    'tests/folder.test.ts': T("export const copied = 'src/parts'"),
  }))
    write(root, file, text)
  const near = (file: string) => scoped(root, [file]).closureTests
  assert.deepEqual(near('src/inner.ts'), ['tests/outer.test.ts'])
  assert.deepEqual(near('src/deep.ts'), ['tests/outer.test.ts'])
  assert.deepEqual(near('src/parts/a.ts'), ['tests/folder.test.ts', 'tests/part.test.ts'])
  // Only the import carries on: the text of the folder's file is the same.
  assert.deepEqual(near('src/part-of-a.ts'), ['tests/part.test.ts'])
})
