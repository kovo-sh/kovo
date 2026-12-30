/**
 * Source the code graph only lists still reaches the open-work frontier (`$0`, unmocked, < 5s): template files, oversize
 * files and directories below the depth budget are `DIR` rows, while markup in a credentials directory stays withheld.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { workspacePathCustodyOf } from '../src/server/core/fs/secret-workspace-path.ts'
import {
  isSourceCodeExtension,
  sourceFileKindOf,
} from '../src/server/core/fs/source-code-extensions.ts'
import { CodeGraphFrontier } from '../src/server/engine/coding-swarm/code-graph-frontier.ts'
import {
  readCodeGraphIndex,
  stageCodeGraph,
} from '../src/server/engine/coding-swarm/code-graph-plane.ts'
import { UNRECORDED_TURN0 } from '../src/server/observability/turn0-timeline.ts'
import { resolveDataAccessObligationScanBudgets } from '../src/server/run-safety-budgets.ts'

const BUDGETS = resolveDataAccessObligationScanBudgets()
const NONE: ReadonlySet<string> = new Set()

function tmp(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-template-frontier-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** The real graph of `files`, published on a plane and read back through the production reader. */
async function frontierOver(t: TestContext, files: Readonly<Record<string, string>>) {
  const repo = tmp(t)
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(repo, rel)), { recursive: true })
    writeFileSync(join(repo, rel), text)
  }
  const plane = tmp(t)
  const counts: Record<string, number> = {}
  const bump = (name: string, delta = 1): void => {
    counts[name] = (counts[name] ?? 0) + delta
  }
  await stageCodeGraph(repo, plane, bump, new AbortController().signal, UNRECORDED_TURN0)
  const frontier = new CodeGraphFrontier(() => {})
  frontier.bind(() => readCodeGraphIndex(plane, name => assert.fail(name)))
  return { counts, frontier }
}

const unreadRow = (dir: string, indexedFiles: number) => ({
  dir,
  readFiles: 0,
  indexedFiles,
  anchoredFiles: 0,
})

describe('source file kinds', () => {
  it('templates are a kind of their own, never code', () => {
    const templates =
      '.html .htm .twig .hbs .handlebars .mustache .njk .jinja .jinja2 .j2 .liquid .ftl .pug .vm'
    for (const ext of [...templates.split(' '), '.HTML']) {
      assert.equal(sourceFileKindOf(ext), 'template', ext)
      assert.equal(isSourceCodeExtension(ext), false, ext)
    }
    for (const ext of ['.ts', '.erb', '.jsp']) assert.equal(sourceFileKindOf(ext), 'code', ext)
    for (const ext of ['.json', '.css', '.md', '', 'constructor'])
      assert.equal(sourceFileKindOf(ext), 'non_source_asset', ext)
  })

  it('credentials-directory custody admits code only', () => {
    assert.equal(workspacePathCustodyOf('credentials/service.ts').kind, 'admitted')
    for (const path of ['credentials/dump.html', 'credentials/dump.twig'])
      assert.deepEqual(workspacePathCustodyOf(path), {
        kind: 'withheld',
        cause: 'secret_data_in_credentials_dir',
      })
  })
})

describe('CodeGraphFrontier over listed-only source', () => {
  it('template and oversize directories are DIR rows; a credentials dump is not', async t => {
    const { counts, frontier } = await frontierOver(t, {
      'app/main.ts': 'export {}\n',
      'app/view/issue.html': '<p>{{ issue.title }}</p>\n',
      'app/handlers/huge.ts': `export {}\n${' '.repeat(BUDGETS.maxFileBytes)}`,
      'app/style/site.css': 'a {}\n',
      'credentials/dump.html': '<p>token</p>\n',
    })
    assert.deepEqual(frontier.dirRows(NONE), [
      unreadRow('app/', 1),
      unreadRow('app/handlers/', 1),
      unreadRow('app/view/', 1),
    ])
    assert.deepEqual(frontier.unvisited(NONE)?.files, [
      'app/handlers/huge.ts',
      'app/main.ts',
      'app/view/issue.html',
    ])
    assert.equal(counts['surface.code_graph.skipped.no_grammar'], 1)
    assert.equal(counts['surface.code_graph.skipped.oversize'], 1)
    assert.equal(counts['surface.code_graph.withheld.secret_data_in_credentials_dir'], 1)

    frontier.noteNamed(['app/view/issue.html'])
    const view = frontier.dirRows(new Set(['app/handlers/huge.ts']))
    assert.deepEqual(view?.slice(1), [
      { ...unreadRow('app/handlers/', 1), anchoredFiles: 1 },
      { ...unreadRow('app/view/', 1), readFiles: 1 },
    ])
  })

  it('a directory below the depth budget is its own DIR row, settled by any path under it', async t => {
    const unwalked = Array.from({ length: BUDGETS.maxDepth + 1 }, (_, i) => `d${i}`).join('/')
    const deep = `${unwalked}/api/orders.ts`
    const { frontier } = await frontierOver(t, { 'a.ts': 'export {}\n', [deep]: 'export {}\n' })
    assert.deepEqual(frontier.dirRows(NONE), [unreadRow('./', 1), unreadRow(`${unwalked}/`, 0)])
    assert.deepEqual(frontier.unvisited(NONE)?.files, ['a.ts'], 'a directory is never a file')
    assert.equal(frontier.unread(new Map(), [])?.dirCount, 2)

    const anchored = new Set([deep])
    assert.deepEqual(frontier.unvisited(anchored)?.dirs, ['./'])
    assert.equal(frontier.dirRows(anchored)?.[1]?.anchoredFiles, 1)
    frontier.noteNamed([deep])
    assert.equal(frontier.dirRows(NONE)?.[1]?.readFiles, 1)
    assert.equal(frontier.unread(new Map(), [])?.dirCount, 1)
  })
})
