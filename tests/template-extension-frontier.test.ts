/**
 * Template and oversize files are counted gaps of the code graph, while markup in a credentials directory stays withheld
 * (`$0`, unmocked, < 5s).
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
import { stageCodeGraph } from '../src/server/engine/coding-swarm/code-graph-plane.ts'
import { UNRECORDED_TURN0 } from '../src/server/observability/turn0-timeline.ts'
import { resolveDataAccessObligationScanBudgets } from '../src/server/run-safety-budgets.ts'

const BUDGETS = resolveDataAccessObligationScanBudgets()

function tmp(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-template-frontier-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** The counters of the real graph build over `files`. */
async function countsOver(t: TestContext, files: Readonly<Record<string, string>>) {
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
  return counts
}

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

describe('the code graph over source without a grammar', () => {
  it('counts a template and an oversize file as gaps, and a credentials dump as withheld', async t => {
    const counts = await countsOver(t, {
      'app/main.ts': 'export {}\n',
      'app/view/issue.html': '<p>{{ issue.title }}</p>\n',
      'app/handlers/huge.ts': `export {}\n${' '.repeat(BUDGETS.maxFileBytes)}`,
      'app/style/site.css': 'a {}\n',
      'credentials/dump.html': '<p>token</p>\n',
    })
    assert.equal(counts['surface.code_graph.files'], 1)
    assert.equal(counts['surface.code_graph.skipped.no_grammar_template'], 1)
    assert.equal(counts['surface.code_graph.skipped.no_grammar'], undefined)
    assert.equal(counts['surface.code_graph.skipped.oversize'], 1)
    assert.equal(counts['surface.code_graph.withheld.secret_data_in_credentials_dir'], 1)
  })
})
