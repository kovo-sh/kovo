/**
 * The Root's `[orientation card]` carries the plane's `code-graph.md` summary once the graph is built, sharing the
 * card's byte ceiling with the namespace and topology sections (`proportionalByteShares`); without a summary the card
 * is unchanged. No retired lead-doc vocabulary ever renders.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import { resolveSwarmSessionBriefMaxBytes } from '../src/server/core/budgets/run-safety-budgets-llm.ts'
import { CODE_GRAPH_SUMMARY_FILE } from '../src/server/engine/coding-swarm/shared-plane-readme.ts'
import { buildRootOrientationCard } from '../src/server/engine/coding-swarm/shared-plane-surface.ts'

const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})
const plane = (summary: string | null): string => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-cg-card-'))
  dirs.push(d)
  if (summary !== null) writeFileSync(join(d, CODE_GRAPH_SUMMARY_FILE), summary)
  return d
}

const SUMMARY = [
  '# code graph · 6 files · 40 defs · 0 parse-error files',
  'languages   python 2 (1kL) · typescript 2 (1kL)',
  'decorators  login_required 2 · audit 1',
  'examples    kovo-graph decorated login_required --without audit',
  '',
].join('\n')

const card = (planeHostDir: string, repoTree: string | null, maxBytes: number) =>
  buildRootOrientationCard({
    repoTree,
    planeHostDir,
    observed: [],
    authPaths: [],
    floorSummary: 'floor ok',
    maxBytes,
  })

const BANNED = ['repo-map.json', 'repo map', 'repo_map=']

describe('Root orientation card: code graph section', () => {
  test('a built graph renders its summary under the code-graph heading', () => {
    const c = card(
      plane(SUMMARY),
      '# Repository topology\nsrc/',
      resolveSwarmSessionBriefMaxBytes(128_000),
    )
    assert.match(c.text, /^Code graph \(code-graph\.md; query: kovo-graph\):$/m)
    for (const line of SUMMARY.split('\n').filter(Boolean)) assert.ok(c.text.includes(line), line)
    assert.equal(c.omittedLines, 0)
    for (const b of BANNED) assert.ok(!c.text.includes(b), b)
  })

  test('no summary on the plane (black-box, pending or failed build): no section', () => {
    const maxBytes = resolveSwarmSessionBriefMaxBytes(128_000)
    for (const repoTree of ['# Repository topology\nsrc/', null]) {
      const c = card(plane(null), repoTree, maxBytes)
      assert.ok(!c.text.includes('Code graph'), String(repoTree))
      for (const b of BANNED) assert.ok(!c.text.includes(b), b)
    }
  })

  test('the topology digest and the code graph share a tight ceiling proportionally', () => {
    const bigTree = Array.from({ length: 200 }, (_, i) => `src/module-${i}/index.ts`).join('\n')
    const bigGraph = Array.from(
      { length: 200 },
      (_, i) => `fan-in      svc.handler${i} (${i})`,
    ).join('\n')
    const maxBytes = 4096
    const c = card(plane(bigGraph), bigTree, maxBytes)
    assert.ok(c.bytes <= maxBytes, `${c.bytes} <= ${maxBytes}`)
    assert.ok(c.text.includes('src/module-0/index.ts'), 'the digest head survives')
    assert.ok(c.text.includes('svc.handler0 (0)'), 'the graph head survives')
    assert.match(
      c.text,
      /line\(s\) omitted \(opening byte share\); full doc: code-graph\.md on the plane/,
    )
    assert.match(
      c.text,
      /line\(s\) omitted \(opening byte share\); full doc: repo-tree\.md on the plane/,
    )
    assert.ok(c.omittedLines > 0)
  })
})
