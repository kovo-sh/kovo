/**
 * The code graph reaches the Root (< 5s, `$0`), over the production engine, the real seam surface + sandbox plane, the
 * real Tree-sitter build and the real `kovo-board` builtins; only the LLM and the worker container are stood in for: Turn 0
 * carries `code-graph.md` inline, every later request extends the earlier one byte for byte, and `finish_scan` is accepted.
 */
import assert from 'node:assert/strict'
import { rmSync } from 'node:fs'
import { after, describe, it } from 'node:test'
import { UNRECORDED_TURN0 } from '../src/server/observability/turn0-timeline.ts'
import { CODE_GRAPH_SUMMARY_FILE } from '../src/server/engine/coding-swarm/shared-plane-readme.ts'
import { writeCodeGraphCorpus } from './helpers/code-graph-corpus.ts'
import { bash, type RootCall, runRootOverCorpus } from './helpers/code-graph-root-run.ts'

const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})
const corpus = (): string => {
  const repo = writeCodeGraphCorpus()
  dirs.push(repo)
  return repo
}

describe('the Root over a real code graph', () => {
  it('opens with code-graph.md inline and only ever appends', async () => {
    const turns: readonly RootCall[] = [
      bash("kovo-board route - <<'EOF'\nGET /admin app/views.py:14\nEOF"),
      bash('kovo-board lead go --at go/server.go:7 the export handler checks nothing'),
      bash("kovo-board route - <<'EOF'\nGET /users/:id web/api.ts:4\nEOF"),
      ['finish_scan', { disposition: 'inconclusive', summary: 'done' }],
    ]
    const solo = { explicitOverride: 1 }
    const { seen, summary } = await runRootOverCorpus(corpus(), turns, UNRECORDED_TURN0, solo)
    assert.equal(seen.length, 4, 'finish_scan is accepted on its first call')

    assert.match(summary, /^# code graph · 7 files/)
    const opening = seen[0]!.map(m => m.content ?? '').join('\n')
    assert.ok(opening.includes(`/kovo-shared/${CODE_GRAPH_SUMMARY_FILE}\n${summary}`), opening)
    for (const [i, messages] of seen.entries()) {
      if (i === 0) continue
      const prior = seen[i - 1]!
      const kept = messages.slice(0, prior.length)
      assert.equal(JSON.stringify(kept), JSON.stringify(prior), `turn ${i} rewrote its prefix`)
    }
  })
})
