/**
 * The code graph reaches the Root (< 5s, `$0`), over the production engine, the real seam surface + sandbox plane, the
 * real Tree-sitter build and the real `kovo-board` builtins; only the LLM and the worker container are stood in for:
 *   - Turn 0 carries `code-graph.md` inline, and every later request extends the earlier one byte for byte;
 *   - `route-coverage.json` lists the indexed directories / files no verified anchor names, `[host progress]` counts
 *     them, and both only shrink as routes and leads anchor; `finish_scan` is accepted with files still unvisited;
 *   - a graph still building is picked up once it is ready; a run without one reads `null`, never an empty list.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import { UNRECORDED_TURN0 } from '../src/server/observability/turn0-timeline.ts'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import {
  readCodeGraphIndex,
  stageCodeGraph,
} from '../src/server/engine/coding-swarm/code-graph-plane.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { CODE_GRAPH_SUMMARY_FILE } from '../src/server/engine/coding-swarm/shared-plane-readme.ts'
import { CODE_GRAPH_CORPUS, writeCodeGraphCorpus } from './helpers/code-graph-corpus.ts'
import {
  bash,
  ORIGIN,
  progressOf,
  type RootCall,
  runRootOverCorpus,
} from './helpers/code-graph-root-run.ts'

const FILES = Object.keys(CODE_GRAPH_CORPUS).sort()
const DIRS = [...new Set(FILES.map(f => `${dirname(f)}/`))].sort()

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
  it('opens with code-graph.md inline and sees the unvisited surface shrink on an append-only tail', async () => {
    const turns: readonly RootCall[] = [
      bash("kovo-board route - <<'EOF'\nGET /admin app/views.py:14\nEOF"),
      bash('kovo-board lead go --at go/server.go:7 the export handler checks nothing'),
      bash("kovo-board route - <<'EOF'\nGET /users/:id web/api.ts:4\nEOF"),
      ['finish_scan', { disposition: 'inconclusive', summary: 'done' }],
    ]
    const solo = { explicitOverride: 1 }
    const { seen, coverage, summary } = await runRootOverCorpus(
      corpus(),
      turns,
      UNRECORDED_TURN0,
      solo,
    )
    assert.equal(
      seen.length,
      4,
      'finish_scan is accepted on its first call, files unvisited or not',
    )

    assert.match(summary, /^# code graph · 7 files/)
    const opening = seen[0]!.map(m => m.content ?? '').join('\n')
    assert.ok(opening.includes(`/kovo-shared/${CODE_GRAPH_SUMMARY_FILE}\n${summary}`), opening)
    for (const [i, messages] of seen.entries()) {
      if (i === 0) continue
      const prior = seen[i - 1]!
      const kept = messages.slice(0, prior.length)
      assert.equal(JSON.stringify(kept), JSON.stringify(prior), `turn ${i} rewrote its prefix`)
    }

    assert.deepEqual(coverage[0]!.unvisited_graph_files, FILES)
    assert.deepEqual(coverage[0]!.unvisited_graph_dirs, DIRS)
    assert.deepEqual(
      coverage[1]!.unvisited_graph_files,
      FILES.filter(f => f !== 'app/views.py'),
    )
    assert.deepEqual(coverage[1]!.unvisited_graph_dirs, ['go/', 'java/', 'php/', 'web/'])
    assert.deepEqual(coverage[3]!.unvisited_graph_files, [
      'app/base.py',
      'java/Svc.java',
      'php/Ctrl.php',
      'web/util.ts',
    ])
    assert.deepEqual(coverage[3]!.unvisited_graph_dirs, ['java/', 'php/'])

    // The first footer rides the first tool result's turn; later ones carry a share only when it changed.
    const shares = [
      [4, 6],
      [3, 5],
      [2, 4],
    ] as const
    for (const [i, [d, f]] of shares.entries()) {
      const line = progressOf(seen[i + 1]!)
      const fact = ` unvisited_graph_dirs=${d}/5 unvisited_graph_files=${f}/7`
      assert.ok(line.includes(fact), `turn ${i + 1}: ${line}`)
    }
  })
})

describe('the graph the unvisited lists start from', () => {
  const adapterOver = (plane: string, counters: string[] = []) => {
    const adapter = new RunSurfaceAdapter({
      target: ORIGIN,
      ledger: new RunSurfaceLedger(),
      counter: () => {},
      personas: [],
      onAnomaly: () => {},
    })
    adapter.bindCodeGraph(() => readCodeGraphIndex(plane, n => void counters.push(n)))
    return adapter
  }
  const tmp = (): string => {
    const d = mkdtempSync(join(tmpdir(), 'kovo-kgraph-'))
    dirs.push(d)
    return d
  }

  it('is null while the build is pending and picked up once it is ready', async () => {
    const plane = tmp()
    const adapter = adapterOver(plane)
    // The build marks the plane `pending` before its first await.
    const build = stageCodeGraph(
      corpus(),
      plane,
      () => {},
      new AbortController().signal,
      UNRECORDED_TURN0,
    )
    assert.equal(adapter.tally().codeGraph, null)
    assert.equal(adapter.coverage().unvisited_graph_files, null)
    await build
    assert.deepEqual(adapter.coverage().unvisited_graph_files, FILES)
    assert.deepEqual(adapter.tally().codeGraph, {
      unvisitedDirs: DIRS.length,
      indexedDirs: DIRS.length,
      unvisitedFiles: FILES.length,
      indexedFiles: FILES.length,
    })
  })

  it('is null, never empty, on a run without a graph, and an unreadable one is counted once', () => {
    assert.equal(adapterOver(tmp()).coverage().unvisited_graph_dirs, null)
    const broken = tmp()
    writeFileSync(join(broken, CODE_GRAPH_SUMMARY_FILE), '# code graph\n')
    const counters: string[] = []
    const adapter = adapterOver(broken, counters)
    assert.equal(adapter.coverage().unvisited_graph_files, null)
    assert.equal(adapter.tally().codeGraph, null)
    assert.deepEqual(counters, ['surface.code_graph.index_unreadable'])
  })
})
