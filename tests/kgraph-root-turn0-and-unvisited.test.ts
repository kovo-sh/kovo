/**
 * The code graph reaches the Root (< 5s, `$0`), over the production engine, the real seam surface + sandbox plane, the
 * real Tree-sitter build and the real `kovo-board` builtins; only the LLM and the worker container are stood in for:
 *   - Turn 0 carries `code-graph.md` inline, and every later request extends the earlier one byte for byte;
 *   - `route-coverage.json` lists the indexed directories / files no verified anchor names, `[host progress]` counts
 *     them, and both only shrink as routes and leads anchor; `finish_scan` is accepted with files still unvisited;
 *   - a graph still building is picked up once it is ready; a run without one reads `null`, never an empty list.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import {
  readCodeGraphIndex,
  stageCodeGraph,
} from '../src/server/engine/coding-swarm/code-graph-plane.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import type { RouteCoverageFacts } from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { createSeamSurface } from '../src/server/engine/coding-swarm/seam-surface.ts'
import { createSeamSandbox } from '../src/server/engine/coding-swarm/seam-workspace.ts'
import { CODE_GRAPH_SUMMARY_FILE } from '../src/server/engine/coding-swarm/shared-plane-readme.ts'
import type {
  MinimalSwarmRuntime,
  SwarmLlmPort,
  SwarmLlmRequest,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { CODE_GRAPH_CORPUS, writeCodeGraphCorpus } from './helpers/code-graph-corpus.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import { testKernelPort } from './helpers/kernel-port-test-factory.ts'

const ORIGIN = 'http://127.0.0.1:9'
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

type RootCall = readonly [name: string, args: object]
const bash = (command: string): RootCall => ['bash', { command }]

/** Run the production engine over the corpus; the Root plays `turns`, one call each. */
async function runRoot(turns: readonly RootCall[]) {
  const rootDir = corpus()
  const surface = createSeamSurface({
    runtime: liveHostRuntime,
    repoRoot: rootDir,
    externalReport: null,
    runtimeSpecRows: [],
    listTemplates: () => [],
    rolePairs: () => [],
    bump: () => {},
  })
  const session = {
    shellExec: async () => ({ exitCode: 0, stdout: '', stderr: '', truncated: false as const }),
  }
  const sandbox = createSeamSandbox({
    leaseMode: 'sticky_workspace',
    pool: { acquire: async () => ({ session, release: async () => undefined }) as never },
    bump: () => {},
    seedSharedPlane: (sharedDir, signal) => surface.seedSharedPlane(sharedDir, signal),
  })
  let planeDir = ''
  let summary = ''
  const seen: SwarmLlmRequest['messages'][] = []
  const coverage: RouteCoverageFacts[] = []
  const llm: SwarmLlmPort = {
    model: 'mock',
    contextWindow: 200_000,
    calls: () => seen.length,
    spendUsd: () => 0,
    complete: async req => {
      const call = turns[seen.length] ?? assert.fail(`unscripted turn ${seen.length}`)
      seen.push(structuredClone(req.messages))
      coverage.push(JSON.parse(readFileSync(join(planeDir, 'route-coverage.json'), 'utf8')))
      const [name, args] = call
      const fn = { name, arguments: JSON.stringify(args) }
      return {
        text: '',
        toolCalls: [{ id: `c${seen.length}`, type: 'function', function: fn }],
        finishReason: 'tool_calls',
        usage: { inputTokens: 20, cachedInputTokens: 10, outputTokens: 5, costUsd: 0.001 },
        model: 'mock',
      }
    },
  }
  const rt: MinimalSwarmRuntime = {
    ...inertScanRuntimePorts(),
    hostRuntime: liveHostRuntime,
    runId: 'run-kgraph-root',
    allowedOrigins: [ORIGIN],
    llm,
    personas: [{ id: 'alice', authenticated: true, tenant: null, role: null }],
    broker: { send: async () => assert.fail('no send expected'), factLogCount: () => 0 },
    kernel: testKernelPort({ listOracles: () => [] }),
    vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
    surface: surface.port,
    repo: { rootDir, readSlice: async () => assert.fail('no slice read expected') },
    sandbox: { execBash: async () => assert.fail('no sandbox shell expected') },
    workspaces: {
      kind: 'provisioned',
      opensIn: sandbox.opensIn,
      leaseModeOf: sandbox.leaseModeOf,
      open: async (id, signal) => {
        const ws = await sandbox.openWorkspace(id, signal)
        planeDir = ws.shared.hostDir
        summary = readFileSync(join(planeDir, CODE_GRAPH_SUMMARY_FILE), 'utf8').trimEnd()
        return ws
      },
    },
    transcript: { recordTurn: () => {}, flush: async () => {} },
    telemetry: {
      recordEvent: () => undefined,
      recordCounter: () => {},
      spendUsd: () => 0.1,
      elapsedSec: () => 10,
    },
    runScratchDir: null,
  }
  try {
    const result = await codingSwarmEngine.run(rt, { target: `${ORIGIN}/`, budgetUsd: 1 })
    return { seen, coverage, summary, result }
  } finally {
    await surface.drainCodeGraph()
    await sandbox.dispose()
  }
}

/** The `[host progress]` line the request's newest message ends with. */
const progressOf = (messages: SwarmLlmRequest['messages']): string =>
  messages
    .map(m => (typeof m.content === 'string' ? m.content : JSON.stringify(m.content)))
    .filter(text => text.includes('[host progress]'))
    .at(-1) ?? ''

describe('the Root over a real code graph', () => {
  it('opens with code-graph.md inline and sees the unvisited surface shrink on an append-only tail', async () => {
    const { seen, coverage, summary } = await runRoot([
      bash("kovo-board route - <<'EOF'\nGET /admin app/views.py:14\nEOF"),
      bash('kovo-board lead go --at go/server.go:7 the export handler checks nothing'),
      bash("kovo-board route - <<'EOF'\nGET /users/:id web/api.ts:4\nEOF"),
      ['finish_scan', { disposition: 'inconclusive', summary: 'done' }],
    ])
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
    const build = stageCodeGraph(corpus(), plane, () => {}, new AbortController().signal)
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
