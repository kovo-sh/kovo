/**
 * End to end (no pre-written summary): the REAL `createSeamSurface` -> `createSeamSandbox.openWorkspace` (first workspace
 * prepares + seeds the plane) path resolves only after `code-graph.sqlite` + `code-graph.md` are on disk, so the Root's
 * opening line names the graph on turn 1; a failed build or an aborted seed fails open and `dispose()` joins cleanly.
 */
import assert from 'node:assert/strict'
import { existsSync, rmSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import { UNRECORDED_TURN0 } from '../src/server/observability/turn0-timeline.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { codeGraphOpeningLine } from '../src/server/engine/coding-swarm/code-graph-plane.ts'
import { createSeamSurface } from '../src/server/engine/coding-swarm/seam-surface.ts'
import { createSeamSandbox } from '../src/server/engine/coding-swarm/seam-workspace.ts'
import {
  CODE_GRAPH_DB_FILE,
  CODE_GRAPH_SUMMARY_FILE,
} from '../src/server/engine/coding-swarm/shared-plane-readme.ts'
import { writeCodeGraphCorpus } from './helpers/code-graph-corpus.ts'
import { codeGraphSettled } from './helpers/code-graph-settled.ts'

const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

type Counters = Record<string, number>

/** The live seam wiring: the surface seeds the plane the sandbox prepares on its first `openWorkspace`. */
const liveSeam = (repoRoot: string, seedThrows = false) => {
  const counters: Counters = {}
  const bump = (name: string, delta = 1) => void (counters[name] = (counters[name] ?? 0) + delta)
  const surface = createSeamSurface({
    timeline: UNRECORDED_TURN0,
    runtime: liveHostRuntime,
    repoRoot,
    origins: ['http://127.0.0.1:9'],
    externalReport: null,
    runtimeSpecRows: [],
    listTemplates: () => [],
    rolePairs: () => [],
    bump,
  })
  const session = {
    shellExec: async () => ({ exitCode: 0, stdout: '', stderr: '', truncated: false as const }),
  }
  const sandbox = createSeamSandbox({
    timeline: UNRECORDED_TURN0,
    leaseMode: 'sticky_workspace',
    pool: { acquire: async () => ({ session, release: async () => undefined }) as never },
    bump,
    seedSharedPlane: async (sharedDir, signal) => {
      await surface.seedSharedPlane(sharedDir, signal)
      if (seedThrows) throw new Error('seed refused')
    },
  })
  return { counters, surface, sandbox }
}

describe('the code graph is built beside the first workspace (real seam-surface -> openWorkspace path)', () => {
  test('the first openWorkspace opens on a pending graph, which lands on its plane once', async () => {
    const repo = writeCodeGraphCorpus()
    dirs.push(repo)
    const { counters, surface, sandbox } = liveSeam(repo)
    const ac = new AbortController()
    const ws = await sandbox.openWorkspace('root', ac.signal)
    try {
      const planeDir = ws.shared.hostDir
      assert.equal(counters['surface.code_graph.built'], undefined, 'the opening did not wait')
      assert.match(codeGraphOpeningLine(ws.shared), /^Code graph: still building; use rg/)
      await codeGraphSettled(planeDir)
      assert.equal(counters['surface.code_graph.built'], 1)
      assert.ok(statSync(join(planeDir, CODE_GRAPH_DB_FILE)).isFile())
      assert.ok(statSync(join(planeDir, CODE_GRAPH_SUMMARY_FILE)).isFile())
      const repoTree = surface.port.read()?.repoTree ?? null
      assert.ok(repoTree !== null, 'white-box topology digest')
      assert.match(codeGraphOpeningLine(ws.shared), /^Code graph: kovo-graph overview/)
      // A second workspace reuses the same seeded plane (no second build).
      const ws2 = await sandbox.openWorkspace('w2', ac.signal)
      assert.equal(ws2.shared.hostDir, planeDir)
      assert.equal(counters['surface.code_graph.built'], 1)
    } finally {
      await surface.drainCodeGraph()
      await sandbox.dispose()
    }
    assert.ok(!existsSync(ws.shared.hostDir), 'dispose cleaned the plane after the join')
  })

  test('a disposed sandbox: openWorkspace fails closed, dispose joins and cleans', async () => {
    const repo = writeCodeGraphCorpus()
    dirs.push(repo)
    const { counters, surface, sandbox } = liveSeam(repo)
    const opening = sandbox.openWorkspace('root', new AbortController().signal)
    const disposing = sandbox.dispose()
    await assert.rejects(opening, /closed or aborted/)
    await disposing
    await surface.drainCodeGraph()
    assert.equal(counters['workspace.opened'], undefined)
  })

  test('a seed failure after the graph build releases the plane and never opens the workspace', async () => {
    const repo = writeCodeGraphCorpus()
    dirs.push(repo)
    const { counters, surface, sandbox } = liveSeam(repo, true)
    await assert.rejects(
      sandbox.openWorkspace('root', new AbortController().signal),
      /seed refused/,
    )
    await surface.drainCodeGraph()
    await sandbox.dispose()
    assert.equal(counters['workspace.shared_plane_prepared'], undefined)
    assert.equal(counters['workspace.opened'], undefined)
  })
})
