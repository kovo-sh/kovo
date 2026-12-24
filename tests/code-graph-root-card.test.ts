/**
 * The Root's `[orientation card]` carries the plane's `code-graph.md` summary once the graph is built, sharing the
 * card's byte ceiling with the observed-surface section (`proportionalByteShares`); without a summary the card
 * is unchanged. No retired lead-doc vocabulary ever renders. End to end (no pre-written summary): the REAL
 * `createSeamSurface` -> `createSeamSandbox.openWorkspace` (first workspace prepares + seeds the plane) path resolves only
 * after `code-graph.sqlite` + `code-graph.md` are on disk, so the Root's one-time card and opening line see the graph on
 * turn 1; a failed build or an aborted seed fails open and `dispose()` joins cleanly.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { resolveSwarmSessionBriefMaxBytes } from '../src/server/core/budgets/run-safety-budgets-llm.ts'
import { codeGraphOpeningLine } from '../src/server/engine/coding-swarm/code-graph-plane.ts'
import { createSeamSurface } from '../src/server/engine/coding-swarm/seam-surface.ts'
import { createSeamSandbox } from '../src/server/engine/coding-swarm/seam-workspace.ts'
import {
  CODE_GRAPH_DB_FILE,
  CODE_GRAPH_SUMMARY_FILE,
} from '../src/server/engine/coding-swarm/shared-plane-readme.ts'
import {
  buildRootOrientationCard,
  type ObservedSurfaceLine,
} from '../src/server/engine/coding-swarm/shared-plane-surface.ts'
import { writeCodeGraphCorpus } from './helpers/code-graph-corpus.ts'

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

const card = (
  planeHostDir: string,
  whitebox: boolean,
  maxBytes: number,
  observed: readonly ObservedSurfaceLine[] = [],
) =>
  buildRootOrientationCard({
    whitebox,
    planeHostDir,
    observed,
    bootEvidence: [],
    authPaths: [],
    floorSummary: 'floor ok',
    personas: [],
    maxBytes,
  })

const BANNED = ['repo-map.json', 'repo map', 'repo_map=']

describe('Root orientation card: code graph section', () => {
  test('a built graph renders its summary under the code-graph heading', () => {
    const c = card(plane(SUMMARY), true, resolveSwarmSessionBriefMaxBytes(128_000))
    assert.match(c.text, /^Code graph \(code-graph\.md; query: kovo-graph\):$/m)
    for (const line of SUMMARY.split('\n').filter(Boolean)) assert.ok(c.text.includes(line), line)
    assert.equal(c.omittedLines, 0)
    for (const b of BANNED) assert.ok(!c.text.includes(b), b)
  })

  test('no summary on the plane (black-box, pending or failed build): no section', () => {
    const maxBytes = resolveSwarmSessionBriefMaxBytes(128_000)
    for (const whitebox of [true, false]) {
      const c = card(plane(null), whitebox, maxBytes)
      assert.ok(!c.text.includes('Code graph'), String(whitebox))
      for (const b of BANNED) assert.ok(!c.text.includes(b), b)
    }
  })

  test('the observed surface and the code graph share a tight ceiling proportionally', () => {
    const routes = Array.from({ length: 200 }, (_, i): ObservedSurfaceLine => ({
      protocol: 'rest',
      record: {
        source: 'wire',
        method: 'GET',
        pathTemplate: `/area/module-${i}`,
        provenance: 'captured',
      },
    }))
    const bigGraph = Array.from(
      { length: 200 },
      (_, i) => `fan-in      svc.handler${i} (${i})`,
    ).join('\n')
    const maxBytes = 4096
    const c = card(plane(bigGraph), true, maxBytes, routes)
    assert.ok(c.bytes <= maxBytes, `${c.bytes} <= ${maxBytes}`)
    assert.ok(c.text.includes('GET /area/module-0'), 'the surface head survives')
    assert.ok(c.text.includes('svc.handler0 (0)'), 'the graph head survives')
    assert.match(
      c.text,
      /line\(s\) omitted \(opening byte share\); full doc: code-graph\.md on the plane/,
    )
    assert.match(
      c.text,
      /line\(s\) omitted \(opening byte share\); full doc: observed-surface\.jsonl on the plane/,
    )
    assert.ok(c.omittedLines > 0)
  })
})

type Counters = Record<string, number>

/** The live seam wiring: the surface seeds the plane the sandbox prepares on its first `openWorkspace`. */
const liveSeam = (repoRoot: string, seedThrows = false) => {
  const counters: Counters = {}
  const bump = (name: string, delta = 1) => void (counters[name] = (counters[name] ?? 0) + delta)
  const surface = createSeamSurface({
    runtime: liveHostRuntime,
    repoRoot,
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

describe('Root turn 1 sees the code graph (real seam-surface -> openWorkspace path)', () => {
  test('the first openWorkspace resolves with code-graph.sqlite + code-graph.md already on the plane', async () => {
    const repo = writeCodeGraphCorpus()
    dirs.push(repo)
    const { counters, surface, sandbox } = liveSeam(repo)
    const ac = new AbortController()
    const ws = await sandbox.openWorkspace('root', ac.signal)
    try {
      const planeDir = ws.shared.hostDir
      // No polling, no pre-written summary: the files exist the moment `openWorkspace` returns.
      assert.equal(counters['surface.code_graph.built'], 1)
      assert.ok(statSync(join(planeDir, CODE_GRAPH_DB_FILE)).isFile())
      assert.ok(statSync(join(planeDir, CODE_GRAPH_SUMMARY_FILE)).isFile())
      const repoTree = surface.port.read()?.repoTree ?? null
      assert.ok(repoTree !== null, 'white-box topology digest')
      const c = card(planeDir, true, resolveSwarmSessionBriefMaxBytes(128_000))
      assert.match(c.text, /^Code graph \(code-graph\.md; query: kovo-graph\):$/m)
      assert.match(c.text, /^# code graph · \d+ files/m)
      assert.match(codeGraphOpeningLine(ws.shared, 'root'), /^Code graph: kovo-graph overview/)
      for (const b of BANNED) assert.ok(!c.text.includes(b), b)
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

  test('a disposed sandbox aborts the seed wait: openWorkspace fails closed, dispose joins and cleans', async () => {
    const repo = writeCodeGraphCorpus()
    dirs.push(repo)
    const { counters, surface, sandbox } = liveSeam(repo)
    const opening = sandbox.openWorkspace('root', new AbortController().signal)
    const disposing = sandbox.dispose()
    await assert.rejects(opening, /closed or aborted/)
    await disposing
    await surface.drainCodeGraph()
    assert.equal(counters['surface.code_graph.stage_wait_aborted'], 1)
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
