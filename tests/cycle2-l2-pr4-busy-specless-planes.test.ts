/**
 * CYCLE2 lens 2 PR-4 (Rung 1, hermetic, `$0`, < 5s), over the REAL route ledger, engine, worker pool and prove host:
 *
 *   (a) a busy Root sees the spec-less live-`2xx` id GETs still owed an update or a delete send; a covered shape is null;
 *   (b) `no_write_sibling` rides every footer delta while open and reads `none` once when it clears;
 *   (c) the depth-0 landing seed archives its exchanges on the Root's scratch, and in `--no-llm` on its own;
 *   (d) without workspaces every session of a run shares ONE plane, `route-coverage.json` carries the proves settled
 *       after the last explore round, and it alone outlives a run without a persistent scratch dir.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, test } from 'node:test'

import type { ExploreScriptExchange } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import {
  FRESH_ROOT_FOOTER,
  renderRootFooterDelta,
  type RouteCoverageFacts,
} from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import {
  rootIdleSurfaceOf,
  UnprobedWriteRouteDeltas,
  type RootIdleSurfaceFacts,
} from '../src/server/engine/coding-swarm/root-idle-surface.ts'
import { SwarmRouteLedger } from '../src/server/engine/coding-swarm/swarm-route-ledger.ts'
import type {
  MinimalSwarmRuntime,
  SwarmLlmPort,
  SwarmLlmRequest,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import { testKernelPort } from './helpers/kernel-port-test-factory.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'http://127.0.0.1:9'
const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})
const tempDir = (): string => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-l2-pr4-'))
  dirs.push(dir)
  return dir
}

const PERSONAS = [
  { id: 'alice', authenticated: true, tenant: 't-a', role: 'member' },
  { id: 'bob', authenticated: true, tenant: 't-b', role: 'member' },
]

describe('(a) busy spec-less rows', () => {
  const surfaceAfter = (
    sends: readonly (readonly [method: string, path: string, status: number])[],
  ): RootIdleSurfaceFacts | null => {
    const ledger = new SwarmRouteLedger({
      target: ORIGIN,
      counter: () => {},
      personas: PERSONAS,
      onAnomaly: () => {},
    })
    const exchanges = sends.map(([method, path, status], i): ExploreScriptExchange => ({
      exchangeId: `e${i}`,
      persona: 'alice',
      method,
      path,
      status,
      bytes: 2,
      preview: '{}',
      bodyDigest: `sha256:${i}`,
      foreignCanaryHits: [],
    }))
    const round = { workerId: 'w1', roundId: 'r1', personaCount: 2, plane: tempDir() }
    ledger.foldExplore({ ...round, exchanges })
    return rootIdleSurfaceOf({
      maxChildren: 1,
      activeChildren: 1,
      repeatedRejectClasses: [],
      remainingWallSec: null,
      tier0Open: () => [],
      unprobedRouteFamilies: () => [],
      routes: { ...ledger.coverage(), untouchedDirs: [], thrashRoutes: [] },
      routeCoverageFile: null,
      writeRouteDeltas: new UnprobedWriteRouteDeltas(),
      provesRun: { authz: 0, nonAuthz: 0 },
    })
  }

  test('a live id GET stays named until BOTH an update and a delete were sent', () => {
    const owed = {
      slots: 'busy',
      noWriteSiblingOps: [],
      observedReadOnlyIdRoutes: ['GET /api/items/:id'],
      repeatedRejectClasses: [],
    }
    const get = ['GET', '/api/items/1', 200] as const
    assert.deepEqual(surfaceAfter([get]), owed)
    assert.deepEqual(surfaceAfter([get, ['PATCH', '/api/items/1', 403]]), owed)
    assert.equal(
      surfaceAfter([get, ['PATCH', '/api/items/1', 403], ['DELETE', '/api/items/1', 403]]),
      null,
    )
    assert.equal(surfaceAfter([['GET', '/api/about', 200]]), null, 'no object id: nothing owed')
  })
})

test('(b) no_write_sibling stands on every delta while open, then reads none once', () => {
  const open = 'left=$1.00 (50%) / none tier0_open=0 no_write_sibling=2'
  const first = renderRootFooterDelta(open, FRESH_ROOT_FOOTER)
  const second = renderRootFooterDelta(open, first.state)
  assert.equal(second.text, 'left=$1.00 (50%) / none no_write_sibling=2')
  const cleared = 'left=$1.00 (50%) / none tier0_open=0'
  const third = renderRootFooterDelta(cleared, second.state)
  assert.equal(third.text, 'left=$1.00 (50%) / none no_write_sibling=none')
  assert.equal(renderRootFooterDelta(cleared, third.state).text, 'left=$1.00 (50%) / none')
})

let seq = 0
const reply = (text: string, name?: string, args?: unknown): SwarmLlmResponse => ({
  text,
  toolCalls:
    name === undefined
      ? []
      : [
          {
            id: `c${++seq}`,
            type: 'function',
            function: { name, arguments: JSON.stringify(args) },
          },
        ],
  finishReason: name === undefined ? 'stop' : 'tool_calls',
  usage: { inputTokens: 1, cachedInputTokens: 0, outputTokens: 1, costUsd: 0 },
  model: 'scripted',
})
const bash = (command: string, stdin?: string) =>
  reply('', 'bash', stdin === undefined ? { command } : { command, stdin })

type Brain = (id: string, turn: number, req: SwarmLlmRequest) => SwarmLlmResponse

/** The engine's runtime over a real prove host (no browser bound, in-memory target) and no workspace. */
function runtimeOf(brain: Brain | null, runScratchDir: string | null) {
  const counters = new Map<string, number>()
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'l2-pr4',
    targetOrigin: ORIGIN,
    personas: attestedPersonas(PERSONAS.map(p => ({ ...p, routingHeaders: {} }))),
    send: async persona => ({
      status: 200,
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ hello: persona }),
    }),
  })
  let calls = 0
  const llm: SwarmLlmPort | null = brain && {
    model: 'scripted',
    contextWindow: 200_000,
    calls: () => calls,
    spendUsd: () => 0,
    complete: async req => {
      calls += 1
      return brain(req.conversation!.id, req.conversation!.turn, req)
    },
  }
  const rt: MinimalSwarmRuntime = {
    ...inertScanRuntimePorts(),
    runId: 'l2-pr4',
    allowedOrigins: [ORIGIN],
    llm,
    personas: PERSONAS,
    broker: { send: async () => ({ status: 200, headers: {}, body: '{}' }), factLogCount: () => 0 },
    kernel: testKernelPort({
      prove: async i => ({ confirmed: false, oracle: i.oracle, reasonCode: 'insufficient' }),
      listOracles: () => ['cross_tenant_read'],
      runExploreScript: input => host.runExploreScript(input),
      runProofScript: input => host.runProofScript(input),
    }),
    vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
    surface: { read: () => null },
    repo: null,
    telemetry: {
      recordEvent: () => undefined,
      recordCounter: (n, d = 1) => void counters.set(n, (counters.get(n) ?? 0) + d),
      spendUsd: () => 0,
      elapsedSec: () => 1,
    },
    runScratchDir,
  }
  return { rt, counters }
}

const filesUnder = (dir: string): string[] =>
  readdirSync(dir, { recursive: true, withFileTypes: true })
    .filter(e => e.isFile())
    .map(e => join(e.parentPath, e.name).slice(dir.length + 1))
    .sort()
const seedMetas = (files: readonly string[], owner: string): string[] =>
  files.filter(f => f.includes(`/${owner}/exchanges/seed`) && f.endsWith('.meta.json'))
const lastTool = (req: SwarmLlmRequest): string =>
  req.messages.findLast(m => m.role === 'tool')?.content ?? ''

const EXPLORE = "await kovo.http('alice', { url: '/api/items/1' })"
/** The kernel rejects it (`kernel_open`): the owner plants a host canary the target never shows the other tenant. */
const PROVE = `const json = { name: kovo.mint('victimCanary') }
kovo.bind({ victimSetup: await kovo.http('bob', { method: 'POST', url: '/api/items', json }) })
await kovo.diff({ probe: () => kovo.http('alice', { url: '/api/items/1' }) })`
const PROVE_COMMAND = "kovo-run --prove cross_tenant_read --op 'GET /api/items/:id'"

/** Root explores, a child reads the Root's plane at its host path and proves twice, then the run is aborted. */
async function runToAbort(runScratchDir: string | null) {
  const stop = new AbortController()
  let coverageFile = ''
  let childRead = ''
  const { rt, counters } = runtimeOf((id, turn, req) => {
    if (id === 'w1') {
      if (turn === 0) return bash(`cat ${coverageFile}`)
      if (turn === 1) childRead = lastTool(req)
      return turn < 3 ? bash(PROVE_COMMAND, PROVE) : reply('area covered')
    }
    if (turn === 0) return bash('kovo-run', EXPLORE)
    if (turn === 1) {
      coverageFile = /route_coverage=(\S+)/.exec(JSON.stringify(req.messages))?.[1] ?? ''
      coverageFile = coverageFile.replace(/["\\].*$/, '')
      return reply('', 'spawn_worker', { area: 'items', brief: 'prove the item read' })
    }
    if (lastTool(req).includes('"status": "finished"')) stop.abort()
    return reply('', 'wait_for_workers', { waitSec: 0.05 })
  }, runScratchDir)
  await codingSwarmEngine.run(rt, {
    target: `${ORIGIN}/`,
    budgetUsd: 5,
    signal: stop.signal,
    concurrencyTopology: { explicitOverride: 2 },
  })
  assert.ok(coverageFile.endsWith('/shared/route-coverage.json'), coverageFile)
  const root = dirname(dirname(coverageFile))
  dirs.push(root)
  return { coverageFile, childRead, root, counters }
}

const coverageOf = (file: string) => JSON.parse(readFileSync(file, 'utf8')) as RouteCoverageFacts

describe('(c) + (d) no-workspace runs', () => {
  test('no persistent scratch: only route-coverage.json survives, with the post-prove totals', async () => {
    const r = await runToAbort(null)
    assert.match(r.childRead, /"unprovedLive2xxOps"/, 'the child read the Root plane by host path')
    assert.ok(existsSync(r.coverageFile), 'the spill the footer names survives teardown')
    assert.deepEqual(filesUnder(r.root), ['shared/route-coverage.json'])
    const thrash = coverageOf(r.coverageFile).thrashRoutes
    assert.deepEqual(
      thrash.map(t => t.nonConfirming),
      [2],
      JSON.stringify(thrash),
    )
    assert.equal(r.counters.get('coding_swarm.prove.projection_failed.route_coverage'), undefined)
  })

  test('persistent scratch: one plane for Root and child, the seed archived on the Root scratch', async () => {
    const runDir = tempDir()
    const r = await runToAbort(runDir)
    const files = filesUnder(runDir)
    assert.equal(files.filter(f => f.endsWith('/route-coverage.json')).length, 1, files.join('\n'))
    assert.ok(!files.some(f => f.includes('/w1/shared/') || f.includes('/coordinator/shared/')))
    assert.equal(seedMetas(files, 'coordinator').length, PERSONAS.length, files.join('\n'))
    assert.equal(coverageOf(r.coverageFile).thrashRoutes[0]?.nonConfirming, 2)
  })

  test('--no-llm: the awaited seed is archived the same way', async () => {
    const runDir = tempDir()
    const { rt, counters } = runtimeOf(null, runDir)
    await codingSwarmEngine.run(rt, { target: `${ORIGIN}/`, budgetUsd: 5 })
    assert.equal(counters.get('coding_swarm.no_llm_floor_only'), 1)
    const files = filesUnder(runDir)
    assert.equal(seedMetas(files, 'floor').length, PERSONAS.length, files.join('\n'))
  })
})
