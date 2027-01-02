/**
 * CYCLE2 lens 2 PR-4 (Rung 1, hermetic, `$0`, < 5s), over the REAL route ledger, engine, worker pool and prove host:
 * without workspaces every session of a run shares ONE plane, and `route-coverage.json` alone outlives a run without a persistent scratch dir.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, test } from 'node:test'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { type RouteCoverageFacts } from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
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
import { moneyLeft } from './helpers/main-part-money.ts'
import { endsByTask } from './helpers/ends-by-task.ts'
import { sourceRepoPort } from './helpers/source-repo.ts'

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
  const llm: SwarmLlmPort | null =
    brain &&
    endsByTask({
      model: 'scripted',
      contextWindow: 200_000,
      calls: () => calls,
      spendUsd: () => 0,
      complete: async req => {
        calls += 1
        return brain(req.conversation!.id, req.conversation!.turn, req)
      },
    })
  const rt: MinimalSwarmRuntime = {
    ...inertScanRuntimePorts(),
    runId: 'l2-pr4',
    allowedOrigins: [ORIGIN],
    llm,
    personas: PERSONAS,
    broker: { send: async () => ({ status: 200, headers: {}, body: '{}' }), factLogCount: () => 0 },
    kernel: testKernelPort({
      listOracles: () => ['cross_tenant_read'],
      runExploreScript: input => host.runExploreScript(input),
      runProofScript: input => host.runProofScript(input),
    }),
    vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
    surface: { read: () => null },
    repo: sourceRepoPort(),
    telemetry: {
      recordEvent: () => undefined,
      recordCounter: (n, d = 1) => void counters.set(n, (counters.get(n) ?? 0) + d),
      spendUsd: () => 0,
      mainPartMoney: () => moneyLeft(5, 0),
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
const lastTool = (req: SwarmLlmRequest): string =>
  req.messages.findLast(m => m.role === 'tool')?.content ?? ''

const EXPLORE = "await kovo.user('alice').fetch('/api/items/1')"
/** The kernel rejects it (`kernel_open`): the owner plants a host canary the target never shows the other tenant. */
const PROVE = `const json = { name: kovo.mint('victimCanary') }
await kovo.setup(() => kovo.user('bob').fetch('/api/items', { method: 'POST', json }))
await kovo.probe(() => kovo.user('alice').fetch('/api/items/1'))`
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
      return reply('', 'spawn_worker', {
        duty: 'prover',
        area: 'items',
        brief: 'prove the item read',
      })
    }
    if (req.messages.some(m => m.content?.includes('"status":"finished"'))) stop.abort()
    return reply('Waiting for the worker.')
  }, runScratchDir)
  await codingSwarmEngine.run(rt, {
    target: `${ORIGIN}/`,
    budgetUsd: 5,
    signal: stop.signal,
    concurrencyTopology: { explicitOverride: 2 },
    deadlineMs: undefined,
  })
  assert.ok(coverageFile.endsWith('/shared/route-coverage.json'), coverageFile)
  const root = dirname(dirname(coverageFile))
  dirs.push(root)
  return { coverageFile, childRead, root, counters }
}

const coverageOf = (file: string) => JSON.parse(readFileSync(file, 'utf8')) as RouteCoverageFacts

const sentItems = (file: string): boolean =>
  coverageOf(file).operations.some(o => o.op === 'GET /api/items/:id' && o.state !== 'unsent')

describe('no-workspace runs', () => {
  test('no persistent scratch: only route-coverage.json survives, with every send', async () => {
    const r = await runToAbort(null)
    assert.match(r.childRead, /"operations"/, 'the child read the Root plane by host path')
    assert.ok(existsSync(r.coverageFile), 'the spill the footer names survives teardown')
    assert.deepEqual(filesUnder(r.root), ['shared/route-coverage.json'])
    assert.ok(sentItems(r.coverageFile))
    assert.equal(r.counters.get('coding_swarm.prove.projection_failed.route_coverage'), undefined)
  })

  test('persistent scratch: one plane for Root and child', async () => {
    const runDir = tempDir()
    const r = await runToAbort(runDir)
    const files = filesUnder(runDir)
    assert.equal(files.filter(f => f.endsWith('/route-coverage.json')).length, 1, files.join('\n'))
    assert.ok(!files.some(f => f.includes('/w1/shared/') || f.includes('/coordinator/shared/')))
    assert.ok(sentItems(r.coverageFile))
  })
})
