/**
 * Cycle 2 lens 2 PR-3 contract (`<5s`, `$0`): over the production in-process seam (real broker, egress and prove host;
 * only the LLM provider, the `127.0.0.1` target and its lab copy are fixtures):
 *   1. `--prove --from <worker>:r<N>` replays exactly that worker's round (script AND the `kovo.state` it left), also
 *      after its scratch is gone; a bare `r<N>` is the caller's own round, and an unknown id runs nothing;
 *   2. a wire lead cites the qualified id, so the reader of another worker's lead never replays its own `r<N>`;
 *   3. the round footer states the tapped `universe=fork|canonical` and nothing when a send was not tapped.
 */
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, it } from 'node:test'

import type { ProofScriptInput } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  foldExploreRound,
  renderRoundRawFacts,
} from '../src/server/engine/coding-swarm/kovo-run-diff.ts'
import { RunReplayStore } from '../src/server/engine/coding-swarm/run-replay-store.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import type { SwarmLlmPort } from '../src/server/engine/coding-swarm/swarm-llm-types.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import type { WireAnomaly } from '../src/server/engine/coding-swarm/seam-surface-anomaly.ts'
import {
  createSwarmRunLedger,
  type MinimalSwarmRuntime,
  runMinimalCodingWorker,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import type { ProveForkUniversePort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { rootCaller } from './helpers/route-hops.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { FORK_IDLE, NO_FORK_DB, FRESH_FORK_POD } from './helpers/fork-db-ports.ts'
import { hostOnlySession } from './helpers/worker-session-options.ts'
import { toCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import { operationKey } from './helpers/branded-seams.ts'
import { endsByTask } from './helpers/ends-by-task.ts'

const PERSONAS = { alice: { headers: { 'x-persona': 'alice' }, tenant: 't1', role: 'member' } }
const dir = mkdtempSync(join(tmpdir(), 'kovo-c2l2-pr3-'))

/** One loopback target (the live one, or its lab copy) and the paths it served. */
function loopback() {
  const paths: string[] = []
  const server = createServer((req, res) => {
    paths.push(req.url ?? '')
    res.setHeader('content-type', 'application/json')
    res.end('{"ok":true}')
  })
  return { server, paths, origin: '' }
}
const live = loopback()
const copy = loopback()
let host: SeamScanSharedHost
before(async () => {
  for (const s of [live, copy]) {
    await new Promise<void>(done => s.server.listen(0, '127.0.0.1', done))
    s.origin = `http://127.0.0.1:${(s.server.address() as AddressInfo).port}`
  }
  host = await createSeamScanSharedHost()
})
after(async () => {
  for (const { server } of [live, copy]) {
    server.closeAllConnections()
    server.close()
  }
  await host.dispose()
  rmSync(dir, { recursive: true, force: true })
})

const seam = (forkUniverse?: ProveForkUniversePort) =>
  createSeamScanRuntimeOnHost(
    { kind: 'shared', host },
    { target: live.origin, personas: PERSONAS, ...(forkUniverse ? { forkUniverse } : {}) },
  )

describe('run-wide <worker>:r<N> replay', () => {
  /** Run `commands` (one per turn) as `workerId`; returns each command's tool output. */
  async function work(
    rt: MinimalSwarmRuntime,
    ledger: ReturnType<typeof createSwarmRunLedger>,
    workerId: string,
    commands: readonly { command: string; stdin?: string }[],
  ): Promise<string[]> {
    let turn = 0
    let outputs: string[] = []
    const usage = { inputTokens: 1, cachedInputTokens: 0, outputTokens: 1, costUsd: 0 }
    const llm = endsByTask({
      model: 'mock',
      contextWindow: 200_000,
      calls: () => turn,
      spendUsd: () => 0,
      complete: async req => {
        outputs = req.messages.flatMap(m => (m.role === 'tool' ? [String(m.content)] : []))
        const next = commands[turn++]
        if (next === undefined)
          return { text: 'done', toolCalls: [], finishReason: 'stop', usage, model: 'mock' }
        const fn = { name: 'bash', arguments: JSON.stringify(next) }
        const toolCalls = [{ id: `c${turn}`, type: 'function' as const, function: fn }]
        return { text: '', toolCalls, finishReason: 'tool_calls', usage, model: 'mock' }
      },
    })
    await runMinimalCodingWorker({
      role: { kind: 'subworker', duty: 'prover', brief: '' },
      ...{ rt, llm, ledger, workerId },
      board: new SwarmBoard(),
      area: 'whole-target',
      target: live.origin,
      sessionId: `s-${workerId}`,
      ...hostOnlySession(join(dir, workerId)),
      signal: new AbortController().signal,
      admitTurn: () => true,
      contextWindow: 200_000,
      toolOutputMaxBytes: 65_536,
    })
    return outputs
  }

  const send = (worker: string) =>
    `await kovo.user('alice').fetch('/api/${worker}/' + kovo.state.get('who'))`
  const rounds = (worker: string) =>
    [
      `kovo.state.set('who', '${worker}-early')`,
      send(worker),
      `kovo.state.set('who', '${worker}-late')`,
    ].map(stdin => ({ command: 'kovo-run', stdin }))

  it('a peer, own and unknown id each resolve to exactly the round they name', async () => {
    const rt = await seam()
    try {
      const proofs: ProofScriptInput[] = []
      const kernel: MinimalSwarmRuntime['kernel'] = {
        ...rt.kernel,
        runExploreScript: i => rt.kernel.runExploreScript({ ...i, caller: rootCaller() }),
        // Records the real prove host's input, then runs it.
        runProofScript: i => {
          proofs.push(i)
          return rt.kernel.runProofScript({ ...i, caller: rootCaller() })
        },
      }
      const ledger = createSwarmRunLedger()
      const worker = { ...rt, kernel }
      await work(worker, ledger, 'w1', rounds('w1'))
      assert.deepEqual(ledger.replays.roundIdsOf('w1'), ['r1', 'r2', 'r3'])
      rmSync(join(dir, 'w1'), { recursive: true, force: true }) // its workspace is released
      const out = await work(worker, ledger, 'w2', [
        ...rounds('w2'),
        { command: 'kovo-run --prove bola --from w1:r2' },
        { command: 'kovo-run --prove bola --from r2' },
        { command: 'kovo-run --prove bola --from w1:r9' },
      ])
      assert.deepEqual(
        proofs.map(p => [p.script, p.stateSnapshot]),
        [
          [send('w1'), { who: 'w1-early' }],
          [send('w2'), { who: 'w2-early' }],
        ],
      )
      assert.match(
        out.at(-1)!,
        /unknown explore script 'w1:r9' \(available: r1 r2 r3 w1:r1 w1:r2 w1:r3\)/,
      )
      assert.ok(live.paths.includes('/api/w1/w1-early') && live.paths.includes('/api/w2/w2-early'))
      assert.ok(!live.paths.some(p => p.endsWith('-late') || p.endsWith('undefined')))
    } finally {
      await rt.dispose()
    }
  })

  it('a running round has no state yet, and an unreadable state is kept as its error', () => {
    const store = new RunReplayStore()
    store.begin('w1', 'r1', 'a()')
    assert.deepEqual(store.viewOf('w2').get('w1:r1'), { script: 'a()', state: { kind: 'running' } })
    assert.equal(store.viewOf('w2').get('r1'), undefined, "never a peer's round under a bare id")
    const error = new Error('state.json is not valid JSON')
    store.settle('w1', 'r1', () => {
      throw error
    })
    assert.deepEqual(store.viewOf('w1').get('r1')?.state, { kind: 'unreadable', error })
  })

  it('a wire anomaly names the round a peer replays by its qualified id', t => {
    const plane = mkdtempSync(join(tmpdir(), 'kovo-anomaly-round-'))
    t.after(() => rmSync(plane, { recursive: true, force: true }))
    const posted: WireAnomaly[] = []
    const ledger = new RunSurfaceAdapter({
      ledger: new RunSurfaceLedger(),
      target: 'http://app-a.test',
      counter: () => {},
      personas: [{ id: 'alice', authenticated: true }],
      onAnomaly: a => void posted.push(a),
    })
    ledger.foldExplore({
      ...{ workerId: 'w1', roundId: 'r3', personaCount: 1, plane },
      exchanges: [
        {
          ...{ exchangeId: 'x1', persona: 'alice', method: 'GET', path: '/api/a', status: 302 },
          universe: { kind: 'canonical' as const },
          ...{ bytes: 0, preview: '', bodyDigest: 'sha256:0', foreignCanaryHits: [] },
          redirectCanaryOrigin: 'http://canary.invalid',
        },
      ],
    })
    assert.deepEqual(
      posted.map(a => [a.kind, a.route, a.exchangeIds, a.origin]),
      [['redirect_canary', 'GET /api/a', ['x1'], { kind: 'round', workerId: 'w1', roundId: 'r3' }]],
    )
  })
})

describe('raw universe footer', () => {
  async function footerOf(roundId: string, forkUniverse?: ProveForkUniversePort, tapped = true) {
    const rt = await seam(forkUniverse)
    const ledger = new RunSurfaceAdapter({
      ledger: new RunSurfaceLedger(),
      target: live.origin,
      counter: () => {},
      personas: [{ id: 'alice', authenticated: true }],
      onAnomaly: () => {},
    })
    const stop = rt.hopTap.subscribe(h => tapped && ledger.recordHop(h))
    try {
      const input = {
        script: `await kovo.user('alice').fetch('/api/${roundId}')`,
        caller: rootCaller(),
        archive: {
          scratchDir: join(dir, roundId),
          shared: { dir, containerDir: '/kovo-shared' },
          runTag: roundId,
        },
      }
      const outcome = await rt.kernel.runExploreScript(input)
      assert.equal(outcome.ok, true, JSON.stringify(outcome.error))
      const folded = foldExploreRound({
        landings: [],
        ...{ ledger, input, outcome, personas: rt.personas, sessionWorkerId: 'root' },
        counter: () => {},
      })
      return folded.notes.find(n => n.label === 'host.round_facts')?.detail
    } finally {
      stop()
      await rt.dispose()
    }
  }
  const head = (id: string) => `[${id} facts] personas=alice · role_tags=member`

  it('names the universe the socket reached', async () => {
    assert.equal(await footerOf('r1'), `${head('r1')} · universe=canonical`)
    const forkId = 'kovo_fork_0000000000000001'
    const fork = { forkId, origin: copy.origin, dispose: async () => {} }
    const forkable: ProveForkUniversePort = {
      kind: 'bound',
      port: {
        forkability: forkableAtS0,
        fork: async () => ({
          kind: 'forked',
          fork: {
            ...fork,
            fsSentinel: { kind: 'not_armed' },
            ...FRESH_FORK_POD,
            ...FORK_IDLE,
            dbSnapshots: NO_FORK_DB,
          },
        }),
      },
    }
    assert.equal(await footerOf('r2', forkable), `${head('r2')} · universe=fork`)
    assert.ok(copy.paths.includes('/api/r2') && !live.paths.includes('/api/r2'))
  })

  it('states no universe for an untapped send, and both for a mixed round', async () => {
    assert.equal(await footerOf('r4', undefined, false), head('r4'))
    const facts = { roundId: 'r5', personas: ['alice'], roleTags: ['member'], seenBefore: [] }
    assert.equal(
      renderRoundRawFacts({ ...facts, universes: ['fork', 'canonical'] }),
      `${head('r5')} · universe=fork,canonical`,
    )
  })
})
