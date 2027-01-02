/**
 * Rung 1 (`<5s`, `$0`, no internal mocks): what a prover reads before it proves a sealed operation again. The verdict leads
 * its hints with the seal, a turn boundary tells of one on an operation the prover left a proof open on, and both say that it
 * waits for the policy review. Facts only: no round is refused. Every seal comes from the real prover and kernel over a
 * loopback app; its probe is respelled onto the route under test.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { withPriorRoundFacts } from '../src/server/engine/coding-swarm/kovo-run-prove-render.ts'
import { parseProveHeader } from '../src/server/engine/coding-swarm/kovo-run-prove-text.ts'
import { proveDispositionOf } from '../src/server/engine/coding-swarm/prove-rejection-disposition.ts'
import { WorkerScratch } from '../src/server/engine/coding-swarm/run-artifacts.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { createSwarmRunLedger } from '../src/server/engine/coding-swarm/swarm-run-ledger.ts'
import {
  deliverBoardDelta,
  freshTurnBoundary,
} from '../src/server/engine/coding-swarm/turn-boundary.ts'
import { WorkerSession } from '../src/server/engine/coding-swarm/worker-checkpoint.ts'
import type {
  SwarmLlmPort,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import type { MinimalWorkerOptions } from '../src/server/engine/coding-swarm/worker-session-options.ts'
import {
  crossScript,
  proveOnForks,
  TWO_WORKSPACES,
  useAuthzLoopbackHost,
} from './helpers/authz-core-loopback.ts'
import { endsByTask } from './helpers/ends-by-task.ts'
import { chaosRuntime } from './helpers/engine-chaos-harness.ts'
import { tappedHop } from './helpers/route-hops.ts'
import { factBoundBoard } from './helpers/swarm-board-test-factory.ts'
import { hostOnlySession } from './helpers/worker-session-options.ts'

useAuthzLoopbackHost()

const ORACLE = 'cross_tenant_read'
const QUEUED = /already queued for Tier-2 policy review/
const NO_NEW_EVIDENCE =
  /repeating the same prove \(same operation, persona, claim\) adds no new evidence/
const OTHERS_OPEN =
  /no other class of flaw is sealed, and another persona or a request past a refusal is judged as usual/

let proved: Promise<ProofScriptOutcome> | null = null
/** Mia's real sealed read, its probe respelled onto `path`. */
async function sealedOn(path: string): Promise<ProofScriptOutcome> {
  proved ??= proveOnForks({
    ...{ oracle: ORACLE, tenants: TWO_WORKSPACES, guard: 'none' },
    script: crossScript(false).replaceAll('%72eports', 'reports'),
  }).then(({ out, why }) => {
    assert.equal(out.reasonCode, 'effect_policy_open', why)
    return out
  })
  const out = await proved
  const probe = out.decisive?.probe ?? assert.fail('the seal attests its probe')
  return { ...out, decisive: { ...out.decisive, probe: { ...probe, wireRoute: path } } }
}

const declare = (ledger: RunSurfaceLedger, origin: string, path: string, method = 'GET') =>
  assert.equal(
    ledger.recordDiscovery({ origin, method, path, source: 'source_attested' }).kind,
    'recorded',
  )

/** The production board over a ledger whose source declares `declared`, and the facts a round of `workerId` is given. */
async function harness(t: TestContext, declared: readonly string[] = ['/api/items/:itemId']) {
  const origin = (await sealedOn('/api/items/a')).probeOrigin!
  const { board, counters } = factBoundBoard()
  const ledger = new RunSurfaceLedger()
  board.leads.bindDeclaredVariants(ledger)
  for (const path of declared) declare(ledger, origin, path)
  const adapter = new RunSurfaceAdapter({
    ...{ ledger, target: origin, counter: () => {}, onAnomaly: () => {} },
    personas: ['olga', 'mia', 'vic'].map(id => ({ id, authenticated: true })),
  })
  return {
    ...{ board, origin, counters },
    refuse: (path: string) =>
      adapter.recordHop(
        tappedHop({ url: `${origin}${path}`, persona: 'mia', status: 403, exchangeId: 'x1' }),
      ),
    /** One settled round, as `kovo-run --prove` reads and records it; the host fact its verdict carries. */
    round: async (roundId: string, path: string, over: Partial<ProofScriptOutcome> = {}) => {
      const out = { ...(await sealedOn(path)), ...over }
      const [workerId, p] = roundId.split(':') as [string, string]
      const settled = proveDispositionOf({ oracle: out.oracle ?? ORACLE }, out)
      const prior = board.leads.seals.priorTo(roundId, settled, out)
      board.leads.observeProof(workerId, [p], out)
      const [first = ''] = withPriorRoundFacts({ ...out, hint: 'recipe' }, prior).hint!.split('\n')
      return { prior, fact: first === 'recipe' ? null : first }
    },
    /** A prover's real session holding no lead and no row: each call is one turn boundary, and returns what it appended. */
    session: (workerId: string) => {
      const dir = mkdtempSync(join(tmpdir(), 'kovo-cohort-ac-'))
      t.after(() => rmSync(dir, { recursive: true, force: true }))
      const llm: SwarmLlmPort = {
        ...{ model: 'fixture', calls: () => 0, spendUsd: () => 0 },
        complete: () => assert.fail('no model is asked'),
      }
      const o: MinimalWorkerOptions = {
        ...{ rt: chaosRuntime({ runId: 'cohort-ac', target: origin, llm }).rt, llm, board },
        ...{ ledger: createSwarmRunLedger(), workerId, area: 'src', target: origin },
        ...{ sessionId: `cohort-ac:${workerId}`, ...hostOnlySession(dir) },
        ...{ signal: t.signal, admitTurn: () => true },
        ...{ contextWindow: 64_000, toolOutputMaxBytes: 16_384 },
        role: { kind: 'subworker', duty: 'prover', brief: 'x' },
      }
      const session = new WorkerSession({
        ...{ o, scratch: new WorkerScratch(dir, undefined), systemPrompt: 'SYSTEM' },
        ...{ outputsDir: join(dir, 'outputs'), now: () => 0 },
        ...{ counter: () => {}, swarmCounter: () => {} },
        stats: () => ({ turns: 0, toolCalls: 0, spills: 0 }),
        observeRestart: (_reason, restart) => restart(),
      })
      const state = freshTurnBoundary()
      const deps = {
        ...{ o, session, swarmCounter: () => {} },
        readWire: (cursor: number) => ({ rows: [], cursor }),
      }
      return async (): Promise<string[]> => {
        const before = session.snapshot().map(m => JSON.stringify(m))
        await deliverBoardDelta(deps, state)
        const after = session.snapshot()
        const kept = after.slice(0, before.length).map(m => JSON.stringify(m))
        assert.deepEqual(kept, before, 'a boundary only appends')
        return after.slice(before.length).map(m => String(m.content))
      }
    },
  }
}

describe('a repeated effect_policy_open verdict', () => {
  it('through the production engine: leads its hints with the seal, over objects no shape tells from a route word', async () => {
    const outs = await Promise.all(['a', 'b', 'c'].map(id => sealedOn(`/api/items/${id}`)))
    const verdicts = new Map<string, string>()
    let calls = 0
    const reply = (...tools: readonly (readonly [string, object])[]): SwarmLlmResponse => ({
      text: 'on it',
      toolCalls: tools.map(([name, args]) => ({
        ...{ id: `c${++calls}`, type: 'function' },
        function: { name, arguments: JSON.stringify(args) },
      })),
      finishReason: tools.length > 0 ? 'tool_calls' : 'stop',
      usage: { inputTokens: 20, cachedInputTokens: 0, outputTokens: 5, costUsd: 0 },
      model: 'fixture',
    })
    let ran = 0
    const { rt } = chaosRuntime({
      ...{ runId: 'cohort-ac-verdicts', target: 'http://app-a.test' },
      llm: endsByTask({
        ...{ model: 'fixture', contextWindow: 200_000, calls: () => 0, spendUsd: () => 0 },
        complete: async req => {
          const { id, turn } = req.conversation!
          for (const m of req.messages)
            if (m.role === 'tool' && String(m.content).includes('SEALED'))
              verdicts.set(String(m.tool_call_id), String(m.content))
          if (id === 'coordinator')
            return turn === 0
              ? reply(['spawn_worker', { duty: 'prover', area: 'src', brief: 'go on' }])
              : turn === 1
                ? reply()
                : reply(['finish_scan', { disposition: 'inconclusive', summary: 'done' }])
          const command = `kovo-run --prove ${ORACLE} -e 'return ${turn}'`
          return turn < outs.length ? reply(['bash', { command }]) : reply()
        },
      }),
      kernel: { runProofScript: async () => outs[ran++]! },
    })
    declare(rt.surfaceLedger as RunSurfaceLedger, outs[0]!.probeOrigin!, '/api/items/:itemId')
    await codingSwarmEngine.run(rt, {
      ...{ target: 'http://app-a.test', budgetUsd: 50, deadlineMs: undefined },
      concurrencyTopology: { explicitOverride: 2 },
      signal: AbortSignal.timeout(8_000),
    })
    assert.equal(ran, 3, 'every repeat still reached the prover')
    const [first, ...repeats] = [...verdicts.values()]
    assert.doesNotMatch(first!, /\[host fact\]/)
    repeats.forEach((verdict, i) => {
      const lines = verdict.split('\n')
      const header = lines.find(l => l.startsWith('SEALED')) ?? assert.fail(verdict)
      assert.equal(parseProveHeader(header)?.kind, 'policy_sealed', verdict)
      const hints = lines.filter(l => l.startsWith('hint: '))
      assert.ok(hints.length > 1, 'the hints of the verdict itself are kept')
      const on = 'hint: [host fact] GET /api/items/:id: already sealed=mia:tenancy_canary(w1:p1)'
      assert.ok(hints[0]!.startsWith(on), hints[0])
      for (const said of [QUEUED, NO_NEW_EVIDENCE, OTHERS_OPEN]) assert.match(hints[0]!, said)
      const ended = `${i + 1} earlier ${ORACLE} round${i === 0 ? '' : 's'} of this run ended in the same`
      assert.ok(hints[0]!.includes(ended), hints[0])
    })
  })

  it('says nothing of a seal on a route more literal than the declared one, nor below a catch-all', async t => {
    const h = await harness(t, ['/api/items/:itemId', '/api/items/batch', '/files/*'])
    assert.equal((await h.round('w1:p1', '/api/items/a')).fact, null)
    assert.equal((await h.round('w1:p2', '/api/items/batch')).fact, null)
    assert.equal((await h.round('w1:p3', '/files/a')).fact, null)
    assert.equal((await h.round('w1:p4', '/files/b')).fact, null)
    assert.equal((await h.round('w1:p5', '/api/items/b')).prior?.sameEnd?.count, 1)
  })
})

describe('the seal is no answer to', () => {
  it('another class of flaw: its round counts as no repeat, and is told that class is not sealed', async t => {
    const h = await harness(t)
    await h.round('w1:p1', '/api/items/a')
    const { prior, fact } = await h.round('w1:p2', '/api/items/b', { oracle: 'csrf_bypass' })
    assert.equal(prior?.sameEnd, null)
    assert.match(fact!, OTHERS_OPEN)
  })

  it('a request after a refusal of its persona: only the earlier end is told', async t => {
    const h = await harness(t)
    await h.round('w1:p1', '/api/items/a')
    h.refuse('/api/items/a')
    const { prior, fact } = await h.round('w1:p2', '/api/items/a')
    assert.deepEqual(prior?.seals, [])
    assert.equal(prior?.sameEnd?.count, 1)
    assert.doesNotMatch(fact!, /sealed|queued|no new evidence/)
  })
})

describe('a prover that holds no lead and no row', () => {
  it("is told once of another worker's seal where it left a proof open, and a bystander is not", async t => {
    const h = await harness(t)
    const [prover, bystander] = [h.session('w1'), h.session('w4')]
    await h.round('w1:p1', '/api/items/a')
    assert.deepEqual(await prover(), [], 'its own seal is the verdict it just read')
    await h.round('w2:p1', '/api/items/b')
    const [told = '', ...more] = await prover()
    assert.deepEqual(more, [])
    const [header = '', ...lines] = told.split('\n')
    assert.ok(header.startsWith('[host seal]'), told)
    for (const said of [QUEUED, NO_NEW_EVIDENCE, OTHERS_OPEN]) assert.match(header, said)
    const on = `GET ${h.origin}/api/items/:id`
    assert.deepEqual(lines, [`[you sent a proof there] ${on} sealed=mia:tenancy_canary(w2:p1)`])
    assert.deepEqual(await prover(), [], 'once')
    assert.deepEqual(await bystander(), [])
  })

  it('finds its own seal again in the verdict of its next proof there', async t => {
    const h = await harness(t)
    await h.round('w1:p1', '/api/items/a')
    const { fact } = await h.round('w1:p2', '/api/items/b')
    assert.match(fact!, /already sealed=mia:tenancy_canary\(w1:p1\)/)
    assert.equal(h.board.leads.seals.drawnBy('w1').length, 2, 'what a checkpoint hands back')
  })
})
