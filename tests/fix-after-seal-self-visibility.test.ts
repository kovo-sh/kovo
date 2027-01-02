/**
 * What a worker is told of its own seal, and which refusal ends one (Rung 1, `$0`, no internal mocks). The seal comes from
 * the real prover and kernel over a loopback app; refusals come through the real hop projection, adapter and surface ledger.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { parseCanonicalOperationKey } from '../src/server/core/url/lead-operation-key.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { runKovoBoardCommand } from '../src/server/engine/coding-swarm/kovo-board-command.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import type { SwarmLlmResponse } from '../src/server/engine/coding-swarm/worker-loop.ts'
import {
  crossScript,
  proveOnForks,
  TWO_WORKSPACES,
  useAuthzLoopbackHost,
} from './helpers/authz-core-loopback.ts'
import { endsByTask } from './helpers/ends-by-task.ts'
import { chaosRuntime } from './helpers/engine-chaos-harness.ts'
import { tappedHop } from './helpers/route-hops.ts'
import { boardLeadHost, factBoundBoard } from './helpers/swarm-board-test-factory.ts'

useAuthzLoopbackHost()

const ORACLE = 'cross_tenant_read'
const ITEM = 'GET /api/items/:id'

let proved: Promise<ProofScriptOutcome> | null = null
/** Mia's real sealed read, its probe respelled as `path` (the loopback app mints the ids it serves). */
async function sealedRead(path: string): Promise<ProofScriptOutcome> {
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

async function harness(sealedAt = '/api/items/42') {
  const out = await sealedRead(sealedAt)
  const { board } = factBoundBoard()
  const ledger = new RunSurfaceLedger()
  board.leads.bindDeclaredVariants(ledger)
  const adapter = new RunSurfaceAdapter({
    ...{ ledger, target: out.probeOrigin!, counter: () => {}, onAnomaly: () => {} },
    personas: ['olga', 'mia', 'vic'].map(id => ({ id, authenticated: true })),
  })
  const sources = new SourceRouteSink()
  const host = boardLeadHost()
  let sent = 0
  return {
    ...{ board, ledger },
    lead: (workerId: string) => {
      const argv = ['lead', 'src', '--route', ITEM, '--oracle', ORACLE, `${workerId} saw one`]
      const said = runKovoBoardCommand(board, workerId, argv, undefined, sources, host)
      assert.equal(said.exitCode, 0, said.text)
    },
    seal: (workerId: string, round = 'p1') => board.leads.observeProof(workerId, [round], out),
    refuse: (path: string, persona = 'mia') => {
      const url = `${out.probeOrigin}${path}`
      adapter.recordHop(tappedHop({ url, persona, status: 403, exchangeId: `x${++sent}` }))
    },
    standing: () =>
      board.leads.seals.onLead({ origin: null, route: parseCanonicalOperationKey(ITEM) }).length,
    states: () => board.leads.rows().map(r => r.state.kind),
  }
}

const reply = (...commands: readonly string[]): SwarmLlmResponse =>
  called(commands.map(command => ['bash', { command }]))
let calls = 0
const called = (tools: readonly (readonly [name: string, args: object])[]): SwarmLlmResponse => ({
  text: 'on it',
  toolCalls: tools.map(([name, args]) => ({
    ...{ id: `c${++calls}`, type: 'function' },
    function: { name, arguments: JSON.stringify(args) },
  })),
  finishReason: tools.length > 0 ? 'tool_calls' : 'stop',
  usage: { inputTokens: 20, cachedInputTokens: 0, outputTokens: 5, costUsd: 0 },
  model: 'fixture',
})

describe('a worker is told of its own seal', () => {
  it('through the production engine: at its next turn, once per seal, as a worker beside it is', async () => {
    const out = await sealedRead('/api/items/42')
    const [posted, sealed] = [0, 1].map(() => Promise.withResolvers<void>())
    const lead = (text: string) =>
      reply(`kovo-board lead src --route '${ITEM}' --oracle ${ORACLE} ${text}`)
    const prove = () => reply(`kovo-run --prove ${ORACLE} -e 'return 1'`)
    const look = () => reply('kovo-board leads')
    const spawn = ['spawn_worker', { duty: 'prover', area: 'src', brief: 'go on' }] as const
    /** The seal lines each session had in context at each of its turns. */
    const notices: Record<string, string[][]> = {}
    const scripts: Readonly<Record<string, readonly (() => unknown)[]>> = {
      coordinator: [() => called([spawn, spawn]), () => reply()],
      w1: [
        () => posted!.promise.then(() => lead('mine')),
        prove,
        () => {
          sealed!.resolve()
          return look()
        },
        prove,
        look,
        look,
      ],
      w2: [
        () => lead('beside it'),
        () => {
          posted!.resolve()
          return sealed!.promise.then(look)
        },
        look,
      ],
    }
    const { rt } = chaosRuntime({
      ...{ runId: 'own-seal', target: 'http://app-a.test' },
      llm: endsByTask({
        ...{ model: 'fixture', contextWindow: 200_000, calls: () => 0, spendUsd: () => 0 },
        complete: async req => {
          const { id, turn } = req.conversation!
          ;(notices[id] ??= [])[turn] = req.messages
            .map(m => String(m.content ?? ''))
            .filter(m => m.startsWith('[host seal]'))
            .flatMap(m => m.split('\n').slice(1))
          const step = scripts[id]?.[turn]
          if (step) return (await step()) as SwarmLlmResponse
          return id === 'coordinator'
            ? called([['finish_scan', { disposition: 'inconclusive', summary: 'done' }]])
            : reply()
        },
      }),
      kernel: { runProofScript: async () => out },
    })
    await codingSwarmEngine.run(rt, {
      ...{ target: 'http://app-a.test', budgetUsd: 50, deadlineMs: undefined },
      concurrencyTopology: { explicitOverride: 3 },
      signal: AbortSignal.timeout(8_000),
    })
    const why = JSON.stringify(notices, null, 1)
    const own = notices['w1']!
    assert.deepEqual(
      own.slice(0, 6).map(lines => lines.length),
      [0, 0, 1, 1, 2, 2],
      why,
    )
    assert.match(own[2]![0]!, /sealed=mia:tenancy_canary\(w1:p1\)$/, why)
    assert.match(own[5]![1]!, /sealed=mia:tenancy_canary\(w1:p2\)$/, why)
    assert.match(notices['w2']![2]![0]!, /sealed=mia:tenancy_canary\(w1:p1\)$/, why)
  })
})

describe('a refusal ends the seal of its own object alone', () => {
  for (const [sealed, other] of [
    ['/api/items/42', '/api/items/99'],
    ['/api/items/itm_5f0c2d7e9a1b4c68', '/api/items/itm_0a9b8c7d6e5f4a32'],
  ] as const)
    it(`a 403 on ${other} leaves the seal on ${sealed}, and one on ${sealed} ends it`, async () => {
      const h = await harness(sealed)
      h.seal('w2')
      h.refuse(other)
      assert.equal(h.standing(), 1)
      // The ledger folds both refusals into one answer row: the second one must still count.
      h.refuse(sealed)
      assert.equal(h.standing(), 0)
    })

  it('so does one on the same object in another percent-encoding, recorded before the seal', async () => {
    const h = await harness()
    h.refuse('/api/%69tems/42')
    h.seal('w2')
    assert.equal(h.standing(), 0)
  })

  it('one the host holds no concrete path of may be about any object, so it ends the seal', async () => {
    const h = await harness()
    h.seal('w2')
    h.refuse('/api/items/:id')
    assert.equal(h.standing(), 0)
    const folded = await harness('/api/items/:id')
    folded.seal('w2')
    folded.refuse('/api/items/99')
    assert.equal(folded.standing(), 0)
  })

  it("another persona's refusal leaves it", async () => {
    const h = await harness()
    h.seal('w2')
    h.refuse('/api/items/42', 'vic')
    assert.equal(h.standing(), 1)
  })

  it('a lead may be about getting past a refusal on any object, so the standing seal settles none', async () => {
    const refused = await harness()
    refused.refuse('/api/items/99')
    refused.seal('w2')
    refused.lead('w1')
    assert.deepEqual(refused.states(), ['open'])
    assert.equal(refused.standing(), 1)
    const plain = await harness()
    plain.seal('w2')
    plain.lead('w1')
    assert.deepEqual(plain.states(), ['settled_policy_sealed'])
  })
})
