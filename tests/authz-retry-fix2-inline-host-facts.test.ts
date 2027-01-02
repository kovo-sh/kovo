/**
 * The `[host fact]` line of a `kovo-run` verdict (Rung 1, `$0`, no internal mocks): what the run already held on the
 * operation a proof settled on. The verdicts come from the real prover and kernel over a loopback app, and reach the
 * production engine's `kovo-run`; the line is read off the tool results the model is shown. No round is ever refused.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { proveDispositionOf } from '../src/server/engine/coding-swarm/prove-rejection-disposition.ts'
import type { SwarmLlmResponse } from '../src/server/engine/coding-swarm/worker-loop.ts'
import {
  crossScript,
  proveOnForks,
  TWO_WORKSPACES,
  useAuthzLoopbackHost,
} from './helpers/authz-core-loopback.ts'
import { endsByTask } from './helpers/ends-by-task.ts'
import { chaosRuntime } from './helpers/engine-chaos-harness.ts'
import { factBoundBoard } from './helpers/swarm-board-test-factory.ts'

useAuthzLoopbackHost()

const WRITE = `
const { id } = await (await kovo.control('victimSetup', () =>
  kovo.user('olga').fetch('/api/reports', { method: 'POST', json: { note: 'q' } }))).json()
await kovo.control('beforeRead', () => kovo.user('olga').fetch('/api/reports/' + id))
await kovo.probe(() => kovo.user('mia').fetch('/api/reports/' + id, { method: 'PATCH', json: { note: 'x' } }))
await kovo.control('afterRead', () => kovo.user('olga').fetch('/api/reports/' + id))
`

const prove = async (oracle: string, script: string): Promise<ProofScriptOutcome> =>
  (await proveOnForks({ oracle, script, guard: 'none', tenants: TWO_WORKSPACES })).out

let calls = 0
const called = (
  ...tools: readonly (readonly [name: string, args: object])[]
): SwarmLlmResponse => ({
  text: 'on it',
  toolCalls: tools.map(([name, args]) => ({
    ...{ id: `c${++calls}`, type: 'function' },
    function: { name, arguments: JSON.stringify(args) },
  })),
  finishReason: tools.length > 0 ? 'tool_calls' : 'stop',
  usage: { inputTokens: 20, cachedInputTokens: 0, outputTokens: 5, costUsd: 0 },
  model: 'fixture',
})

/** Each worker in turn runs its proofs through the production engine, one per turn; every `kovo-run` result it was shown. */
async function shownVerdicts(
  oracle: string,
  outcomes: readonly ProofScriptOutcome[],
  workers: readonly number[],
  flags = '',
): Promise<{ readonly verdicts: readonly string[]; readonly proved: number }> {
  let proved = 0
  const verdicts = new Map<string, string>()
  const done = workers.map(() => Promise.withResolvers<void>())
  const spawn = ['spawn_worker', { duty: 'prover', area: 'src', brief: 'go on' }] as const
  const { rt } = chaosRuntime({
    ...{ runId: 'inline-host-facts', target: 'http://app-a.test' },
    llm: endsByTask({
      ...{ model: 'fixture', contextWindow: 200_000, calls: () => 0, spendUsd: () => 0 },
      complete: async req => {
        const { id, turn } = req.conversation!
        for (const m of req.messages)
          if (m.role === 'tool' && /SEALED|REJECTED/.test(String(m.content)))
            verdicts.set(`${id}:${m.tool_call_id}`, String(m.content))
        if (id === 'coordinator') {
          if (turn === 0) return called(...workers.map(() => spawn))
          await Promise.all(done.map(d => d.promise))
          return called(['finish_scan', { disposition: 'inconclusive', summary: 'done' }])
        }
        const at = Number(id.slice(1)) - 1
        if (at > 0) await done[at - 1]!.promise
        if (turn < workers[at]!)
          return called([
            'bash',
            { command: `kovo-run --prove ${oracle} ${flags} -e 'return ${turn}'` },
          ])
        done[at]!.resolve()
        return called()
      },
    }),
    kernel: { runProofScript: async () => outcomes[proved++ % outcomes.length]! },
  })
  await codingSwarmEngine.run(rt, {
    ...{ target: 'http://app-a.test', budgetUsd: 50, deadlineMs: undefined },
    concurrencyTopology: { explicitOverride: 3 },
    signal: AbortSignal.timeout(8_000),
  })
  return { verdicts: [...verdicts.values()], proved }
}

const factsIn = (verdict: string): string[] =>
  verdict.split('\n').filter(l => l.includes('[host fact]'))

describe('kovo-run states what the run already held on the operation', () => {
  it('a worker that proves its own sealed operation again is told of its seal, and may go on', async () => {
    const script = crossScript(false).replaceAll('%72eports', 'reports')
    const out = await prove('cross_tenant_read', script)
    assert.equal(out.reasonCode, 'effect_policy_open')
    const { verdicts, proved } = await shownVerdicts('cross_tenant_read', [out], [3])
    assert.equal(proved, 3, 'every repeat still reached the prover')
    const [first, second, third] = verdicts.map(factsIn)
    assert.deepEqual(first, [], 'its first seal has no prior one')
    assert.equal(second!.length, 1, verdicts[1])
    assert.match(
      second![0]!,
      /^hint: \[host fact\] GET \/api\/reports\/:id: already sealed=mia:tenancy_canary\(w1:p1\) for the policy review/,
    )
    assert.match(
      second![0]!,
      /1 earlier \S+ round of this run ended in the same effect_policy_open/,
    )
    assert.match(third![0]!, /2 earlier \S+ rounds .*\(last w1:p2\)$/)
  })

  it('a repeated unarmed write is counted over fresh objects and workers, and named a host block', async () => {
    const outs = [
      await prove('cross_tenant_write', WRITE),
      await prove('cross_tenant_write', WRITE),
    ]
    assert.deepEqual(
      outs.map(o => o.reasonCode),
      ['causal_write_unarmed', 'causal_write_unarmed'],
    )
    const routes = outs.map(o => o.decisive?.probe?.wireRoute)
    assert.notEqual(routes[0], routes[1], 'each round mints its own report')
    // One app, two rounds: the loopback lab listens on a port of its own each time.
    const sameApp = outs.map(o => ({ ...o, probeOrigin: outs[0]!.probeOrigin! }))
    const { verdicts, proved } = await shownVerdicts('cross_tenant_write', sameApp, [2, 1])
    assert.equal(proved, 3)
    const facts = verdicts.map(factsIn)
    assert.deepEqual(
      facts.map(f => f.length),
      [0, 1, 1],
      verdicts.join('\n\n'),
    )
    const block = 'a host structural_block, not a script error'
    assert.equal(
      facts[1]![0],
      'hint: [host fact] PATCH /api/reports/:id: 1 earlier cross_tenant_write round of this run ended in the same ' +
        `causal_write_unarmed (last w1:p1), ${block}`,
    )
    assert.ok(
      facts[2]![0]!.includes('2 earlier cross_tenant_write rounds of this run'),
      facts[2]![0],
    )
    assert.ok(facts[2]![0]!.includes(`(last w1:p2), ${block}`), facts[2]![0])

    const json = await shownVerdicts('cross_tenant_write', sameApp, [2], '--json')
    const doc = JSON.parse(json.verdicts[1]!.replace(/^exit=1\n/, '')) as { hint: string[] }
    assert.equal(doc.hint.filter(l => l.startsWith('[host fact] PATCH')).length, 1)
  })
})

describe('only an identical end on the same operation counts', () => {
  it('not another oracle, reason, method or origin, nor a round its script failed', async () => {
    const out = await prove('cross_tenant_write', WRITE)
    const { seals } = factBoundBoard().board.leads
    let round = 0
    const prior = (over: Partial<ProofScriptOutcome> = {}, oracle = 'cross_tenant_write') => {
      const o = { ...out, oracle, ...over }
      return seals.priorTo(`w1:p${++round}`, proveDispositionOf({ oracle }, o), o)?.sameEnd?.count
    }
    const probe = out.decisive?.probe ?? assert.fail('the reject attests its probe')
    assert.equal(prior(), undefined)
    assert.equal(prior({}, 'tenant_write'), undefined)
    assert.equal(prior({ reasonCode: 'missing_non_public_premise' }), undefined)
    assert.equal(prior({ probeOrigin: 'http://other.test' }), undefined)
    assert.equal(
      prior({ decisive: { ...out.decisive, probe: { ...probe, probeMethod: 'DELETE' } } }),
      undefined,
    )
    assert.equal(prior({ errorClass: 'script_error' }), undefined)
    assert.equal(prior(), 1)
    assert.equal(prior({ reasonCode: 'missing_non_public_premise' }), 1)
    seals.clear()
    assert.equal(prior(), undefined)
  })
})
