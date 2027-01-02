/**
 * The two Root prompts (Rung 1, `$0`): a Root with sub-workers coordinates and carries no proving cookbook; a Root of a run
 * that booted with none does all the work and keeps the whole of it. The engine, orchestrator and worker loop are the
 * production ones; only the model is scripted.
 *
 *   - the topology frozen at boot picks the prompt and the brief, never the live `max_children`;
 *   - a live `max_children` that falls to 0 mid-run rewrites no byte the Root already read;
 *   - both keep the same tools, `bash` included: the coordinator is told less, not allowed less.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { MainPartMoney } from '../src/server/core/ports/llm-spend.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { renderRootBrief } from '../src/server/engine/coding-swarm/coordinator-prompts.ts'
import { RootOrchestrator } from '../src/server/engine/coding-swarm/root-orchestration.ts'
import {
  ROOT_SESSION_TOOLS,
  sessionTools,
  type SwarmSessionRole,
} from '../src/server/engine/coding-swarm/root-session.ts'
import {
  buildWorkerSystemPrompt,
  ROUND_TARGET_FACT,
  SESSION_OPENING_TAIL,
  SESSION_STATIC_HEAD,
  sessionKindOf,
  type WorkerPromptRuntime,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { CODING_SWARM_PROOF_API_PREAMBLE } from '../src/server/engine/coding-swarm/swarm-proof-api-preamble.ts'
import type { SwarmLlmRequest } from '../src/server/engine/coding-swarm/worker-loop.ts'
import { chaosRuntime } from './helpers/engine-chaos-harness.ts'
import { moneyLeft } from './helpers/main-part-money.ts'
import { emptySurfaceHost } from './helpers/root-surface-host.ts'
import { factBoundBoard } from './helpers/swarm-board-test-factory.ts'

const TARGET = 'http://app-a.test'
const BUDGET_USD = 50
const STEER_OR_PARK =
  'When every slot is full or live max_children tightens, steer a warm worker with message_worker or reply with ' +
  'brief text only to park until a worker finishes — never run solo proof scripts while workers can run.'
const SDK_TYPES = '/kovo-sdk/kovo.d.ts'
const OTP = 'Step-up OTP: '
const UNAVAILABLE = 'Unavailable this run (kernel): '

const RUNTIME: WorkerPromptRuntime = {
  allowedOrigins: [TARGET],
  personas: [
    { id: 'ada', authenticated: true, tenant: 't1', role: 'member', hasStepUpFactor: true },
  ],
  kernel: { listOracles: () => ['cross_tenant_read'] },
  telemetry: { recordCounter: () => {} },
}

/** A Root role over a real orchestrator that booted with `agents` agents (the Root counts as one). */
function rootRole(agents: number, money: () => MainPartMoney = () => moneyLeft(BUDGET_USD, 0)) {
  const { board } = factBoundBoard()
  const zero = () => ({ authz: 0, nonAuthz: 0 })
  const split = { policySealed: 0, notApplicable: 0, noRound: 0, hostUnarmed: 0 }
  const orchestrator = new RootOrchestrator({
    cfg: {
      ...{ budgetUsd: BUDGET_USD, deadlineMs: undefined },
      concurrencyTopology: { explicitOverride: agents },
    },
    ...{ board, rootId: 'coordinator', leadPacket: () => null, now: () => 0 },
    hostMemory: () => ({ memAvailableBytes: 64 * 1024 ** 3, standbyReserveBytes: 0 }),
    host: {
      ...emptySurfaceHost(),
      ...{ launch: () => {}, isRunning: () => false, stopWorker: () => 'not_running' },
      ...{ activeChildren: () => 0, uncollectedReports: () => 0, provesRun: zero, confirmed: zero },
      ...{ unresolvedTransportErrorProves: () => 0, repeatedRejectClasses: () => [] },
      proveRejects: () => ({ split: { ...split, kernelOpen: 0, transient: 0 } }),
      forbiddenShare: () => ({ forbidden: 0, sends: 0 }),
      ...{ authenticatedPersonaSends: () => [], personaExchanges: () => [], spendUsd: () => 0 },
      ...{ mainPartMoney: money, elapsedSec: () => 1, counter: () => {} },
    },
  })
  const role: SwarmSessionRole = { kind: 'root', orchestrator, brief: '' }
  return { orchestrator, role }
}

const promptOf = (role: SwarmSessionRole): string =>
  buildWorkerSystemPrompt(RUNTIME, TARGET, sessionKindOf(role))
const briefOf = (maxChildren: number): string =>
  renderRootBrief({ target: TARGET, maxChildren, wireIndex: { path: '/kovo-shared/w.jsonl' } })

describe('the boot topology picks the Root prompt', () => {
  it('with sub-workers: no proving cookbook, but the oracles and principals of the run', () => {
    const { role } = rootRole(5)
    assert.equal(sessionKindOf(role), 'root')
    const prompt = promptOf(role)
    assert.ok(prompt.startsWith(SESSION_STATIC_HEAD.root))
    for (const gone of [CODING_SWARM_PROOF_API_PREAMBLE, ROUND_TARGET_FACT, OTP, 'max_children=0'])
      assert.equal(prompt.includes(gone), false, gone.slice(0, 60))
    assert.ok(prompt.includes(UNAVAILABLE))
    assert.match(prompt, /^Unwitnessed capability \(distinct_tenants\): cross_tenant_read$/m)
    assert.match(prompt, /^Configured personas .*ada \(tenant=t1, role=member\)/m)
  })

  it('with none: the whole cookbook, the round targets and the solo loop', () => {
    const { role } = rootRole(1)
    assert.equal(sessionKindOf(role), 'root_solo')
    const prompt = promptOf(role)
    assert.ok(prompt.startsWith(SESSION_STATIC_HEAD.root_solo))
    for (const kept of [
      ...[CODING_SWARM_PROOF_API_PREAMBLE, ROUND_TARGET_FACT, OTP, UNAVAILABLE],
      'With max_children=0 you own the full loop: ',
      '; with max_children=0, take each yourself: kovo-board claim <lead#>, then prove or acquit it.',
    ])
      assert.ok(prompt.includes(kept), kept.slice(0, 60))
  })

  it('the solo head is the coordinator head plus the two solo clauses and the cookbook, nothing else', () => {
    const { root, root_solo } = SESSION_STATIC_HEAD
    const trimmed = root_solo
      .replace(`\n${CODING_SWARM_PROOF_API_PREAMBLE}`, '')
      .replace(/ With max_children=0 you own the full loop: .*$/m, '')
      .replace(/; with max_children=0, take each yourself: .*$/m, '.')
    assert.equal(trimmed, root)
    assert.equal(SESSION_OPENING_TAIL.root_solo, SESSION_OPENING_TAIL.root)
  })

  it('both keep every Root tool, bash included', () => {
    for (const agents of [1, 5])
      assert.equal(sessionTools(rootRole(agents).role), ROOT_SESSION_TOOLS)
    assert.equal(ROOT_SESSION_TOOLS[0]!.function.name, 'bash')
  })

  it('a live max_children that falls to 0 changes neither the kind nor the prompt', () => {
    let money = moneyLeft(BUDGET_USD, 0)
    const { orchestrator, role } = rootRole(5, () => money)
    const live = () => orchestrator.footerSegments().find(s => s.key === 'max_children')?.text
    const before = promptOf(role)
    assert.equal(live(), 'max_children=4')
    money = moneyLeft(BUDGET_USD, BUDGET_USD)
    assert.equal(live(), 'max_children=0')
    assert.equal(sessionKindOf(role), 'root')
    assert.equal(promptOf(role), before)
  })
})

describe('the Root brief follows the same topology', () => {
  it('with sub-workers: no solo step or script API pointer, and one steer-or-park rule', () => {
    const brief = briefOf(4)
    for (const solo of [
      'kovo-run',
      SDK_TYPES,
      'kovo.probe',
      '--oracle',
      '--dry-run',
      'max_children=0',
    ])
      assert.equal(brief.includes(solo), false, solo)
    assert.equal(brief.split(STEER_OR_PARK).length, 2)
    assert.match(brief, /spawn your initial workers on Turn 0 while any lab copy is still booting/)
  })

  it('with none: the solo steps, and no steer-or-park rule', () => {
    const brief = briefOf(0)
    for (const kept of [
      'With max_children=0 you own the full loop yourself: ',
      '`kovo-run --oracle <id> --dry-run` prints its contract',
      'with max_children=0, settle it yourself.',
      'With max_children=0, claim a row yourself before you work on it.',
    ])
      assert.ok(brief.includes(kept), kept)
    assert.equal(brief.includes(STEER_OR_PARK), false)
  })
})

/** A production scan of `width` agents whose Root lists a directory twice and finishes; the money is `money` on each turn. */
async function scan(width: number, money: (turn: number) => MainPartMoney) {
  const seen: SwarmLlmRequest[] = []
  const { rt } = chaosRuntime({
    ...{ runId: `dj-rtc-w1-${width}`, target: TARGET },
    llm: {
      ...{ model: 'fixture', contextWindow: 200_000, calls: () => 0, spendUsd: () => 0 },
      complete: async req => {
        const turn = seen.push({ ...req, messages: [...req.messages] })
        const [name, args] =
          turn < 3
            ? ['bash', { command: 'ls /kovo-scratch' }]
            : ['finish_scan', { disposition: 'inconclusive', summary: 'done' }]
        return {
          text: '',
          toolCalls: [
            {
              ...{ id: `c${turn}`, type: 'function' },
              function: { name: name as string, arguments: JSON.stringify(args) },
            },
          ],
          ...{ finishReason: 'tool_calls', model: 'fixture' },
          usage: { inputTokens: 20, cachedInputTokens: 0, outputTokens: 5, costUsd: 0 },
        }
      },
    },
  })
  await codingSwarmEngine.run(
    { ...rt, telemetry: { ...rt.telemetry, mainPartMoney: () => money(seen.length) } },
    {
      ...{ target: TARGET, budgetUsd: BUDGET_USD },
      ...{ deadlineMs: undefined, concurrencyTopology: { explicitOverride: width } },
      signal: AbortSignal.timeout(20_000),
    },
  )
  return seen
}

const textOf = (req: SwarmLlmRequest): string => req.messages.map(m => m.content ?? '').join('\n')

describe('a production run', () => {
  it('coordinator: live max_children falls 4 -> 0, and each request opens on the exact bytes before', async () => {
    const seen = await scan(5, turn => moneyLeft(BUDGET_USD, turn < 2 ? 0 : BUDGET_USD))
    assert.equal(seen.length, 3)
    const [first, , last] = seen as [SwarmLlmRequest, SwarmLlmRequest, SwarmLlmRequest]
    assert.ok(first.messages[0]!.content!.startsWith(SESSION_STATIC_HEAD.root))
    assert.equal(textOf(first).includes(CODING_SWARM_PROOF_API_PREAMBLE), false)
    assert.ok(textOf(first).includes(STEER_OR_PARK))
    assert.match(textOf(seen[1]!), /\[host progress\].* max_children=4 /)
    assert.match(last.messages.at(-1)!.content ?? '', / max_children=0 /)
    for (const [i, req] of seen.slice(1).entries()) {
      const before = seen[i]!
      assert.deepEqual(req.messages.slice(0, before.messages.length), before.messages)
      assert.equal(JSON.stringify(req.tools), JSON.stringify(before.tools))
    }
  })

  it('solo: the Root opens on the whole cookbook and the solo brief', async () => {
    const [first] = await scan(1, () => moneyLeft(BUDGET_USD, 0))
    assert.ok(first!.messages[0]!.content!.startsWith(SESSION_STATIC_HEAD.root_solo))
    const text = textOf(first!)
    assert.ok(text.includes('With max_children=0 you own the full loop yourself: '))
    assert.equal(text.includes(STEER_OR_PARK), false)
  })
})
