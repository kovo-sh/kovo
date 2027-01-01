/**
 * Arm B v6 (Rung 1, `$0`): what an auditor and a prover forked from it are told, a lead without a gravity tag, when a new
 * lead wakes a parked Root, and who holds a lead as the Root reads it. The engine, its sessions, the board and the worker
 * pool are the production ones; only the model is scripted.
 */
import assert from 'node:assert/strict'
import { after, describe, it } from 'node:test'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { KOVO_BOARD_USAGE } from '../src/server/engine/coding-swarm/kovo-board-command.ts'
import { boardLeadRows } from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import {
  shouldWakeRoot,
  type RootWakeEvent,
} from '../src/server/engine/coding-swarm/root-wake-state.ts'
import {
  SESSION_STATIC_HEAD,
  WORKER_TOOL_DOCS,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import type {
  SwarmLlmMessage,
  SwarmLlmRequest,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import {
  FORKED_PROVER_LINE,
  workerDutyLine,
} from '../src/server/engine/coding-swarm/worker-mode.ts'
import { chaosRuntime } from './helpers/engine-chaos-harness.ts'
import { boardLeadHost, factBoundBoard } from './helpers/swarm-board-test-factory.ts'
import { withEnv } from './helpers/with-env.ts'

const env = withEnv({ KOVO_OFFLINE: undefined, KOVO_NETWORK_FIXTURE: undefined })
after(() => env[Symbol.dispose]())

type Call = readonly [name: string, args: object]
let callSeq = 0
const act = (...calls: readonly Call[]): SwarmLlmResponse => ({
  text: '',
  toolCalls: calls.map(([name, args]) => ({
    ...{ id: `c${++callSeq}`, type: 'function' },
    function: { name, arguments: JSON.stringify(args) },
  })),
  ...{ finishReason: 'tool_calls', model: 'fixture' },
  usage: { inputTokens: 20, cachedInputTokens: 0, outputTokens: 5, costUsd: 0 },
})
const bash = (command: string): Call => ['bash', { command }]
const spawn = (more: object): Call => [
  'spawn_worker',
  { duty: 'prover', area: 'src', brief: 'go', ...more },
]
const end = (): Call => ['end_task', { summary: 'done' }]
const waiting = (): SwarmLlmResponse => ({ ...act(), text: 'Waiting.', finishReason: 'stop' })
const textOf = (messages: readonly SwarmLlmMessage[]): string =>
  messages.map(m => m.content ?? '').join('\n')
const lead = (text: string) => bash(`kovo-board lead src --route 'GET /api/items/:id' ${text}`)

type Turn = (req: SwarmLlmRequest) => SwarmLlmResponse | Promise<SwarmLlmResponse>

/** One scan whose sessions play `turns` by conversation id; every request is kept. */
async function scan(turns: Readonly<Record<string, readonly Turn[]>>) {
  const requests = new Map<string, SwarmLlmRequest[]>()
  const { rt, c } = chaosRuntime({
    ...{ runId: `arm-b-v6-${++callSeq}`, target: 'http://app-a.test' },
    llm: {
      ...{ model: 'fixture', contextWindow: 200_000, calls: () => 0, spendUsd: () => 0 },
      complete: async req => {
        const { id, turn } = req.conversation!
        requests.set(id, [...(requests.get(id) ?? []), req])
        const step = turns[id]?.[turn]
        if (step) return await step(req)
        return id === 'coordinator'
          ? act(['finish_scan', { disposition: 'inconclusive', summary: 'done' }])
          : act(end())
      },
    },
  })
  await codingSwarmEngine.run(rt, {
    ...{ target: 'http://app-a.test', budgetUsd: 50, deadlineMs: undefined },
    concurrencyTopology: { explicitOverride: 6 },
    signal: AbortSignal.timeout(8_000),
  })
  const of = (id: string): readonly SwarmLlmRequest[] =>
    requests.get(id) ?? assert.fail(`${id} never asked the model`)
  return { of, c, rootText: () => textOf(of('coordinator').at(-1)!.messages) }
}

/** A promise a scripted turn waits on until another one opens it. */
function gate() {
  let open = (): void => {}
  const opened = new Promise<void>(resolve => (open = resolve))
  return { opened, open: () => open() }
}

const STEP_A = /Step A, source triage|read the full call path/

describe('what the workers are told', () => {
  it('an auditor reads every proving family, and nothing of a gravity tag', () => {
    const head = SESSION_STATIC_HEAD.child_auditor
    assert.match(head, /The sink you read picks the oracle: /)
    for (const family of ['compute_expr', 'xss_stored', 'file_boundary'])
      assert.ok(head.includes(family), family)
    const said = [...Object.values(SESSION_STATIC_HEAD), KOVO_BOARD_USAGE, FORKED_PROVER_LINE]
    for (const text of [...said, workerDutyLine('auditor', 'mounted')])
      assert.doesNotMatch(text, /--impact|\[impact\]|\[high\]/)
  })

  it('Root and provers rank browser and cross-tenant flaws as equals', () => {
    for (const kind of ['root', 'child_prover'] as const)
      assert.match(
        SESSION_STATIC_HEAD[kind],
        /stored browser execution, .* and cross-tenant authorization are equally high/,
        kind,
      )
  })

  it('a fork goes straight to the live proof with the tool docs; a fresh prover reads source first', async () => {
    const r = await scan({
      coordinator: [
        () => act(spawn({ duty: 'auditor' })),
        waiting,
        () => act(spawn({ lead: 2 }), spawn({ duty: 'prover' })),
        waiting,
        waiting,
      ],
      w1: [() => act(lead('no owner check')), () => act(end())],
    })
    const forked = r.of('w2')[0]!
    assert.equal(forked.conversation!.forkedFrom, 'w1')
    const handoff = forked.messages.find(m => m.content?.startsWith('[forked context] '))!.content!
    assert.ok(handoff.includes(FORKED_PROVER_LINE))
    assert.ok(handoff.includes(WORKER_TOOL_DOCS))
    assert.match(handoff, /live proof: first write one minimal two-persona/)
    assert.match(handoff, /sibling leads of Auditor w1 or of this area/)
    assert.doesNotMatch(textOf(forked.messages), STEP_A)
    assert.match(textOf(r.of('w3')[0]!.messages), STEP_A)
  })
})

describe('shouldWakeRoot beside a running fork', () => {
  const slots = { activeProvers: 1, liveMaxProvers: 3 }
  const { board } = factBoundBoard()
  const by = (workerId: string, text: string): RootWakeEvent => ({
    kind: 'board',
    event: board.postLead(workerId, 'src', text, { kind: 'model_authored' }).event,
  })

  it('a lead wakes it whoever posted it, and waits only for a free prover slot', () => {
    for (const auditor of ['w1', 'w2']) {
      assert.equal(shouldWakeRoot(by(auditor, 'a'), slots), true, auditor)
      assert.equal(shouldWakeRoot(by(auditor, 'b'), { ...slots, activeProvers: 3 }), false, auditor)
    }
  })

  it('a settled or silent worker and a confirmation wake it all the same', () => {
    assert.equal(shouldWakeRoot({ kind: 'worker_settled' }, slots), true)
    assert.equal(shouldWakeRoot({ kind: 'worker_quiet' }, slots), true)
    const confirmed = { kind: 'confirmed', workerId: 'w1' } as Extract<
      RootWakeEvent,
      { kind: 'board' }
    >['event']
    assert.equal(shouldWakeRoot({ kind: 'board', event: confirmed }, slots), true)
  })
})

it('a sibling lead wakes the Root beside a running fork; a push names forks and holders; another fork is served', async () => {
  const [published, held, woken, release, done] = [gate(), gate(), gate(), gate(), gate()]
  let siblingWake = ''
  const pushes: string[] = []
  /** The push of the Root's current turn (`''`: it was woken without one). */
  const pushIn = (req: SwarmLlmRequest): string =>
    req.messages
      .slice(req.messages.findLastIndex(m => m.role === 'assistant') + 1)
      .find(m => m.content?.startsWith('[worker events '))?.content ?? ''
  /** Waits out every wake until the fork's report, then lets the others end and the scan finish. */
  const untilForkSettles: Turn = req => {
    const push = pushIn(req)
    if (/^report .*"workerId":"w2"/m.test(push)) {
      pushes.push(push)
      done.open()
    }
    return pushes.length < 2
      ? waiting()
      : act(['finish_scan', { disposition: 'inconclusive', summary: 'done' }])
  }
  const r = await scan({
    coordinator: [
      () => act(spawn({ duty: 'auditor' })),
      waiting,
      async () => {
        await published.opened
        return act(spawn({ lead: 2 }), spawn({ duty: 'auditor', area: 'web' }))
      },
      waiting,
      // The sibling lead wakes it while every worker still runs; w3 ends only after that.
      req => {
        siblingWake = req.messages.find(m => m.content?.includes('no tenant check'))?.content ?? ''
        assert.equal(pushIn(req), '')
        woken.open()
        return waiting()
      },
      req => {
        pushes.push(pushIn(req))
        return act(spawn({ fork_from: 'w1' }))
      },
      () => {
        release.open()
        return waiting()
      },
      ...Array.from({ length: 8 }, () => untilForkSettles),
    ],
    w1: [
      () => act(lead('no owner check')),
      async () => {
        published.open()
        await held.opened
        return act(lead('no tenant check'))
      },
      async () => (await done.opened, act(end())),
    ],
    w2: [
      () => act(bash('kovo-board claim 2')),
      async () => {
        held.open()
        await release.opened
        return act(bash('kovo-board release 2'))
      },
    ],
    w3: [async () => (await woken.opened, act(end()))],
    w4: [async () => (await done.opened, act(end()))],
  })
  const [first, last] = pushes
  assert.match(siblingWake, /lead \(w1\) -> src .*: no tenant check$/m)
  assert.match(first!, /^report .*"workerId":"w3"/m)
  assert.match(first!, /^running .*"workerId":"w1".*"activeForks":\["w2"\]/m)
  assert.match(first!, /^held_lead \{"seq":2,"claimedBy":"w2","priorAttempts":1\}$/m)
  assert.match(r.rootText(), /^spawned w4 .* forked_from=w1 existing_forks=w2; /m)
  assert.equal(r.c('root.spawn.context_forked'), 2)

  assert.match(last!, /^running .*"workerId":"w1".*"activeForks":\["w4"\]/m)
  assert.match(last!, /^open_lead \{.*"seq":2,.*"priorAttempts":1\}$/m)
  assert.doesNotMatch(last!, /^held_lead |claimedBy/m)
})

describe('who holds a lead, and how often one was taken', () => {
  const wire = boardLeadHost()
  const boardWithLead = () => {
    const { board } = factBoundBoard()
    const { seq } = board.postLead('w1', 'src', 'x', { kind: 'model_authored' }).event
    const facts = () =>
      boardLeadRows(board.leads.rows()).map(({ claimedBy, priorAttempts }) => [
        claimedBy,
        priorAttempts,
      ])
    const claim = (by: string) => board.leads.claim(seq, by, wire)
    const release = (by: string) => board.leads.release(seq, by, () => ({ seq: board.head + 1 }))
    return { board, seq, facts, claim, release }
  }

  it('counts each claim once, and names the holder only while it holds', () => {
    const { board, facts, claim, release } = boardWithLead()
    const fresh = boardLeadRows(board.leads.rows())[0]!
    assert.ok(!('claimedBy' in fresh) && !('priorAttempts' in fresh), 'left out while unset')
    claim('w2')
    claim('w2')
    claim('w3')
    assert.deepEqual(facts(), [['w2', 1]])
    release('w2')
    assert.deepEqual(facts(), [[undefined, 1]])
    claim('w3')
    assert.deepEqual(facts(), [['w3', 2]])
  })

  it('moves along when an unrouted lead is given its route', () => {
    const { board, seq, facts, claim } = boardWithLead()
    claim('w2')
    board.leads.attachRoute(
      seq,
      'w2',
      l =>
        board.postLead('w2', 'src', l.text, l.authorship, {
          ...{ origin: null, route: 'GET /a' as never, oracle: null },
        }).event,
    )
    assert.deepEqual(facts().at(-1), ['w2', 1])
  })
})
