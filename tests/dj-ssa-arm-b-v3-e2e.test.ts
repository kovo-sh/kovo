/**
 * Arm B v3, one whole scan through the real `codingSwarmEngine` (Rung 1, `$0`): the production seam, board, relay, prove
 * host and kernel over a 127.0.0.1 app and its lab forks. Only the LLM, the worker container (a real host `bash`) and the
 * host's free memory are scripted.
 *   1. fifteen auditors leave one slot of the shared pool of sixteen for a prover, and a sixteenth is refused;
 *   2. an auditor sends nothing, called directly or from inside its shell, and is shown no wire answer;
 *   3. each lead wakes the Root while a prover slot is free, and an auditor that exits frees its slot for a second prover;
 *   4. a prover confirms, seals, rules out and releases in one session, which only `end_task` ends;
 *   5. free memory is read at every spawn, and each lab checkout is credited to the agent it holds up.
 * The clean twin of the app runs the same scan and confirms nothing.
 */
import assert from 'node:assert/strict'
import { mkdirSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import type { SynthRequestView } from '../scripts/lib/synth-llm/types.ts'
import { PrefixMonitor } from '../scripts/lib/synth-llm/world-tracker.ts'
import {
  resolveMaxConcurrentAuditors,
  SWARM_AGENT_HOST_MEMORY_BOUNDS,
} from '../src/server/core/budgets/run-safety-budgets-workload.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import {
  shouldWakeRoot,
  type RootWakeEvent,
} from '../src/server/engine/coding-swarm/root-wake-state.ts'
import type { SeamCodingSwarmRuntime } from '../src/server/engine/coding-swarm/seam-runtime-bridge.ts'
import type {
  SwarmLlmPort,
  SwarmLlmRequest,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import {
  crossScript,
  openAuthzLab,
  TWO_WORKSPACES,
  useAuthzLoopbackHost,
} from './helpers/authz-core-loopback.ts'
import { operationKey } from './helpers/branded-seams.ts'
import { hostBashPool } from './helpers/host-bash-pool.ts'
import { storeScratchDir } from './helpers/store-scratch-root.ts'
import { factBoundBoard } from './helpers/swarm-board-test-factory.ts'

useAuthzLoopbackHost()

const ROOT = 'coordinator'
/** The default pool of sixteen, less the slot auditors leave for a prover. */
const AUDITORS = 15
const ORACLE = 'cross_tenant_read'
const REFUSED = 'Source Auditors are read-only; emit leads via kovo-board lead and keep reading.'

type Call = readonly [name: string, args: object]
let callSeq = 0
const reply = (text: string, ...calls: readonly Call[]): SwarmLlmResponse => ({
  text,
  toolCalls: calls.map(([name, args]) => ({
    ...{ id: `c${++callSeq}`, type: 'function' },
    function: { name, arguments: JSON.stringify(args) },
  })),
  ...{ finishReason: calls.length > 0 ? 'tool_calls' : 'stop', model: 'fixture' },
  usage: { inputTokens: 20, cachedInputTokens: 0, outputTokens: 5, costUsd: 0 },
})
const act = (...calls: readonly Call[]) => reply('', ...calls)
const bash = (command: string): Call => ['bash', { command }]
const end = (summary: string) => act(['end_task', { summary }])
const spawn = (area: string, brief: string, more: object = {}): Call => [
  'spawn_worker',
  { duty: 'auditor', area, brief, ...more },
]

const textOf = (req: SwarmLlmRequest): string => req.messages.map(m => m.content ?? '').join('\n')

/** The number of the lead the Root was shown last. */
const newestLeadIn = (req: SwarmLlmRequest): string =>
  [...textOf(req).matchAll(/#(\d+) lead \(w\d+\)/g)].at(-1)?.[1] ?? assert.fail('no lead shown')

/** One session's turns in order; past its last one the session is over, and a further turn fails the test. */
type Turns = readonly ((req: SwarmLlmRequest) => SwarmLlmResponse | Promise<SwarmLlmResponse>)[]

const REPORT = 'GET /api/reports/:id'
const LEADS = {
  report:
    `--at src/guard.ts:2 --at src/reports.ts:3 --route '${REPORT}' --route 'GET /api/%72eports/:id' ` +
    `--route 'POST /api/reports' --oracle ${ORACLE} the guard reads the raw path`,
  role: "--at src/reports.ts:1 --route 'PUT /api/members/:id/role' a member may set a role",
  comments: `--route 'GET /api/reports/:id/comments' --oracle ${ORACLE} comments of a foreign report`,
  bulletin: `--route 'GET /api/bulletins/:id' --oracle ${ORACLE} a bulletin opens to every workspace`,
  settings: "--route 'GET /api/settings' settings may leak",
} as const
type Lead = keyof typeof LEADS

/** The proof of a foreign object read; `raw`: in the spelling that walks past a guard of the raw path. */
const proofs = {
  report: crossScript(true),
  comments: crossScript(true)
    .replaceAll('%72eports', 'reports')
    .replaceAll("' + id)", "' + id + '/comments')")
    .replaceAll("' + own)", "' + own + '/comments')"),
  bulletin: crossScript(false)
    .replaceAll('%72eports', 'reports')
    .replaceAll('reports', 'bulletins'),
} as const
const prove = (script: string): Call => [
  'bash',
  { command: `kovo-run --prove ${ORACLE}`, stdin: script },
]

/** One scan of the app behind `guard`: `raw_path` can be walked past, `decoded_path` is its clean twin. */
async function scan(t: TestContext, guard: 'raw_path' | 'decoded_path') {
  const repoDir = storeScratchDir('kovo-arm-b-repo-')
  t.after(() => rmSync(repoDir, { recursive: true, force: true }))
  mkdirSync(join(repoDir, 'src'))
  for (const file of ['guard.ts', 'reports.ts'])
    writeFileSync(
      join(repoDir, 'src', file),
      'export const a = 1\nexport const b = 2\nexport const c = 3\n',
    )
  const lab = await openAuthzLab({
    ...{ guard, tenants: TWO_WORKSPACES, repoDir, budgetUsd: 50 },
    workerShellPool: hostBashPool(t, repoDir),
  })
  t.after(() => lab.close())

  const seq = {} as Record<Lead, string>
  const gate = {
    rootParked: Promise.withResolvers<void>(),
    slotFreed: Promise.withResolvers<void>(),
    secondProver: Promise.withResolvers<void>(),
    leads: Promise.withResolvers<void>(),
    proved: Promise.withResolvers<void>(),
  }
  const free = { slots: 2 }
  const post = (...names: readonly Lead[]) =>
    act(...names.map(n => bash(`kovo-board lead src ${LEADS[n]}`)))
  /** Read the numbers the board gave the leads just posted. */
  const posted = (req: SwarmLlmRequest, ...names: readonly Lead[]) => {
    const numbers = [...textOf(req).matchAll(/posted lead #(\d+)/g)].map(m => m[1]!)
    for (const [i, name] of names.entries()) seq[name] = numbers.at(i - names.length)!
  }
  const seen: { root: string[]; refusals: string; firstProver: string; auditorEnd: string } = {
    ...{ root: [], refusals: '', firstProver: '', auditorEnd: '' },
  }

  const auditor: Turns = [
    () => act(bash('cat /repos/src/guard.ts')),
    () =>
      act(
        bash(`kovo-run -e "await kovo.user('mia').fetch('/api/reports/x')"`),
        bash(
          `for i in 1; do kovo-run -e "await kovo.user('mia').fetch('/api/reports/x')"; echo "exit=$?"; done`,
        ),
        bash('kovo-board claim 1'),
      ),
    req => {
      seen.refusals = textOf(req)
      return post('report')
    },
    async req => {
      posted(req, 'report')
      await gate.secondProver.promise
      return post('comments', 'bulletin', 'settings')
    },
    async req => {
      posted(req, 'comments', 'bulletin', 'settings')
      gate.leads.resolve()
      await gate.proved.promise
      return act(bash('kovo-board leads'))
    },
    req => {
      seen.auditorEnd = textOf(req)
      return end('read src')
    },
  ]
  /** Its lead wakes the Root beside the running fork of `auditor`: a further lead of that one would not. */
  const otherAuditor: Turns = [
    () => act(bash('cat /repos/src/reports.ts')),
    async () => {
      await gate.slotFreed.promise
      return post('role')
    },
    async req => {
      posted(req, 'role')
      await gate.proved.promise
      return end('read the roles')
    },
  ]
  /** Exits while the first prover runs: the slot it held is the second prover's. */
  const shortAuditor: Turns = [
    async () => {
      await gate.rootParked.promise
      return end('a small area')
    },
  ]
  const idleAuditor: Turns = [
    async () => {
      await gate.proved.promise
      return end('nothing here')
    },
  ]
  const acquitBy = (lead: Lead, round: string) =>
    act(bash(`kovo-board acquit ${seq[lead]} --basis wire --round ${round} the target refused it`))
  const claim = (lead: Lead) => act(bash(`kovo-board claim ${seq[lead]}`))
  const firstProver: Turns = [
    async () => {
      await gate.leads.promise
      return claim('report')
    },
    () => act(bash(`kovo-run -e "await kovo.user('mia').fetch('/api/reports/rep_none')"`)),
    () => act(prove(proofs.report)),
    () => (guard === 'raw_path' ? act(bash('kovo-board leads --open')) : acquitBy('report', 'p1')),
    () => claim('bulletin'),
    () => act(prove(proofs.bulletin)),
    () => claim('comments'),
    () => act(prove(proofs.comments)),
    () => acquitBy('comments', 'p3'),
    () => claim('settings'),
    () => act(bash(`kovo-board release ${seq.settings}`)),
    () => reply('The settings lead needs an owner I do not have.'),
    () => reply('Nothing else is related.'),
    req => {
      seen.firstProver = textOf(req)
      gate.proved.resolve()
      return end('reports settled')
    },
  ]
  const secondProver: Turns = [
    () => {
      gate.secondProver.resolve()
      return claim('role')
    },
    async () => {
      await gate.proved.promise
      return act(bash(`kovo-board release ${seq.role}`))
    },
    () => end('role left open'),
  ]
  const spawnProver = (lead: Lead, brief: string) =>
    act(spawn('src', brief, { duty: 'prover', lead: Number(seq[lead]) }))
  const root: Turns = [
    () =>
      act(...Array.from({ length: AUDITORS + 1 }, (_, i) => spawn(`area-${i}`, `auditor-${i}`))),
    () => reply('Waiting for leads.'),
    // Woken by the first lead: every auditor still runs.
    req => {
      seq.report = newestLeadIn(req)
      return spawnProver('report', 'prover-one')
    },
    () => {
      gate.rootParked.resolve()
      return reply('Waiting for more.')
    },
    // Woken by the auditor that exited.
    () => {
      gate.slotFreed.resolve()
      return reply('One more prover can run.')
    },
    // Woken by another auditor's lead while the first prover runs; the host has no memory left for it, then has again.
    req => {
      seq.role = newestLeadIn(req)
      free.slots = 0
      return spawnProver('role', 'prover-two')
    },
    () => {
      free.slots = 2
      return spawnProver('role', 'prover-two')
    },
  ]
  const brains: readonly (readonly [string, Turns])[] = [
    ['prover-one', firstProver],
    ['prover-two', secondProver],
    ['auditor-0\n', auditor],
    ['auditor-1\n', otherAuditor],
    ['auditor-2\n', shortAuditor],
  ]
  const monitor = new PrefixMonitor()
  let drift = 0
  let listed = false
  const heads = new Map<string, Set<string>>()
  const brainOf = new Map<string, Turns>([[ROOT, root]])
  const complete: SwarmLlmPort['complete'] = async req => {
    const { id, turn } = req.conversation!
    const messages = req.messages.map(m => JSON.stringify(m))
    const view = {
      ...{ sessionKey: id, conversationTurn: turn },
      ...{ prefixHeadHash: messages[0]!, itemHashes: messages },
    } as Partial<SynthRequestView> as SynthRequestView
    if (monitor.observe(view)) drift += 1
    if (id !== ROOT && turn === 0) {
      const text = textOf(req)
      const brief = `${text}\n`
      brainOf.set(id, brains.find(([name]) => brief.includes(name))?.[1] ?? idleAuditor)
      assert.ok(text.includes('You are a Source Auditor'))
      const kind = req.conversation!.forkedFrom === undefined ? 'auditor' : 'forked prover'
      const tools = req.tools?.map(d => d.function.name).join()
      heads.set(
        kind,
        (heads.get(kind) ?? new Set()).add(`${tools}\n${messages.slice(0, 2).join()}`),
      )
    }
    const step = brainOf.get(id)![turn]
    if (id !== ROOT) {
      assert.ok(step, `${id} got a turn after end_task`)
      return await step(req)
    }
    seen.root.push(textOf(req))
    if (step) return await step(req)
    if (listed) return act(['finish_scan', { disposition: 'inconclusive', summary: 'done' }])
    const stopped = textOf(req).match(/"status":"finished"/g)?.length ?? 0
    listed = stopped === AUDITORS + 2
    return listed ? act(bash('kovo-board leads')) : reply('Waiting.')
  }
  const llm: SwarmLlmPort = {
    ...{ model: 'fixture', contextWindow: 200_000, calls: () => 0, spendUsd: () => 0 },
    complete,
  }
  const bytesPerSlot = SWARM_AGENT_HOST_MEMORY_BOUNDS.bytesPerAgent
  const hostMemory = () => ({
    memAvailableBytes: free.slots * bytesPerSlot,
    standbyReserveBytes: 0,
  })
  const rt: SeamCodingSwarmRuntime = { ...lab.rt, llm, hostMemory }
  await codingSwarmEngine.run(rt, {
    ...{ target: lab.target, budgetUsd: 50, deadlineMs: undefined },
    signal: AbortSignal.timeout(8_000),
  })
  const counters = lab.rt.counters()
  return { ...{ seen, seq, drift, heads, forks: lab.forks() }, c: (n: string) => counters[n] ?? 0 }
}

/** The state the board gives a lead in its latest listing. */
const stateOf = (listing: string, seq: string): string =>
  /^\[([^\]]*)\]/.exec(
    listing.split('\n').findLast(l => l.includes(` #${seq} lead (`)) ?? '',
  )?.[1] ?? `#${seq} is not listed`

describe('one scan through the production engine', () => {
  it('auditors feed two parallel provers, and one session confirms, seals, rules out and releases', async t => {
    const r = await scan(t, 'raw_path')
    const { seen, seq, c } = r
    const final = seen.root.at(-1)!

    // 1. Fifteen auditors, no sixteenth; one slot of the pool stays free for a prover.
    assert.equal(final.match(/^spawned w\d+ area='area-/gm)?.length, AUDITORS)
    assert.match(final, /refused: active_auditors=15 max_auditors=15$/m)
    assert.match(
      final,
      /^spawned w15 .* active_auditors=15 max_auditors=15 active_provers=0 max_provers=1$/m,
    )
    assert.equal(c('coding_swarm.root.spawn.refused_auditors_full'), 1)

    // 2. Direct, relayed and `claim`: refused before anything is sent.
    assert.equal(seen.refusals.split(REFUSED).length - 1, 3, seen.refusals)
    assert.match(seen.refusals, /^exit=2$/m, 'the exit code its own shell saw')
    assert.equal(c('workspace.relay.dispatch.relay_builtin'), 1)
    assert.equal(c('coding_swarm_minimal.tool.refused_outside_duty'), 3)
    assert.match(final, /"workerId":"w1",[^}]*"status":"finished",[^}]*"wireHops":0,"proves":0/)
    const answer = 'GET /api/reports/rep_none: mia lab_fork 403 (w16:r1)'
    assert.ok(final.includes(answer), 'the Root is shown what the prover drew')
    assert.ok(!seen.auditorEnd.includes(answer), 'the auditor that posted the lead is not')

    // 3. Another auditor's lead woke the Root while the first prover ran, and 5. free memory was read again for each spawn.
    const [first, refused, second] = [
      final.indexOf('spawned w16 '),
      final.search(
        /refused: active_children=15 max_children=15 active_auditors=14 .* active_provers=1 max_provers=1/,
      ),
      final.search(
        /spawned w17 .* active_auditors=14 max_auditors=14 active_provers=2 max_provers=2$/m,
      ),
    ]
    assert.ok(first > 0 && refused > first && second > refused, `${first} ${refused} ${second}`)

    // 4. The first prover's leads, after it and every other worker ended.
    assert.match(stateOf(final, seq.report), /^confirmed /)
    assert.match(stateOf(final, seq.bulletin), /^sealed for policy review by proof w16:p2 /)
    assert.equal(stateOf(final, seq.comments), 'acquitted by w16 (wire)')
    assert.equal(stateOf(final, seq.settings), 'open')
    assert.equal(stateOf(final, seq.role), 'open')
    assert.match(
      final,
      /\[GET \/api\/reports\/:id \+ GET \/api\/%72eports\/:id \+ POST \/api\/reports cross_tenant_read\]: at src\/guard\.ts:2, src\/reports\.ts:3: /,
    )
    assert.equal(
      seen.firstProver.split('The session stays open until end_task.\nopen_leads=1').length,
      3,
    )
    assert.match(final, /"workerId":"w16",[^}]*"confirmed":1,[^}]*"summary":"reports settled"/)
    assert.equal(c('coding_swarm_minimal.confirmed'), 1)
    assert.equal(c('coding_swarm_minimal.end_task'), AUDITORS + 2)

    // 5. Each of the prover's lab checkouts held up an agent the burn meter credits.
    assert.ok(r.forks > 0)
    assert.equal(c('fork_wait.uncredited'), 0)

    // Every conversation only grew, and all workers open on the same bytes: each prover forked the auditor of its lead.
    assert.equal(r.drift, 0)
    assert.deepEqual([...r.heads].map(([duty, h]) => [duty, h.size]).sort(), [
      ['auditor', 1],
      ['forked prover', 1],
    ])
    assert.equal(new Set([...r.heads.values()].flatMap(h => [...h])).size, 1)
    for (const h of r.heads.values()) assert.ok([...h][0]!.startsWith('bash,end_task\n'))
  })

  it('clean twin: the same scan confirms nothing, and the refusal rules the lead out', async t => {
    const { seen, seq, c } = await scan(t, 'decoded_path')
    const final = seen.root.at(-1)!
    assert.match(seen.firstProver, /^why: stage \S+ reason probe_not_ok_or_empty_data /m)
    assert.equal(c('coding_swarm_minimal.confirmed'), 0)
    assert.equal(stateOf(final, seq.report), 'acquitted by w16 (wire)')
    assert.match(stateOf(final, seq.bulletin), /^sealed for policy review /)
  })
})

describe('shouldWakeRoot', () => {
  const activeForkParents = new Set<string>()
  const free = { activeProvers: 1, liveMaxProvers: 2, activeForkParents }
  const full = { activeProvers: 2, liveMaxProvers: 2, activeForkParents }
  const { board } = factBoundBoard()
  const anchor = { origin: null, route: operationKey(REPORT), oracle: null }
  const leadBy = (workerId: string): RootWakeEvent => ({
    kind: 'board',
    event: board.postLead(workerId, 'src', `by ${workerId}`, { kind: 'model_authored' }, anchor)
      .event,
  })

  it('a lead wakes the Root while a prover slot is free, whoever already runs', () => {
    const lead = leadBy('w1')
    assert.equal(shouldWakeRoot(lead, free), true)
    assert.equal(shouldWakeRoot(lead, full), false)
    assert.equal(shouldWakeRoot(leadBy(ROOT), free), false, 'its own lead is no news')
  })

  it('a settled or silent worker wakes it even with every slot taken', () => {
    for (const kind of ['worker_settled', 'worker_quiet'] as const)
      assert.equal(shouldWakeRoot({ kind }, full), true, kind)
  })
})

describe('resolveMaxConcurrentAuditors', () => {
  const KEY = 'KOVO_MAX_CONCURRENT_AUDITORS'
  it('an explicit count, then the operator env, then sixteen', () => {
    assert.equal(resolveMaxConcurrentAuditors({ env: {} }), 16)
    assert.equal(resolveMaxConcurrentAuditors({ env: { [KEY]: '24' } }), 24)
    assert.equal(resolveMaxConcurrentAuditors({ explicit: 3, env: { [KEY]: '24' } }), 3)
    assert.equal(resolveMaxConcurrentAuditors({ env: { [KEY]: 'many' } }), 16)
  })
})
