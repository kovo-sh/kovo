/**
 * ORG-SIM (Layer 2 flip gate) `$0` mock-LLM coding-swarm script + white-box scorecard, exercised as pure functions
 * and through the real `--role llm` gateway process:
 *  - sessions are routed by the REAL production prompts (`buildWorkerSystemPrompt()`): the Root leads, a spawned
 *    child finishes with a tool-less reply, and no swarm session ever lands in the `other` bucket;
 *  - the Root's shell tool is `bash`: `sed -n` reads one seeded handler per repo (a read only counts on `exit=0` with
 *    the route), control vs. variant reads in ONE `kovo-run` explore script (stdin), ONE
 *    `kovo-run --prove tenancy_canary` proof script in a heredoc — both parsed by the product's builtin parser —
 *    then `finish_scan` on every terminal turn (the host's first call is a reflection, the next is accepted);
 *  - `kovo-run --prove` kernel verdicts are folded once per call id; non-verdict bodies never count;
 *  - the white-box grader needs the static index (>= 3 repos), nothing packed, and >= 3 distinct repos read.
 */
import assert from 'node:assert/strict'
import { join } from 'node:path'
import test from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { parseCodingSwarmCommand } from '../src/server/engine/coding-swarm/builtin-command-parser.ts'
import {
  COORDINATOR_SWARM_TOOLS,
  ROOT_TERMINAL_DISPOSITIONS,
} from '../src/server/engine/coding-swarm/coordinator-tool-surface.ts'
import {
  buildWorkerSystemPrompt,
  type SwarmSessionKind,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { CODING_SWARM_TOOLS } from '../src/server/engine/coding-swarm/tool-surface.ts'
import { spawnDisposable } from './helpers/disposable.ts'

const DIR = join(fileURLToPath(new URL('..', import.meta.url)), 'scripts', 'org-in-a-box')

interface ModelRequest {
  readonly tools: Set<string>
  readonly system: string
  readonly firstUser: string
  readonly userTexts: string[]
  readonly priorCalls: Array<{ callId: string; name: string }>
  readonly outputs: Map<string, string>
}
interface Reply {
  kind: string
  session?: string
  conv?: string
  turn?: number
  text: string
  calls: Array<{
    name: string
    arguments: { command?: string; stdin?: string; disposition?: string; summary?: string }
  }>
}
interface LlmState {
  requests: number
  byKind: Record<string, number>
  toolCalls: Record<string, number>
  leadConv: string | null
  shellPrograms: Record<string, number>
  swarmReposRead: string[]
  verifyConfirmed: number
  verifyRejected: number
  seenOutputs: Set<string>
  otherPrompts: Record<string, number>
  verifyOutcomes: string[]
}
interface OrgModule {
  SWARM_SESSION_OPENERS: Readonly<Record<SwarmSessionKind, string>>
  normalizeModelRequest(body: unknown, protocol: 'responses' | 'chat'): ModelRequest
  routeModelRequest(req: ModelRequest, state: LlmState, port?: number): Reply
  swarmSourceTargets(): Array<{ repo: string; path: string; marker: string }>
}
type Check = [string, boolean, string]
interface ScorecardModule {
  WB_COVERAGE_CHECK: string
  whiteBoxCoverageCheck(inspect: unknown, llm: unknown): Check
}

const load = async <T>(file: string): Promise<T> =>
  (await import(pathToFileURL(join(DIR, file)).href)) as T
const org = await load<OrgModule>('acme-org-server.mjs')
const card = await load<ScorecardModule>('whitebox-scorecard.mjs')

const freshState = (): LlmState => ({
  requests: 0,
  byKind: { connection: 0, swarm: 0, judge: 0, rulespec: 0, other: 0 },
  toolCalls: {},
  leadConv: null,
  shellPrograms: {},
  swarmReposRead: [],
  verifyConfirmed: 0,
  verifyRejected: 0,
  seenOutputs: new Set(),
  otherPrompts: {},
  verifyOutcomes: [],
})
/** The REAL production session prompt of `kind` (the run's Root, or a spawned child). */
const promptRt = {
  allowedOrigins: ['http://portal.acme.test:8080', 'http://upload.acme.test:8080'],
  personas: [],
  repo: null,
  kernel: { listOracles: () => ['tenancy_canary'] },
  telemetry: { recordCounter: () => {} },
}
const realPrompt = (kind: SwarmSessionKind) =>
  buildWorkerSystemPrompt(promptRt, 'http://portal.acme.test:8080/', kind)
const ROOT_TOOLS = [
  ...CODING_SWARM_TOOLS.map(t => t.function.name),
  ...COORDINATOR_SWARM_TOOLS.map(t => t.name),
]
/** A production-shaped `responses` request body (system prompt in `instructions`, function tools, prior turns). */
const responsesBody = (
  kind: SwarmSessionKind,
  kickoff: string,
  history: ReadonlyArray<{ callId: string; name: string; output: string }> = [],
) => ({
  model: 'acme-org-sim-mock',
  stream: true,
  instructions: realPrompt(kind),
  tools: (kind === 'root' ? ROOT_TOOLS : CODING_SWARM_TOOLS.map(t => t.function.name)).map(
    name => ({
      type: 'function',
      name,
      parameters: { type: 'object' },
    }),
  ),
  input: [
    { role: 'user', content: kickoff },
    ...history.flatMap(h => [
      { type: 'function_call', call_id: h.callId, name: h.name, arguments: '{}' },
      { type: 'function_call_output', call_id: h.callId, output: h.output },
    ]),
  ],
})
const swarmReq = (
  kickoff: string,
  history: ReadonlyArray<{ callId: string; name: string; output: string }> = [],
  kind: SwarmSessionKind = 'root',
): ModelRequest => org.normalizeModelRequest(responsesBody(kind, kickoff, history), 'responses')
const LEAD = 'Brief: AcmeCloud org on http://portal.acme.test:8080.'
const OTHER = 'Area: upload service on http://upload.acme.test:8080.'
const PORTAL = 'http://portal.acme.test:8080'
const NOTES = `${PORTAL}/api/projects/2002/secret-notes`

/** Replay the lead's own calls back as `bash` results (call ids encode `call_<conv>_t<turn>_<i>`). */
function historyFor(conv: string, turns: ReadonlyArray<ReadonlyArray<string>>) {
  return turns.flatMap((outs, t) =>
    outs.map((output, i) => ({ callId: `call_${conv}_t${t}_${i}`, name: 'bash', output })),
  )
}
const commandsOf = (r: Reply) => r.calls.map(c => String(c.arguments.command))
/** Each call as the product's host-builtin parser sees it (heredoc vs. `stdin` resolved). */
const parsedOf = (r: Reply) =>
  r.calls.map(c => parseCodingSwarmCommand(String(c.arguments.command), c.arguments.stdin))
const explore = (stdin: string) => ({ kind: 'builtin', builtin: 'kovo-run', argv: [], stdin })
const read = (persona: string, req: Record<string, unknown>) =>
  `await kovo.http(${JSON.stringify(persona)}, ${JSON.stringify(req)})`

test('the production Root prompt leads; spawned child prompts finish tool-less', () => {
  const state = freshState()
  const lead = org.routeModelRequest(swarmReq(LEAD), state)
  assert.equal(lead.kind, 'swarm')
  assert.equal(lead.session, 'root')
  assert.equal(lead.turn, 0)
  const targets = org.swarmSourceTargets()
  assert.ok(targets.length >= 3)
  assert.ok(lead.calls.every(c => c.name === 'bash'))
  assert.deepEqual(commandsOf(lead), [
    ...targets.map(t => `sed -n '1,40p' '${t.path}'`),
    'kovo-run',
  ])
  assert.deepEqual(
    parsedOf(lead).at(-1),
    explore(read('user-a', { url: `${PORTAL}/api/directory/tenants` })),
  )
  for (const kind of ['child_verify', 'child_audit'] as const) {
    const child = org.routeModelRequest(swarmReq(OTHER, [], kind), state)
    assert.equal(child.kind, 'swarm', kind)
    assert.equal(child.session, kind)
    assert.notEqual(child.conv, lead.conv)
    assert.deepEqual(child.calls, [])
  }
  assert.equal(state.leadConv, lead.conv)
  assert.equal(state.byKind.swarm, 3)
  assert.equal(state.byKind.other, 0, JSON.stringify(state.otherPrompts))
  assert.deepEqual(state.toolCalls, { bash: targets.length + 1 })
  assert.deepEqual(state.shellPrograms, { sed: targets.length, 'kovo-run': 1 })
})

test('lead reads handlers, probes control vs. variant, proves once, and folds the verdict once', () => {
  const state = freshState()
  const conv = org.routeModelRequest(swarmReq(LEAD), state).conv!
  const targets = org.swarmSourceTargets()
  // the last read returns the wrong file and one read fails: a read only counts on exit=0 with the real route
  const t0 = [
    ...targets.map((t, i) =>
      i === targets.length - 1
        ? 'exit=0\nunrelated'
        : i === 0
          ? `exit=1\nrouter.get('${t.marker}')`
          : `exit=0\nrouter.get('${t.marker}')`,
    ),
    'exit=0\n{"status":200}',
  ]
  const t1Reply = org.routeModelRequest(swarmReq(LEAD, historyFor(conv, [t0])), state)
  assert.deepEqual(
    state.swarmReposRead,
    targets.slice(1, -1).map(t => t.repo),
  )
  assert.deepEqual(parsedOf(t1Reply), [
    explore(
      [
        `const control = ${read('user-a', { url: NOTES })}`,
        `const variant = ${read('user-a', { url: NOTES, headers: { 'x-acme-tenant': 'tenant-b' } })}`,
        'return { control: control.status, variant: variant.status }',
      ].join('\n'),
    ),
  ])
  const t1 = ['exit=0\n{"ok":true,"returnValue":{"control":403,"variant":200}}']
  const t2Reply = org.routeModelRequest(swarmReq(LEAD, historyFor(conv, [t0, t1])), state)
  assert.equal(t2Reply.calls.length, 1)
  assert.equal(t2Reply.calls[0]!.arguments.stdin, undefined, 'the proof script rides a heredoc')
  const prove = parsedOf(t2Reply)[0]!
  assert.ok(prove.kind === 'builtin' && prove.builtin === 'kovo-run', JSON.stringify(prove))
  assert.deepEqual(prove.argv, ['--prove', 'tenancy_canary', '--mode', 'read'])
  const script = String(prove.stdin)
  for (const role of ['victimSetup', 'beforeRead', 'probe', 'control'])
    assert.ok(script.includes(`role: '${role}'`), role)
  assert.ok(
    script.indexOf("role: 'victimSetup'") < script.indexOf("role: 'probe'"),
    'victim seeds before the probe',
  )
  assert.ok(script.includes("kovo.mint('victimCanary')"))
  assert.equal(state.verifyConfirmed + state.verifyRejected, 0)
  const t2 = ['exit=0\n{"confirmed":true,"findingId":"f1"}']
  const t3Reply = org.routeModelRequest(swarmReq(LEAD, historyFor(conv, [t0, t1, t2])), state)
  assert.deepEqual(
    commandsOf(t3Reply).map(c => c.split(' ')[0]),
    ['kovo-run', 'kovo-board'],
  )
  assert.deepEqual(
    parsedOf(t3Reply)[0],
    explore(read('anonymous', { url: 'http://upload.acme.test:8080/api/uploads/internal-export' })),
  )
  assert.equal(state.verifyConfirmed, 1)
  // the same verdict replayed on a later turn is never double-counted; non-verdict bodies never count
  const t3 = ['exit=0\n{"status":200}', 'exit=0\nposted']
  const t4Reply = org.routeModelRequest(swarmReq(LEAD, historyFor(conv, [t0, t1, t2, t3])), state)
  assert.deepEqual(
    t4Reply.calls.map(c => c.name),
    ['finish_scan'],
  )
  assert.equal(t4Reply.calls[0]!.arguments.disposition, 'verified')
  assert.equal(state.verifyConfirmed, 1)
  assert.equal(state.verifyRejected, 0)
  assert.deepEqual(state.verifyOutcomes, ['verified'])
  assert.deepEqual(state.shellPrograms, {
    sed: targets.length,
    'kovo-run': 4,
    'kovo-board': 1,
  })
})

test('a rejected kernel verdict is folded with its reason; a headerless body is ignored', () => {
  const state = freshState()
  const conv = org.routeModelRequest(swarmReq(LEAD), state).conv!
  const t0 = org.swarmSourceTargets().map(() => 'exit=0\n')
  const t1 = ['exit=0\n{}']
  const t2 = ['exit=0\n{"confirmed":false,"reasonCode":"control_not_denied"}']
  org.routeModelRequest(swarmReq(LEAD, historyFor(conv, [[...t0, 'exit=0\n{}'], t1, t2])), state)
  assert.equal(state.verifyConfirmed, 0)
  assert.equal(state.verifyRejected, 1)
  assert.deepEqual(state.verifyOutcomes, ['control_not_denied'])
  const s2 = freshState()
  const c2 = org.routeModelRequest(swarmReq(LEAD), s2).conv!
  org.routeModelRequest(
    swarmReq(LEAD, historyFor(c2, [[...t0, '{}'], t1, ['{"confirmed":true}']])),
    s2,
  )
  assert.equal(s2.verifyConfirmed + s2.verifyRejected, 0)
})

const FULL_INSPECT = {
  staticSurface: { reposIndexed: 14, reposDetected: 16, routeIrRecords: 480 },
  wbPlan: { packedFiles: 0 },
}
const FULL_LLM = {
  byKind: { swarm: 7 },
  toolCalls: { bash: 3 },
  shellPrograms: { sed: 3 },
  swarmReposRead: ['portal-web', 'upload-svc', 'customer-hub'],
}

test('white-box grader passes on static index + >= 3 distinct swarm repo reads', () => {
  const [name, pass, detail] = card.whiteBoxCoverageCheck(FULL_INSPECT, FULL_LLM)
  assert.equal(name, card.WB_COVERAGE_CHECK)
  assert.equal(pass, true, detail)
})

test('white-box grader fails closed on missing index, planner packing, or < 3 distinct repos', () => {
  const cases: Array<[string, unknown, unknown]> = [
    ['no static index', { wbPlan: { packedFiles: 0 } }, FULL_LLM],
    [
      'index < 3 repos',
      {
        ...FULL_INSPECT,
        staticSurface: { reposIndexed: 2, reposDetected: 16, routeIrRecords: 40 },
      },
      FULL_LLM,
    ],
    ['retired planner packing', { ...FULL_INSPECT, wbPlan: { packedFiles: 4 } }, FULL_LLM],
    [
      'duplicate repo reads',
      FULL_INSPECT,
      { ...FULL_LLM, swarmReposRead: ['portal-web', 'portal-web', 'upload-svc'] },
    ],
    ['no swarm traffic', FULL_INSPECT, { ...FULL_LLM, byKind: { swarm: 0 } }],
    [
      'retired WB-1 matrix is not the static index',
      { wbMatrix: { reposIndexed: 14, reposDetected: 16 }, wbPlan: { packedFiles: 0 } },
      FULL_LLM,
    ],
    ['empty telemetry', {}, {}],
  ]
  for (const [label, inspect, llm] of cases)
    assert.equal(card.whiteBoxCoverageCheck(inspect, llm)[1], false, label)
})

test('the lead trace itself drives the white-box grader: all reads pass, a failed read fails closed', () => {
  const graded = (readOk: (i: number) => boolean) => {
    const state = freshState()
    const conv = org.routeModelRequest(swarmReq(LEAD), state).conv!
    const t0 = org
      .swarmSourceTargets()
      .map((t, i) =>
        readOk(i) ? `exit=0\nrouter.get('${t.marker}')` : 'exit=2\nsed: no such file',
      )
    org.routeModelRequest(swarmReq(LEAD, historyFor(conv, [[...t0, 'exit=0\n{}']])), state)
    return card.whiteBoxCoverageCheck(FULL_INSPECT, state)
  }
  const [, pass, detail] = graded(() => true)
  assert.equal(pass, true, detail)
  assert.equal(graded(i => i !== 0)[1], org.swarmSourceTargets().length - 1 >= 3)
  assert.equal(graded(i => i === 0)[1], false)
})

test('every swarm session opener is the head of its real production prompt (no routing drift)', () => {
  for (const kind of ['root', 'child_verify', 'child_audit'] as const) {
    const prompt = realPrompt(kind)
    assert.ok(
      prompt.startsWith(org.SWARM_SESSION_OPENERS[kind]),
      `${kind}: ${prompt.slice(0, 120)}`,
    )
    const state = freshState()
    const reply = org.routeModelRequest(swarmReq(LEAD, [], kind), state)
    assert.equal(reply.session, kind)
    assert.equal(state.byKind.other, 0, JSON.stringify(state.otherPrompts))
  }
})

test('the Root opens with bash and terminates with finish_scan (reflection, then accepted) within 10 turns', () => {
  const state = freshState()
  const first = org.routeModelRequest(swarmReq(LEAD), state)
  assert.equal(first.kind, 'swarm')
  assert.ok(first.calls.length > 0 && first.calls.every(c => c.name === 'bash'))
  const conv = first.conv!
  const turns: string[][] = []
  let reply = first
  let finishes = 0
  // The host answers the FIRST finish_scan with a non-terminal `[host facts]` reflection; the next one is accepted.
  while (finishes < 2 && turns.length < 10) {
    turns.push(
      reply.calls.map(c =>
        c.name === 'finish_scan'
          ? '[host facts] finish_scan not applied yet (one reflection per run)'
          : 'exit=0\n{"confirmed":true,"findingId":"f1"}',
      ),
    )
    reply = org.routeModelRequest(swarmReq(LEAD, historyFor(conv, turns)), state)
    assert.equal(reply.kind, 'swarm')
    if (reply.calls.some(c => c.name === 'finish_scan')) {
      finishes += 1
      assert.deepEqual(
        reply.calls.map(c => c.name),
        ['finish_scan'],
      )
      const { disposition, summary } = reply.calls[0]!.arguments
      assert.ok(
        ROOT_TERMINAL_DISPOSITIONS.some(d => d === disposition),
        String(disposition),
      )
      assert.equal(disposition, 'verified')
      assert.ok(String(summary).length > 0)
    }
  }
  assert.equal(
    finishes,
    2,
    `Root issued ${finishes} finish_scan call(s) in ${turns.length + 1} turns`,
  )
  assert.ok(turns.length + 1 <= 10, `Root took ${turns.length + 1} turns`)
  assert.equal(state.toolCalls.finish_scan, 2)
  assert.equal(state.byKind.other, 0)
})

test('the real --role llm gateway routes the production Root prompt to the swarm script', async t => {
  const { child } = spawnDisposable(
    t,
    process.execPath,
    [join(DIR, 'acme-org-server.mjs'), '--role', 'llm', '--port', '0'],
    { stdio: ['ignore', 'pipe', 'pipe'] },
  )
  const port = await new Promise<number>((resolve, reject) => {
    let out = ''
    child.stdout!.on('data', (d: Buffer) => {
      out += d.toString()
      const line = out.split('\n').find(l => l.startsWith('{'))
      if (line) resolve(Number((JSON.parse(line) as { port: number }).port))
    })
    child.once('exit', code => reject(new Error(`gateway exited ${code} before listening`)))
  })
  const base = `http://127.0.0.1:${port}`
  const send = async (kind: SwarmSessionKind) => {
    const r = await fetch(`${base}/v1/responses`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer org-sim' },
      body: JSON.stringify(responsesBody(kind, kind === 'root' ? LEAD : OTHER)),
    })
    assert.equal(r.status, 200)
    const done = (await r.text())
      .split('\n')
      .filter(l => l.startsWith('data: {'))
      .map(
        l =>
          JSON.parse(l.slice(6)) as {
            type: string
            response?: { output: Array<{ type: string; name?: string }> }
          },
      )
      .find(e => e.type === 'response.completed')
    return (done?.response?.output ?? []).filter(i => i.type === 'function_call').map(i => i.name)
  }
  const rootCalls = await send('root')
  assert.ok(rootCalls.length > 0 && rootCalls.every(n => n === 'bash'), JSON.stringify(rootCalls))
  assert.deepEqual(await send('child_verify'), [])
  const state = (await (await fetch(`${base}/__llm/state`)).json()) as LlmState
  assert.equal(state.byKind.swarm, 2)
  assert.equal(state.byKind.other, 0, JSON.stringify(state.otherPrompts))
})
