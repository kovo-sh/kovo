/**
 * What the other workers see once one of them seals access control on an operation (Rung 1, `$0`, no internal mocks): the
 * board event, the `[host seal]` line of their next turn and the `sealed=` cell of `kovo-board open` / `claim` / `leads`.
 * Facts only: a claimed lead stays with its holder. Every seal comes from the real prover and kernel over a loopback app.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { parseCanonicalOperationKey } from '../src/server/core/url/lead-operation-key.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { runKovoBoardCommand } from '../src/server/engine/coding-swarm/kovo-board-command.ts'
import {
  unseenBoardEvents,
  type SwarmSessionRole,
} from '../src/server/engine/coding-swarm/root-session.ts'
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
import { boardLeadHost, factBoundBoard } from './helpers/swarm-board-test-factory.ts'

useAuthzLoopbackHost()

const ORACLE = 'cross_tenant_read'
const REPORT = 'GET /api/reports/:id'
const SEALED = 'sealed=mia:tenancy_canary(w2:p1)'

let proved: Promise<ProofScriptOutcome> | null = null
/** Mia reads Olga's report, which every member may: sealed for the policy review. */
const sealedRead = (): Promise<ProofScriptOutcome> =>
  (proved ??= proveOnForks({
    ...{ oracle: ORACLE, tenants: TWO_WORKSPACES, guard: 'none' },
    script: crossScript(false).replaceAll('%72eports', 'reports'),
  }).then(({ out, why }) => {
    assert.equal(out.reasonCode, 'effect_policy_open', why)
    return out
  }))

type Call = readonly [name: string, args: object]
const bash = (command: string): Call => ['bash', { command }]
let calls = 0
const reply = (...called: readonly Call[]): SwarmLlmResponse => ({
  text: 'on it',
  toolCalls: called.map(([name, args]) => ({
    ...{ id: `c${++calls}`, type: 'function' },
    function: { name, arguments: JSON.stringify(args) },
  })),
  finishReason: called.length > 0 ? 'tool_calls' : 'stop',
  usage: { inputTokens: 20, cachedInputTokens: 0, outputTokens: 5, costUsd: 0 },
  model: 'fixture',
})

async function harness(t: TestContext) {
  const out = await sealedRead()
  const dir = mkdtempSync(join(tmpdir(), 'kovo-after-seal-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const origin = out.probeOrigin!
  const { board, counters } = factBoundBoard()
  const ledger = new RunSurfaceLedger()
  board.leads.bindDeclaredVariants(ledger)
  const routeLedger = new RunSurfaceAdapter({
    ...{ ledger, target: origin, counter: () => {}, onAnomaly: () => {} },
    personas: ['olga', 'mia', 'vic'].map(id => ({ id, authenticated: true })),
  })
  const sources = new SourceRouteSink()
  const plane = { hostDir: join(dir, 'shared'), mountedAt: '/kovo-shared' }
  sources.bind({ repoRoot: dir, plane, routeLedger, spillRouteCoverage: () => {} })
  const ok = (workerId: string, ...argv: string[]): string => {
    const said = runKovoBoardCommand(board, workerId, argv, undefined, sources, boardLeadHost())
    assert.equal(said.exitCode, 0, said.text)
    return said.text
  }
  let sent = 0
  const answer = (persona: string, status: number, path = '/api/reports/7') =>
    assert.equal(
      ledger.recordExchange({
        ...{ origin, method: 'GET', path, persona, status, authenticated: true },
        ...{ locationTemplate: null, credentialBearing: { kind: 'none' }, liveExemplar: null },
        ...{ wireObservedServedIdParams: [], attestedOwners: [] },
        ...{ workerId: 'w9', roundId: 'r1', exchangeId: `x${++sent}` },
        universe: { kind: 'canonical' },
      }).kind,
      'recorded',
    )
  return {
    ...{ out, board, counters, ok, answer },
    lead: (workerId: string, text: string, ...flags: string[]) =>
      ok(workerId, 'lead', 'src', '--route', REPORT, ...flags, text),
    seal: (workerId: string, round = 'p1') => board.leads.observeProof(workerId, [round], out),
    states: () => board.leads.rows().map(r => r.state.kind),
    sealEvents: () => board.readDeltaSince(0).events.filter(e => e.kind === 'policy_sealed'),
  }
}

describe('a seal reaches the workers still on the operation', () => {
  it('through the production engine: holder, late claimer and poster are told once, sealer and auditor never', async () => {
    const out = await sealedRead()
    const [posted, sealed, told] = [0, 1, 2].map(() => Promise.withResolvers<void>())
    const shown = new Map<string, readonly string[]>()
    /** The board number of the lead whose text is `text`, as session `id` last read it. */
    const numberOf = (id: string, text: string): string => {
      const line = shown
        .get(id)!
        .join('\n')
        .split('\n')
        .findLast(l => l.includes(' lead (') && l.endsWith(text))
      return /#(\d+) lead/.exec(line ?? '')?.[1] ?? assert.fail(`${id} read no lead '${text}'`)
    }
    const lead = (text: string, ...flags: string[]) =>
      bash(['kovo-board lead src', `--route '${REPORT}'`, ...flags, text].join(' '))
    const spawn = (duty: string): Call => ['spawn_worker', { duty, area: 'src', brief: 'go on' }]
    const scripts: Readonly<Record<string, readonly (() => unknown)[]>> = {
      coordinator: [
        () => reply(spawn('prover'), spawn('prover'), spawn('prover'), spawn('auditor')),
        () => reply(),
      ],
      // Holds a lead while w2 seals the operation.
      w1: [
        () => reply(lead('held', `--oracle ${ORACLE}`)),
        () => reply(bash('kovo-board leads')),
        () => reply(bash(`kovo-board claim ${numberOf('w1', 'held')}`)),
        () => {
          posted!.resolve()
          return sealed!.promise.then(() => reply(bash('kovo-board leads')))
        },
        () => reply(bash('kovo-board leads --open')),
        () => reply(bash('kovo-board leads')),
      ],
      w2: [
        () => posted!.promise.then(() => reply(bash(`kovo-run --prove ${ORACLE} -e 'return 1'`))),
        () => {
          sealed!.resolve()
          return told!.promise.then(() => reply(bash('kovo-board leads')))
        },
      ],
      // Posts after the seal, on no oracle, and claims it.
      w3: [
        () => sealed!.promise.then(() => reply(lead('unnamed'))),
        () => reply(bash('kovo-board leads')),
        () => reply(bash(`kovo-board claim ${numberOf('w3', 'unnamed')}`)),
        () => reply(lead('repeated', `--oracle ${ORACLE}`)),
        () => reply(bash('kovo-board leads')),
        () => {
          told!.resolve()
          return reply()
        },
      ],
      w4: [() => told!.promise.then(() => reply(bash('kovo-board leads'))), () => reply()],
    }
    const { rt, c } = chaosRuntime({
      ...{ runId: 'after-seal', target: 'http://app-a.test' },
      llm: endsByTask({
        ...{ model: 'fixture', contextWindow: 200_000, calls: () => 0, spendUsd: () => 0 },
        complete: async req => {
          const { id, turn } = req.conversation!
          shown.set(
            id,
            req.messages.map(m => String(m.content ?? '')),
          )
          const step = scripts[id]?.[turn]
          if (step) return (await step()) as SwarmLlmResponse
          return id === 'coordinator'
            ? reply(['finish_scan', { disposition: 'inconclusive', summary: 'done' }])
            : reply()
        },
      }),
      kernel: { runProofScript: async () => out },
    })
    await codingSwarmEngine.run(rt, {
      ...{ target: 'http://app-a.test', budgetUsd: 50, deadlineMs: undefined },
      concurrencyTopology: { explicitOverride: 5 },
      signal: AbortSignal.timeout(8_000),
    })
    const why = JSON.stringify([...shown], null, 1)
    const linesOf = (id: string, mark: string) =>
      shown
        .get(id)!
        .filter(m => m.startsWith(mark))
        .flatMap(m => m.split('\n').slice(1))
    const eventsOf = (id: string) =>
      linesOf(id, 'Board update').filter(l => l.includes(' policy_sealed '))
    const notices = (id: string) => linesOf(id, '[host seal]')
    const held = numberOf('w1', 'held')
    assert.equal(eventsOf('w1').length, 1, why)
    assert.match(
      eventsOf('w1')[0]!,
      /^#\d+ policy_sealed access control on GET http:\S+ by w2: mia:tenancy_canary\(w2:p1\)$/,
    )
    const on = REPORT.replace(' ', ` ${out.probeOrigin}`)
    assert.deepEqual(notices('w1'), [`#${held} [claimed by w1] ${on} ${SEALED}`], why)
    assert.match(
      shown.get('w1')!.join('\n'),
      /^held by you: .* sealed=mia:tenancy_canary\(w2:p1\) #/m,
    )
    const [unnamed, repeated] = ['unnamed', 'repeated'].map(text => numberOf('w3', text))
    assert.equal(notices('w3').length, 2, why)
    assert.ok(notices('w3')[0]!.startsWith(`#${unnamed} [`), why)
    assert.match(
      notices('w3')[1]!,
      new RegExp(`^#${repeated} \\[sealed for policy review by proof w2:p1`),
    )
    assert.match(
      shown.get('w3')!.join('\n'),
      new RegExp(`^claimed #${unnamed} observed_wire=unprobed sealed=mia:tenancy_canary`, 'm'),
    )
    for (const id of ['w2', 'w4', 'coordinator'])
      assert.deepEqual([eventsOf(id), notices(id)], [[], []], `${id} ${why}`)
    assert.equal(c('board.policy_seal_posted'), 1)
    assert.equal(c('board.seal_feedback_delivered'), 3)
  })

  it('a seal leaves a claimed lead with its holder', async t => {
    const h = await harness(t)
    h.lead('w1', 'a foreign report opens', '--oracle', ORACLE)
    h.ok('w3', 'claim', '1')
    h.seal('w2')
    assert.deepEqual(h.states(), ['claimed'])
    assert.equal(h.board.confirmedCount, 0)
  })

  it('posts one event per operation, persona and claims, however often it is sealed again', async t => {
    const h = await harness(t)
    h.lead('w5', 'no token on it', '--oracle', 'csrf_bypass')
    h.seal('w2')
    h.seal('w2', 'p2')
    h.seal('w3')
    assert.equal(h.sealEvents().length, 1)
    h.board.leads.observeDroppedCase({
      ...{ probeExchangeId: h.out.timeline!.at(-1)!.exchangeId, changedBy: [] },
      ranOn: { kind: 'fork', forkId: 'f1' },
      announce: line => h.board.postNote('host', line),
    })
    const again = {
      ...h.out,
      timeline: h.out.timeline!.map(x => ({ ...x, exchangeId: `n${x.exchangeId}` })),
    }
    h.board.leads.observeProof('w4', ['p1'], again)
    assert.equal(h.sealEvents().length, 2, 'the earlier ones were dropped: this one is news')
  })

  it('posts none while nobody works there, and one to the holder of its row or the first lead on it', async t => {
    const idle = await harness(t)
    idle.seal('w2')
    assert.equal(idle.board.head, 0)
    idle.lead('w5', 'no token on it', '--oracle', 'csrf_bypass')
    idle.seal('w3')
    assert.equal(idle.sealEvents().length, 1, 'the seal nobody was told of does not hide this one')
    for (const [holder, told] of [
      ['w3', 1],
      ['w2', 0],
    ] as const) {
      const h = await harness(t)
      h.answer('mia', 200)
      h.ok(holder, 'claim', REPORT)
      h.seal('w2')
      assert.equal(h.sealEvents().length, told, `row held by ${holder}`)
    }
  })

  it('gives the Root no board line, which reads it as a foothold', async t => {
    const h = await harness(t)
    h.lead('w5', 'no token on it', '--oracle', 'csrf_bypass')
    h.seal('w2')
    assert.equal(h.sealEvents().length, 1)
    const role = { kind: 'root', orchestrator: null as never, brief: '' } satisfies SwarmSessionRole
    const seen = unseenBoardEvents({ board: h.board, workerId: 'coordinator', role }, 0, () => {})
    assert.deepEqual(
      seen.events.map(e => e.kind),
      ['note'],
      'the lead alone',
    )
    assert.equal(h.board.leads.sealedFootholds.length, 1)
  })

  it('leaves a lead on a named input or another class of flaw open', async t => {
    const h = await harness(t)
    h.lead('w1', 'by its filter', '--oracle', 'query_differential', '--param', 'query:q')
    h.lead('w1', 'no token on it', '--oracle', 'csrf_bypass')
    h.seal('w2')
    assert.deepEqual(h.states(), ['open', 'open'])
    assert.match(h.ok('w3', 'claim', '1'), /^claimed #1 /)
    assert.deepEqual(h.states(), ['claimed', 'open'])
  })
})

describe('the open work says what is sealed', () => {
  it('on the sealed operation alone, which stays listed for its other families', async t => {
    const h = await harness(t)
    h.answer('mia', 200)
    h.answer('mia', 200, '/api/invoices/7')
    const rowOf = (path: string) =>
      h
        .ok('w3', 'open')
        .split('\n')
        .find(row => row.startsWith(`OP\tGET ${path} `))!
    assert.doesNotMatch(rowOf('/api/reports/:id'), /sealed=/)
    h.seal('w2')
    const row = rowOf('/api/reports/:id')
    assert.ok(row.endsWith(`\t${SEALED}`), row)
    assert.match(row, /\toutstanding=[^\t]*input_execution/)
    assert.doesNotMatch(rowOf('/api/invoices/:id'), /sealed=/)
    assert.ok(h.ok('w3', 'claim', REPORT).includes(`\t${SEALED}`))
  })
})

describe('a refusal and a standing seal', () => {
  it("of its own persona, the seal is no fact any more; of another one, it stands but settles nobody's lead", async t => {
    for (const [refused, isStanding] of [
      ['mia', false],
      ['vic', true],
    ] as const) {
      const h = await harness(t)
      h.seal('w2')
      const at = { origin: null, route: parseCanonicalOperationKey(REPORT) }
      assert.equal(h.board.leads.seals.onLead(at).length, 1)
      h.answer(refused, 403)
      assert.equal(h.board.leads.seals.onLead(at).length, isStanding ? 1 : 0, refused)
      // The lead may be about getting past that very refusal, which no other persona's seal answers.
      h.lead('w1', 'past the refusal', '--oracle', ORACLE)
      assert.deepEqual(h.states(), ['open'], refused)
      assert.equal(h.ok('w3', 'claim', '1').includes(SEALED), isStanding, refused)
    }
  })

  it('of nobody signed in, the seal stands', async t => {
    const h = await harness(t)
    h.seal('w2')
    h.answer('anonymous', 401)
    h.lead('w1', 'the same again', '--oracle', ORACLE)
    assert.deepEqual(h.states(), ['settled_policy_sealed'])
  })
})
