/**
 * Live shared primitives of the production coding swarm (`codingSwarmEngine`) and its shared worker
 * (`runMinimalCodingWorker`), ported from the retired `coding-swarm-minimal` suite: POSIX argv split, sandbox spill
 * rendering, board leases / receipt-citing deltas / registered text ceiling, the non-AuthZ tally classifier, fail-fast
 * tool args, the 80% context-window checkpoint, one-score-per-evidence-set dedupe across floor + agentic, and Harness
 * Law 6 (agentic strictly dominates `--no-llm` on the same target).
 */
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import { SWARM_BOARD_ENTRY_TEXT_MAX_BYTES } from '../src/server/core/budgets/run-safety-budgets-swarm.ts'
import type {
  ExploreScriptInput,
  ProofScriptInput,
  RuntimeProveInput,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { isSwarmNonAuthzOracle } from '../src/server/engine/coding-swarm/swarm-floor.ts'
import { renderSwarmBoardEvent, SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import {
  renderSandboxResult,
  splitCommandLine,
} from '../src/server/engine/coding-swarm/tool-surface.ts'
import {
  createSwarmRunLedger,
  runMinimalCodingWorker,
  type MinimalSwarmRuntime,
  type SwarmLlmPort,
  type SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { ProviderFailureError } from '../src/server/runtime/llm/provider-core-errors.ts'
import { withEnv } from './helpers/with-env.ts'
import { testKernelPort } from './helpers/kernel-port-test-factory.ts'
import { factBoundBoard } from './helpers/swarm-board-test-factory.ts'
import { NO_AUTO_SETTLE } from '../src/server/core/ports/explore-auto-settle.ts'

const TARGET = 'http://app.test'
const scratchDirs: string[] = []
const freshScratch = (): string => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-shared-primitives-'))
  scratchDirs.push(d)
  return d
}
after(() => {
  for (const d of scratchDirs) rmSync(d, { recursive: true, force: true })
})

// ---- Scripted LLM: every request snapshotted byte-exactly at call time ----

interface Call {
  /** Provider conversation id (`w1`, `w1.r1` after a checkpoint reset, `coordinator`, ...). */
  readonly id: string
  /** Turn index within that conversation. */
  readonly turn: number
  /** Global call index across the whole port. */
  readonly idx: number
  readonly snapshot: readonly string[]
}
type Step = (c: Call) => SwarmLlmResponse | Error

let toolSeq = 0
const resp = (
  text: string,
  cmds: readonly { command: string; stdin?: string }[] = [],
  usage: Partial<SwarmLlmResponse['usage']> = {},
): SwarmLlmResponse => ({
  text,
  toolCalls: cmds.map(c => ({
    id: `call-${++toolSeq}`,
    type: 'function' as const,
    function: { name: 'bash', arguments: JSON.stringify(c) },
  })),
  finishReason: cmds.length > 0 ? 'tool_calls' : 'stop',
  usage: { inputTokens: 10, cachedInputTokens: 0, outputTokens: 5, costUsd: 0, ...usage },
  model: 'mock',
})

/** A `bash` tool call with raw (possibly malformed) argument text. */
const rawBash = (id: string, args: string) => ({
  id,
  type: 'function' as const,
  function: { name: 'bash', arguments: args },
})

function scriptedLlm(step: Step) {
  const calls: Call[] = []
  const port: SwarmLlmPort = {
    model: 'mock',
    contextWindow: 200_000,
    calls: () => calls.length,
    spendUsd: () => 0,
    async complete(req) {
      const { id, turn } = req.conversation!
      const snapshot = req.messages.map(m => JSON.stringify(m))
      const call: Call = { id, turn, idx: calls.length, snapshot }
      calls.push(call)
      await new Promise(r => setImmediate(r))
      const out = step(call)
      if (out instanceof Error) throw out
      return out
    },
  }
  return { port, calls }
}

// ---- Fake runtime: broker-minted exchange ids, a fake prove host, a tiny repo ----

/** `kovo-run` explore script issuing one `kovo.http(persona, path)` per entry (the fake prove host's whole dialect). */
const getScript = (...reqs: readonly (readonly [string, string])[]): string =>
  reqs.map(([persona, path]) => `await kovo.http('${persona}', '${path}')`).join('\n')
const KOVO_HTTP_RE = /kovo\.http\('([^']+)', '([^']+)'\)/g

function fakeRuntime(llm: SwarmLlmPort | null, over: Partial<MinimalSwarmRuntime> = {}) {
  const counters = new Map<string, number>()
  const sends: string[] = []
  const proofScripts: ProofScriptInput[] = []
  const exploreScripts: ExploreScriptInput[] = []
  const proves: RuntimeProveInput[] = []
  const send = async (persona: string, req: { method: string; url: string }) => {
    sends.push(`${persona} ${req.method} ${req.url}`)
    // Persona-scoped bodies: an anonymous-identical credentialed 2xx never reaches the floor's kernel differential.
    const body = JSON.stringify({ persona })
    return { status: 200, headers: { 'x-kovo-exchange-id': `ex-${sends.length}` }, body }
  }
  const rt: MinimalSwarmRuntime = {
    ...inertScanRuntimePorts(),
    allowedOrigins: [TARGET],
    llm,
    personas: [
      { id: 'alice', authenticated: true, tenant: null, role: null },
      { id: 'anonymous', authenticated: false, tenant: null, role: null },
    ],
    broker: { send, factLogCount: () => sends.length },
    kernel: testKernelPort({
      prove: async input => {
        proves.push(input)
        return { confirmed: false, oracle: input.oracle, reasonCode: 'insufficient_evidence' }
      },
      listOracles: () => ['bola'],
      runProofScript: async input => {
        proofScripts.push(input)
        const receiptId = `r-${proofScripts.length}`
        return { confirmed: true, oracle: input.oracle, round: 2, receiptId, receipt: {} }
      },
      // Zero-custody explore round: every `kovo.get` crosses the same broker and is reported back as an exchange.
      runExploreScript: async input => {
        exploreScripts.push(input)
        const exchanges = []
        for (const m of input.script.matchAll(KOVO_HTTP_RE)) {
          const [, persona = '', path = ''] = m
          const { status, headers, body } = await send(persona, {
            method: 'GET',
            url: TARGET + path,
          })
          const exchangeId = headers['x-kovo-exchange-id']
          exchanges.push({
            exchangeId,
            persona,
            method: 'GET',
            path,
            status,
            bytes: 0,
            preview: body,
            bodyDigest: 'sha256:0',
            foreignCanaryHits: [],
          })
        }
        return {
          ok: true,
          exitCode: 0 as const,
          consoleLines: [],
          notes: [],
          exchanges,
          browserExchanges: 0,
          autoSettle: NO_AUTO_SETTLE,
        }
      },
    }),
    vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
    repo: null,
    transcript: { recordTurn: () => {}, flush: async () => {} },
    telemetry: {
      recordCounter: (n, d = 1) => void counters.set(n, (counters.get(n) ?? 0) + d),
      spendUsd: () => 0,
      elapsedSec: () => 1,
    },
    surface: { read: () => null },
    ...over,
  }
  return { rt, counters, sends, proofScripts, exploreScripts, proves }
}

/** One engine run with `slots` operator-pinned lanes (1 = the Universal Root Agent alone, `max_children === 0`). */
const runEngine = (rt: MinimalSwarmRuntime, slots = 1) =>
  withEnv({ KOVO_WORKER_CONCURRENCY: String(slots) }, () =>
    codingSwarmEngine.run(rt, { target: TARGET, budgetUsd: 1 }),
  )

/** The Root's only scan end: a reply without a tool call never ends the Universal Root Agent session. */
const finishScan = (): SwarmLlmResponse => ({
  text: '',
  toolCalls: [
    {
      id: `call-${++toolSeq}`,
      type: 'function' as const,
      function: {
        name: 'finish_scan',
        arguments: JSON.stringify({ disposition: 'verified', summary: 'done' }),
      },
    },
  ],
  finishReason: 'tool_calls',
  usage: { inputTokens: 10, cachedInputTokens: 0, outputTokens: 5, costUsd: 0 },
  model: 'mock',
})

// ---- Pure primitives ----

describe('coding-swarm shared primitives: board + tool surface', () => {
  it('leases areas exclusively, serves immutable deltas, and renders receipt-citing board events', () => {
    const b = new SwarmBoard(() => assert.fail('no truncation expected'))
    assert.equal(b.claimArea('w1', 'a'), true)
    assert.equal(b.claimArea('w2', 'a'), false)
    assert.equal(b.claimArea('w1', 'a'), true)
    b.releaseArea('w2', 'a')
    assert.equal(b.claimArea('w2', 'a'), false, 'a non-owner release is a no-op')
    assert.equal(b.areaOwner('a'), 'w1')
    b.releaseArea('w1', 'a')
    assert.equal(b.areaOwner('a'), undefined)
    assert.equal(b.claimArea('w2', 'a'), true)

    b.postNote('w1', 'f1')
    const d1 = b.readDeltaSince(0)
    b.postLead('w2', 'b', 'follow')
    assert.throws(() => b.postLead('w2', '  ', 'no target'), /target area is required/)
    const d2 = b.readDeltaSince(d1.cursor)
    assert.equal(d2.cursor, 2)
    assert.deepEqual(d2.events.map(renderSwarmBoardEvent), ['#2 lead (w2) -> b: follow'])
    assert.deepEqual(b.readDeltaSince(0).events[0], d1.events[0])
    assert.throws(() => ((d1.events[0] as { text: string }).text = 'mutated'))
    assert.deepEqual(b.readDeltaSince(b.head).events, [], 'a cursor at the head is an empty delta')
    assert.throws(
      () => b.readDeltaSince(b.head + 1),
      RangeError,
      'a cursor past the head is a caller bug',
    )
    assert.throws(() => b.readDeltaSince(-1), RangeError)

    const c = b.markConfirmed({
      kind: 'floor',
      workerId: 'w1',
      oracle: 'o',
      receiptId: 'rcpt-9',
      operationKey: 's',
    })
    assert.ok(c)
    const dupKey = {
      kind: 'floor' as const,
      workerId: 'w2',
      oracle: 'o',
      receiptId: 'rcpt-10',
      operationKey: 's',
    }
    assert.equal(b.markConfirmed(dupKey), null, 'same oracle + operation key')
    const dupReceipt = {
      kind: 'floor' as const,
      workerId: 'w2',
      oracle: 'idor',
      receiptId: 'rcpt-9',
      operationKey: 'other',
    }
    assert.equal(b.markConfirmed(dupReceipt), null, 'same receipt, other alias')
    assert.throws(
      () =>
        b.markConfirmed({
          kind: 'floor',
          workerId: 'w2',
          oracle: 'o',
          receiptId: '',
          operationKey: null,
        }),
      /receipt id is required/,
    )
    assert.equal(b.confirmedCount, 1)
    // Siblings cite the kernel receipt from the rendered board event.
    assert.equal(renderSwarmBoardEvent(c), `#${c.seq} confirmed o on s by w1 (receipt rcpt-9)`)
    assert.equal(renderSwarmBoardEvent(d1.events[0]!), '#1 note (w1) f1')
    b.dispose()
    assert.throws(() => b.postNote('w1', 'late'), /dispose/)
  })

  it('cuts board text only at the registered ceiling and reports every cut', () => {
    const cuts: number[] = []
    const b = new SwarmBoard(n => void cuts.push(n))
    const text = (e: ReturnType<SwarmBoard['postNote']>): string =>
      e.kind === 'note' ? e.text : assert.fail(e.kind)
    const exact = text(b.postNote('w1', 'x'.repeat(SWARM_BOARD_ENTRY_TEXT_MAX_BYTES)))
    assert.equal(exact.length, SWARM_BOARD_ENTRY_TEXT_MAX_BYTES, 'at the ceiling: never cut')
    assert.deepEqual(cuts, [])
    const e = text(b.postNote('w1', 'y'.repeat(SWARM_BOARD_ENTRY_TEXT_MAX_BYTES + 10)))
    assert.deepEqual(cuts, [10])
    assert.ok(e.startsWith('y'.repeat(SWARM_BOARD_ENTRY_TEXT_MAX_BYTES)))
    assert.ok(e.endsWith('[10 bytes omitted at the board entry ceiling]'))
    b.postNote('w1', 'short')
    assert.equal(cuts.length, 1)
    b.dispose()
  })

  it('renders sandbox spill fields instead of dropping them', () => {
    const text = renderSandboxResult({
      exitCode: 0,
      stdout: '',
      stderr: '',
      truncated: true,
      totalBytes: 123_456,
      head: 'HEAD-SLICE',
      tail: 'TAIL-SLICE',
      outputPath: '/scratch/out-1.txt',
      spillTruncated: true,
      signal: null,
    })
    const needles = ['HEAD-SLICE', 'TAIL-SLICE', '/scratch/out-1.txt', '123456', 'disk ceiling']
    for (const needle of needles) assert.ok(text.includes(needle), needle)
    assert.equal(renderSandboxResult({ exitCode: 0, stdout: 'ok', stderr: '' }), 'ok')
    const killed = renderSandboxResult({
      exitCode: 137,
      stdout: 'partial',
      stderr: 'boom',
      timedOut: true,
      signal: 'SIGKILL',
    })
    assert.equal(killed, 'partial\n[stderr]\nboom\n[timed out]\n[terminated by SIGKILL]')
  })

  it('splits command lines with POSIX-style quoting', () => {
    assert.deepEqual(splitCommandLine(`kovo-board lead 'a b' "/x \\"y\\""`), [
      'kovo-board',
      'lead',
      'a b',
      '/x "y"',
    ])
    assert.deepEqual(splitCommandLine(`a\\ b '' c`), ['a b', '', 'c'])
    assert.deepEqual(splitCommandLine('   '), [])
    assert.equal(splitCommandLine(`echo 'open`), null)
    assert.equal(splitCommandLine(`echo "open`), null)
  })

  it('classifies bola as AuthZ and script custody families as non-AuthZ', () => {
    // Unknown ids are never non-AuthZ (fail closed toward the AuthZ tally).
    for (const o of ['bola', 'tenancy_canary', 'definitely_not_an_oracle'])
      assert.equal(isSwarmNonAuthzOracle(o), false, o)
    for (const o of ['sqli_boolean', 'query_differential', 'compute_expr'])
      assert.equal(isSwarmNonAuthzOracle(o), true, o)
  })
})

// ---- The shared worker ----

describe('runMinimalCodingWorker (shared by the Root session and every sub-worker)', () => {
  const baseOpts = (
    llm: SwarmLlmPort,
    f: ReturnType<typeof fakeRuntime>,
    extra: { contextWindow?: number } = {},
  ) => ({
    rt: f.rt,
    llm,
    board: factBoundBoard().board,
    ledger: createSwarmRunLedger(),
    workerId: 'w1',
    area: 'repo:svc/api',
    target: TARGET,
    sessionId: 's-w1',
    scratchDir: join(freshScratch(), 'w1'),
    signal: new AbortController().signal,
    admitTurn: () => true,
    contextWindow: 32_000,
    toolOutputMaxBytes: 16_384,
    role: { kind: 'child', mode: 'verify', brief: '' } as const,
    ...extra,
  })

  /** The tool results the worker appended after its first turn (exit header kept). */
  const firstTurnTools = (calls: readonly Call[], n: number): string[] =>
    calls[1]!.snapshot.slice(-n).map(m => (JSON.parse(m) as { content: string }).content)

  it('rejects malformed tool arguments instead of falling back to {}', async () => {
    const llm = scriptedLlm(c =>
      c.idx === 0
        ? {
            ...resp('bad'),
            toolCalls: [rawBash('x', '{not json'), rawBash('y', '{}')],
            finishReason: 'tool_calls',
          }
        : resp('done'),
    )
    const f = fakeRuntime(llm.port)
    const r = await runMinimalCodingWorker(baseOpts(llm.port, f))
    assert.equal(r.stopReason, 'finished')
    const [garbled, empty] = firstTurnTools(llm.calls, 2)
    for (const t of [garbled, empty])
      assert.equal(t, 'exit=2\nbash: arguments must be a JSON object with a string "command"')
    assert.equal(f.counters.get('coding_swarm_minimal.tool.malformed_args'), 2)
    assert.equal(f.sends.length + f.exploreScripts.length + f.proofScripts.length, 0)
  })

  it('rejects non-string stdin and script-less / unknown --from proofs as invalid_args (never runs them)', async () => {
    const llm = scriptedLlm(c => {
      if (c.idx > 0) return resp('done')
      const r = resp('bad', [
        { command: 'kovo-run --prove bola --op getUser' },
        { command: 'kovo-run --prove bola --from r9' },
        { command: 'kovo-run --mode read', stdin: 'x' },
      ])
      const stdinObj = JSON.stringify({ command: 'kovo-run --prove bola', stdin: { s: 1 } })
      return { ...r, toolCalls: [...r.toolCalls, rawBash('stdin-obj', stdinObj)] }
    })
    const f = fakeRuntime(llm.port)
    await runMinimalCodingWorker(baseOpts(llm.port, f))
    const expected = [
      'exit=2\n{\n  "confirmed": false,\n  "oracle": "bola",\n  "usageError": "provide the proof script',
      'exit=2\n{\n  "confirmed": false,\n  "oracle": "bola",\n  "usageError": "unknown explore script \'r9\'',
      'exit=2\nkovo-run: --mode is only valid with --prove',
      'exit=2\nbash: invalid_args: "stdin" must be a string',
    ]
    firstTurnTools(llm.calls, 4).forEach((t, i) => assert.ok(t.startsWith(expected[i]!), t))
    assert.equal(f.proves.length + f.proofScripts.length + f.exploreScripts.length, 0, 'never run')
    assert.equal(f.counters.get('coding_swarm_minimal.tool.invalid_args'), 3)
    assert.equal(f.counters.get('coding_swarm_minimal.kovo_run.from_missing'), 1)
  })

  it('publishes the raw observed surface into the run-shared plane and cites it in the opening', async () => {
    const llm = scriptedLlm(() => resp('done'))
    const f = fakeRuntime(llm.port, {
      vault: {
        listTemplates: () => [{ method: 'GET', pathTemplate: '/api/items/{id}' }],
        listConcreteGets: () => [],
        roleDenialCount: () => 1,
      },
      surface: {
        read: () => ({
          templates: [{ method: 'POST', pathTemplate: '/api/items', sources: ['captured'] }],
          roleDenials: [
            {
              method: 'GET',
              path: '/api/admin',
              allowedPersona: 'admin',
              deniedPersona: 'alice',
              deniedStatus: 403,
            },
          ],
          priorityHints: { variantLeads: [] },
          repoTree: null,
        }),
      },
    })
    const opts = baseOpts(llm.port, f)
    assert.equal((await runMinimalCodingWorker(opts)).stopReason, 'finished')
    const file = join(opts.scratchDir, 'shared', 'observed-surface.jsonl')
    const lines = readFileSync(file, 'utf8')
      .trimEnd()
      .split('\n')
      .map(l => JSON.parse(l) as Record<string, unknown>)
    assert.deepEqual(
      lines.map(l => `${l.source} ${l.method} ${l.pathTemplate ?? l.path}`),
      ['wire GET /api/items/{id}', 'surface POST /api/items', 'role_denial GET /api/admin'],
    )
    assert.equal(f.counters.get('coding_swarm_minimal.surface.observed_lines_published'), 3)
    const opening = (JSON.parse(llm.calls[0]!.snapshot[1]!) as { content: string }).content
    assert.ok(opening.includes(`Observed surface: 3 raw JSON line(s) at ${file}`), opening)
    assert.ok(
      opening.includes(`${join(opts.scratchDir, 'shared')} — observed-surface.jsonl`),
      opening,
    )
    assert.ok(opening.includes('Board (#1..#0, sibling events):'), opening)
    assert.ok(!opening.includes('Advisory Surface Map'), 'the advisory map is retired')
    assert.ok(
      !existsSync(join(opts.scratchDir, 'surface.jsonl')),
      'no legacy per-worker surface.jsonl',
    )
  })

  it('checkpoints into a fresh session only at 80% of the real context window', async () => {
    // Window 10_000: 7_000 + 5 reported tokens stays below the 8_000 threshold; 8_500 + 5 crosses it.
    const llm = scriptedLlm(c =>
      c.idx === 0
        ? resp('first', [{ command: 'kovo-board fact seen' }], { inputTokens: 7_000 })
        : c.idx === 1
          ? resp('second', [{ command: 'ls' }], { inputTokens: 8_500 })
          : resp('done'),
    )
    const f = fakeRuntime(llm.port)
    const opts = baseOpts(llm.port, f, { contextWindow: 10_000 })
    const r = await runMinimalCodingWorker(opts)
    assert.equal(r.stopReason, 'finished')
    assert.equal(r.checkpointResets, 1)
    assert.equal(f.counters.get('coding_swarm_minimal.checkpoint_reset'), 1)
    const cp = join(opts.scratchDir, 'checkpoints', 'r1.md')
    assert.ok(existsSync(cp))
    assert.ok(readFileSync(cp, 'utf8').includes('My board events:\n#1 fact (w1) seen'))
    assert.deepEqual(
      llm.calls.map(c => `${c.id}#${c.turn}`),
      ['w1#0', 'w1#1', 'w1.r1#0'],
      'the reset opens a NEW provider conversation',
    )
    // Calls 0-1 are one append-only session; call 2 is a fresh session with the same system prompt.
    const [first, second] = [llm.calls[0]!.snapshot, llm.calls[1]!.snapshot]
    assert.ok(second.length > first.length)
    assert.deepEqual(second.slice(0, first.length), first, 'append-only within one session')
    const fresh = llm.calls[2]!.snapshot
    assert.equal(fresh.length, 3, 'system prompt + checkpoint brief + resume facts')
    assert.equal(fresh[0], llm.calls[0]!.snapshot[0])
    assert.ok(fresh[1]!.includes('Resuming from checkpoint 1'))
    assert.ok(fresh[2]!.includes('"[host progress] checkpoint 1 · latest_round none · '))
  })

  it('resets reactively into a fresh session when the provider rejects the context window', async () => {
    // Usage stays far below the proactive threshold; the provider still rejects turn 1 (e.g. parallel tool outputs).
    const overflow = () =>
      new ProviderFailureError('ctx', { kind: 'context_overflow', status: 400 })
    const llm = scriptedLlm(c =>
      c.idx === 0
        ? resp('first', [{ command: 'kovo-board fact seen' }])
        : c.idx === 1
          ? overflow()
          : resp('done'),
    )
    const f = fakeRuntime(llm.port)
    const opts = baseOpts(llm.port, f)
    const r = await runMinimalCodingWorker(opts)
    assert.equal(r.stopReason, 'finished')
    assert.equal(r.checkpointResets, 1)
    assert.equal(r.turns, 2, 'the rejected request is not a served turn')
    assert.equal(f.counters.get('coding_swarm_minimal.checkpoint_reset'), 1)
    assert.equal(
      f.counters.get('coding_swarm_minimal.checkpoint_reset.reactive_context_overflow'),
      1,
    )
    assert.deepEqual(
      llm.calls.map(c => `${c.id}#${c.turn}`),
      ['w1#0', 'w1#1', 'w1.r1#0'],
    )
    const fresh = llm.calls[2]!.snapshot
    assert.equal(
      fresh.length,
      3,
      'fresh session: system prompt + checkpoint brief + resume facts, no rejected history',
    )
    assert.equal(fresh[0], llm.calls[0]!.snapshot[0])
    assert.ok(fresh[1]!.includes('Resuming from checkpoint 1'))
    assert.ok(fresh[2]!.includes('"[host progress] checkpoint 1 · '))
    assert.ok(readFileSync(join(opts.scratchDir, 'checkpoints', 'r1.md'), 'utf8').includes('seen'))

    // A fresh session that still overflows has nothing left to shed: fail fast, never a reset loop.
    const stuck = scriptedLlm(() => overflow())
    const g = fakeRuntime(stuck.port)
    await assert.rejects(runMinimalCodingWorker(baseOpts(stuck.port, g)), ProviderFailureError)
    assert.equal(stuck.calls.length, 1)
  })
})

// ---- The production engine ----

describe('codingSwarmEngine: floor + agentic scoring', () => {
  it('scores one evidence set ONCE across floor + agentic, whatever oracle alias proves it', async () => {
    // Adversarial kernel: echoes the caller's alias spelling; the receipt is canonical over sorted evidence refs, and
    // every `kovo-run --prove` script settles the same two exchanges (the floor's ex-1 + ex-2) whatever alias it names.
    const canonical = { confirmed: true, round: 2, receiptId: 'run:ex-1+ex-2' } as const
    const aliasKernel = (floorConfirms: boolean): MinimalSwarmRuntime['kernel'] =>
      testKernelPort({
        prove: async input => {
          const isFloor = input.hypothesis.startsWith('persona differential')
          if (isFloor && !floorConfirms)
            return { confirmed: false, oracle: input.oracle, reasonCode: 'insufficient_evidence' }
          const receiptId = `run:${[...input.evidenceRefs].sort().join('+')}`
          return { confirmed: true, oracle: input.oracle, reasonCode: 'confirmed', receiptId }
        },
        runProofScript: async ({ oracle }) => ({ ...canonical, oracle }),
        listOracles: () => ['bola'],
      })
    for (const floorConfirms of [true, false]) {
      const llm = scriptedLlm(c =>
        c.turn === 0
          ? resp('alias re-proves', [
              { command: `kovo-run --prove bola --op "a ${c.id}"`, stdin: 'proof' },
              { command: `kovo-run --prove idor --op "b ${c.id}"`, stdin: 'proof' },
              { command: `kovo-run --prove tenancy_canary --op "c ${c.id}"`, stdin: 'proof' },
            ])
          : finishScan(),
      )
      const f = fakeRuntime(llm.port, { kernel: aliasKernel(floorConfirms) })
      const r = await runEngine(f.rt)
      const label = `floorConfirms=${floorConfirms}`
      assert.equal(r.confirmedCount, 1, label)
      assert.deepEqual(Object.keys(r.confirmedByOracle), ['bola'], label)
      // Floor confirmed: all three worker aliases are duplicates; else the first confirms and the other two are.
      const dupes = f.counters.get('coding_swarm_minimal.confirmed.duplicate')
      assert.equal(dupes, floorConfirms ? 3 : 2, label)
      assert.equal(f.counters.get('coding_swarm_minimal.confirmed'), floorConfirms ? undefined : 1)
      assert.equal(
        f.counters.get('coding_swarm.floor.prove.confirmed'),
        floorConfirms ? 1 : undefined,
      )
      assert.equal(f.counters.get('coding_swarm.stop.finished'), 1, `${label}: ledger == board`)
    }
  })

  it('agentic strictly dominates --no-llm on the same target (Harness Law 6); floor receipts reach workers', async () => {
    const run = async (withLlm: boolean) => {
      const llm = scriptedLlm(c =>
        c.turn === 0
          ? resp('probe', [
              { command: 'kovo-run', stdin: getScript(['alice', `/api/${c.id}`]) },
              // Re-proving the floor's op is deduplicated on the board, never double-scored.
              { command: 'kovo-run --prove bola --op "GET /" --from r1' },
              // A genuinely new operation proven from the same explore round scores once.
              { command: `kovo-run --prove bola --op "GET /api/${c.id}" --from r1` },
            ])
          : finishScan(),
      )
      const proves: RuntimeProveInput[] = []
      const f = fakeRuntime(withLlm ? llm.port : null)
      // Floor kernel: confirms the cross-persona differential with a host receipt; the fake prove host keeps serving.
      Object.assign(f.rt.kernel, {
        prove: async (input: RuntimeProveInput) => {
          proves.push(input)
          const receiptId = `floor-r-${proves.length}`
          return { confirmed: true, oracle: input.oracle, reasonCode: 'confirmed', receiptId }
        },
      })
      const result = await runEngine(f.rt)
      return { result, llm, f, proves }
    }
    const floorOnly = await run(false)
    const agentic = await run(true)
    const n = floorOnly.result
    const a = agentic.result

    // The `--no-llm` floor: per-persona sends at the seed path and one kernel differential.
    assert.deepEqual(floorOnly.f.sends, [`alice GET ${TARGET}/`, `anonymous GET ${TARGET}/`])
    assert.deepEqual(floorOnly.proves[0]!.evidenceRefs, ['ex-1', 'ex-2'])
    assert.deepEqual([n.confirmedCount, n.distinct2xxOps, n.turnsUsed], [1, 1, 0])
    assert.equal(floorOnly.llm.calls.length, 0)

    // confirmed(agentic) > confirmed(--no-llm), never at the cost of any per-oracle floor confirmation.
    assert.ok(a.confirmedCount > n.confirmedCount, `${a.confirmedCount} > ${n.confirmedCount}`)
    assert.ok(a.distinct2xxOps > n.distinct2xxOps)
    assert.ok(a.turnsUsed > n.turnsUsed)
    for (const [oracle, k] of Object.entries(n.confirmedByOracle))
      assert.ok((a.confirmedByOracle[oracle] ?? 0) >= k, oracle)
    assert.equal(a.confirmedCount, 2, 'floor op + the new op; the floor re-prove is a duplicate')
    assert.equal(agentic.f.counters.get('coding_swarm_minimal.confirmed.duplicate'), 1)
    assert.equal(agentic.f.proofScripts.length, 2)
    assert.ok(
      agentic.f.proofScripts.every(p => p.script === getScript(['alice', '/api/coordinator'])),
    )
    // The worker's opening turn shows the floor confirmation with its citable receipt + the floor summary fact.
    const opening = (JSON.parse(agentic.llm.calls[0]!.snapshot[1]!) as { content: string }).content
    const cited = 'confirmed bola on GET / by floor (receipt floor-r-1)'
    assert.ok(opening.includes(cited), opening)
    assert.ok(
      opening.includes('Run-shared plane (read-only, the same for every worker): '),
      opening,
    )
    const summary = 'deterministic floor: 1 GET op(s) (0 concrete) probed'
    assert.ok(opening.includes(`${summary}, 1 kernel differential(s), 1 confirmed`), opening)
  })
})
