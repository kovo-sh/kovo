import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import { createKovoScanRuntime } from '../src/server/app/kovo-scan-runtime-adapter.ts'
import type {
  ProofScriptInput,
  RuntimeProveInput,
  RuntimeTranscriptTurn,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { isAuthzVerifyFindingOracle } from '../src/server/engine/tools/verify-finding.ts'
import { SWARM_BOARD_ENTRY_TEXT_MAX_BYTES } from '../src/server/core/budgets/run-safety-budgets-swarm.ts'
import { MinimalSwarmBoard } from '../src/server/experiments/coding-swarm-minimal/board.ts'
import { codingSwarmMinimalEngine } from '../src/server/experiments/coding-swarm-minimal/index.ts'
import {
  createSwarmRunLedger,
  renderSandboxResult,
  runMinimalCodingWorker,
  splitCommandLine,
} from '../src/server/experiments/coding-swarm-minimal/worker-loop.ts'
import type {
  MinimalSwarmRuntime,
  SwarmLlmPort,
  SwarmLlmRequest,
  SwarmLlmResponse,
} from '../src/server/experiments/coding-swarm-minimal/worker-loop.ts'

const TARGET = 'http://app.test'
const scratchDirs: string[] = []
const freshScratch = (): string => {
  const d = mkdtempSync(join(tmpdir(), 'csm-test-'))
  scratchDirs.push(d)
  return d
}
after(() => {
  for (const d of scratchDirs) rmSync(d, { recursive: true, force: true })
})

// ---- Mock LLM ----

interface Call {
  readonly workerId: string
  readonly area: string
  readonly idx: number
  readonly snapshot: readonly string[]
  readonly req: SwarmLlmRequest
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

function mockLlm(step: Step, opts: { delayMs?: number } = {}) {
  const calls: Call[] = []
  let inflight = 0
  let maxInflight = 0
  const port: SwarmLlmPort = {
    model: 'mock',
    calls: () => calls.length,
    spendUsd: () => 0,
    async complete(req) {
      const user = req.messages.find(m => m.role === 'user')?.content ?? ''
      const workerId = /Worker id: (\S+)/.exec(user)?.[1] ?? '?'
      const area = /Your area lease: (\S+)/.exec(user)?.[1] ?? '?'
      const idx = calls.filter(c => c.workerId === workerId).length
      // Serialize at call time: the byte-exact view the provider would cache against.
      const call: Call = {
        workerId,
        area,
        idx,
        snapshot: req.messages.map(m => JSON.stringify(m)),
        req,
      }
      calls.push(call)
      inflight += 1
      maxInflight = Math.max(maxInflight, inflight)
      await new Promise(r => setTimeout(r, opts.delayMs ?? 5))
      inflight -= 1
      const out = step(call)
      if (out instanceof Error) throw out
      return out
    },
  }
  return { port, calls, maxInflight: () => maxInflight }
}

// ---- Fake runtime ----

const BIG = `HEAD-MARK\n${'x'.repeat(100_000)}\nTAIL-MARK`

function fakeRuntime(llm: SwarmLlmPort, over: Partial<MinimalSwarmRuntime> = {}) {
  const counters = new Map<string, number>()
  const transcript: RuntimeTranscriptTurn[] = []
  const sends: { persona: string; method: string; url: string }[] = []
  const proofScripts: ProofScriptInput[] = []
  const proves: RuntimeProveInput[] = []
  let flushes = 0
  const files = ['svc/api/users.ts', 'svc/api/big.txt', 'svc/web/index.ts', 'svc/jobs/run.ts']
  const rt: MinimalSwarmRuntime = {
    allowedOrigins: [TARGET],
    llm,
    personas: [
      { id: 'alice', authenticated: true },
      { id: 'anonymous', authenticated: false },
    ],
    broker: {
      send: async (persona, req) => {
        sends.push({ persona, method: req.method, url: req.url })
        return {
          status: 200,
          headers: { 'x-kovo-exchange-id': `ex-${sends.length}` },
          body: '{"ok":true}',
        }
      },
      factLogCount: () => sends.length,
    },
    kernel: {
      prove: async input => {
        proves.push(input)
        return { confirmed: false, oracle: input.oracle, reasonCode: 'insufficient_evidence' }
      },
      listOracles: () => ['bola'],
      runProofScript: async input => {
        proofScripts.push(input)
        return {
          confirmed: true,
          oracle: input.oracle,
          round: 2,
          receiptId: `r-${proofScripts.length}`,
          receipt: { round1: null, round2: null },
        }
      },
    },
    vault: { listTemplates: () => [], roleDenialCount: () => 0 },
    browser: { navigate: async () => ({ status: 200 }) },
    repo: {
      rootDir: '/repo',
      readSlice: async (p, s, e) => {
        const body = p === 'svc/api/big.txt' ? BIG : `// ${p}\nexport const x = 1`
        return body
          .split('\n')
          .slice(s - 1, e)
          .join('\n')
      },
      listFiles: async () => files,
    },
    transcript: {
      recordTurn: t => void transcript.push(t),
      flush: async () => void (flushes += 1),
    },
    telemetry: {
      recordCounter: (n, d = 1) => void counters.set(n, (counters.get(n) ?? 0) + d),
      spendUsd: () => 0,
      elapsedSec: () => 1,
    },
    surface: { read: () => null },
    ...over,
  }
  return { rt, counters, transcript, sends, proofScripts, proves, flushes: () => flushes }
}

function assertAppendOnly(calls: readonly Call[]): void {
  const byWorker = new Map<string, Call[]>()
  for (const c of calls) byWorker.set(c.workerId, [...(byWorker.get(c.workerId) ?? []), c])
  for (const [w, cs] of byWorker) {
    for (let i = 1; i < cs.length; i++) {
      const prev = cs[i - 1]!.snapshot
      const next = cs[i]!.snapshot
      assert.ok(next.length > prev.length, `${w}: call ${i} must strictly extend the history`)
      for (let j = 0; j < prev.length; j++) {
        assert.equal(
          next[j],
          prev[j],
          `${w}: message ${j} rewritten between calls ${i - 1} and ${i}`,
        )
      }
    }
  }
}

// ---- Tests ----

describe('MinimalSwarmBoard', () => {
  it('leases areas exclusively and serves immutable sequence deltas', () => {
    const b = new MinimalSwarmBoard(() => assert.fail('no truncation expected'))
    assert.equal(b.claimArea('w1', 'a'), true)
    assert.equal(b.claimArea('w2', 'a'), false)
    assert.equal(b.claimArea('w1', 'a'), true)
    b.releaseArea('w2', 'a')
    assert.equal(b.leaseOwner('a'), 'w1')
    b.releaseArea('w1', 'a')
    assert.equal(b.claimArea('w2', 'a'), true)

    b.postFact('w1', 'a', 'f1')
    const d1 = b.snapshotDelta(0)
    b.postLead('w2', 'a', 'b', 'follow')
    const d2 = b.snapshotDelta(d1.seq)
    assert.deepEqual(
      d2.entries.map(e => e.seq),
      [2],
    )
    assert.equal(d2.entries[0]!.targetArea, 'b')
    assert.deepEqual(b.snapshotDelta(0).entries[0], d1.entries[0])
    assert.throws(() => ((d1.entries[0] as { text: string }).text = 'mutated'))

    assert.ok(b.markConfirmed('w1', 'a', { oracle: 'o', subject: 's' }))
    assert.equal(b.markConfirmed('w2', 'b', { oracle: 'o', subject: 's' }), null)
    assert.equal(b.confirmations().length, 1)
    b.dispose()
    assert.throws(() => b.postFact('w1', 'a', 'late'), /dispose/)
  })

  it('cuts board text only at the registered ceiling and reports every cut', () => {
    const cuts: number[] = []
    const b = new MinimalSwarmBoard(n => void cuts.push(n))
    const long = 'y'.repeat(SWARM_BOARD_ENTRY_TEXT_MAX_BYTES + 10)
    const e = b.postFact('w1', 'a', long)
    assert.deepEqual(cuts, [10])
    assert.ok(e.text.includes('[10 bytes omitted at the board entry ceiling]'))
    b.postFact('w1', 'a', 'short')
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
    for (const needle of [
      'HEAD-SLICE',
      'TAIL-SLICE',
      '/scratch/out-1.txt',
      '123456',
      'disk ceiling',
    ])
      assert.ok(text.includes(needle), needle)
    assert.equal(renderSandboxResult({ exitCode: 0, stdout: 'ok', stderr: '' }), 'ok')
  })

  it('splits command lines with POSIX-style quoting', () => {
    assert.deepEqual(splitCommandLine(`kovo-http --as 'a b' GET "/x \\"y\\""`), [
      'kovo-http',
      '--as',
      'a b',
      'GET',
      '/x "y"',
    ])
    assert.equal(splitCommandLine(`echo 'open`), null)
  })
})

describe('codingSwarmMinimalEngine', () => {
  it('ships a manifest matching the engine id and derives areas structurally', async () => {
    const manifest = JSON.parse(
      readFileSync(
        new URL('../src/server/experiments/coding-swarm-minimal/EXPERIMENT.json', import.meta.url),
        'utf8',
      ),
    ) as { id: string }
    assert.equal(manifest.id, codingSwarmMinimalEngine.id)
    assert.equal(codingSwarmMinimalEngine.experimental, true)

    const areasFor = async (over: Partial<MinimalSwarmRuntime>): Promise<string[]> => {
      const llm = mockLlm(() => resp('done'))
      await codingSwarmMinimalEngine.run(fakeRuntime(llm.port, over).rt, {
        target: TARGET,
        budgetUsd: 1,
      })
      return llm.calls.map(c => c.area).sort()
    }
    const repo = (files: string[]): MinimalSwarmRuntime['repo'] => ({
      rootDir: '/r',
      readSlice: async () => '',
      listFiles: async () => files,
    })
    assert.deepEqual(await areasFor({ repo: repo(['svc/api/a.ts', 'svc/web/b.ts', 'svc/c.ts']) }), [
      'repo:svc',
      'repo:svc/api',
      'repo:svc/web',
    ])
    assert.deepEqual(await areasFor({ repo: repo(['a/b/c/d.ts']) }), ['repo:a/b/c'])
    const templates = [
      { method: 'GET', pathTemplate: '/{tenant}/orders/{id}' },
      { method: 'GET', pathTemplate: '/users' },
    ]
    const vault = { listTemplates: () => templates, roleDenialCount: () => 0 }
    assert.deepEqual(await areasFor({ repo: null, vault }), ['http:/orders', 'http:/users'])
    assert.deepEqual(await areasFor({ repo: null }), [`origin:${TARGET}`])
  })

  it('runs concurrent area-leased workers, append-only histories, spills, and kernel-only confirmations', async () => {
    // Spill-before-append: the file must already hold the full output when the preview reaches the model.
    const spillSeen: { path: string; content: string; onDisk: string }[] = []
    const llm = mockLlm(
      c => {
        const lead =
          c.area === 'repo:svc/web'
            ? [{ command: 'kovo-board lead repo:svc/extra worth a look' }]
            : []
        switch (c.idx) {
          case 0:
            return resp('start', [
              { command: `kovo-board fact '${c.area} mapped'` },
              { command: 'ls' },
              ...lead,
            ])
          case 1:
            return resp('probe', [{ command: `kovo-http GET /api/${c.workerId}` }])
          case 2:
            return resp('read', [{ command: 'cat svc/api/big.txt' }])
          case 3: {
            const msg = c.snapshot
              .map(s => JSON.parse(s) as { role: string; content: string })
              .find(m => m.role === 'tool' && m.content.includes('spilled to'))
            if (msg) {
              const path = /spilled to (\S+)\)/.exec(msg.content)![1]!
              spillSeen.push({ path, content: msg.content, onDisk: readFileSync(path, 'utf8') })
            }
            return c.area === 'repo:svc/extra'
              ? resp('I confirmed a critical finding myself.')
              : resp('prove', [
                  {
                    command: `kovo-prove bola --op "op ${c.area}"`,
                    stdin: 'proof-script-placeholder',
                  },
                  { command: 'kovo-prove bola --hypothesis h --ref ex-1' },
                ])
          }
          default:
            return resp('done')
        }
      },
      { delayMs: 15 },
    )
    const f = fakeRuntime(llm.port)
    {
      const result = await codingSwarmMinimalEngine.run(f.rt, { target: TARGET, budgetUsd: 1 })

      // Concurrency without lease collisions: one worker per area, lead-spawned area included.
      const areaOwners = new Map<string, Set<string>>()
      for (const c of llm.calls)
        areaOwners.set(c.area, (areaOwners.get(c.area) ?? new Set()).add(c.workerId))
      assert.deepEqual([...areaOwners.keys()].sort(), [
        'repo:svc/api',
        'repo:svc/extra',
        'repo:svc/jobs',
        'repo:svc/web',
      ])
      for (const owners of areaOwners.values()) assert.equal(owners.size, 1)
      assert.ok(llm.maxInflight() > 1, 'workers must overlap')
      assert.equal(f.counters.get('coding_swarm_minimal.lease.collision'), undefined)
      assert.equal(f.counters.get('coding_swarm_minimal.areas.from_lead'), 1)

      // Byte-identical prefix; one shared system prompt for every worker.
      assertAppendOnly(llm.calls)
      assert.equal(new Set(llm.calls.map(c => c.snapshot[0])).size, 1)
      assert.ok(llm.calls.every(c => !('maxOutputTokens' in c.req)))

      // Large stdout spilled to disk BEFORE append; preview keeps head + tail + path.
      assert.equal(spillSeen.length, 4)
      for (const sp of spillSeen) {
        const [outputsDir, file] = sp.path.split('/').slice(-2)
        assert.ok(outputsDir === 'outputs' && file!.startsWith('turn-') && file!.endsWith('.txt'))
        assert.equal(sp.onDisk, BIG)
        assert.ok(sp.content.includes('HEAD-MARK') && sp.content.includes('TAIL-MARK'))
        assert.ok(Buffer.byteLength(sp.content) < BIG.length / 4)
        // Run-scoped scratch is disposed deterministically at run end.
        assert.equal(existsSync(sp.path), false)
      }

      // Confirmations only via rt.kernel; self-assertion counts for nothing; failed proves don't count.
      assert.equal(f.proofScripts.length, 3)
      assert.equal(f.proves.length, 3)
      assert.equal(result.confirmedCount, 3)
      assert.deepEqual(result.confirmedByOracle, { bola: 3 })
      assert.equal(result.nonAuthzConfirmedCount, isAuthzVerifyFindingOracle('bola') ? 0 : 3)

      // Broker traffic + durable transcripts.
      assert.equal(f.sends.length, 4)
      assert.ok(f.sends.every(s => s.persona === 'alice' && s.url.startsWith(`${TARGET}/api/`)))
      assert.equal(result.distinct2xxOps, 4)
      assert.equal(result.twoXxRate, 1)
      assert.equal(result.turnsUsed, llm.calls.length)
      assert.ok(result.turnsUsed > 0 && f.transcript.length > 0)
      assert.ok(f.transcript.some(t => t.role === 'tool' && t.toolName === 'bash'))
      assert.equal(f.flushes(), 1)
    }
  })

  it('stops at the operator turn budget and reports the explicit no-LLM zero floor', async () => {
    const llm = mockLlm(() => resp('loop', [{ command: 'ls' }]))
    const f = fakeRuntime(llm.port)
    const result = await codingSwarmMinimalEngine.run(f.rt, {
      target: TARGET,
      budgetUsd: 1,
      maxTurns: 5,
    })
    assert.equal(result.turnsUsed, 5)
    assert.equal(f.counters.get('coding_swarm_minimal.stop.turn_budget'), 1)

    const none = fakeRuntime(llm.port, { llm: null })
    const zero = await codingSwarmMinimalEngine.run(none.rt, { target: TARGET, budgetUsd: 1 })
    assert.equal(zero.turnsUsed, 0)
    assert.equal(none.counters.get('coding_swarm_minimal.skipped.no_llm'), 1)
  })

  it('fails the whole run closed when any single worker fails (no partial scored result)', async () => {
    const llm = mockLlm(c =>
      c.area === 'repo:svc/web'
        ? new Error('provider rejected request')
        : resp('loop', [{ command: 'ls' }]),
    )
    const f = fakeRuntime(llm.port)
    await assert.rejects(
      codingSwarmMinimalEngine.run(f.rt, { target: TARGET, budgetUsd: 1, maxTurns: 50 }),
      (err: unknown) => err instanceof AggregateError && /1 worker\(s\) failed/.test(err.message),
    )
    assert.equal(f.counters.get('coding_swarm_minimal.worker.failed'), 1)
    assert.equal(f.counters.get('coding_swarm_minimal.stop.worker_failed'), 1)
    assert.equal(f.flushes(), 1)
  })

  it('drives kovo-http through the hosted runtime broker (structural port compatibility)', async () => {
    const seen: string[] = []
    const fetchImpl = (async (input: URL | string) => {
      seen.push(new URL(String(input)).pathname)
      return new Response('{"id":1}', {
        status: 200,
        headers: { 'content-type': 'application/json' },
      })
    }) as typeof fetch
    const llm = mockLlm(c =>
      c.idx === 0 ? resp('probe', [{ command: 'kovo-http GET /items/1' }]) : resp('done'),
    )
    const hosted = createKovoScanRuntime({
      target: TARGET,
      runId: 'run-csm',
      fetchImpl,
      llm: llm.port,
    })
    try {
      const rt: MinimalSwarmRuntime = hosted
      const result = await codingSwarmMinimalEngine.run(rt, { target: TARGET, budgetUsd: 1 })
      assert.deepEqual(seen, ['/items/1'])
      assert.equal(result.distinct2xxOps, 1)
      assert.equal(result.turnsUsed, 2)
    } finally {
      hosted.dispose()
    }
  })
})

describe('runMinimalCodingWorker', () => {
  const baseOpts = (llm: SwarmLlmPort, f: ReturnType<typeof fakeRuntime>, extra = {}) => ({
    rt: f.rt,
    llm,
    board: new MinimalSwarmBoard(() => {}),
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
    ...extra,
  })

  it('carries the host-minted kernel receiptId onto the board and the worker result', async () => {
    const llm = mockLlm(c =>
      c.idx === 0
        ? resp('prove', [{ command: 'kovo-prove bola --op getUser', stdin: 'proof-script-body' }])
        : resp('done'),
    )
    const f = fakeRuntime(llm.port)
    const opts = baseOpts(llm.port, f)
    const r = await runMinimalCodingWorker(opts)
    assert.deepEqual(r.confirmed, [{ oracle: 'bola', subject: 'getUser', receiptId: 'r-1' }])
    assert.equal(opts.board.confirmations()[0]!.receiptId, 'r-1')
  })

  it('does not retry LLM errors itself (the hosted port owns transient retry)', async () => {
    const timeout = Object.assign(new Error('timed out'), { name: 'TimeoutError' })
    const llm = mockLlm(() => timeout)
    await assert.rejects(
      runMinimalCodingWorker(baseOpts(llm.port, fakeRuntime(llm.port))),
      /timed out/,
    )
    assert.equal(llm.calls.length, 1)
  })

  it('fails fast on non-transient errors and stops cleanly on budget errors', async () => {
    const fatal = mockLlm(() => Object.assign(new Error('bad request'), { status: 400 }))
    await assert.rejects(
      runMinimalCodingWorker(baseOpts(fatal.port, fakeRuntime(fatal.port))),
      /bad request/,
    )
    const budget = mockLlm(() =>
      Object.assign(new Error('spent'), { name: 'LlmBudgetExceededError' }),
    )
    const r = await runMinimalCodingWorker(baseOpts(budget.port, fakeRuntime(budget.port)))
    assert.equal(r.stopReason, 'budget')
  })

  it('checkpoints into a fresh session only at 80% of the real context window', async () => {
    const llm = mockLlm(c =>
      c.idx === 0
        ? resp('first', [{ command: 'kovo-board fact seen' }], { inputTokens: 700 })
        : c.idx === 1
          ? resp('second', [{ command: 'ls' }], { inputTokens: 850 })
          : resp('done'),
    )
    const f = fakeRuntime(llm.port)
    const opts = baseOpts(llm.port, f, { contextWindow: 1_000 })
    const r = await runMinimalCodingWorker(opts)
    assert.equal(r.checkpointResets, 1)
    const cp = join(opts.scratchDir, 'checkpoint.md')
    assert.ok(existsSync(cp) && readFileSync(cp, 'utf8').includes('#1 fact: seen'))
    // Calls 0-1 are one append-only session; call 2 is a fresh session with the same system prompt.
    assertAppendOnly(llm.calls.slice(0, 2))
    const fresh = llm.calls[2]!.snapshot
    assert.equal(fresh.length, 2)
    assert.equal(fresh[0], llm.calls[0]!.snapshot[0])
    assert.ok(fresh[1]!.includes('Resuming from checkpoint'))
  })

  it('rejects malformed tool arguments instead of falling back to {}', async () => {
    const llm = mockLlm(c =>
      c.idx === 0
        ? {
            ...resp('bad'),
            toolCalls: [
              { id: 'x', type: 'function', function: { name: 'bash', arguments: '{not json' } },
            ],
          }
        : resp('done'),
    )
    const f = fakeRuntime(llm.port)
    await runMinimalCodingWorker(baseOpts(llm.port, f))
    const tool = JSON.parse(llm.calls[1]!.snapshot.at(-1)!) as { content: string }
    assert.ok(tool.content.includes('must be a JSON object'))
    assert.equal(f.counters.get('coding_swarm_minimal.tool.malformed_args'), 1)
  })
})
