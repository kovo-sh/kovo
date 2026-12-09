import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it, mock } from 'node:test'
import { createKovoScanRuntime } from '../src/server/app/kovo-scan-runtime-adapter.ts'
import {
  HostCompletionGate,
  HostCoverageLedger,
} from '../src/server/core/coverage/host-coverage-ledger.ts'
import { extractRouteFamily } from '../src/server/core/coverage/obligation-priority.ts'
import type {
  ExploreScriptInput,
  ProofScriptInput,
  RuntimeProveInput,
  RuntimeTranscriptTurn,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { SWARM_BOARD_ENTRY_TEXT_MAX_BYTES } from '../src/server/core/budgets/run-safety-budgets-swarm.ts'
import { MinimalSwarmBoard, renderBoardDelta } from '../src/server/engine/coding-swarm/board.ts'
import { resolveSwarmSessionBriefMaxBytes } from '../src/server/core/budgets/run-safety-budgets-llm.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/minimal-engine.ts'
import {
  CODING_SWARM_TOOLS,
  renderSandboxResult,
  splitCommandLine,
} from '../src/server/engine/coding-swarm/tool-surface.ts'
import { resolveRunWorkerConcurrency } from '../src/server/run-safety-budgets.ts'
import {
  createSwarmRunLedger,
  runMinimalCodingWorker,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import type {
  MinimalSwarmRuntime,
  SwarmLlmPort,
  SwarmLlmRequest,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'

import {
  CODING_SWARM_PROOF_API_PREAMBLE,
  isSwarmNonAuthzOracle,
} from '../src/server/engine/coding-swarm/swarm-floor.ts'
import { DEFAULT_PROVE_DIALECTS_CATALOG } from '../src/server/verify/coding-prove/index.ts'

const SCRIPT_SETTLED_ORACLES = [
  ...new Set(DEFAULT_PROVE_DIALECTS_CATALOG.dialects.map(d => d.oracle)),
]

const codingSwarmMinimalEngine = codingSwarmEngine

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

/** `kovo-run` explore script issuing one `kovo.get(persona, path)` per entry (the fake prove host's whole dialect). */
const getScript = (...reqs: readonly (readonly [string, string])[]): string =>
  reqs.map(([persona, path]) => `await kovo.get('${persona}', '${path}')`).join('\n')
const KOVO_GET_RE = /kovo\.get\('([^']+)', '([^']+)'\)/g

function fakeRuntime(llm: SwarmLlmPort, over: Partial<MinimalSwarmRuntime> = {}) {
  const counters = new Map<string, number>()
  const transcript: RuntimeTranscriptTurn[] = []
  const sends: { persona: string; method: string; url: string }[] = []
  const proofScripts: ProofScriptInput[] = []
  const exploreScripts: ExploreScriptInput[] = []
  const proves: RuntimeProveInput[] = []
  let flushes = 0
  const send = async (persona: string, req: { method: string; url: string }) => {
    sends.push({ persona, method: req.method, url: req.url })
    return {
      status: 200,
      headers: { 'x-kovo-exchange-id': `ex-${sends.length}` },
      body: '{"ok":true}',
    }
  }
  const files = ['svc/api/users.ts', 'svc/api/big.txt', 'svc/web/index.ts', 'svc/jobs/run.ts']
  const rt: MinimalSwarmRuntime = {
    allowedOrigins: [TARGET],
    llm,
    personas: [
      { id: 'alice', authenticated: true },
      { id: 'anonymous', authenticated: false },
    ],
    broker: { send, factLogCount: () => sends.length },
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
      // Zero-custody explore round: every `kovo.get` crosses the same broker and is reported back as an exchange.
      runExploreScript: async input => {
        exploreScripts.push(input)
        const exchanges = []
        for (const m of input.script.matchAll(KOVO_GET_RE)) {
          const res = await send(m[1]!, { method: 'GET', url: new URL(m[2]!, TARGET).href })
          const id = res.headers['x-kovo-exchange-id']
          const preview = res.body
          exchanges.push({
            exchangeId: id,
            persona: m[1]!,
            method: 'GET',
            path: m[2]!,
            status: res.status,
            bytes: preview.length,
            preview,
          })
        }
        return { ok: true, exitCode: 0 as const, consoleLines: [], notes: [], exchanges }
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
  return {
    rt,
    counters,
    transcript,
    sends,
    proofScripts,
    exploreScripts,
    proves,
    flushes: () => flushes,
  }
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

/** Pin the registered run worker concurrency override for one run (product default when omitted); restored after. */
async function withWorkerConcurrency<T>(
  workers: number | undefined,
  fn: () => Promise<T>,
): Promise<T> {
  const key = 'KOVO_WORKER_CONCURRENCY'
  const saved = process.env[key]
  if (workers === undefined) delete process.env[key]
  else process.env[key] = String(workers)
  try {
    return await fn()
  } finally {
    if (saved === undefined) delete process.env[key]
    else process.env[key] = saved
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
    assert.equal(b.claimArea('w2', 'a'), false, 'a non-owner release is a no-op')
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

    const c = b.markConfirmed('w1', 'a', { oracle: 'o', subject: 's', receiptId: 'rcpt-9' })
    assert.ok(c)
    assert.equal(
      b.markConfirmed('w2', 'b', { oracle: 'o', subject: 's', receiptId: 'rcpt-10' }),
      null,
    )
    assert.equal(b.confirmations().length, 1)
    // Siblings must be able to cite the kernel receipt from the rendered board.
    assert.ok(renderBoardDelta({ seq: c.seq, entries: [c] }, c.seq - 1).includes('receipt rcpt-9'))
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
    assert.deepEqual(splitCommandLine(`kovo-board lead 'a b' "/x \\"y\\""`), [
      'kovo-board',
      'lead',
      'a b',
      '/x "y"',
    ])
    assert.equal(splitCommandLine(`echo 'open`), null)
  })
})

describe('codingSwarmMinimalEngine', () => {
  it('is the graduated production engine (one bash tool) and derives areas structurally', async () => {
    assert.equal(codingSwarmMinimalEngine.id, 'coding-swarm-minimal')
    assert.notEqual(codingSwarmMinimalEngine.experimental, true)
    assert.deepEqual(
      CODING_SWARM_TOOLS.map(t => t.function.name),
      ['bash'],
    )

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
    // A Server Action whose opId rides beside the page path leases its own opId-aware area.
    const action = [{ method: 'POST', pathTemplate: '/page', opId: 'next-action:00ab' }]
    const actionVault = { listTemplates: () => action, roleDenialCount: () => 0 }
    assert.deepEqual(await areasFor({ repo: null, vault: actionVault }), ['http:/page#next-action'])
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
            return resp('probe', [
              { command: 'kovo-run', stdin: getScript(['alice', `/api/${c.workerId}`]) },
            ])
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
                    command: `kovo-run --prove bola --op "op ${c.area}"`,
                    stdin: 'proof-script-placeholder',
                  },
                  // Replays explore script r1 as a proof of the SAME op: a board duplicate, never re-scored.
                  { command: `kovo-run --prove bola --mode read --from r1 --op "op ${c.area}"` },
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
      // Floor: one differential prove for `GET /` (alice + anonymous both 2xx); workers add 3 more.
      assert.equal(f.proofScripts.length, 6)
      // `--from r1` replays the worker's own explore script text verbatim.
      const replayed = f.proofScripts.filter(p => p.mode === 'read').map(p => p.script)
      assert.equal(replayed.length, 3)
      for (const script of replayed) assert.ok(f.exploreScripts.some(e => e.script === script))
      assert.equal(f.proves.length, 1, 'only the deterministic floor uses single-hop prove')
      assert.equal(f.proves[0]!.opId, 'GET /')
      assert.equal(result.confirmedCount, 3)
      assert.equal(f.counters.get('coding_swarm_minimal.confirmed.duplicate'), 3)
      assert.equal(f.counters.get('coding_swarm_minimal.tool.kovo_run'), 4)
      assert.equal(f.counters.get('coding_swarm_minimal.tool.kovo_run_prove'), 6)
      assert.deepEqual(result.confirmedByOracle, { bola: 3 })
      // `bola` is the AuthZ differential oracle: it never counts toward the non-AuthZ tally.
      assert.equal(result.nonAuthzConfirmedCount, 0)

      // Durable transcripts.
      // Broker traffic: 2 floor sends (one per persona) + 4 worker sends.
      assert.equal(f.sends.length, 6)
      assert.deepEqual(
        f.sends.slice(0, 2).map(s => s.persona),
        ['alice', 'anonymous'],
      )
      const workerSends = f.sends.slice(2)
      assert.ok(workerSends.every(s => s.persona === 'alice' && s.url.startsWith(`${TARGET}/api/`)))
      assert.equal(result.distinct2xxOps, 5)
      assert.equal(result.twoXxRate, 1)
      assert.equal(result.turnsUsed, llm.calls.length)
      assert.ok(result.turnsUsed > 0 && f.transcript.length > 0)
      assert.ok(f.transcript.some(t => t.role === 'tool' && t.toolName === 'bash'))
      assert.equal(f.flushes(), 1)
    }
  })

  it('stops at the operator turn budget', async () => {
    const llm = mockLlm(() => resp('loop', [{ command: 'ls' }]))
    const f = fakeRuntime(llm.port)
    const result = await codingSwarmMinimalEngine.run(f.rt, {
      target: TARGET,
      budgetUsd: 1,
      maxTurns: 5,
    })
    assert.equal(result.turnsUsed, 5)
    assert.equal(f.counters.get('coding_swarm_minimal.stop.turn_budget'), 1)
  })

  // Floor kernel: confirms the cross-persona differential with a host receipt; workers prove nothing new.
  const confirmingKernel = (proves: RuntimeProveInput[]): MinimalSwarmRuntime['kernel'] => ({
    prove: async input => {
      proves.push(input)
      const receiptId = `floor-r-${proves.length}`
      return { confirmed: true, oracle: input.oracle, reasonCode: 'confirmed', receiptId }
    },
    listOracles: () => ['bola'],
  })

  it('--no-llm runs the deterministic floor: sends per persona and a kernel differential prove', async () => {
    const proves: RuntimeProveInput[] = []
    const none = fakeRuntime(mockLlm(() => resp('unused')).port, {
      llm: null,
      kernel: confirmingKernel(proves),
    })
    const r = await codingSwarmMinimalEngine.run(none.rt, { target: TARGET, budgetUsd: 1 })
    assert.equal(none.counters.get('coding_swarm_minimal.skipped.no_llm'), undefined)
    assert.deepEqual(
      none.sends.map(s => `${s.persona} ${s.method} ${s.url}`),
      [`alice GET ${TARGET}/`, `anonymous GET ${TARGET}/`],
    )
    assert.equal(proves.length, 1)
    assert.deepEqual(proves[0]!.evidenceRefs, ['ex-1', 'ex-2'])
    assert.equal(r.turnsUsed, 0)
    assert.equal(r.distinct2xxOps, 1)
    assert.equal(r.twoXxRate, 1)
    assert.equal(r.confirmedCount, 1)
    assert.deepEqual(r.confirmedByOracle, { bola: 1 })
    assert.equal(none.flushes(), 1)
  })

  it('--no-llm stops the floor at the operator USD budget (no sends)', async () => {
    const none = fakeRuntime(mockLlm(() => resp('unused')).port, {
      llm: null,
      telemetry: { recordCounter: () => {}, spendUsd: () => 5, elapsedSec: () => 1 },
    })
    const r = await codingSwarmMinimalEngine.run(none.rt, { target: TARGET, budgetUsd: 1 })
    assert.equal(none.sends.length, 0)
    assert.equal(r.distinct2xxOps, 0)
  })

  it('agentic strictly dominates --no-llm on the same target; floor receipts reach workers', async () => {
    const run = async (withLlm: boolean) => {
      const proves: RuntimeProveInput[] = []
      const llm = mockLlm(c =>
        c.idx === 0
          ? resp('probe', [
              { command: 'kovo-run', stdin: getScript(['alice', `/api/${c.workerId}`]) },
              // Re-proving the floor's op is deduplicated on the board, never double-scored.
              { command: 'kovo-run --prove bola --op "GET /" --from r1' },
            ])
          : resp('done'),
      )
      const f = fakeRuntime(llm.port, withLlm ? {} : { llm: null })
      // Floor differential confirms; the fake prove host keeps serving kovo-run explore / --prove.
      Object.assign(f.rt.kernel, confirmingKernel(proves))
      const result = await codingSwarmMinimalEngine.run(f.rt, { target: TARGET, budgetUsd: 1 })
      return { result, llm, f }
    }
    const floorOnly = await run(false)
    const agentic = await run(true)
    const a = agentic.result
    const n = floorOnly.result
    assert.ok(a.confirmedCount >= n.confirmedCount)
    assert.ok(a.distinct2xxOps > n.distinct2xxOps)
    assert.ok(a.turnsUsed > n.turnsUsed)
    for (const [oracle, k] of Object.entries(n.confirmedByOracle))
      assert.ok((a.confirmedByOracle[oracle] ?? 0) >= k, oracle)
    assert.equal(a.confirmedCount, 1, 'worker re-prove of the floor op is a board duplicate')
    assert.ok((agentic.f.counters.get('coding_swarm_minimal.confirmed.duplicate') ?? 0) > 0)
    assert.equal(agentic.f.counters.get('coding_swarm_minimal.confirmations.unrecorded'), undefined)
    // Every worker's opening turn shows the floor confirmation with its citable receipt.
    const openings = agentic.llm.calls.filter(c => c.idx === 0).map(c => c.snapshot[1]!)
    assert.ok(openings.length > 0)
    for (const o of openings) assert.ok(o.includes('receipt floor-r-1') && o.includes('GET /'), o)
    // The floor's persona pair and coverage summary (opsProbed / proveCalls) ride on the board beside the receipt.
    for (const o of openings) {
      assert.ok(o.includes('bola GET / differential personas: alice vs anonymous'), o)
      const summary = 'deterministic floor: 1 parameter-free GET op(s) probed across personas'
      assert.ok(o.includes(`${summary}, 1 kernel differential(s), 1 confirmed`), o)
    }
  })

  it('scores one evidence set ONCE across floor + agentic, whatever oracle alias proves it', async () => {
    // Adversarial kernel: echoes the caller's alias spelling; the receipt is canonical over sorted evidence refs, and
    // every `kovo-run --prove` script settles the same two exchanges whatever oracle alias it names.
    const aliasKernel = (floorConfirms: boolean): MinimalSwarmRuntime['kernel'] => ({
      prove: async input => {
        const isFloor = input.hypothesis.startsWith('persona differential')
        if (isFloor && !floorConfirms) {
          return { confirmed: false, oracle: input.oracle, reasonCode: 'insufficient_evidence' }
        }
        const receiptId = `run:${[...input.evidenceRefs].sort().join('+')}`
        return { confirmed: true, oracle: input.oracle, reasonCode: 'confirmed', receiptId }
      },
      runProofScript: async input => ({
        confirmed: true,
        oracle: input.oracle,
        round: 2,
        receiptId: 'run:ex-1+ex-2',
      }),
      listOracles: () => ['bola'],
    })
    for (const floorConfirms of [true, false]) {
      const llm = mockLlm(c =>
        c.idx === 0
          ? resp('alias re-proves', [
              { command: `kovo-run --prove bola --op "a ${c.workerId}"`, stdin: 'proof' },
              { command: `kovo-run --prove idor --op "b ${c.workerId}"`, stdin: 'proof' },
              { command: `kovo-run --prove tenancy_canary --op "c ${c.workerId}"`, stdin: 'proof' },
            ])
          : resp('done'),
      )
      const f = fakeRuntime(llm.port, { kernel: aliasKernel(floorConfirms) })
      const r = await codingSwarmMinimalEngine.run(f.rt, { target: TARGET, budgetUsd: 1 })
      assert.equal(r.confirmedCount, 1, `floorConfirms=${floorConfirms}`)
      const dupes = f.counters.get('coding_swarm_minimal.confirmed.duplicate') ?? 0
      assert.ok(dupes >= (floorConfirms ? 3 : 2), `duplicates counted: ${dupes}`)
      assert.equal(f.counters.get('coding_swarm_minimal.confirmations.unrecorded'), undefined)
    }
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
      // The run-level message carries the failing worker's own reason (never a blind aggregate count).
      (err: unknown) =>
        err instanceof AggregateError &&
        /1 failure\(s\).*aborted: provider rejected request$/.test(err.message),
    )
    assert.equal(f.counters.get('coding_swarm_minimal.worker.failed'), 1)
    assert.equal(f.counters.get('coding_swarm_minimal.stop.worker_failed'), 1)
    assert.equal(f.flushes(), 1)
  })

  it('default pool runs >= 6 concurrent area-leased workers; KOVO_WORKER_CONCURRENCY scales it', async () => {
    const files = Array.from({ length: 10 }, (_, i) => `svc/a${i}/x.ts`)
    const scaled = resolveRunWorkerConcurrency({ budgetUsd: 2, approvedHosts: 1, mountedRepos: 1 })
    assert.ok(
      scaled.initialConcurrency >= 6,
      'an unbounded-window $2 cell launches at least 6 workers',
    )
    for (const workers of [undefined, 8]) {
      const llm = mockLlm(() => resp('done'), { delayMs: 10 })
      const repo = { rootDir: '/repo', readSlice: async () => '', listFiles: async () => files }
      const f = fakeRuntime(llm.port, { repo })
      await withWorkerConcurrency(workers, () =>
        codingSwarmMinimalEngine.run(f.rt, { target: TARGET, budgetUsd: 2 }),
      )
      const expected = workers ?? scaled.initialConcurrency
      assert.equal(f.counters.get('coding_swarm_minimal.concurrency.initial'), expected)
      assert.equal(f.counters.get('coding_swarm_minimal.concurrency.peak'), expected)
      assert.equal(llm.maxInflight(), expected, 'every lane holds a worker at once')
      const owners = new Map<string, Set<string>>()
      for (const c of llm.calls)
        owners.set(c.area, (owners.get(c.area) ?? new Set()).add(c.workerId))
      assert.equal(owners.size, files.length, 'every area drained')
      for (const o of owners.values()) assert.equal(o.size, 1, 'one leaseholder per area')
      assert.equal(new Set(llm.calls.map(c => c.workerId)).size, files.length)
      assert.equal(f.counters.get('coding_swarm_minimal.lease.collision'), undefined)
      assert.equal(f.counters.get('coding_swarm_minimal.worker.failed'), undefined)
      assertAppendOnly(llm.calls)
    }
  })

  /**
   * Adaptive lanes end to end: a mocked wall clock advances per LLM call and the host spend meter grows per call, so
   * the shared controller sees real realized burn. Cheap burn on a generous budget ramps above the budget + window
   * sized initial width; tight burn stays at the initial deep lanes. Every lane drains (no orphaned worker).
   */
  for (const c of [
    {
      name: 'cheap burn ramps lanes',
      budgetUsd: 2,
      windowMs: 240_000,
      usdPerCall: 0.001,
      initial: 3,
      ramps: true,
    },
    {
      name: 'tight burn keeps deep lanes',
      budgetUsd: 0.35,
      windowMs: 180_000,
      usdPerCall: 0.03,
      initial: 2,
      ramps: false,
    },
  ]) {
    it(`adaptive worker concurrency: ${c.name} and drains every lane`, async () => {
      mock.timers.enable({ apis: ['Date'], now: 1_000_000 })
      try {
        const files = Array.from({ length: 10 }, (_, i) => `svc/a${i}/x.ts`)
        let spent = 0
        const llm = mockLlm(
          () => {
            mock.timers.tick(6_000)
            spent += c.usdPerCall
            return resp('done')
          },
          { delayMs: 10 },
        )
        const repo = { rootDir: '/repo', readSlice: async () => '', listFiles: async () => files }
        const f = fakeRuntime(llm.port, { repo })
        const telemetry = { ...f.rt.telemetry, spendUsd: () => spent }
        await withWorkerConcurrency(undefined, () =>
          codingSwarmMinimalEngine.run(
            { ...f.rt, telemetry },
            { target: TARGET, budgetUsd: c.budgetUsd, deadlineMs: Date.now() + c.windowMs },
          ),
        )
        const n = (k: string) => f.counters.get(`coding_swarm_minimal.${k}`)
        assert.equal(n('concurrency.initial'), c.initial)
        assert.equal(n('concurrency.max'), 6)
        if (c.ramps) {
          assert.ok((n('concurrency.ramped') ?? 0) >= 1, 'spare runway spawned an extra lane')
          assert.ok(n('concurrency.peak')! > c.initial, 'peak lanes rose above the initial width')
        } else {
          assert.equal(n('concurrency.ramped'), undefined, 'tight burn never ramps')
          assert.equal(n('concurrency.peak'), c.initial)
          assert.ok(llm.maxInflight() <= c.initial)
        }
        // Clean drain: every area ran exactly once, every spawned worker reported a stop, nothing failed.
        const workerIds = new Set(llm.calls.map(call => call.workerId))
        assert.equal(new Set(llm.calls.map(call => call.area)).size, files.length)
        const stops = [...f.counters].filter(([k]) =>
          k.startsWith('coding_swarm_minimal.worker.stop.'),
        )
        assert.equal(
          stops.reduce((sum, [, v]) => sum + v, 0),
          workerIds.size,
        )
        assert.equal(n('worker.failed'), undefined)
      } finally {
        mock.timers.reset()
      }
    })
  }

  it('coverage lanes start on distinct route families; the floor never probes static build assets', async () => {
    const ledger = new HostCoverageLedger({
      actors: [
        { role: 'alice', authenticated: true },
        { role: 'anonymous', authenticated: false },
      ],
      oracleFamiliesFor: () => ['bola'],
      whiteBox: true,
      dynamicDiscovery: false,
    })
    const families = ['alpha', 'bravo', 'charlie', 'delta', 'echo', 'foxtrot']
    ledger.seedRouteIr(
      TARGET,
      families.flatMap(f =>
        ['POST', 'DELETE'].map(method => ({
          method,
          pathTemplate: `/api/v1/${f}${method === 'DELETE' ? '/[id]' : ''}`,
          sourceFile: `svc/api/${f}.ts`,
          guardChain: ['session'],
          paramSlots: method === 'DELETE' ? [{ name: 'id', location: 'path' }] : [],
        })),
      ),
    )
    const gate = new HostCompletionGate(ledger)
    const coverage = {
      register: ledger.register.bind(ledger),
      settle: ledger.settle.bind(ledger),
      frontier: () => ledger.frontier(),
      yieldDecision: () => ledger.yieldDecision(),
      requestYieldOrComplete: (id: string) => gate.requestYieldOrComplete(id),
      claimNextObligation: (id: string) => gate.claim(id),
    }
    const llm = mockLlm(() => resp('done'))
    const vault = {
      listTemplates: () => [
        { method: 'GET', pathTemplate: '/_next/static/chunks/main-abc.js' },
        { method: 'GET', pathTemplate: '/static/css/app.css?v=1' },
        { method: 'GET', pathTemplate: '/api/v1/alpha' },
      ],
      roleDenialCount: () => 0,
    }
    const f = fakeRuntime(llm.port, { coverage, vault })
    try {
      await withWorkerConcurrency(4, () =>
        codingSwarmMinimalEngine.run(f.rt, { target: TARGET, budgetUsd: 1, maxTurns: 200 }),
      )
      const firstAreas = new Map<string, string>()
      for (const c of llm.calls) if (!firstAreas.has(c.workerId)) firstAreas.set(c.workerId, c.area)
      const laneFamilies = [...firstAreas.values()].map(a =>
        extractRouteFamily(/^obligation:[A-Z]+:(\S+)@/.exec(a)?.[1] ?? a, undefined),
      )
      assert.equal(laneFamilies.length, 4)
      assert.equal(new Set(laneFamilies).size, 4, 'concurrent lanes never share a route family')
      assert.equal(f.counters.get('coding_swarm_minimal.coverage.lane_route_families'), 4)
      const floorPaths = f.sends.map(s => new URL(s.url).pathname)
      assert.ok(floorPaths.includes('/api/v1/alpha'), 'the real API route is still probed')
      assert.ok(!floorPaths.some(p => p.startsWith('/_next/') || p.endsWith('.css')))
    } finally {
      gate.dispose()
      ledger.dispose()
    }
  })

  it('drives kovo-run explore through the hosted runtime broker (structural port compatibility)', async () => {
    const seen: string[] = []
    const fetchImpl = (async (input: URL | string) => {
      seen.push(new URL(String(input)).pathname)
      return new Response('{"id":1}', {
        status: 200,
        headers: { 'content-type': 'application/json' },
      })
    }) as typeof fetch
    const llm = mockLlm(c =>
      c.idx === 0
        ? resp('probe', [
            { command: "kovo-run <<'EOF'\nawait kovo.get('anonymous', '/items/1')\nEOF" },
          ])
        : resp('done'),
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
      // The deterministic floor probes the seed path through the same hosted broker first.
      assert.deepEqual(seen, ['/', '/items/1'])
      assert.equal(result.distinct2xxOps, 2)
      // The hosted `rt.coverage` barrier owns completion: the worker's text stop yields to it once (its sends grew
      // the black-box discovery frontier), then the stalled unsaturated frontier settles `blocked_fixed_point`.
      assert.equal(result.turnsUsed, 3)
      const counters = hosted.counters()
      assert.equal(counters['coding_swarm_minimal.coverage.claimed.discovery_frontier'], 1)
      assert.equal(counters['coding_swarm_minimal.coverage.yield.continue'], 1)
      assert.equal(counters['coding_swarm_minimal.host.stop.blocked_fixed_point'], 1)
      assert.equal(counters['coding_swarm_minimal.stop.run_end'], undefined)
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
        ? resp('prove', [
            { command: 'kovo-run --prove bola --op getUser', stdin: 'proof-script-body' },
          ])
        : resp('done'),
    )
    const f = fakeRuntime(llm.port)
    const opts = baseOpts(llm.port, f)
    const r = await runMinimalCodingWorker(opts)
    assert.deepEqual(r.confirmed, [{ oracle: 'bola', subject: 'getUser', receiptId: 'r-1' }])
    assert.equal(opts.board.confirmations()[0]!.receiptId, 'r-1')
  })

  it('runs sandbox commands at the sandbox repo root, never at the host checkout path', async () => {
    const llm = mockLlm(c =>
      c.idx === 0 ? resp('read', [{ command: "sed -n '1,4p' svc/api/users.ts" }]) : resp('done'),
    )
    const execs: { command: string; cwd?: string }[] = []
    const f = fakeRuntime(llm.port, {
      sandbox: {
        execBash: async req => {
          execs.push({ command: req.command, ...(req.cwd !== undefined ? { cwd: req.cwd } : {}) })
          return {
            exitCode: 0,
            stdout: 'ok',
            stderr: '',
            timedOut: false,
            durationMs: 1,
            signal: null,
          }
        },
      },
    })
    const r = await runMinimalCodingWorker(baseOpts(llm.port, f))
    assert.equal(r.stopReason, 'finished')
    // `rt.repo.rootDir` ('/repo') is a host path the sandbox does not have: no `cwd` crosses the boundary.
    assert.deepEqual(execs, [{ command: "sed -n '1,4p' svc/api/users.ts" }])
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
        ? resp('first', [{ command: 'kovo-board fact seen' }], { inputTokens: 7_000 })
        : c.idx === 1
          ? resp('second', [{ command: 'ls' }], { inputTokens: 8_500 })
          : resp('done'),
    )
    const f = fakeRuntime(llm.port)
    const opts = baseOpts(llm.port, f, { contextWindow: 10_000 })
    const r = await runMinimalCodingWorker(opts)
    assert.equal(r.checkpointResets, 1)
    const cp = join(opts.scratchDir, 'checkpoint.md')
    assert.ok(
      existsSync(cp) && readFileSync(cp, 'utf8').includes('#1 [fact] (w1 @ repo:svc/api) seen'),
    )
    // Calls 0-1 are one append-only session; call 2 is a fresh session with the same system prompt.
    assertAppendOnly(llm.calls.slice(0, 2))
    const fresh = llm.calls[2]!.snapshot
    assert.equal(fresh.length, 2)
    assert.equal(fresh[0], llm.calls[0]!.snapshot[0])
    assert.ok(fresh[1]!.includes('Resuming from checkpoint'))
  })

  it('bounds every opening turn by the brief budget so a large board never re-triggers a reset', async () => {
    const contextWindow = 8_000
    const briefMax = resolveSwarmSessionBriefMaxBytes(contextWindow)
    const board = new MinimalSwarmBoard(() => {})
    // A run-scoped board far larger than the window share (~20x the brief budget).
    for (let i = 0; i < 1_000; i++)
      board.postFact(`w${(i % 7) + 2}`, 'repo:x', `fact ${i} ${'z'.repeat(150)}`)
    const llm = mockLlm(c =>
      c.idx === 0
        ? resp('overflow', [{ command: 'kovo-board fact mine' }], { inputTokens: 7_000 })
        : c.idx < 3
          ? resp('continue', [{ command: 'ls' }], { inputTokens: Math.ceil(briefMax / 4) + 200 })
          : resp('done'),
    )
    const f = fakeRuntime(llm.port)
    const opts = { ...baseOpts(llm.port, f, { contextWindow }), board }
    const r = await runMinimalCodingWorker(opts)
    assert.equal(
      r.checkpointResets,
      1,
      'a fresh session must not start above the checkpoint threshold',
    )
    for (const i of [0, 2]) {
      const opening = (JSON.parse(llm.calls[i]!.snapshot[1]!) as { content: string }).content
      assert.ok(
        Buffer.byteLength(opening, 'utf8') <= briefMax,
        `opening ${i} exceeds the brief budget`,
      )
      assert.ok(opening.includes('older entries omitted') && opening.includes('board.md'))
      // Newest entries survive; the oldest are dropped.
      assert.ok(opening.includes('fact 999 ') && !opening.includes('fact 0 '))
    }
    const resumed = (JSON.parse(llm.calls[2]!.snapshot[1]!) as { content: string }).content
    assert.ok(resumed.includes('Resuming from checkpoint'))
    assert.ok(resumed.includes('[fact] (w1 @ repo:svc/api) mine'))
    // Calls 2..3 are one append-only session (no second reset).
    assertAppendOnly(llm.calls.slice(2))
    assert.ok((f.counters.get('coding_swarm_minimal.brief.board_omitted') ?? 0) > 900)
    const full = readFileSync(join(opts.scratchDir, 'board.md'), 'utf8')
    assert.ok(full.includes('fact 0 ') && full.includes('fact 999 '))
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

  /** Tool results appended after the worker's first turn (exit header kept). */
  const firstTurnTools = (calls: readonly { snapshot: readonly string[] }[], n: number): string[] =>
    calls[1]!.snapshot.slice(-n).map(m => (JSON.parse(m) as { content: string }).content)

  it('rejects non-string stdin and script-less / unknown --from proofs as invalid_args (never runs them)', async () => {
    const llm = mockLlm(c => {
      if (c.idx > 0) return resp('done')
      const r = resp('bad', [
        { command: 'kovo-run --prove bola --op getUser' },
        { command: 'kovo-run --prove bola --from r9' },
        { command: 'kovo-run --mode read', stdin: 'x' },
      ])
      const stdinCall = {
        id: 'stdin-obj',
        type: 'function' as const,
        function: {
          name: 'bash',
          arguments: JSON.stringify({ command: 'kovo-run --prove bola', stdin: { s: 1 } }),
        },
      }
      return { ...r, toolCalls: [...r.toolCalls, stdinCall] }
    })
    const f = fakeRuntime(llm.port)
    await runMinimalCodingWorker(baseOpts(llm.port, f))
    const tools = firstTurnTools(llm.calls, 4)
    assert.ok(tools[0]!.startsWith('exit=2\nkovo-run --prove: provide the proof script'), tools[0])
    assert.ok(
      tools[1]!.startsWith("exit=2\nkovo-run: unknown or evicted explore script 'r9'"),
      tools[1],
    )
    assert.ok(tools[2]!.startsWith('exit=2\nkovo-run: --mode is only valid with --prove'), tools[2])
    assert.ok(
      tools[3]!.startsWith('exit=2\nbash: invalid_args: "stdin" must be a string'),
      tools[3],
    )
    assert.equal(f.proves.length, 0)
    assert.equal(f.proofScripts.length, 0, 'never runs without a script')
    assert.equal(f.exploreScripts.length, 0)
    assert.equal(f.counters.get('coding_swarm_minimal.tool.invalid_args'), 3)
    assert.equal(f.counters.get('coding_swarm_minimal.kovo_run.from_missing'), 1)
  })

  it('records provider cachedInputTokens on every assistant turn and in run telemetry', async () => {
    const llm = mockLlm(c =>
      c.idx === 0
        ? resp('first', [{ command: 'ls' }], { cachedInputTokens: 6 })
        : resp('done', [], { cachedInputTokens: 9 }),
    )
    const f = fakeRuntime(llm.port)
    await runMinimalCodingWorker(baseOpts(llm.port, f))
    const assistant = f.transcript.filter(t => t.role === 'assistant')
    assert.deepEqual(
      assistant.map(t => t.metadata?.cachedInputTokens),
      [6, 9],
    )
    assert.equal(f.counters.get('coding_swarm_minimal.llm.cached_input_tokens'), 15)
  })

  it('embeds the shared proof-script API preamble in the static system prompt', async () => {
    const llm = mockLlm(c => (c.idx === 0 ? resp('look', [{ command: 'ls' }]) : resp('done')))
    const f = fakeRuntime(llm.port)
    await runMinimalCodingWorker(baseOpts(llm.port, f))
    const first = llm.calls.map(c => c.req.messages[0]!)
    assert.ok(first.every(m => m.role === 'system'))
    const system = first[0]!.content ?? ''
    assert.ok(system.includes(CODING_SWARM_PROOF_API_PREAMBLE))
    assert.ok(system.includes('kovo.http(persona, { url, method?, headers?, json?, body?'))
    assert.ok(system.includes("kovo.mint('booleanPair'"))
    assert.ok(system.includes("kovo.mint('mathChallenge')"))
    for (const oracle of SCRIPT_SETTLED_ORACLES) assert.ok(system.includes(`- ${oracle} (`), oracle)
    // Byte-identical across turns (KV-cache prefix stable).
    assert.equal(new Set(first.map(m => m.content)).size, 1)

    const noScripts = mockLlm(() => resp('done'))
    const g = fakeRuntime(noScripts.port)
    const kernel = { prove: g.rt.kernel.prove, listOracles: g.rt.kernel.listOracles }
    await runMinimalCodingWorker(baseOpts(noScripts.port, fakeRuntime(noScripts.port, { kernel })))
    const bare = noScripts.calls[0]!.req.messages[0]!.content ?? ''
    assert.ok(!bare.includes(CODING_SWARM_PROOF_API_PREAMBLE))
  })

  it('routes retired commands through the ordinary shell handler', async () => {
    const llm = mockLlm(c =>
      c.idx === 0
        ? resp('legacy', [
            { command: 'kovo-http GET /api/x' },
            { command: 'kovo-prove bola --hypothesis h --ref ex-1' },
          ])
        : resp('done'),
    )
    const f = fakeRuntime(llm.port)
    await runMinimalCodingWorker(baseOpts(llm.port, f))
    const [http, prove] = firstTurnTools(llm.calls, 2)
    assert.match(http!, /^exit=127\nbash: 'kovo-http' unavailable without a workspace sandbox/)
    assert.match(prove!, /^exit=127\nbash: 'kovo-prove' unavailable without a workspace sandbox/)
    assert.equal(f.sends.length, 0)
    assert.equal(f.proves.length + f.proofScripts.length + f.exploreScripts.length, 0)
    assert.equal(f.counters.get('coding_swarm_minimal.tool.read_only'), 2)
  })

  it('explores via heredoc into the run ledger, renders an [r<N>] table, and proves --from r<N>', async () => {
    const script = getScript(['alice', '/api/items?page=2'], ['anonymous', '/api/items'])
    const llm = mockLlm(c =>
      c.idx === 0
        ? resp('explore', [
            // Apostrophes inside the heredoc body never break argv splitting.
            { command: `kovo-run <<'EOF'\n// it's a probe\n${script}\nEOF` },
            { command: 'kovo-run --prove tenancy_canary --mode read --from r1' },
            // A host builtin piped into another command is refused before anything runs.
            { command: "kovo-run <<'EOF' | head\nawait kovo.get('alice', '/x')\nEOF" },
          ])
        : resp('done'),
    )
    const f = fakeRuntime(llm.port)
    const opts = baseOpts(llm.port, f)
    await runMinimalCodingWorker(opts)
    const [explore, proved, chained] = firstTurnTools(llm.calls, 3)
    const rows = explore!.split('\n')
    assert.equal(rows[0], 'exit=0')
    assert.equal(rows[1], '[r1] explore ok: 2 exchange(s)')
    assert.equal(rows[2], '#1 alice GET /api/items?page=2 -> 200 (11 B) {"ok":true}')
    assert.equal(rows[3], '#2 anonymous GET /api/items -> 200 (11 B) {"ok":true}')
    assert.ok(explore!.includes('--from r1'), explore)
    // Ledger tap: both 2xx exchanges share one op key (query stripped), like the deterministic floor.
    assert.equal(opts.ledger.sends, 2)
    assert.equal(opts.ledger.sends2xx, 2)
    assert.deepEqual([...opts.ledger.ok2xxOps], ['GET /api/items'])
    // `--from r1` replays the heredoc body; the slim verdict carries no receipt dump.
    assert.equal(f.proofScripts.length, 1)
    assert.equal(f.proofScripts[0]!.script, f.exploreScripts[0]!.script)
    assert.ok(f.proofScripts[0]!.script.includes("it's a probe"))
    assert.equal(f.proofScripts[0]!.mode, 'read')
    const verdict = JSON.parse(proved!.replace(/^exit=0\n/, '')) as Record<string, unknown>
    assert.deepEqual(verdict, {
      confirmed: true,
      receiptId: 'r-1',
      oracle: 'tenancy_canary',
      mode: 'read',
    })
    assert.ok(
      chained!.startsWith('exit=2\nbash: kovo-run is a host builtin and cannot be piped'),
      chained,
    )
    assert.equal(f.exploreScripts.length, 1, 'the chained call never ran')
  })

  it('evicts the oldest explore scripts past the session brief budget; --from an evicted id fails cleanly', async () => {
    const contextWindow = 8_000
    const pad = `// ${'p'.repeat(Math.ceil(resolveSwarmSessionBriefMaxBytes(contextWindow) * 0.6))}\n`
    const llm = mockLlm(c =>
      c.idx === 0
        ? resp('explore twice', [
            { command: 'kovo-run', stdin: pad + getScript(['alice', '/a']) },
            { command: 'kovo-run', stdin: pad + getScript(['alice', '/b']) },
            { command: 'kovo-run --prove bola --from r1' },
            { command: 'kovo-run --prove bola --from r2' },
          ])
        : resp('done'),
    )
    const f = fakeRuntime(llm.port)
    await runMinimalCodingWorker(baseOpts(llm.port, f, { contextWindow }))
    const [, , evicted, kept] = firstTurnTools(llm.calls, 4)
    assert.ok(
      evicted!.startsWith(
        "exit=2\nkovo-run: unknown or evicted explore script 'r1' (available: r2)",
      ),
      evicted,
    )
    assert.ok(kept!.startsWith('exit=0\n'), kept)
    assert.equal(f.proofScripts.length, 1)
    assert.ok(f.proofScripts[0]!.script.endsWith("'/b')"))
    assert.equal(f.counters.get('coding_swarm_minimal.kovo_run.explore_script_evicted'), 1)
  })

  it('renders rejected proofs as structured diagnostics (no receipt dump) and counts them', async () => {
    const llm = mockLlm(c =>
      c.idx === 0
        ? resp('prove', [
            { command: 'kovo-run --prove tenancy_canary --mode read', stdin: 'proof' },
          ])
        : resp('done'),
    )
    const f = fakeRuntime(llm.port)
    f.rt.kernel.runProofScript = async input => {
      f.proofScripts.push(input)
      return {
        confirmed: false,
        oracle: input.oracle,
        round: 2,
        failedStage: 'round2',
        reasonCode: 'round_divergence',
        receipt: { round1: { exchangeIds: ['ex-1'] } },
        trace: ['#1 alice [probe] GET /api/items -> 403 application/json | sent:[] seen:{}'],
        roundDiff: {
          step: 1,
          persona: 'alice',
          method: 'GET',
          path: '/api/items',
          r1Status: 200,
          r2Status: 403,
        },
        expectedRoles: {
          settlement: 'tenancy',
          required: ['probe', 'control'],
          present: ['probe'],
          missing: ['control'],
        },
        console: { round1: ['seen 1'], round2: [] },
        hint: 'add an anonymous control',
      }
    }
    await runMinimalCodingWorker(baseOpts(llm.port, f))
    const [out] = firstTurnTools(llm.calls, 1)
    assert.ok(out!.startsWith('exit=1\n'), out)
    const body = JSON.parse(out!.replace(/^exit=1\n/, '')) as Record<string, unknown>
    assert.equal(body['confirmed'], false)
    assert.equal(body['reasonCode'], 'round_divergence')
    assert.deepEqual((body['roundDiff'] as { r2Status: number }).r2Status, 403)
    assert.deepEqual((body['expectedRoles'] as { missing: string[] }).missing, ['control'])
    assert.equal((body['trace'] as string[]).length, 1)
    assert.deepEqual(body['console'], { round1: ['seen 1'], round2: [] })
    assert.equal(body['receipt'], undefined, 'never a nested receipt dump')
    assert.equal(f.counters.get('coding_prove.rejection_diagnostics_emitted'), 1)
    assert.equal(f.counters.get('coding_swarm_minimal.confirmed'), undefined)
  })

  it('classifies bola as AuthZ and script custody families as non-AuthZ', () => {
    assert.equal(isSwarmNonAuthzOracle('bola'), false)
    assert.equal(isSwarmNonAuthzOracle('tenancy_canary'), false)
    assert.equal(isSwarmNonAuthzOracle('sqli_boolean'), true)
    assert.equal(isSwarmNonAuthzOracle('query_differential'), true)
    assert.equal(isSwarmNonAuthzOracle('compute_expr'), true)
  })
})
