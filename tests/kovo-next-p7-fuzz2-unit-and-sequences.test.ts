import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type Server } from 'node:http'
import { homedir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'
import type { WireEnvelopeOutput } from '../src/server/protocol/slot-codec.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import type { FuzzObservation, FuzzPorts } from '../src/server/verify/fuzzer/slot-grammar-fuzzer.ts'
import {
  buildUnitHarnessArgv,
  fuzzUnit,
  type FuzzUnitRequest,
  type UnitChannel,
  type UnitExit,
  type UnitHarnessPorts,
} from '../src/server/verify/fuzzer/unit-micro-harness.ts'
import {
  exploreSequences,
  type ExploreSequencesRequest,
  type SequenceStep,
} from '../src/server/verify/fuzzer/sequence-explorer.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const run = promisify(execFile)
const scratchBase = join(process.env.KOVO_TMPDIR ?? join(homedir(), '.cache', 'kovo', 'tmp'))
mkdirSync(scratchBase, { recursive: true })
const scratch = mkdtempSync(join(scratchBase, 'p7-fuzz2-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

// ── Unit micro-harness: in-process mock executor ─────────────────────────────────────────────────────────────────

/** Async line queue standing in for a child's stdout. */
class LineQueue implements AsyncIterator<string> {
  private readonly buffered: string[] = []
  private readonly waiters: ((r: IteratorResult<string>) => void)[] = []
  private ended = false
  push(line: string): void {
    if (this.ended) return
    const w = this.waiters.shift()
    if (w !== undefined) w({ done: false, value: line })
    else this.buffered.push(line)
  }
  end(): void {
    this.ended = true
    for (const w of this.waiters.splice(0)) w({ done: true, value: undefined })
  }
  next(): Promise<IteratorResult<string>> {
    const line = this.buffered.shift()
    if (line !== undefined) return Promise.resolve({ done: false, value: line })
    if (this.ended) return Promise.resolve({ done: true, value: undefined })
    return new Promise(resolve => this.waiters.push(resolve))
  }
}

type MockAnswer =
  | { readonly verdict: 'holds' | 'violated'; readonly detail?: string }
  | 'crash'
  | 'hang'
  | 'bad_id'

interface MockHarness {
  readonly ready: 'ready' | 'exit' | 'silent'
  readonly answer: (input: string) => MockAnswer
}

/** One canonical mock-executor port factory: an in-process harness speaking the NDJSON protocol. */
function mockHarnessPorts(harness: MockHarness, wallCapMs: 'never' | number) {
  const opened: (readonly string[])[] = []
  const killed: string[] = []
  const ports: UnitHarnessPorts = {
    open: ({ argv, containerName }) => {
      opened.push(argv)
      const lines = new LineQueue()
      let settle: (exit: UnitExit) => void = () => undefined
      const exited = new Promise<UnitExit>(resolve => {
        settle = resolve
      })
      let dead = false
      let hung = false
      const die = (exit: UnitExit): void => {
        if (dead) return
        dead = true
        lines.end()
        settle(exit)
      }
      queueMicrotask(() => {
        if (harness.ready === 'ready') lines.push('{"ready":true}')
        else if (harness.ready === 'exit') die({ kind: 'code', code: 125 })
      })
      const channel: UnitChannel = {
        write: chunk => {
          for (const line of chunk.split('\n')) {
            if (line === '' || dead || hung) continue
            const { id, input } = JSON.parse(line) as { id: number; input: string }
            const a = harness.answer(input)
            if (a === 'crash') return die({ kind: 'code', code: 3 })
            if (a === 'hang') {
              hung = true
              return
            }
            lines.push(
              JSON.stringify({
                id: a === 'bad_id' ? id + 7 : id,
                ...(a === 'bad_id' ? { verdict: 'holds' } : a),
              }),
            )
          }
        },
        lines,
        exited,
        kill: async () => {
          if (!killed.includes(containerName)) killed.push(containerName)
          die({ kind: 'signal', signal: 'SIGKILL' })
        },
      }
      return channel
    },
    sleep: (ms, signal) =>
      new Promise<void>(resolve => {
        if (wallCapMs === 'never') {
          signal.addEventListener('abort', () => resolve(), { once: true })
          return
        }
        const t = setTimeout(resolve, wallCapMs)
        signal.addEventListener('abort', () => (clearTimeout(t), resolve()), { once: true })
      }),
    now: () => performance.now(),
  }
  return { ports, opened, killed }
}

const SLASH_GRAMMAR = { start: '<s>', rules: { '<s>': ['<c><s>', '<c>'], '<c>': ['a', '/'] } }

const unitRequest = (over: Partial<FuzzUnitRequest> = {}): FuzzUnitRequest => ({
  target: { image: 'kovo-fixture-image', command: ['harness'], mount: { kind: 'none' } },
  grammar: SLASH_GRAMMAR,
  seed: 7,
  budget: { inputs: 400, compactEvaluations: 400, maxDerivationDepth: 10 },
  signal: new AbortController().signal,
  ...over,
})

/** Synthetic first-occurrence-only slash normalizer whose invariant is "no double slash survives". */
const slashHarness: MockHarness = {
  ready: 'ready',
  answer: input =>
    input.replace('//', '/').includes('//')
      ? { verdict: 'violated', detail: 'output still contains a double slash' }
      : { verdict: 'holds' },
}

describe('fuzzUnit sandbox argv', () => {
  test('every harness container argv is admitted by SANDBOX-RULE and is air-gapped', () => {
    const built = buildUnitHarnessArgv(
      {
        image: 'kovo-fixture-image',
        command: ['node', '/harness/run.mjs'],
        mount: { kind: 'bind_readonly', source: join(scratch, 'harness'), target: '/harness' },
      },
      'kovo-unit-test',
    )
    assert.equal(built.kind, 'ok')
    if (built.kind !== 'ok') return
    assert.equal(assertSandboxRuleArgv(built.argv, 'lab'), 'run')
    const joined = built.argv.join(' ')
    for (const flag of [
      '--network none',
      '--read-only',
      '--memory 512m',
      '--memory-swap 512m',
      '--cpus 1',
      '--pids-limit 64',
      '--rm',
      '--user 65534:65534',
      '--cap-drop=ALL',
      '--security-opt=no-new-privileges',
      '--pull never',
    ])
      assert.ok(joined.includes(flag), `missing ${flag}`)
    assert.ok(
      joined.includes(`type=bind,source=${join(scratch, 'harness')},target=/harness,readonly`),
    )
  })

  test('an argv SANDBOX-RULE refuses is a typed rejection and never opens a container', async () => {
    const { ports, opened } = mockHarnessPorts(slashHarness, 'never')
    const result = await fuzzUnit(
      unitRequest({ target: { image: '--privileged', command: ['x'], mount: { kind: 'none' } } }),
      ports,
    )
    assert.equal(result.kind, 'rejected')
    assert.equal(result.kind === 'rejected' && result.reason.kind, 'sandbox')
    assert.equal(opened.length, 0)
  })
})

describe('fuzzUnit exploration', () => {
  test('streams 10,000 grammar inputs through the mock executor and stays deterministic', async () => {
    const grammar = {
      start: '<s>',
      rules: { '<s>': ['<c><c><c><c><c><c>'], '<c>': [...'abcdefghijklmnop'] },
    }
    const once = async () => {
      // The detail reports a structural class (the 3-char prefix) so novelty feeds a wide mutation corpus.
      const answer = (input: string) => ({ verdict: 'holds' as const, detail: input.slice(0, 3) })
      const { ports, opened } = mockHarnessPorts({ ready: 'ready', answer }, 'never')
      const started = performance.now()
      const result = await fuzzUnit(
        unitRequest({
          grammar,
          budget: { inputs: 10_000, compactEvaluations: 0, maxDerivationDepth: 2 },
        }),
        ports,
      )
      return { result, ms: performance.now() - started, opened }
    }
    const a = await once()
    assert.equal(a.result.kind, 'fuzzed')
    if (a.result.kind !== 'fuzzed') return
    assert.equal(a.result.outcome.kind, 'budget_spent')
    assert.equal(a.result.telemetry.evaluated + a.result.telemetry.duplicateDerivations, 10_000)
    assert.ok(a.result.telemetry.evaluated > 9_000)
    assert.equal(a.result.telemetry.spawns, 1, 'one persistent container session')
    assert.deepEqual(a.result.counterexamples, [])
    for (const argv of a.opened) assertSandboxRuleArgv(argv, 'lab')
    checkPerfBudget({
      file: import.meta.filename,
      name: 'fuzzUnit-10k-mock',
      ms: a.ms,
      budgetMs: 1_000,
    })
    const b = await once()
    assert.ok(b.result.kind === 'fuzzed')
    assert.equal(b.result.telemetry.evaluated, a.result.telemetry.evaluated)
  })

  test('finds the invariant violation and ddmin-compacts it to its 1-minimal core', async () => {
    const { ports, killed } = mockHarnessPorts(slashHarness, 'never')
    const result = await fuzzUnit(unitRequest(), ports)
    assert.equal(result.kind, 'fuzzed')
    if (result.kind !== 'fuzzed') return
    assert.equal(result.counterexamples.length, 1)
    const [cx] = result.counterexamples
    assert.equal(cx!.outcome.kind, 'answered')
    assert.equal(cx!.compaction.kind, 'minimal')
    assert.equal(cx!.compaction.input, '///')
    assert.equal(result.telemetry.spawns, 1, 'ddmin reuses the exploration session')
    assert.equal(killed.length, 1, 'the session container is force-removed on exit')
  })

  test('a harness crash is attributed to its input, respawned past, and compacted', async () => {
    const { ports } = mockHarnessPorts(
      { ready: 'ready', answer: input => (input.includes('b') ? 'crash' : { verdict: 'holds' }) },
      'never',
    )
    const result = await fuzzUnit(
      unitRequest({
        grammar: { start: '<s>', rules: { '<s>': ['<c><s>', '<c>'], '<c>': ['a', 'b'] } },
      }),
      ports,
    )
    assert.ok(result.kind === 'fuzzed')
    assert.equal(result.outcome.kind, 'budget_spent')
    const crash = result.counterexamples.find(c => c.key === 'crashed:code:3')
    assert.ok(crash, JSON.stringify(result.counterexamples))
    assert.equal(crash.compaction.input, 'b')
    const t = result.telemetry
    assert.ok(t.crashes >= 1 && t.spawns >= t.crashes && t.spawns <= t.crashes + 1)
  })

  test('an input that hangs a fresh container is `stalled`; a productive container is only respawned', async () => {
    const { ports } = mockHarnessPorts(
      { ready: 'ready', answer: input => (input.includes('z') ? 'hang' : { verdict: 'holds' }) },
      15,
    )
    const result = await fuzzUnit(
      unitRequest({
        grammar: { start: '<s>', rules: { '<s>': ['<c><c>'], '<c>': ['a', 'z'] } },
        budget: { inputs: 12, compactEvaluations: 12, maxDerivationDepth: 3 },
      }),
      ports,
    )
    assert.ok(result.kind === 'fuzzed')
    const stalled = result.counterexamples.find(c => c.key === 'stalled')
    assert.ok(stalled, JSON.stringify(result))
    assert.equal(stalled.compaction.input, 'z')
    assert.ok(result.telemetry.stalls >= 1)
  })

  test('fails closed on a harness that never gets ready, exits before ready, or breaks the protocol', async () => {
    const silent = mockHarnessPorts({ ready: 'silent', answer: () => ({ verdict: 'holds' }) }, 5)
    const r1 = await fuzzUnit(unitRequest(), silent.ports)
    assert.ok(r1.kind === 'fuzzed')
    assert.deepEqual(r1.outcome, { kind: 'halted', reason: { kind: 'harness_unresponsive' } })
    assert.equal(silent.opened.length, 1, 'a halt latches: no respawn loop')

    const exits = mockHarnessPorts({ ready: 'exit', answer: () => ({ verdict: 'holds' }) }, 'never')
    const r2 = await fuzzUnit(unitRequest(), exits.ports)
    assert.ok(r2.kind === 'fuzzed')
    assert.deepEqual(r2.outcome, {
      kind: 'halted',
      reason: { kind: 'harness_exited_before_ready', exit: { kind: 'code', code: 125 } },
    })

    const badId = mockHarnessPorts({ ready: 'ready', answer: () => 'bad_id' }, 'never')
    const r3 = await fuzzUnit(unitRequest(), badId.ports)
    assert.ok(r3.kind === 'fuzzed')
    assert.equal(r3.outcome.kind === 'halted' && r3.outcome.reason.kind, 'protocol_error')
  })

  test('an aborted signal halts cleanly and disposes the container', async () => {
    const controller = new AbortController()
    let n = 0
    const { ports, killed } = mockHarnessPorts(
      {
        ready: 'ready',
        answer: () => {
          n += 1
          if (n === 50) controller.abort()
          return { verdict: 'holds' }
        },
      },
      'never',
    )
    const grammar = {
      start: '<s>',
      rules: { '<s>': ['<c><c><c><c><c><c>'], '<c>': [...'abcdefghijklmnop'] },
    }
    const result = await fuzzUnit(unitRequest({ grammar, signal: controller.signal }), ports)
    assert.ok(result.kind === 'fuzzed')
    assert.deepEqual(result.outcome, { kind: 'halted', reason: { kind: 'aborted' } })
    assert.ok(killed.length >= 1)
  })
})

// ── Sequence explorer: in-process synthetic workflow target ──────────────────────────────────────────────────────

interface AppFlaws {
  /** The revoke step answers 2xx but leaves the session usable. */
  readonly revokeIsNoop: boolean
  /** The single-use redemption checks and marks across an await (check-then-act gap). */
  readonly redeemGap: boolean
  /** Reading through a revoked session fails server-side instead of answering 401. */
  readonly revokedReadThrows: boolean
}

const json = (status: number, value: unknown): FuzzObservation => ({
  status,
  headers: new Headers({ 'content-type': 'application/json' }),
  body: JSON.stringify(value),
  serverLog: { kind: 'unobserved' },
})

/** Synthetic session + single-use voucher app (`app-a`), with switchable flaws. */
function syntheticApp(flaws: AppFlaws) {
  let next = 0
  const live = new Set<string>()
  const revoked = new Set<string>()
  const redeemed = new Set<string>()
  return async (req: WireEnvelopeOutput): Promise<FuzzObservation> => {
    const url = new URL(req.path, 'http://app-a.invalid')
    const token = url.searchParams.get('token') ?? ''
    switch (`${req.method} ${url.pathname}`) {
      case 'POST /session': {
        next += 1
        live.add(`t${next}`)
        return json(201, { token: `t${next}` })
      }
      case 'GET /notes':
        if (revoked.has(token) && flaws.revokedReadThrows) return json(500, { error: 'internal' })
        return live.has(token)
          ? json(200, { notes: [{ title: 'n' }] })
          : json(401, { error: 'unauthenticated' })
      case 'POST /logout':
        if (!live.has(token)) return json(401, { error: 'unauthenticated' })
        if (!flaws.revokeIsNoop) live.delete(token)
        revoked.add(token)
        return json(200, { ok: true })
      case 'POST /redeem': {
        if (!live.has(token)) return json(401, { error: 'unauthenticated' })
        if (redeemed.has(token)) return json(409, { error: 'already redeemed' })
        if (flaws.redeemGap) await new Promise(resolve => setImmediate(resolve))
        redeemed.add(token)
        return json(200, { credited: 1 })
      }
      default:
        return json(404, { error: 'not found' })
    }
  }
}

function virtualPorts(respond: (req: WireEnvelopeOutput) => Promise<FuzzObservation>) {
  let now = 0
  let sends = 0
  const ports: FuzzPorts = {
    send: async req => {
      sends += 1
      return respond(req)
    },
    now: () => now,
    sleep: async ms => {
      now += ms
    },
  }
  return { ports, sends: () => sends }
}

const tokenBind = [{ slot: 'query.token', from: { step: 'login', pointer: '/token' } }]
const STEPS: readonly SequenceStep[] = [
  { role: 'setup', id: 'login', request: { method: 'POST', path: '/session' }, bind: [] },
  { role: 'act', id: 'read', request: { method: 'GET', path: '/notes?token=x' }, bind: tokenBind },
  {
    role: 'revoke',
    id: 'logout',
    request: { method: 'POST', path: '/logout?token=x' },
    bind: tokenBind,
    affects: ['read', 'redeem'],
  },
  { role: 'replay', id: 'again', of: 'read' },
  {
    role: 'act',
    id: 'redeem',
    request: { method: 'POST', path: '/redeem?token=x' },
    bind: tokenBind,
  },
]

const seqRequest = (over: Partial<ExploreSequencesRequest> = {}): ExploreSequencesRequest => ({
  steps: STEPS,
  seed: 11,
  origin: 'http://127.0.0.1:1',
  requestedRps: 200,
  budget: { sends: 2_000, compactSends: 500, maxSequenceLength: 3, raceWidth: 2 },
  signal: new AbortController().signal,
  ...over,
})

const CLEAN: AppFlaws = { revokeIsNoop: false, redeemGap: false, revokedReadThrows: false }

describe('exploreSequences', () => {
  test('clean twin: a correct workflow yields zero anomalies across every ordering and race', async () => {
    const { ports } = virtualPorts(syntheticApp(CLEAN))
    const result = await exploreSequences(seqRequest(), ports)
    assert.ok(result.kind === 'explored')
    assert.equal(result.outcome.kind, 'exhausted')
    assert.deepEqual(result.anomalies, [])
    assert.equal(result.telemetry.unconfirmedAnomalies, 0)
    assert.ok(result.telemetry.racesRun >= 2)
  })

  test('an ineffective revoke is flagged and ddmin-compacted to setup → revoke → step', async () => {
    const { ports } = virtualPorts(syntheticApp({ ...CLEAN, revokeIsNoop: true }))
    const result = await exploreSequences(seqRequest(), ports)
    assert.ok(result.kind === 'explored')
    const read = result.anomalies.find(
      a => a.anomaly.kind === 'revoke_ineffective' && a.anomaly.step === 'read',
    )
    assert.ok(read, JSON.stringify(result.anomalies.map(a => a.key)))
    assert.equal(read.compaction.kind, 'minimal')
    assert.deepEqual(read.compaction.witness.steps, ['login', 'logout', 'read'])
    const replay = result.anomalies.find(
      a => a.anomaly.kind === 'revoke_ineffective' && a.anomaly.step === 'again',
    )
    assert.ok(replay)
    assert.deepEqual(replay.compaction.witness.steps, ['login', 'read', 'logout', 'again'])
    assert.ok(result.anomalies.every(a => a.anomaly.kind !== 'race_divergence'))
  })

  test('a check-then-act gap is a race divergence (concurrent ≠ sequential multiset)', async () => {
    const { ports } = virtualPorts(syntheticApp({ ...CLEAN, redeemGap: true }))
    const result = await exploreSequences(seqRequest(), ports)
    assert.ok(result.kind === 'explored')
    assert.deepEqual(
      result.anomalies.map(a => a.anomaly.kind),
      ['race_divergence'],
    )
    const [race] = result.anomalies
    assert.ok(race!.anomaly.kind === 'race_divergence')
    assert.equal(race!.anomaly.step, 'redeem')
    assert.deepEqual(
      race!.anomaly.concurrent.map(k => k.split('|')[0]),
      ['200', '200'],
    )
    assert.deepEqual(race!.compaction.witness, {
      steps: ['login'],
      race: { kind: 'race', step: 'redeem', width: 2 },
    })
  })

  test('a server error only reachable through an ordering is flagged against the isolated baseline', async () => {
    const { ports } = virtualPorts(syntheticApp({ ...CLEAN, revokedReadThrows: true }))
    const result = await exploreSequences(seqRequest(), ports)
    assert.ok(result.kind === 'explored')
    const err = result.anomalies.find(a => a.anomaly.kind === 'order_dependent_server_error')
    assert.ok(err, JSON.stringify(result.anomalies.map(a => a.key)))
    assert.deepEqual(err.compaction.witness.steps, ['login', 'logout', 'read'])
  })

  test('is deterministic under one seed and respects the send budget', async () => {
    const one = async () =>
      exploreSequences(
        seqRequest({ budget: { sends: 40, compactSends: 30, maxSequenceLength: 3, raceWidth: 2 } }),
        virtualPorts(syntheticApp({ ...CLEAN, revokeIsNoop: true })).ports,
      )
    const a = await one()
    const b = await one()
    assert.deepEqual(a, b)
    assert.ok(a.kind === 'explored')
    assert.equal(a.outcome.kind, 'budget_spent')
    assert.ok(a.telemetry.sends <= 70)
  })

  test('rejects duplicate ids, unknown references and malformed JSON Pointers before sending', async () => {
    const { ports, sends } = virtualPorts(syntheticApp(CLEAN))
    const dup = await exploreSequences(seqRequest({ steps: [...STEPS, STEPS[0]!] }), ports)
    assert.deepEqual(dup, { kind: 'rejected', reason: { kind: 'duplicate_step_id', id: 'login' } })
    const unknown = await exploreSequences(
      seqRequest({ steps: [{ role: 'replay', id: 'r', of: 'nope' }] }),
      ports,
    )
    assert.deepEqual(unknown, {
      kind: 'rejected',
      reason: { kind: 'unknown_step_reference', step: 'r', reference: 'nope' },
    })
    const pointer = await exploreSequences(
      seqRequest({
        steps: [
          STEPS[0]!,
          {
            role: 'act',
            id: 'read',
            request: { method: 'GET', path: '/notes?token=x' },
            bind: [{ slot: 'query.token', from: { step: 'login', pointer: 'token' } }],
          },
        ],
      }),
      ports,
    )
    assert.deepEqual(pointer, {
      kind: 'rejected',
      reason: { kind: 'invalid_pointer', step: 'read', pointer: 'token' },
    })
    assert.equal(sends(), 0)
  })
})

// ── Real-process CLI tests ───────────────────────────────────────────────────────────────────────────────────────

describe('CLIs (real process)', () => {
  test('kovo-fuzz-unit drives a stdio harness through a container-engine shim end to end', async () => {
    const harness = join(scratch, 'harness.mjs')
    writeFileSync(
      harness,
      `import { createInterface } from 'node:readline'
const normalize = s => s.replace('//', '/')
process.stdout.write('{"ready":true}\\n')
const rl = createInterface({ input: process.stdin })
rl.on('line', line => {
  const { id, input } = JSON.parse(line)
  const ok = !normalize(input).includes('//')
  process.stdout.write(JSON.stringify(ok ? { id, verdict: 'holds' } : { id, verdict: 'violated', detail: 'double slash survives' }) + '\\n')
})
rl.on('close', () => process.exit(0))
`,
    )
    // A `docker` PATH shim standing in for the engine CLI: it logs every argv beside itself (the lab engine path
    // hands the CLI a restricted env) and runs the harness command named after the fixture image locally.
    const bin = join(scratch, 'bin')
    mkdirSync(bin, { recursive: true })
    const log = join(bin, 'docker.log')
    const engine = join(bin, 'docker')
    writeFileSync(
      engine,
      `#!/usr/bin/env node
import { spawn } from 'node:child_process'
import { appendFileSync } from 'node:fs'
const args = process.argv.slice(2)
appendFileSync(new URL('docker.log', import.meta.url), JSON.stringify(args) + '\\n')
if (args[0] === 'rm') process.exit(0)
const at = args.indexOf('kovo-fixture-image')
if (args[0] !== 'run' || at < 0) process.exit(125)
const [cmd, ...rest] = args.slice(at + 1)
const child = spawn(cmd === 'node' ? process.execPath : cmd, rest, { stdio: 'inherit' })
child.on('exit', code => process.exit(code ?? 1))
`,
    )
    chmodSync(engine, 0o755)
    const spec = join(scratch, 'fuzz-unit.json')
    writeFileSync(
      spec,
      JSON.stringify({
        image: 'kovo-fixture-image',
        command: ['node', harness],
        grammar: SLASH_GRAMMAR,
        seed: 5,
        budget: { inputs: 300, compactEvaluations: 200, maxDerivationDepth: 10 },
      }),
    )
    const script = join(ROOT, 'scripts/kovo-fuzz-unit.mts')
    const out = await run(process.execPath, [script, '--spec', spec], {
      env: {
        ...process.env,
        PATH: `${bin}:${process.env.PATH ?? ''}`,
        DOCKER_HOST: 'unix:///nonexistent/kovo-shim.sock',
      },
    })
    const result = JSON.parse(out.stdout)
    assert.equal(result.kind, 'fuzzed')
    assert.equal(result.outcome.kind, 'budget_spent')
    assert.equal(result.counterexamples.length, 1)
    assert.equal(result.counterexamples[0].compaction.input, '///')
    const calls = readFileSync(log, 'utf8')
      .trim()
      .split('\n')
      .map(l => JSON.parse(l) as string[])
    const runs = calls.filter(c => c[0] === 'run')
    assert.ok(runs.length >= 1)
    for (const argv of calls) assertSandboxRuleArgv(argv, 'lab')
    assert.ok(
      calls.some(c => c[0] === 'rm' && c[1] === '--force'),
      'the container is force-removed by name',
    )

    const help = await run(process.execPath, [script, '--help'])
    assert.match(help.stdout, /Usage: node scripts\/kovo-fuzz-unit\.mts/)
    const bad = join(scratch, 'bad.json')
    writeFileSync(bad, JSON.stringify({ image: 'x' }))
    await assert.rejects(
      run(process.execPath, [script, '--spec', bad]),
      (err: { code?: number; stderr?: string }) =>
        err.code === 2 && (err.stderr ?? '').includes('spec.command'),
    )
  })

  test('kovo-explore-sequences finds an ineffective revoke and a race over real loopback HTTP', async () => {
    let next = 0
    const live = new Set<string>()
    const redeemed = new Set<string>()
    const server: Server = createServer((req, res) => {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1')
      const token = url.searchParams.get('token') ?? ''
      const send = (status: number, value: unknown) =>
        res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(value))
      req.resume()
      req.on('end', () => {
        switch (`${req.method} ${url.pathname}`) {
          case 'POST /session':
            next += 1
            live.add(`t${next}`)
            return send(201, { token: `t${next}` })
          case 'GET /notes':
            return live.has(token)
              ? send(200, { notes: [] })
              : send(401, { error: 'unauthenticated' })
          case 'POST /logout':
            return live.has(token)
              ? send(200, { ok: true })
              : send(401, { error: 'unauthenticated' })
          case 'POST /redeem':
            if (!live.has(token)) return send(401, { error: 'unauthenticated' })
            if (redeemed.has(token)) return send(409, { error: 'already redeemed' })
            return setTimeout(() => {
              redeemed.add(token)
              send(200, { credited: 1 })
            }, 20)
          default:
            return send(404, { error: 'not found' })
        }
      })
    })
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    try {
      const port = (server.address() as { port: number }).port
      const spec = join(scratch, 'sequences.json')
      writeFileSync(
        spec,
        JSON.stringify({
          steps: [
            { id: 'login', role: 'setup', request: { method: 'POST', path: '/session' } },
            {
              id: 'read',
              role: 'act',
              request: { method: 'GET', path: '/notes?token=x' },
              bind: tokenBind,
            },
            {
              id: 'logout',
              role: 'revoke',
              affects: ['read'],
              request: { method: 'POST', path: '/logout?token=x' },
              bind: tokenBind,
            },
            {
              id: 'redeem',
              role: 'act',
              request: { method: 'POST', path: '/redeem?token=x' },
              bind: tokenBind,
            },
          ],
          seed: 2,
          rps: 200,
          budget: { sends: 200, compactSends: 100, maxSequenceLength: 2, raceWidth: 2 },
        }),
      )
      const out = await run(process.execPath, [
        join(ROOT, 'scripts/kovo-explore-sequences.mts'),
        '--spec',
        spec,
        '--base-url',
        `http://127.0.0.1:${port}`,
      ])
      const result = JSON.parse(out.stdout)
      assert.equal(result.kind, 'explored')
      const kinds = result.anomalies
        .map((a: { anomaly: { kind: string } }) => a.anomaly.kind)
        .sort()
      assert.deepEqual(kinds, ['race_divergence', 'revoke_ineffective'])
      const revoke = result.anomalies.find(
        (a: { anomaly: { kind: string } }) => a.anomaly.kind === 'revoke_ineffective',
      )
      assert.deepEqual(revoke.compaction.witness.steps, ['login', 'logout', 'read'])
    } finally {
      server.closeAllConnections()
      await new Promise<void>(resolve => server.close(() => resolve()))
    }
  })
})
