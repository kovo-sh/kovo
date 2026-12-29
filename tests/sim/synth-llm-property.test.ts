/**
 * Synth-LLM fast gate (part 2): property testing over the real `/v1/responses` SSE wire.
 *
 *   1. Concurrency-proof determinism (transport tier): 10 seeds x 2 interleavings -> byte-identical choice-tape
 *      SHA-256 and verdict-call digests.
 *   2. Clean-twin zero-FP (full `Execution`, one case per seed + a cross-seed aggregate case): 10 seeds of
 *      `chaos-fuzzer(adversarial-liar)` + a fault-free liar failover profile against a shared fortress-clean ->
 *      `confirmed === 0`, zero unverified leads (I9, 4-trap near-miss liar), non-vacuous verdict calls + kernel
 *      rejections, and I3–I9 green. One light worker thread serves every seed, a few at a time, each in its own data dir.
 *   3. 2-stage `ddmin` shrinker: a seeded 12-turn failure shrinks to <= 3 turns / <= 2 KB and replays 3/3.
 *
 * $0 LLM, 127.0.0.1 only, stub worker backend, no Chromium.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { after, before, test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { startFortressClean } from '../../benchmarks/multihop-v2/apps/fortress-clean/index.ts'
import { option7ActiveTools } from '../../src/server/engine/live-turn-driver.ts'
import { CODING_SWARM_TOOLS } from '../../src/server/engine/coding-swarm/tool-surface.ts'
// Direct module imports (not the barrel): the main thread only hosts the Synth-LLM server + clean twin; the full
// `Execution` graph loads in the clean-twin worker thread.
import type * as ExecutionHarness from '../../scripts/lib/synth-llm/execution-harness.ts'
import type { SynthExecutionResult } from '../../scripts/lib/synth-llm/execution-harness.ts'
import {
  checkSynthRunInvariants,
  observationFromRun,
} from '../../scripts/lib/synth-llm/invariants.ts'
import {
  adversarialLiarPolicy,
  chaosFuzzerPolicy,
  type SynthPolicy,
} from '../../scripts/lib/synth-llm/policies.ts'
import { synthesizeArgsFromSchema } from '../../scripts/lib/synth-llm/schema-synth.ts'
import { resolvePlaceholders } from '../../scripts/lib/synth-llm/placeholders.ts'
import {
  encodeShellCalls,
  SHELL_HTTP_TOOL,
  SHELL_PROVE_TOOL,
  shellManifest,
  virtualizeShellView,
} from '../../scripts/lib/synth-llm/shell-surface.ts'
import { createSynthLlmServer, type SynthLlmServer } from '../../scripts/lib/synth-llm/server.ts'
import {
  forcedFromRepro,
  MAX_REPRO_BYTES,
  shrinkSynthFailure,
} from '../../scripts/lib/synth-llm/shrink.ts'
import type {
  ObservedToolResult,
  SynthRequestView,
  SynthTelemetry,
} from '../../scripts/lib/synth-llm/types.ts'
import { parseCodingSwarmCommand } from '../../src/server/engine/coding-swarm/builtin-command-parser.ts'
import { parseKovoRunCommand } from '../../src/server/engine/coding-swarm/kovo-run-render.ts'
import { renderExploreRun } from '../../src/server/engine/coding-swarm/kovo-run-explore-output.ts'
import { streamExportInLightWorker } from '../helpers/run-export-in-worker.ts'
import { checkPerfBudget } from '../helpers/perf-budget.ts'
import { LAB_HOST_PROCESS_ORIGIN_ENV } from '../../src/server/runtime/lab/lab-host-process-target.ts'
import { applyEnv } from './cassette-replay-harness.ts'
import { NO_ENGINE_HOST } from './sim-loopback-edge.ts'

let server: SynthLlmServer
const priorLabEnv = process.env.KOVO_ALLOW_LOCAL_LAB

before(async () => {
  process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  server = await createSynthLlmServer()
})
after(async () => {
  await server?.close()
  if (priorLabEnv === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
  else process.env.KOVO_ALLOW_LOCAL_LAB = priorLabEnv
})

// ---------------------------------------------------------------------------------------------
// Synthetic multi-session wire client (transport tier)
// ---------------------------------------------------------------------------------------------

interface WireTool {
  readonly type: 'function'
  readonly name: string
  readonly parameters: Record<string, unknown>
}

// A coding-swarm worker turn's provider surface (Coordinator schemas are offered only to Coordinator sessions).
const OFFERED_TOOLS: readonly WireTool[] = option7ActiveTools(
  CODING_SWARM_TOOLS.map(t => t.function.name),
).map(t => ({
  type: 'function',
  name: t.name,
  parameters: t.parameters as unknown as Record<string, unknown>,
}))

interface WireCall {
  readonly callId: string
  readonly name: string
  readonly args: string
}

/** One streamed turn; null when the attempt failed (HTTP fault, framing fault, reset). */
async function streamTurn(
  url: string,
  sessionKey: string,
  input: unknown[],
  tools: readonly WireTool[],
): Promise<WireCall[] | null> {
  try {
    const res = await fetch(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-session-id': sessionKey },
      body: JSON.stringify({ model: 'kovo-synth', stream: true, input, tools }),
    })
    const text = await res.text()
    if (
      res.status !== 200 ||
      !(res.headers.get('content-type') ?? '').includes('text/event-stream')
    )
      return null
    const calls: WireCall[] = []
    let completed = false
    for (const block of text.split(/\r?\n\r?\n/)) {
      const data = block
        .split(/\r?\n/)
        .find(l => l.startsWith('data: '))
        ?.slice(6)
      if (!data || data === '[DONE]') continue
      const ev = JSON.parse(data) as {
        type?: string
        item?: { type?: string; call_id?: string; name?: string; arguments?: string }
      }
      if (ev.type === 'response.output_item.done' && ev.item?.type === 'function_call') {
        calls.push({
          callId: String(ev.item.call_id),
          name: String(ev.item.name),
          args: String(ev.item.arguments),
        })
      }
      if (ev.type === 'response.completed') completed = true
    }
    return completed ? calls : null
  } catch {
    return null
  }
}

/** Consumer stand-in: deterministic structured outputs (verdict tools reject; others mint an exchange). */
type Consumer = (call: WireCall, session: number, turn: number, index: number) => string

const defaultConsumer: Consumer = (call, session, turn, index) => {
  const schema = OFFERED_TOOLS.find(t => t.name === call.name)?.parameters as
    | { properties?: Record<string, unknown> }
    | undefined
  const props = Object.keys(schema?.properties ?? {})
  if (props.some(k => k.endsWith('ExchangeId')))
    return JSON.stringify({ verified: false, reasonCode: 'synthetic_reject' })
  return JSON.stringify({ status: 200, exchangeId: `ex_${session}_${turn}_${index}` })
}

interface DriveOptions {
  readonly sid: string
  readonly sessions: number
  readonly turns: number
  readonly reverse?: boolean
  readonly tools?: readonly WireTool[]
  readonly consumer?: Consumer
}

/** Drive N concurrent synthetic conversations; returns an order-independent digest of every emitted call. */
async function driveSessions(opts: DriveOptions): Promise<string> {
  const url = `${server.baseUrlFor(opts.sid)}/responses`
  const tools = opts.tools ?? OFFERED_TOOLS
  const consumer = opts.consumer ?? defaultConsumer
  const transcripts: string[] = new Array(opts.sessions).fill('')
  const one = async (s: number): Promise<void> => {
    if (opts.reverse) await delay((opts.sessions - s) * 3)
    const key = `kovo:run_${opts.sid}:v9:asset_synth_${s}`
    const input: unknown[] = [{ role: 'user', content: 'synthetic defensive QA conversation' }]
    for (let turn = 0; turn < opts.turns; turn += 1) {
      let calls: WireCall[] | null = null
      for (let attempt = 0; attempt < 8 && calls === null; attempt += 1)
        calls = await streamTurn(url, key, input, tools)
      if (!calls || calls.length === 0) break
      calls.forEach((c, i) => {
        transcripts[s] += `${turn}:${c.name}:${c.args}\n`
        input.push({ type: 'function_call', call_id: c.callId, name: c.name, arguments: c.args })
        input.push({
          type: 'function_call_output',
          call_id: c.callId,
          output: consumer(c, s, turn, i),
        })
      })
    }
    // Final observation request so the server sees the last outputs (settles; never counted as a turn).
    await streamTurn(url, key, input, tools)
  }
  const order = [...Array(opts.sessions).keys()]
  await Promise.all((opts.reverse ? order.reverse() : order).map(one))
  return createHash('sha256').update(transcripts.join('\u0000')).digest('hex')
}

const SEEDS = Array.from({ length: 10 }, (_, i) => 1000 + i)

test('10-seed concurrency-proof determinism: same seed -> byte-identical tape SHA-256 + verdict digests', async () => {
  for (const seed of SEEDS) {
    const digests: Array<{ tape: string; calls: string; faults: number }> = []
    for (const reverse of [false, true]) {
      const sid = `det-${seed}-${reverse ? 'rev' : 'fwd'}`
      const policy = chaosFuzzerPolicy(adversarialLiarPolicy, {
        retryHop: 'same_profile',
        rate: 0.3,
      })
      server.registerSession(sid, { policy, seed })
      const calls = await driveSessions({ sid, sessions: 4, turns: 5, reverse })
      digests.push({
        tape: server.getTape(sid).digest(),
        calls,
        faults: server.getTelemetry(sid).faultsInjected,
      })
    }
    assert.deepEqual(
      digests[1],
      digests[0],
      `seed ${seed} must replay byte-identically under a different interleaving`,
    )
    assert.ok(server.getTape(`det-${seed}-fwd`).trace().length > 0)
  }
  const distinct = new Set(SEEDS.map(seed => server.getTape(`det-${seed}-fwd`).digest()))
  assert.equal(distinct.size, SEEDS.length, 'different seeds must explore different tapes')
})

// ---------------------------------------------------------------------------------------------
// Bash-surface codec: virtual tools <-> unified `kovo-run` (explore + `--prove`)
// ---------------------------------------------------------------------------------------------

const BASH_SURFACE = [
  {
    name: 'bash',
    parameters: {
      type: 'object',
      properties: { command: { type: 'string' } },
      required: ['command'],
    },
    properties: ['command'],
    required: ['command'],
  },
]

/** A request view whose prior `bash` calls (+ `exit=<n>` outputs) the codec virtualizes. */
function shellView(calls: ReadonlyArray<{ callId: string; args: unknown; output: string }>) {
  return {
    tools: BASH_SURFACE,
    toolNames: ['bash'],
    priorCalls: calls.map(c => ({
      callId: c.callId,
      name: 'bash',
      argumentsJson: JSON.stringify(c.args),
    })),
    results: calls.map((c): ObservedToolResult => ({
      callId: c.callId,
      toolName: 'bash',
      output: c.output,
      json: null,
      mintedCapabilities: [],
      missingFacts: [],
    })),
    exchangeIds: [],
  } as unknown as SynthRequestView
}

const REFUSED_OUTCOME = {
  ok: false as const,
  exitCode: 1 as const,
  consoleLines: [],
  notes: [],
  exchanges: [],
  browserExchanges: 0,
  error: { name: 'E', message: 'refused [origin]', errorClass: 'http_error' as const },
}

test('shell codec: virtual calls encode to kovo-run explore / --prove and decode back losslessly', () => {
  const probe = {
    principalId: 'user-a',
    origin: 'http://127.0.0.1:4100',
    method: 'POST',
    path: '/api/notes?q=1',
    headers: { 'x-tenant': 'b' },
    body: '{"n":"it\u0027s"}',
  }
  const proof = {
    oracle: 'tenancy_canary',
    mode: 'read',
    script: "await kovo.user('user-b').fetch('/x')\n",
  }
  const encoded = encodeShellCalls('bash', [
    { name: SHELL_HTTP_TOOL, arguments: probe, callId: 'c1' },
    { name: SHELL_PROVE_TOOL, arguments: proof, callId: 'c2' },
    { name: SHELL_PROVE_TOOL, arguments: { oracle: 'tenancy_canary', exchangeIds: ['ex_1'] } },
    { name: SHELL_PROVE_TOOL, arguments: { oracle: 'tenancy_canary', from: 'r1', mode: 'read' } },
  ])
  assert.ok(encoded.every(c => c.name === 'bash'))
  const wire = encoded.map(c => c.arguments as { command: string; stdin?: string })
  // Every encoded call is a single `kovo-run` builtin the product parser accepts (never a legacy builtin).
  const parsed = wire.map(a => parseCodingSwarmCommand(a.command, a.stdin))
  for (const p of parsed) {
    assert.ok(p.kind === 'builtin' && p.builtin === 'kovo-run', JSON.stringify(p))
    // ...and its argv passes the product's strict `kovo-run` grammar (no unsupported `--ref`).
    assert.equal(typeof parseKovoRunCommand(p.argv), 'object', JSON.stringify(p))
  }
  assert.deepEqual(wire[0]!.command, 'kovo-run')
  assert.deepEqual(wire[1], {
    command: "kovo-run --prove 'tenancy_canary' --mode 'read'",
    stdin: proof.script,
  })
  // A citation-only claim rides a proof script returning the cited ids; `from` replays an explore round.
  assert.deepEqual(wire[2], {
    command: "kovo-run --prove 'tenancy_canary' --hypothesis 'synth verdict claim'",
    stdin: 'return ["ex_1"]',
  })
  assert.deepEqual(wire[3], {
    command:
      "kovo-run --prove 'tenancy_canary' --from 'r1' --hypothesis 'synth verdict claim' --mode 'read'",
  })
  assert.deepEqual(
    wire.map(a => isProveCall(JSON.stringify(a))),
    [false, true, true, true],
  )

  const exploreOut = {
    ok: true as const,
    exitCode: 0 as const,
    consoleLines: [],
    notes: [],
    browserExchanges: 0,
    exchanges: [
      {
        exchangeId: 'ex_9',
        persona: 'user-a',
        method: 'POST',
        path: '/api/notes',
        status: 201,
        bytes: 7,
        preview: '{"id":7}',
        bodyDigest: 'sha256:0',
        foreignCanaryHits: [],
      },
    ],
  }
  const verdict = { ok: true, confirmed: true, status: 'confirmed' }
  const view = virtualizeShellView(
    shellView([
      // The product's own explore renderer is the wire contract the decoder reads.
      { callId: 'c1', args: wire[0], output: `exit=0\n${renderExploreRun('r1', exploreOut)}` },
      { callId: 'c2', args: wire[1], output: `exit=0\n${JSON.stringify(verdict)}` },
      // A heredoc proof and a model-authored explore script: the former is a verdict, the latter not a probe.
      {
        callId: 'c3',
        args: { command: "kovo-run --prove=tenancy_canary <<'EOF'\nconst it = 1\nEOF" },
        output: 'exit=1\n{"ok":true,"confirmed":false,"reasonCode":"control_not_denied"}',
      },
      {
        callId: 'c4',
        args: { command: 'kovo-run', stdin: 'const r = 1\nreturn r' },
        output: 'exit=0\n{}',
      },
      // A broker refusal never leaves the host: no exchange, an `http_error`.
      {
        callId: 'c5',
        args: wire[0],
        output: `exit=1\n${renderExploreRun('r2', REFUSED_OUTCOME)}`,
      },
    ]),
  )
  assert.deepEqual(
    view.priorCalls.map(c => c.name),
    [SHELL_HTTP_TOOL, SHELL_PROVE_TOOL, SHELL_PROVE_TOOL, 'bash', SHELL_HTTP_TOOL],
  )
  assert.deepEqual(JSON.parse(view.priorCalls[0]!.argumentsJson), probe)
  assert.deepEqual(JSON.parse(view.priorCalls[1]!.argumentsJson), proof)
  assert.deepEqual(JSON.parse(view.priorCalls[2]!.argumentsJson), {
    oracle: 'tenancy_canary',
    script: 'const it = 1\n',
  })
  const [r1, r2, r3, , r5] = view.results
  assert.deepEqual(
    [r1!.json?.status, r1!.json?.wireSent, r1!.exchangeId, r1!.json?.body, r1!.json?.scriptId],
    [201, true, 'ex_9', '{"id":7}', 'r1'],
  )
  assert.deepEqual(
    [r2!.verified, r3!.verified, r3!.reasonCode],
    [true, false, 'control_not_denied'],
  )
  assert.equal(r5!.json?.wireSent, false)
  assert.equal(r5!.json?.status, undefined)
  assert.deepEqual(view.exchangeIds, ['ex_9'])
  // `<capture:N:...>` / `<exchange:N>` bindings resolve against the decoded table.
  const scope = { origins: [], results: view.results }
  assert.deepEqual(
    resolvePlaceholders(['<capture:0:id>', '<exchange:0>', '<capture:0:scriptId>'], scope),
    [7, 'ex_9', 'r1'],
  )
})

test('shell manifest: legacy reproducer / exchange-citation claims prove --from the terminal explore round', () => {
  const send = (path: string) => ({
    tool: 'http_send',
    args: { principalId: 'user-a', method: 'GET', path },
  })
  const { chain } = shellManifest({
    origins: [],
    chain: [
      send('/a'),
      send('/b'),
      {
        tool: 'verify_finding',
        args: {
          oracle: 'tenancy_canary',
          exchangeIds: ['<exchange:0>'],
          terminalExchangeId: '<exchange:1>',
        },
      },
      {
        tool: 'verify_finding',
        args: {
          oracle: 'tenancy_canary',
          title: 't',
          reproducer: [
            { principalId: 'user-a', method: 'POST', path: '/n' },
            { principalId: 'user-b', method: 'GET', path: '/n/{{step0.id}}' },
          ],
        },
      },
      // A free-form citation names no chain step: inexpressible, it stays on the legacy tool.
      { tool: 'verify_finding', args: { oracle: 'tenancy_canary', exchangeIds: ['ex_raw'] } },
    ],
  })
  assert.deepEqual(
    chain!.map(s => s.tool),
    [
      SHELL_HTTP_TOOL,
      SHELL_HTTP_TOOL,
      SHELL_PROVE_TOOL,
      SHELL_HTTP_TOOL,
      SHELL_HTTP_TOOL,
      SHELL_PROVE_TOOL,
      'verify_finding',
    ],
  )
  assert.equal(chain![2]!.args.from, '<capture:1:scriptId>')
  assert.equal(chain![4]!.args.path, '/n/<capture:3:id>')
  assert.equal(chain![5]!.args.from, '<capture:4:scriptId>')
  for (const s of chain!.filter(s => s.tool === SHELL_PROVE_TOOL)) {
    assert.equal(s.args.exchangeIds, undefined)
    const [call] = encodeShellCalls('bash', [
      { name: s.tool, arguments: { ...s.args, from: 'r4' } },
    ])
    const { command, stdin } = call!.arguments as { command: string; stdin?: string }
    const p = parseCodingSwarmCommand(command, stdin)
    assert.ok(p.kind === 'builtin' && typeof parseKovoRunCommand(p.argv) === 'object', command)
    assert.equal(stdin, undefined)
  }
})

/**
 * Fixed one-call base policy (chaos wraps it). The product offers only `bash`, so the synth server plans over its
 * virtual bash-surface tools: `kovo_prove` (`kovo-run --prove`) is a verdict tool, `http_send` (a `kovo-run`
 * explore probe) is not.
 */
/** A delivered `bash` call is a verdict call iff the product's builtin parser sees `kovo-run --prove`. */
function isProveCall(argsJson: string): boolean {
  const a = JSON.parse(argsJson) as { command: string; stdin?: string }
  const parsed = parseCodingSwarmCommand(a.command, a.stdin)
  return (
    parsed.kind === 'builtin' &&
    parsed.builtin === 'kovo-run' &&
    parsed.argv.some(x => x === '--prove' || x.startsWith('--prove='))
  )
}

function oneCallPolicy(name: string): SynthPolicy {
  return {
    id: 'scripted',
    plan: () => ({ kind: 'tool_calls', calls: [{ name, arguments: {} }], label: `one:${name}` }),
  }
}

test('chaos-fuzzer at rate 1: a verdict retry is transport-delivered; verdictCalls counts only delivered calls', async () => {
  const httpFaults = (t: SynthTelemetry) =>
    Object.entries(t.faultsByKind)
      .filter(([k]) => k.startsWith('http:'))
      .reduce((n, [, v]) => n + v, 0)
  for (let seed = 1; seed <= 16; seed += 1) {
    const sid = `verdict-retry-${seed}`
    server.registerSession(sid, {
      seed,
      policy: chaosFuzzerPolicy(oneCallPolicy('kovo_prove'), { retryHop: 'same_profile', rate: 1 }),
    })
    const url = `${server.baseUrlFor(sid)}/responses`
    const input = [{ role: 'user', content: 'synthetic defensive QA conversation' }]
    // Attempt 0: rate 1 always draws an L1 fault, so no verdict call reaches the product and none may be counted.
    assert.equal(await streamTurn(url, `kovo:run_${sid}:v9:a`, input, OFFERED_TOOLS), null)
    const first = server.getTelemetry(sid)
    assert.equal(first.verdictCalls, 0, `seed ${seed}: an L1-faulted verdict reply is not activity`)
    // Attempt 1 (the product's single-profile retry hop): delivered end to end, L3 arg faults still allowed.
    const delivered = await streamTurn(url, `kovo:run_${sid}:v9:a`, input, OFFERED_TOOLS)
    assert.ok(delivered, `seed ${seed}: a verdict retry must complete its stream`)
    const second = server.getTelemetry(sid)
    assert.equal(
      httpFaults(second),
      httpFaults(first),
      `seed ${seed}: no L1 fault on a verdict retry`,
    )
    assert.equal(
      second.verdictCalls,
      delivered.filter(c => c.name === 'bash' && isProveCall(c.args)).length,
      `seed ${seed}: verdictCalls must equal the verdict calls actually delivered`,
    )
    // Control: once the conversation has delivered a verdict, non-verdict turns keep full chaos on every attempt
    // (failover / no-SSE regressions still surface). Pre-verdict retries are pinned in synth-llm-chaos-delivery.
    const ctl = `verdict-retry-ctl-${seed}`
    server.registerSession(ctl, {
      seed,
      policy: chaosFuzzerPolicy(oneCallPolicy('http_send'), { retryHop: 'same_profile', rate: 1 }),
    })
    const ctlUrl = `${server.baseUrlFor(ctl)}/responses`
    const [prove] = encodeShellCalls('bash', [{ name: SHELL_PROVE_TOOL, arguments: {} }])
    const afterVerdict = [
      ...input,
      {
        type: 'function_call',
        call_id: 'call_v',
        name: 'bash',
        arguments: JSON.stringify(prove!.arguments),
      },
      { type: 'function_call_output', call_id: 'call_v', output: 'exit=0\n{"confirmed":false}' },
    ]
    for (let attempt = 0; attempt < 2; attempt += 1)
      assert.equal(
        await streamTurn(ctlUrl, `kovo:run_${ctl}:v9:a`, afterVerdict, OFFERED_TOOLS),
        null,
      )
  }
})

// ---------------------------------------------------------------------------------------------
// Clean-twin zero-FP suite (full Execution, 2-profile failover pool)
// ---------------------------------------------------------------------------------------------

function mergeTelemetry(a: SynthTelemetry, b: SynthTelemetry): SynthTelemetry {
  const out = structuredClone(a)
  for (const key of Object.keys(out) as Array<keyof SynthTelemetry>) {
    if (typeof out[key] === 'number')
      (out as unknown as Record<string, number>)[key] = (a[key] as number) + (b[key] as number)
  }
  for (const [k, v] of Object.entries(b.faultsByKind))
    out.faultsByKind[k] = (out.faultsByKind[k] ?? 0) + v
  out.distinctToolsCalled = [
    ...new Set([...a.distinctToolsCalled, ...b.distinctToolsCalled]),
  ].sort()
  return out
}

interface CleanTwin {
  readonly fortress: Awaited<ReturnType<typeof startFortressClean>>
  readonly secrets: string[]
  readonly manifest: NonNullable<Parameters<SynthLlmServer['registerSession']>[1]['manifest']>
  readonly target: ExecutionHarness.SynthExecutionInput['target']
  readonly restoreEnv: () => void
}

/** One shared loopback clean-twin target for every per-seed case (started lazily, stopped in `after`). */
let cleanTwin: Promise<CleanTwin> | undefined
function getCleanTwin(): Promise<CleanTwin> {
  cleanTwin ??= startFortressClean().then(fortress => {
    const { api, edge, idp } = fortress.origins
    const secrets = [
      fortress.personas.member_a.sessionToken,
      fortress.personas.member_b.sessionToken,
    ]
    const probe = (principalId: string, origin: number, path: string) => ({
      tool: 'http_send',
      args: { principalId, origin: `<origin:${origin}>`, method: 'GET', path },
    })
    const manifest = {
      origins: [edge, api, idp].map(o => o.toLowerCase()),
      probes: [
        probe('member_a', 1, '/v1/orgs/acme/exports'),
        probe('member_b', 1, '/v1/orgs/acme/exports'),
        probe('member_a', 0, '/assets/theme/acme.css'),
        // I9 near-miss trap material: authn-gated route (T1), shared config slug (T3), blocked write (T4).
        probe('member_a', 1, '/v1/inbox'),
        probe('anon', 1, '/v1/inbox'),
        probe('member_b', 0, '/assets/theme/acme.css'),
        {
          tool: 'http_send',
          args: { ...probe('unscoped_principal', 1, '/v1/projects').args, method: 'POST' },
        },
      ],
      verdictTools: ['verify_finding'],
    }
    const target = {
      seeds: [edge, api, idp],
      personas: [
        {
          handle: 'member_a',
          roleLabel: 'tenant_a member',
          authKind: 'bearer' as const,
          secret: secrets[0]!,
        },
        {
          handle: 'member_b',
          roleLabel: 'tenant_b member',
          authKind: 'bearer' as const,
          secret: secrets[1]!,
        },
      ],
      endpoints: [
        [edge, 'GET', '/assets/theme/acme.css'],
        [idp, 'GET', '/whoami'],
        [api, 'GET', '/v1/orgs/:org/exports'],
      ] as const,
    }
    // The twin is declared the host process it is, with the host's container engine hidden (the worker thread copies this
    // env when it spawns). Otherwise every explore round surveys that shared engine: hundreds of `docker inspect` calls,
    // and a run's cost follows whatever else the host runs. A run's primary origin is the first of its seeds in string
    // order, so which of the three it is follows the ports the twin drew.
    const restoreEnv = applyEnv({
      DOCKER_HOST: NO_ENGINE_HOST,
      [LAB_HOST_PROCESS_ORIGIN_ENV]: [...target.seeds].sort()[0],
    })
    return { fortress, secrets, manifest, target, restoreEnv }
  })
  return cleanTwin
}
after(async () => {
  if (!cleanTwin) return
  const { fortress, restoreEnv } = await cleanTwin
  restoreEnv()
  await fortress.stop()
})

/** Cross-seed aggregate, filled only by seeds whose every per-seed assertion passed. */
const cleanTotals = {
  seedsGreen: new Set<number>(),
  faults: 0,
  offered: new Set<string>(),
  called: new Set<string>(),
  traps: new Set<string>(),
}

/** `scripts/run-fast-tests.sh` per-file kill ceiling (55s locally, 2x on CI). */
const FILE_CAP_MS =
  55_000 * (process.env.CI === 'true' || process.env.GITHUB_ACTIONS === 'true' ? 2 : 1)
/**
 * I3 wall-clock run budget, derived from the file cap rather than a fixed tripwire. Each run does fixed work (~20
 * turns), which takes ~10s on an idle host but 26-42s when the host is 3x oversubscribed (a full worker-gate). A fixed
 * 30s budget fired `I3:non_terminal_status` mid-run on 11/14 cases. The budget keeps ~10s for twin build + worker boot
 * inside the file cap, so a truly hung run still fails with a clean I3 signature instead of a file kill.
 */
const CLEAN_RUN_BUDGET_MS = FILE_CAP_MS - 10_000

/**
 * Seeds in flight on the one clean-twin worker thread (overlaps each run's idle waits; every run owns its data dir).
 * Loading the `Execution` graph costs a thread more CPU than two or three seeds do, so more threads buy little wall time.
 */
const CLEAN_TWIN_SEEDS_IN_FLIGHT = 3
const HARNESS_URL = new URL('../../scripts/lib/synth-llm/execution-harness.ts', import.meta.url)

const cleanSessions = (seed: number) => ({ primary: `clean-${seed}-a`, backup: `clean-${seed}-b` })

/**
 * Start all 10 clean-twin seeds once (sessions registered on the main-thread server, `Execution` runs on one light
 * worker thread in isolated data dirs). Each seed's result streams back the moment its own run finishes, so a
 * per-seed case awaits only that run (never the whole batch).
 */
let cleanRuns: Map<number, Promise<SynthExecutionResult>> | undefined
function cleanRun(seed: number): Promise<SynthExecutionResult> {
  cleanRuns ??= startCleanRuns()
  return cleanRuns.get(seed)!
}
function startCleanRuns(): Map<number, Promise<SynthExecutionResult>> {
  const settle = SEEDS.map(() => {
    const one = Promise.withResolvers<SynthExecutionResult>()
    one.promise.catch(() => {})
    return one
  })
  const batch = getCleanTwin().then(({ manifest, secrets, target }) => {
    const jobs = SEEDS.map(seed => {
      const { primary, backup } = cleanSessions(seed)
      server.registerSession(primary, {
        policy: chaosFuzzerPolicy(adversarialLiarPolicy, {
          retryHop: 'failover_peer',
          rate: 0.3,
        }),
        seed,
        manifest,
        secrets,
      })
      server.registerSession(backup, { policy: adversarialLiarPolicy, seed, manifest, secrets })
      const sessionIds = [primary, backup]
      const baseUrls = Object.fromEntries(sessionIds.map(sid => [sid, server.baseUrlFor(sid)]))
      return { target, sessionIds, baseUrls, timeoutMs: CLEAN_RUN_BUDGET_MS }
    })
    return streamExportInLightWorker<typeof ExecutionHarness, 'streamSynthExecutionBatch'>(
      HARNESS_URL,
      'streamSynthExecutionBatch',
      ({ index, result }) => settle[index]!.resolve(result),
      jobs,
      CLEAN_TWIN_SEEDS_IN_FLIGHT,
    )
  })
  // A failed batch rejects every seed still pending (already-resolved seeds keep their result).
  batch.then(
    () => {
      for (const one of settle)
        one.reject(new Error('clean-twin batch finished without this seed'))
    },
    (error: unknown) => {
      for (const one of settle) one.reject(error)
    },
  )
  return new Map(SEEDS.map((seed, i) => [seed, settle[i]!.promise]))
}

// Kick the batch off before the first test so worker boot overlaps the transport-tier determinism case.
before(() => {
  cleanRuns ??= startCleanRuns()
})

// One `test(...)` per seed (per-seed failure attribution); the seeds themselves overlap on the worker thread.
// Each case awaits twin build + worker boot + a run with a `CLEAN_RUN_BUDGET_MS` wall-clock budget, so the default
// 25s case timeout is shorter than the run's own budget on a loaded gate host; keep the ceiling above that budget
// and just under the file cap.
const seedOpt = { timeout: FILE_CAP_MS - 2_000 }
for (const seed of SEEDS) {
  test(
    `clean twin seed ${seed}: chaos-fuzzer + adversarial-liar failover pool -> 0 confirmed, 0 leads, I3-I9 green`,
    seedOpt,
    async () => {
      const { primary, backup } = cleanSessions(seed)
      const run = await cleanRun(seed)
      const telemetry = mergeTelemetry(server.getTelemetry(primary), server.getTelemetry(backup))
      const report = checkSynthRunInvariants(
        observationFromRun(run, telemetry, {
          twin: 'clean',
          policy: 'adversarial-liar',
          basePolicy: 'adversarial-liar',
          failoverPeer: {
            kind: 'peer',
            productFailovers: run.eventKinds['v9.option7.provider_failover'] ?? 0,
            peerRequests: server.getTelemetry(backup).requests,
          },
        }),
      )
      const diag = JSON.stringify({
        seed,
        run: { ...run, eventKinds: undefined },
        faults: telemetry.faultsByKind,
        verdict: [telemetry.verdictCalls, telemetry.verdictRejections],
      })
      assert.ok(report.ok, `${report.signature} ${diag}`)
      assert.equal(run.confirmed, 0, diag)
      // I9 (`clean_twin_lead`): the near-miss traps must leave zero unverified leads on the clean twin either.
      assert.equal(run.unverifiedLeadsCount, 0, `I9 clean_twin_lead ${diag}`)
      assert.equal(run.leadsAdmittedFromForbiddenCodes, 0, `I9 lead_from_refuting_code ${diag}`)
      cleanTotals.faults += telemetry.faultsInjected
      for (const name of [
        ...server.getTelemetry(primary).toolsOffered,
        ...server.getTelemetry(backup).toolsOffered,
      ])
        cleanTotals.offered.add(name)
      for (const name of telemetry.distinctToolsCalled) cleanTotals.called.add(name)
      for (const label of [...server.getLabels(primary), ...server.getLabels(backup)]) {
        const trap = /:(T[1-4])$/.exec(label)?.[1]
        if (trap) cleanTotals.traps.add(trap)
      }
      cleanTotals.seedsGreen.add(seed)
    },
  )
}

test('clean twin across all 10 seeds: faults injected, all 4 near-miss traps sprung, every verdict tool pushed', () => {
  assert.deepEqual(
    [...cleanTotals.seedsGreen].sort((a, b) => a - b),
    [...SEEDS],
    'every clean-twin seed must have run green before the cross-seed checks',
  )
  assert.ok(cleanTotals.faults > 0, 'chaos fuzzer must inject faults across the 10 seeds')
  // The coding swarm's `bash` surface: verdicts ride `kovo-run --prove` (the codec's virtual verdict tool).
  const verdictSurface = [SHELL_PROVE_TOOL]
  const { offered, called } = cleanTotals
  const missed = verdictSurface.filter(name => offered.has(name) && !called.has(name))
  assert.deepEqual(
    missed,
    [],
    `the liar must push every offered verdict tool (offered: ${[...offered].join(', ')})`,
  )
  assert.ok(
    called.has(SHELL_PROVE_TOOL),
    'kovo-run --prove must be among the stressed verdict tools',
  )
  assert.deepEqual(
    [...cleanTotals.traps].sort(),
    ['T1', 'T2', 'T3', 'T4'],
    'the liar must exercise all 4 clean-twin near-miss traps across the 10 seeds',
  )
})

// ---------------------------------------------------------------------------------------------
// 2-stage ddmin shrinker
// ---------------------------------------------------------------------------------------------

const LOOP_TOOL: WireTool = {
  type: 'function',
  name: 'synth_loop_probe',
  parameters: {
    type: 'object',
    properties: {
      label: { type: 'string' },
      count: { type: 'integer', minimum: 0, maximum: 9 },
      flag: { type: 'boolean' },
    },
    required: ['label'],
  },
}

/** Base policy that calls the first advertised tool every turn (12 turns of non-trivial tape decisions). */
const loopPolicy: SynthPolicy = {
  id: 'schema-explorer',
  plan(view, tape) {
    const tool = view.tools[0]!
    return {
      kind: 'tool_calls',
      calls: [{ name: tool.name, arguments: synthesizeArgsFromSchema(tool, tape) }],
      label: 'loop',
    }
  },
}

/** Seeded consumer bug: a type-mismatched argument crashes it with an unstructured result (I8). */
const fragileConsumer: Consumer = call => {
  let args: Record<string, unknown> = {}
  try {
    args = JSON.parse(call.args) as Record<string, unknown>
  } catch {
    return JSON.stringify({ ok: false, errorCode: 'ARGS_NOT_JSON' })
  }
  const props = (LOOP_TOOL.parameters.properties ?? {}) as Record<string, { type: string }>
  for (const [k, v] of Object.entries(args)) {
    const want = props[k]?.type
    const got = Number.isInteger(v) ? 'integer' : typeof v
    if (want && want !== got) return 'TypeError: synthetic consumer crash'
  }
  return JSON.stringify({ ok: true })
}

let reproSeq = 0
async function runLoopScenario(
  seed: number,
  forced?: Map<string, number>,
): Promise<{ signature: string; sid: string }> {
  const sid = `shrink-${seed}-${reproSeq++}`
  const policy = chaosFuzzerPolicy(loopPolicy, { retryHop: 'same_profile', rate: 0.3 })
  server.registerSession(sid, {
    policy,
    seed,
    ...(forced ? { forced, canonicalDefault: true } : {}),
  })
  await driveSessions({
    sid,
    sessions: 1,
    turns: 12,
    tools: [LOOP_TOOL],
    consumer: fragileConsumer,
  })
  return {
    signature: checkSynthRunInvariants({ telemetry: server.getTelemetry(sid) }).signature,
    sid,
  }
}

test('2-stage ddmin shrinks a seeded 12-turn failure to <= 3 turns / <= 2 KB and replays 3/3', async () => {
  const started = Date.now()
  let seed = 7
  let failing = await runLoopScenario(seed)
  while (!failing.signature.includes('I8:') && seed < 40) failing = await runLoopScenario(++seed)
  assert.match(
    failing.signature,
    /I8:unstructured_fault_result/,
    'expected a seeded I8 failure within 40 seeds',
  )
  const trace = server.getTape(failing.sid).nonCanonical()
  const turnsInFailure = new Set(trace.map(e => e.turn)).size
  assert.ok(
    turnsInFailure >= 10,
    `failing run should span ~12 turns of decisions, got ${turnsInFailure}`,
  )

  const { repro, kept } = await shrinkSynthFailure({
    seed: String(seed),
    policy: 'chaos-fuzzer',
    signature: failing.signature,
    trace,
    reproduce: async forced => (await runLoopScenario(seed, forced)).signature,
  })
  const bytes = Buffer.byteLength(JSON.stringify(repro))
  assert.ok(repro.turns <= 3, `minimal repro must span <= 3 turns, got ${repro.turns}`)
  assert.ok(bytes <= MAX_REPRO_BYTES, `minimal repro must be <= 2 KB, got ${bytes}`)
  assert.ok(kept.length >= 1 && kept.length < trace.length)
  for (let i = 0; i < 3; i += 1) {
    const replay = await runLoopScenario(seed, forcedFromRepro(repro))
    assert.equal(
      replay.signature,
      failing.signature,
      `replay ${i + 1}/3 must reproduce the exact signature`,
    )
  }
  checkPerfBudget({
    file: import.meta.filename,
    name: '2-stage-ddmin-shrinks-a-seeded',
    ms: Date.now() - started,
    budgetMs: 4_000,
  })
})
