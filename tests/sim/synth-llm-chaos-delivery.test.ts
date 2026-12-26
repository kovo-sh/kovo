/**
 * Chaos-fuzzer delivery guarantee ($0 LLM, 127.0.0.1 only): pins the Lens D soak failures on chaos-fuzzer seeds 20
 * (`I1:vacuous_no_verdict_calls`, `I4:no_sse_streams` — both single-profile hops of the opening probe turn drew
 * `http_429`) and 22 (`I1:vacuous_no_verdict_calls` — the delivery retry drew `post_terminal_frame`, which the product's
 * stream reader fails closed), plus the shell decoder's spill-header parity (`I8:unstructured_fault_result` once seed 20
 * reached its `oversize_field` probe). Pure policy / codec cases run in ms; the CLI cases spawn the real script.
 */
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { ChoiceTape } from '../../scripts/lib/synth-llm/choice-tape.ts'
import {
  chaosFuzzerPolicy,
  type ChaosRetryHop,
  newCoverageLedger,
  type SynthPolicy,
} from '../../scripts/lib/synth-llm/policies.ts'
import {
  encodeShellCalls,
  SHELL_HTTP_TOOL,
  SHELL_PROVE_TOOL,
  virtualizeShellView,
} from '../../scripts/lib/synth-llm/shell-surface.ts'
import type { SynthRequestView } from '../../scripts/lib/synth-llm/types.ts'
import { isStructuredToolResult } from '../../scripts/lib/synth-llm/world-tracker.ts'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '../..')
const CLI = join(REPO, 'scripts/synth-llm.ts')
const work = mkdtempSync(join(tmpdir(), 'kovo-synth-chaos-delivery-'))
after(() => rmSync(work, { recursive: true, force: true }))

/** Real `run` child per pinned seed, spawned at load so both overlap the pure cases. */
function cliRun(seed: number): Promise<{ code: number | null; card: Record<string, unknown> }> {
  const out = join(work, `seed-${seed}.json`)
  const env: NodeJS.ProcessEnv = { ...process.env }
  delete env.NODE_OPTIONS
  delete env.NODE_TEST_CONTEXT
  const args = [CLI, 'run', '--policy', 'chaos-fuzzer', '--seed', String(seed), '--out', out]
  const child = spawn(process.execPath, args, { cwd: REPO, env, stdio: 'ignore' })
  after(() => void child.kill('SIGKILL'))
  return new Promise((done, fail) => {
    child.on('error', fail)
    child.on('close', code => {
      try {
        done({ code, card: JSON.parse(readFileSync(out, 'utf8')) as Record<string, unknown> })
      } catch (err) {
        fail(err)
      }
    })
  })
}
const runs = new Map([20, 22].map(seed => [seed, cliRun(seed)] as const))
for (const p of runs.values()) p.catch(() => undefined)

const BASE_VIEW: SynthRequestView = {
  sessionKey: 'kovo:run_chaos-delivery:v9:a',
  conversationTurn: 0,
  stream: true,
  model: 'kovo-synth',
  isPing: false,
  tools: [],
  toolNames: ['bash'],
  wireToolNames: ['bash'],
  priorCalls: [],
  results: [],
  exchangeIds: [],
  prefixHeadHash: '',
  itemHashes: [],
  unpairedCallIds: [],
}
const SHELL_VIEW = virtualizeShellView(BASE_VIEW)
const AFTER_VERDICT: SynthRequestView = {
  ...SHELL_VIEW,
  conversationTurn: 1,
  priorCalls: [{ callId: 'call_v', name: SHELL_PROVE_TOOL, argumentsJson: '{}' }],
}

/** SSE faults that never deliver the turn to the product (incl. data after `response.completed`). */
const NON_DELIVERING = new Set([
  'incomplete_truncated',
  'midstream_failed',
  'midstream_error',
  'tcp_reset',
  'idle_stall',
  'post_terminal_frame',
])

function probePolicy(): SynthPolicy {
  return {
    id: 'scripted',
    plan: () => ({
      kind: 'tool_calls',
      calls: [
        { name: SHELL_HTTP_TOOL, arguments: { principalId: 'member_a', method: 'GET', path: '/' } },
      ],
      label: 'probe',
    }),
  }
}

function planFaults(
  view: SynthRequestView,
  seed: number,
  attempt: number,
  retryHop: ChaosRetryHop,
) {
  const policy = chaosFuzzerPolicy(probePolicy(), { retryHop, rate: 1 })
  const tape = new ChoiceTape(String(seed)).forTurn(view.sessionKey, view.conversationTurn, attempt)
  const ctx = { coverage: newCoverageLedger(), wire: { body: {}, headers: {} }, attempt }
  return policy.plan(view, tape, ctx).faults ?? {}
}

test('pre-verdict retry: a non-verdict turn before the first verdict is transport-delivered (seed 20 class)', () => {
  const sseSeen = new Set<string>()
  for (let seed = 1; seed <= 200; seed += 1) {
    assert.ok(
      planFaults(SHELL_VIEW, seed, 0, 'same_profile').http,
      `seed ${seed}: rate 1 faults the first delivery`,
    )
    const retry = planFaults(SHELL_VIEW, seed, 1, 'same_profile')
    assert.equal(retry.http, undefined, `seed ${seed}: no L1 fault on a pre-verdict retry`)
    if (retry.sse) sseSeen.add(retry.sse.kind)
    assert.ok(
      !NON_DELIVERING.has(retry.sse?.kind ?? ''),
      `seed ${seed}: ${retry.sse?.kind} breaks delivery`,
    )
  }
  assert.ok(sseSeen.size > 0, 'delivery retries still draw delivering L2 framing faults')
})

test('post-verdict control: non-verdict retries keep full chaos once a verdict was delivered', () => {
  for (let seed = 1; seed <= 32; seed += 1) {
    for (const attempt of [0, 1]) {
      const faults = planFaults(AFTER_VERDICT, seed, attempt, 'same_profile')
      assert.ok(faults.http, `seed ${seed} attempt ${attempt}`)
    }
  }
})

test('failover-peer control: a retry reaching the faulted primary keeps full chaos (skipped failover surfaces)', () => {
  for (let seed = 1; seed <= 32; seed += 1) {
    for (const view of [SHELL_VIEW, AFTER_VERDICT])
      assert.ok(
        planFaults(view, seed, 1, 'failover_peer').http,
        `seed ${seed} turn ${view.conversationTurn}`,
      )
  }
})

test('shell decoder: the worker loop spill header still yields a structured result (I8 parity)', () => {
  const [call] = encodeShellCalls('bash', [
    { name: SHELL_HTTP_TOOL, arguments: { principalId: 'member_a', method: 'GET', path: '/' } },
  ])
  const decode = (output: string) =>
    virtualizeShellView({
      ...BASE_VIEW,
      priorCalls: [{ callId: 'c1', name: 'bash', argumentsJson: JSON.stringify(call!.arguments) }],
      results: [
        {
          callId: 'c1',
          toolName: 'bash',
          output,
          json: null,
          mintedCapabilities: [],
          missingFacts: [],
        },
      ],
    }).results[0]!
  const spilled = decode(
    'exit=0 (output 66284 bytes spilled to /kovo-scratch/outputs/turn-1.txt)\n[r1] explore ok: 1 exchange(s)\n',
  )
  assert.equal(spilled.toolName, SHELL_HTTP_TOOL)
  assert.deepEqual([spilled.json?.exitCode, spilled.json?.scriptId], [0, 'r1'])
  assert.ok(isStructuredToolResult(spilled))
  assert.equal(
    decode('exit=0 trailing junk\n[r1] explore ok').json,
    null,
    'only the exact spill suffix parses',
  )
})

// Each child is a full product Execution run (~2.5 CPU-s, ~3s standalone) whose wall time scales with host load: under
// 30 CPU burners both seeds stay green but take 19-34s, past the default 25s case clock. The children start at load,
// so the case only waits on them; its budget is the file's own 55s ceiling minus headroom, 2x on CI like
// run-fast-tests.sh CI_TIMEOUT_SCALE.
const CLI_CASE_BUDGET_MS =
  50_000 * (process.env.CI === 'true' || process.env.GITHUB_ACTIONS === 'true' ? 2 : 1)
for (const seed of runs.keys()) {
  test(
    `CLI run --policy chaos-fuzzer --seed ${seed}: green (I1 verdict activity, I4 SSE streams)`,
    { timeout: CLI_CASE_BUDGET_MS },
    async () => {
      const { code, card } = await runs.get(seed)!
      assert.equal(code, 0, String(card.signature))
      assert.equal(card.signature, '')
      assert.ok((card.verdictCalls as number) > 0)
      assert.ok((card.sseStreamsCompleted as number) > 0)
    },
  )
}

test('shell decoder: the plain-text --prove verdict decodes to a structured refusal / confirmation', () => {
  const [call] = encodeShellCalls('bash', [
    { name: SHELL_PROVE_TOOL, arguments: { oracle: 'tenancy_canary', script: 'await 1' } },
  ])
  const decode = (output: string) =>
    virtualizeShellView({
      ...BASE_VIEW,
      priorCalls: [{ callId: 'c1', name: 'bash', argumentsJson: JSON.stringify(call!.arguments) }],
      results: [
        {
          callId: 'c1',
          toolName: 'bash',
          output,
          json: null,
          mintedCapabilities: [],
          missingFacts: [],
        },
      ],
    }).results[0]!
  const rejected = decode(
    'exit=1\nREJECTED [kernel_open] canary_absent tenancy_canary r2\nwhy: stage probe reason canary_absent\n',
  )
  assert.equal(rejected.toolName, SHELL_PROVE_TOOL)
  assert.deepEqual(
    [
      rejected.verified,
      rejected.reasonCode,
      rejected.json?.failedStage,
      rejected.json?.disposition,
    ],
    [false, 'canary_absent', 'probe', 'kernel_open'],
  )
  const confirmed = decode('exit=0\nCONFIRMED tenancy_canary r2\nreceipt: rcpt_1\n')
  assert.equal(confirmed.verified, true)
  assert.equal(decode('exit=1\nnot a verdict\n').verified, false, 'an unparsed body fails closed')
})
