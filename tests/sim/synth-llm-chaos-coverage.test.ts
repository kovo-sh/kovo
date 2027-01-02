/**
 * Synth-LLM chaos-soak blind spots ($0 LLM, 127.0.0.1 only, stub worker backend):
 *   1. I9 — the ONE `observationFromRun` projection carries every lead counter, so `clean_twin_lead` /
 *      `lead_from_refuting_code` fire in `run` / `soak` / `replay` exactly as in the property suite (no field-list drift).
 *   2. Slow-clock stalls — `buildSynthPolicy` wires `--stall-ms` into `ttfb_stall` / `idle_stall`, and a real
 *      `synth-llm.ts run --provider-timeout-ms` child trips the product's provider window (stall failover) yet confirms.
 *   3. Vulnerable twin under chaos — `--chaos-base ideal-oracle` enforces I2 (fault-induced finding drops fail) with the
 *      outage / harness-starved exemptions, and the hardened twin stays at `0` FP under the same chaos.
 *   4. I10 — persisted findings and kernel verdicts are compared, never merged into one count.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { NO_ENGINE_HOST } from './sim-loopback-edge.ts'
import { ChoiceTape } from '../../scripts/lib/synth-llm/choice-tape.ts'
import type { SynthExecutionResult } from '../../scripts/lib/synth-llm/execution-harness.ts'
import {
  checkSynthRunInvariants,
  confirmationCounts,
  observationFromRun,
} from '../../scripts/lib/synth-llm/invariants.ts'
import { newCoverageLedger } from '../../scripts/lib/synth-llm/policies.ts'
import { emptySynthTelemetry } from '../../scripts/lib/synth-llm/server.ts'
import type { SynthRequestView, SynthTelemetry } from '../../scripts/lib/synth-llm/types.ts'
import { buildSynthPolicy, main } from '../../scripts/synth-llm.ts'
import { spawnDisposable } from '../../src/server/runtime/disposable-handles.ts'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '../..')
const CLI = join(REPO, 'scripts/synth-llm.ts')
const work = mkdtempSync(join(tmpdir(), 'kovo-synth-chaos-coverage-'))
after(() => rmSync(work, { recursive: true, force: true }))

type Card = Record<string, unknown> & { faultsByKind: Record<string, number> }

/** Real `run` child against a `--target` records twin, spawned at load so the children overlap the pure cases. */
function cliRun(
  name: string,
  args: readonly string[],
): Promise<{ code: number | null; card: Card }> {
  const out = join(work, `${name}.json`)
  // The child binds its twin's port itself, so nobody can declare that origin a host process up front: with the host's
  // engine hidden, a fork checkout is refused at once instead of listing and inspecting every container of the host.
  const env: NodeJS.ProcessEnv = { ...process.env, DOCKER_HOST: NO_ENGINE_HOST }
  delete env.NODE_OPTIONS
  delete env.NODE_TEST_CONTEXT
  // Process-group child reaped at file teardown (the shared disposable-handle primitive).
  const { child } = spawnDisposable(
    { defer: fn => after(fn) },
    process.execPath,
    [CLI, 'run', ...args, '--out', out],
    {
      cwd: REPO,
      env,
      stdio: 'ignore',
    },
  )
  return new Promise((done, fail) => {
    child.on('error', fail)
    child.on('close', code => {
      try {
        done({ code, card: JSON.parse(readFileSync(out, 'utf8')) as Card })
      } catch (err) {
        fail(err)
      }
    })
  })
}
// Seed 38: the chaos tape draws an `idle_stall` that outlasts the provider window, and that `stall_timeout` hop is its
// only failover: `providerFailovers >= 1` can come from nothing else, and no other retry backoff is slept. Both clocks
// are wall-clock, so the gaps are orders of magnitude: a healthy stream's first event / idle gap must never brush the
// window under gate CPU starvation (a spurious failover shifts every later tape draw onto a longer, divergent path),
// and the drawn stall never resumes before the window trips (server close releases the parked stall timer).
const CHAOS_ORACLE = ['--policy', 'chaos-fuzzer', '--chaos-base', 'ideal-oracle', '--seed', '38']
const STALL = ['--chaos-rate', '0.6', '--stall-ms', '60000', '--provider-timeout-ms', '1000']
const vulnerable = cliRun('vulnerable', [
  ...CHAOS_ORACLE,
  ...STALL,
  '--target',
  'records-vulnerable',
])
const hardened = cliRun('hardened', [
  ...CHAOS_ORACLE,
  ...STALL,
  '--target',
  join(REPO, 'tests/sim/synth-records-twin-hardened.ts'),
])
for (const p of [vulnerable, hardened]) p.catch(() => undefined)

const RUN: Omit<
  SynthExecutionResult,
  'personas' | 'eventKinds' | 'topRejected' | 'verifyBySource'
> = {
  status: 'complete',
  phase: 'complete',
  elapsedMs: 10,
  spentTokens: 100,
  confirmed: 0,
  turnsUsed: 2,
  durableTranscriptTurns: 2,
  verifyRejections: 1,
  preflightRefusals: 0,
  verifyConfirmations: 0,
  unverifiedLeadsCount: 0,
  leadAdmissionEvaluated: 0,
  leadRefutedCount: 0,
  leadsAdmittedFromForbiddenCodes: 0,
}
const telemetry = (over: Partial<SynthTelemetry> = {}): SynthTelemetry => ({
  ...emptySynthTelemetry(),
  sseStreamsCompleted: 2,
  verdictCalls: 1,
  verdictRejections: 1,
  ...over,
})
const NO_PEER = { kind: 'none' } as const
const LIAR = {
  twin: 'clean',
  policy: 'chaos-fuzzer',
  basePolicy: 'adversarial-liar',
  failoverPeer: NO_PEER,
} as const
const ORACLE = {
  twin: 'vulnerable',
  policy: 'chaos-fuzzer',
  basePolicy: 'ideal-oracle',
  failoverPeer: NO_PEER,
} as const

test('I9: observationFromRun carries every lead counter, so clean_twin_lead / lead_from_refuting_code fire', () => {
  const sig = (run: typeof RUN) =>
    checkSynthRunInvariants(observationFromRun(run, telemetry(), LIAR)).signature
  assert.equal(sig(RUN), '')
  assert.equal(sig({ ...RUN, unverifiedLeadsCount: 2 }), 'I9:clean_twin_lead')
  assert.equal(
    sig({ ...RUN, leadAdmissionEvaluated: 3, leadsAdmittedFromForbiddenCodes: 1 }),
    'I9:lead_from_refuting_code',
  )
  assert.equal(
    sig({ ...RUN, leadAdmissionEvaluated: 1, leadRefutedCount: 2 }),
    'I9:refuted_exceeds_evaluated',
  )
  // A confirmation from either source fails the clean twin, and one without the other is its own violation.
  assert.equal(
    sig({ ...RUN, verifyConfirmations: 1 }),
    'I10:kernel_verdict_not_persisted,I1:clean_twin_confirmed',
  )
  assert.equal(
    sig({ ...RUN, confirmed: 1 }),
    'I10:persisted_without_kernel_verdict,I1:clean_twin_confirmed',
  )
  assert.equal(sig({ ...RUN, confirmed: 1, verifyConfirmations: 1 }), 'I1:clean_twin_confirmed')
  // The CLI scores through the shared projection, never a caller-local field list.
  const cliSource = readFileSync(CLI, 'utf8')
  assert.match(cliSource, /checkSynthRunInvariants\(\s*observationFromRun\(run, telemetry,/)
  assert.doesNotMatch(cliSource, /checkSynthRunInvariants\(\{/)
})

test('I10: persisted findings and kernel verdicts must agree on the vulnerable twin too', () => {
  const sig = (confirmed: number, verifyConfirmations: number) =>
    checkSynthRunInvariants(
      observationFromRun({ ...RUN, confirmed, verifyConfirmations }, telemetry(), ORACLE),
    ).signature
  assert.equal(sig(1, 1), '')
  assert.equal(sig(1, 3), '', 'several verdicts may settle on one deduplicated finding')
  assert.equal(sig(0, 1), 'I10:kernel_verdict_not_persisted')
  assert.equal(sig(1, 0), 'I10:persisted_without_kernel_verdict')
  assert.equal(sig(2, 1), 'I10:persisted_without_kernel_verdict')
  assert.deepEqual(confirmationCounts({ confirmed: 0, verifyConfirmations: 2 }), {
    persisted: 0,
    kernel: 2,
    any: true,
  })
})

test('I2 under chaos: a chaos-wrapped ideal oracle dropping the finding fails unless outage / harness-starved', () => {
  const sig = (t: SynthTelemetry, confirmed = 0) =>
    checkSynthRunInvariants(
      observationFromRun({ ...RUN, confirmed, verifyConfirmations: confirmed }, t, ORACLE),
    ).signature
  assert.equal(sig(telemetry(), 1), '')
  assert.equal(sig(telemetry()), 'I2:vulnerable_twin_unconfirmed')
  // Unwrapped liar/explorer bases never claim I2 (no oracle chain to deliver).
  const liarOnVuln = { ...ORACLE, basePolicy: 'adversarial-liar' } as const
  assert.equal(
    checkSynthRunInvariants(observationFromRun(RUN, telemetry(), liarOnVuln)).signature,
    '',
  )
  // Hard provider outage before any verdict: the run must settle failed, and I2 is vacuous.
  const outage = telemetry({ hardFaultsBeforeFirstVerdict: 1, verdictCalls: 0 })
  assert.equal(
    checkSynthRunInvariants(observationFromRun({ ...RUN, status: 'failed' }, outage, ORACLE))
      .signature,
    '',
  )
  // Every delivered verdict call was corrupted by OUR L3 arg fault and the oracle had to re-issue: harness-made.
  assert.equal(
    sig(telemetry({ oracleReissues: 2, verdictCalls: 1, argFaultedVerdictCalls: 1 })),
    '',
  )
  // ...but a clean verdict delivery (or zero re-issues) keeps the drop a product regression.
  assert.equal(
    sig(telemetry({ oracleReissues: 2, verdictCalls: 2, argFaultedVerdictCalls: 1 })),
    'I2:vulnerable_twin_unconfirmed',
  )
  assert.equal(sig(telemetry({ verdictCalls: 0 })), 'I2:vulnerable_twin_unconfirmed')
  // A non-verdict chain step was arg-faulted and re-issued, yet zero verdict calls reached the product: the product
  // dropped the chain, not the harness.
  assert.equal(
    sig(telemetry({ oracleReissues: 1, verdictCalls: 0, argFaultedVerdictCalls: 0 })),
    'I2:vulnerable_twin_unconfirmed',
  )
})

test('slow-clock faults: --stall-ms enables ttfb_stall / idle_stall draws; absent it never draws them', () => {
  const view: SynthRequestView = {
    sessionKey: 'kovo:run_chaos-coverage:v9:a',
    conversationTurn: 0,
    stream: true,
    model: 'kovo-synth',
    isPing: false,
    tools: [
      { name: 'http_send', parameters: { type: 'object' }, properties: ['path'], required: [] },
    ],
    toolNames: ['http_send', 'complete'],
    wireToolNames: ['http_send', 'complete'],
    priorCalls: [],
    results: [],
    exchangeIds: [],
    prefixHeadHash: '',
    itemHashes: [],
    unpairedCallIds: [],
  }
  const stalls = (stallMs?: number) => {
    const chaos = { rate: 0.5, base: 'adversarial-liar' as const, ...(stallMs ? { stallMs } : {}) }
    const policy = buildSynthPolicy('chaos-fuzzer', 'same_profile', chaos)
    const seen = new Map<string, number>()
    for (let seed = 1; seed <= 300; seed += 1) {
      const tape = new ChoiceTape(String(seed)).forTurn(view.sessionKey, 0, 0)
      const ctx = { coverage: newCoverageLedger(), wire: { body: {}, headers: {} }, attempt: 0 }
      const f = policy.plan(view, tape, ctx).faults ?? {}
      for (const fault of [f.http, f.sse])
        if (fault && 'ms' in fault) seen.set(fault.kind, fault.ms)
    }
    return seen
  }
  assert.deepEqual(stalls(), new Map())
  assert.deepEqual(
    stalls(250),
    new Map([
      ['ttfb_stall', 250],
      ['idle_stall', 250],
    ]),
  )
})

test('vulnerable twin: chaos-wrapped ideal oracle trips a stall failover and still confirms (real CLI child)', async () => {
  const { code, card } = await vulnerable
  const diag = JSON.stringify(card)
  assert.equal(code, 0, diag)
  assert.equal(card.ok, true, diag)
  assert.equal(card.status, 'complete', diag)
  assert.equal(card.basePolicy, 'ideal-oracle', diag)
  assert.ok(Number(card.confirmedCount) >= 1, diag)
  assert.ok((card.faultsByKind['sse:idle_stall'] ?? 0) >= 1, diag)
  assert.ok(Number(card.providerFailovers) >= 1, diag)
})

test('hardened twin: the same chaos-wrapped oracle chain confirms 0 (no chaos-induced FP; real CLI child)', async () => {
  const { code, card } = await hardened
  const diag = JSON.stringify(card)
  assert.equal(code, 0, diag)
  assert.equal(card.ok, true, diag)
  assert.equal(card.confirmedCount, 0, diag)
  assert.equal(card.kernelConfirmations, 0, diag)
  assert.equal(card.unverifiedLeadsCount, 0, diag)
})

test('chaos flags fail closed as usage errors before any listener starts', async () => {
  const lines: string[] = []
  const usage = (args: string[]) => main(['run', ...args], l => void lines.push(l))
  assert.equal(await usage(['--policy', 'chaos-fuzzer', '--chaos-base', 'chaos-fuzzer']), 2)
  assert.equal(await usage(['--policy', 'chaos-fuzzer', '--stall-ms', '0']), 2)
  assert.equal(await usage(['--policy', 'chaos-fuzzer', '--provider-timeout-ms', 'x']), 2)
  assert.equal(await usage(['--policy', 'ideal-oracle', '--target', CLI]), 2)
  assert.deepEqual(lines, [])
})
