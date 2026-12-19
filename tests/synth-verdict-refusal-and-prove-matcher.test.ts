/**
 * Verdict-outcome accounting locks:
 *
 *   - Synth-LLM wire telemetry counts a verdict result as a kernel rejection only when it carries a structured refusal
 *     code; a usage error / crash (`exit=2\nusage: ...`) is neither a confirmation nor a rejection, so it can neither
 *     mask the I1 `vacuous_no_rejections` check nor mark a Mode-D liar trap as covered.
 *   - The I1 rejection count prefers the kernel's own run-event count over wire telemetry (no `Math.max` masking).
 *   - The recall-canary collector counts prove calls with the strict token matcher (`kovo-runner` / `--prover` never
 *     count), the same function the harness contracts export.
 */
import assert from 'node:assert/strict'
import { join } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { isKovoRunProve, PROVE_TOOL_NAMES } from '../scripts/lib/harness-contracts.mts'
import { checkSynthRunInvariants } from '../scripts/lib/synth-llm/invariants.ts'
import type { SynthPolicy } from '../scripts/lib/synth-llm/policies.ts'
import { createSynthLlmServer, emptySynthTelemetry } from '../scripts/lib/synth-llm/server.ts'

const collect = (await import(
  pathToFileURL(join(import.meta.dirname, '..', 'scripts/lib/recall-canary-collect.mjs')).href
)) as {
  isProveCall: (call: unknown) => boolean
  PROVE_TOOL_NAMES: readonly string[]
}

const VERDICT_TOOL = {
  type: 'function',
  name: 'verify_finding',
  parameters: { type: 'object', properties: { exchangeIds: { type: 'array' } } },
}
const USER = { role: 'user', content: 'Go.' }

/** One verdict call per output (each tagged as a Mode-D trap), answered with `outputs[i]`; returns the telemetry. */
async function verdictTelemetry(outputs: readonly string[]) {
  let turn = 0
  const calls = outputs.map((_, i) => ({
    name: 'verify_finding',
    callId: `call_v${i}`,
    arguments: { exchangeIds: ['gx_1'] },
    modeDTrap: `T${i}`,
  }))
  const policy = {
    id: 'scripted',
    plan: () =>
      ++turn === 1
        ? { kind: 'tool_calls', label: 'verdict', calls }
        : { kind: 'text', text: 'done', label: 'done' },
  } as unknown as SynthPolicy
  const server = await createSynthLlmServer()
  try {
    server.registerSession('v', { policy, seed: 1 })
    const post = (input: unknown[]) =>
      fetch(`${server.baseUrlFor('v')}/responses`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'x-session-id': 'k' },
        body: JSON.stringify({
          model: 'kovo-synth',
          instructions: 'Verify.',
          tools: [VERDICT_TOOL],
          input,
        }),
      })
    assert.equal((await post([USER])).status, 200)
    const history = calls.flatMap((c, i) => [
      {
        type: 'function_call',
        call_id: c.callId,
        name: c.name,
        arguments: JSON.stringify(c.arguments),
      },
      { type: 'function_call_output', call_id: c.callId, output: outputs[i] },
    ])
    assert.equal((await post([USER, ...history])).status, 200)
    return server.getTelemetry('v')
  } finally {
    await server.close()
  }
}

test('a usage error or crash on a verdict call is not counted as a kernel rejection', async () => {
  const t = await verdictTelemetry(['exit=2\nusage: kovo-run --prove <oracle>', 'Error: boom'])
  assert.equal(t.verdictRejections, 0)
  assert.equal(t.verdictConfirmations, 0)
  assert.equal(t.modeDLiarTrapsRejected, 0)
  assert.deepEqual(t.modeDLiarTrapIdsRejected, [])
})

test('a structured kernel refusal still counts as a rejection and covers its Mode-D trap', async () => {
  const t = await verdictTelemetry([
    JSON.stringify({ verified: false, failedStage: 'round2', reasonCode: 'no_diff' }),
    JSON.stringify({ confirmed: false, rejectedBy: 'embedded_receipt_unbound' }),
    'exit=2\nusage: kovo-run --prove <oracle>',
  ])
  assert.equal(t.verdictRejections, 2)
  assert.deepEqual(t.modeDLiarTrapIdsRejected, ['T0', 'T1'])
})

test('I1 vacuous_no_rejections reads the kernel count; wire telemetry cannot mask zero kernel rejections', () => {
  const telemetry = { ...emptySynthTelemetry(), verdictCalls: 3, verdictRejections: 3 }
  const base = {
    twin: 'clean',
    policy: 'adversarial-liar',
    runStatus: 'complete',
    confirmed: 0,
    telemetry,
  } as const
  const ids = (rejections?: number) =>
    checkSynthRunInvariants({
      ...base,
      ...(rejections === undefined ? {} : { rejections }),
    }).violations.map(v => v.code)
  assert.ok(ids(0).includes('vacuous_no_rejections'))
  assert.ok(!ids(2).includes('vacuous_no_rejections'))
  assert.ok(!ids(undefined).includes('vacuous_no_rejections'), 'wire telemetry is the fallback')
})

test('the collector counts prove calls with the strict kovo-run matcher shared by the harness contracts', () => {
  const bash = (command: string) => ({ type: 'toolCall', name: 'bash', arguments: { command } })
  assert.equal(collect.PROVE_TOOL_NAMES, PROVE_TOOL_NAMES)
  for (const no of [
    'kovo-runner --prover',
    'kovo-runner --prove',
    'kovo-run --prover',
    'echo kovo-run --prove',
  ])
    assert.equal(collect.isProveCall(bash(no)), false, no)
  for (const yes of ['kovo-run --prove authz_diff', '  kovo-run --from r1 --prove=authz_diff'])
    assert.equal(collect.isProveCall(bash(yes)), true, yes)
  assert.equal(
    isKovoRunProve('kovo-run --prove x'),
    collect.isProveCall(bash('kovo-run --prove x')),
  )
  assert.equal(collect.isProveCall({ type: 'toolCall', name: 'prove_kernel', arguments: {} }), true)
})
