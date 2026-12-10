/**
 * Static-first session KV prefix (BL-R5-HARNESS-SIGNOFF-2 -> a; C47-MWPI W1-S4 Universal Root Agent). Rung 1,
 * hermetic, `$0`, well under 5s: renders the real prompt builders and the real `wait_for_workers` schema.
 *
 *   - two runs on different targets / origins / personas / oracles share a byte-identical >= 4 KB worker prefix that
 *     ends before the first per-run fact (cross-run KV-cache reuse);
 *   - a worker runtime missing any required fact fails closed (no silent script-less or origin-less prompt);
 *   - the Root (which probes and proves directly) shares the Script API static head with its sub-workers, adds the
 *     run-constant Root control-tool docs, and is byte-identical across runs before its per-run facts;
 *   - `wait_for_workers` exposes only `waitSec`.
 */
import { describe, test } from 'node:test'
import assert from 'node:assert/strict'

import { WAIT_FOR_WORKERS_PI_TOOL } from '../src/server/engine/coding-swarm/coordinator-tool-surface.ts'
import { CODING_SWARM_PROOF_API_PREAMBLE } from '../src/server/engine/coding-swarm/swarm-floor.ts'
import {
  buildWorkerSystemPrompt,
  ROOT_CONTROL_TOOL_DOCS,
  ROOT_RUNWAY_FRAMING,
  type WorkerPromptRuntime,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'

const KB4 = 4096

function runtime(origin: string, persona: string, oracles: readonly string[], repo: boolean) {
  return {
    repo: repo ? { root: '/repo', readFile: async () => '' } : null,
    allowedOrigins: [origin],
    personas: [
      {
        id: persona,
        authenticated: true,
        tenant: `${persona}-tenant`,
        role: `${persona}-role`,
        originAllowlist: [origin],
      },
    ],
    kernel: { listOracles: () => oracles, runProofScript: async () => ({ confirmed: false }) },
    telemetry: { recordCounter: () => {} },
  } as unknown as WorkerPromptRuntime
}

/** Everything before the per-run facts block. */
const staticHead = (prompt: string): string => {
  const end = prompt.indexOf('\nRun facts:\n')
  assert.ok(end > 0, 'per-run facts block present')
  return prompt.slice(0, end)
}

describe('worker system prompt: run-invariant static head first, per-run facts last', () => {
  const runA = { target: 'http://alpha-one.test:3000/app', origin: 'http://alpha-one.test:3000' }
  const runB = { target: 'https://beta-two.example/', origin: 'https://beta-two.example' }
  const a = buildWorkerSystemPrompt(
    runtime(runA.origin, 'owner-a', ['bola', 'run_a_only_oracle'], true),
    runA.target,
    'child',
  )
  const b = buildWorkerSystemPrompt(
    runtime(runB.origin, 'member-b', ['run_b_only_oracle'], false),
    runB.target,
    'child',
  )

  test('two runs share a byte-identical >= 4 KB prefix before the first target / origin string', () => {
    const shared = staticHead(a)
    assert.equal(staticHead(b), shared, 'byte-identical static head across runs and targets')
    assert.ok(Buffer.byteLength(shared) >= KB4, `shared prefix ${Buffer.byteLength(shared)} B`)
    for (const [prompt, run] of [
      [a, runA],
      [b, runB],
    ] as const) {
      const firstFact = Math.min(prompt.indexOf(run.target), prompt.indexOf(run.origin))
      assert.ok(
        firstFact > shared.length,
        'the first target / origin string follows the static head',
      )
    }
    assert.ok(
      shared.includes(CODING_SWARM_PROOF_API_PREAMBLE),
      'Script API sits in the static head',
    )
    assert.ok(a.indexOf('owner-a (tenant=owner-a-tenant, role=owner-a-role)') > shared.length)
    for (const fact of [
      'owner-a',
      'member-b',
      'run_a_only_oracle',
      'run_b_only_oracle',
      'tenant=',
      'role=',
    ])
      assert.equal(shared.includes(fact), false, fact)
  })

  test('per-run facts close the prompt; the verdict channel is always kovo-run (no brief fallback)', () => {
    assert.ok(a.indexOf('Target: ') > a.indexOf('Verdict channel (the kovo-run host builtin'))
    assert.match(a, /Confirmation-kernel oracles: bola, run_a_only_oracle$/)
    assert.doesNotMatch(a, /Briefing channel|see the script API below/)
  })

  test('a runtime missing any required worker fact fails closed', () => {
    const full = runtime(runA.origin, 'p', ['bola'], false) as unknown as Record<string, unknown>
    const drops: readonly [string, () => unknown][] = [
      ['allowedOrigins', () => ({ ...full, allowedOrigins: undefined })],
      ['personas', () => ({ ...full, personas: undefined })],
    ]
    for (const [field, make] of drops) {
      assert.throws(
        () => buildWorkerSystemPrompt(make() as WorkerPromptRuntime, runA.target, 'child'),
        new RegExp(`missing required worker facts: ${field.replace('.', '\\.')}$`),
        field,
      )
    }
  })
})

describe('Root system prompt: the shared Script API head + run-constant Root control-tool docs', () => {
  const rootA = buildWorkerSystemPrompt(
    runtime('http://a.test', 'pa', ['bola'], true),
    'http://a.test/',
    'root',
  )
  const rootB = buildWorkerSystemPrompt(
    runtime('https://b.test', 'pb', ['x'], false),
    'https://b.test',
    'root',
  )
  const child = buildWorkerSystemPrompt(
    runtime('http://a.test', 'pa', ['bola'], true),
    'http://a.test/',
    'child',
  )

  test('byte-identical static head across runs; embeds the Script API and the Root control-tool docs', () => {
    const head = staticHead(rootA)
    assert.equal(staticHead(rootB), head)
    assert.ok(head.includes(CODING_SWARM_PROOF_API_PREAMBLE), 'the Root probes and proves directly')
    assert.ok(head.includes(ROOT_CONTROL_TOOL_DOCS))
    assert.equal(
      staticHead(child).includes(ROOT_CONTROL_TOOL_DOCS),
      false,
      'children get no control docs',
    )
    assert.match(
      ROOT_CONTROL_TOOL_DOCS,
      /left=\$<usd> \(<pct>%\) \/ <sec>s.*confirmed .*tier0_open .*source_modules=<inspected>\/<total>/s,
    )
    assert.ok(head.includes(ROOT_RUNWAY_FRAMING), 'static runway framing sits in the Root head')
    assert.equal(staticHead(child).includes(ROOT_RUNWAY_FRAMING), false, 'children get no framing')
  })
})

test('wait_for_workers schema exposes waitSec only (no timeoutSec alias)', () => {
  const params = WAIT_FOR_WORKERS_PI_TOOL.parameters as {
    properties: Record<string, unknown>
    required: readonly string[]
  }
  assert.deepEqual(Object.keys(params.properties), ['waitSec'])
  assert.deepEqual(params.required, [])
  assert.doesNotMatch(WAIT_FOR_WORKERS_PI_TOOL.description, /timeoutSec/)
})
