/**
 * Static-first worker KV prefix + Coordinator Script-API strip (BL-R5-HARNESS-SIGNOFF-2 -> a). Rung 1, hermetic, `$0`,
 * well under 5s: renders the real prompt builders and the real `wait_for_workers` schema.
 *
 *   - two runs on different targets / origins / personas / oracles share a byte-identical >= 4 KB worker prefix that
 *     ends before the first per-run fact (cross-run KV-cache reuse);
 *   - a worker runtime missing any required fact fails closed (no silent script-less or origin-less prompt);
 *   - the Coordinator prompt embeds no Script API and is >= 4 KB smaller than its pre-strip size;
 *   - `wait_for_workers` exposes only `waitSec`.
 */
import { describe, test } from 'node:test'
import assert from 'node:assert/strict'

import { buildCoordinatorSystemPrompt } from '../src/server/engine/coding-swarm/coordinator-prompts.ts'
import { WAIT_FOR_WORKERS_PI_TOOL } from '../src/server/engine/coding-swarm/coordinator-tool-surface.ts'
import { CODING_SWARM_PROOF_API_PREAMBLE } from '../src/server/engine/coding-swarm/swarm-floor.ts'
import {
  buildWorkerSystemPrompt,
  type WorkerPromptRuntime,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'

/** Coordinator system prompt bytes before the Script API strip (SYSTEM_HEAD + catalog + Script API + brief channel). */
const COORDINATOR_PROMPT_BYTES_BEFORE_STRIP = 15_393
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
  )
  const b = buildWorkerSystemPrompt(
    runtime(runB.origin, 'member-b', ['run_b_only_oracle'], false),
    runB.target,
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
    const full = runtime(runA.origin, 'p', ['bola'], false) as unknown as {
      kernel: Record<string, unknown>
    } & Record<string, unknown>
    const drops: readonly [string, () => unknown][] = [
      ['allowedOrigins', () => ({ ...full, allowedOrigins: undefined })],
      ['personas', () => ({ ...full, personas: undefined })],
      [
        'kernel.listOracles',
        () => ({ ...full, kernel: { ...full.kernel, listOracles: undefined } }),
      ],
      [
        'kernel.runProofScript',
        () => ({ ...full, kernel: { ...full.kernel, runProofScript: undefined } }),
      ],
    ]
    for (const [field, make] of drops) {
      assert.throws(
        () => buildWorkerSystemPrompt(make() as WorkerPromptRuntime, runA.target),
        new RegExp(`missing required worker facts: ${field.replace('.', '\\.')}$`),
        field,
      )
    }
  })
})

describe('Coordinator system prompt: no Script API (the Coordinator never writes scripts)', () => {
  const prompt = buildCoordinatorSystemPrompt()

  test('embeds no Script API skeletons or verdict channel', () => {
    assert.equal(prompt.includes(CODING_SWARM_PROOF_API_PREAMBLE), false)
    assert.doesNotMatch(prompt, /Script API \(kovo\.\* verification scripts|Skeleton [A-D] - /)
    assert.doesNotMatch(prompt, /Verdict channel|Briefing channel|Canonical proof-script oracles/)
  })

  test('is >= 4 KB smaller than before the strip', () => {
    const bytes = Buffer.byteLength(prompt)
    assert.ok(bytes <= COORDINATOR_PROMPT_BYTES_BEFORE_STRIP - KB4, `coordinator prompt ${bytes} B`)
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
