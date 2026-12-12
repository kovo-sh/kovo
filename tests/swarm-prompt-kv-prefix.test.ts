/**
 * Static-first session KV prefix (BL-R5-HARNESS-SIGNOFF-2 -> a; C47-MWPI W1-S4 Universal Root Agent). Rung 1,
 * hermetic, `$0`, well under 5s: renders the real prompt builders and the real `wait_for_workers` schema.
 *
 *   - two runs on different targets / origins / personas / oracles share a byte-identical >= 4 KB worker prefix that
 *     ends before the first per-run fact (cross-run KV-cache reuse);
 *   - a worker runtime missing any required fact fails closed (no silent script-less or origin-less prompt);
 *   - the Root shares the Script API with verification workers, adds Root progress and runway guidance,
 *     and is byte-identical across runs before its per-run facts;
 *   - `wait_for_workers` exposes only `waitSec`.
 */
import { describe, test } from 'node:test'
import assert from 'node:assert/strict'

import { WAIT_FOR_WORKERS_PI_TOOL } from '../src/server/engine/coding-swarm/coordinator-tool-surface.ts'
import { CODING_SWARM_PROOF_API_PREAMBLE } from '../src/server/engine/coding-swarm/swarm-floor.ts'
import {
  buildWorkerSystemPrompt,
  ROOT_RUNWAY_FRAMING,
  type WorkerPromptRuntime,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { ORACLE_SPEC_REGISTRY } from '../src/server/verify/coding-prove/oracle-spec-registry.ts'

const KB4 = 4096
const oracleNames = ORACLE_SPEC_REGISTRY.map(spec => spec.canonicalName)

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
    runtime(runA.origin, 'owner-a', oracleNames, true),
    runA.target,
    'child_verify',
  )
  const b = buildWorkerSystemPrompt(
    runtime(
      runB.origin,
      'member-b',
      oracleNames.filter(name => name !== 'cross_tenant_read'),
      false,
    ),
    runB.target,
    'child_verify',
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
    for (const fact of ['owner-a', 'member-b', 'Unavailable this run', 'tenant=', 'role='])
      assert.equal(shared.includes(fact), false, fact)
  })

  test('per-run facts close the prompt; the verdict channel is always kovo-run (no brief fallback)', () => {
    assert.ok(a.indexOf('Target: ') > a.indexOf('Verdict channel (the kovo-run host builtin'))
    assert.match(
      a,
      /\nUnavailable this run \(personas attest 1 tenant\): cross_tenant_write, tenancy_handle_squat$/,
    )
    assert.doesNotMatch(a, /Unavailable this run \(kernel\)/)
    assert.match(b, /\nUnavailable this run \(kernel\): cross_tenant_read\n/)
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
        () => buildWorkerSystemPrompt(make() as WorkerPromptRuntime, runA.target, 'child_verify'),
        new RegExp(`missing required worker facts: ${field.replace('.', '\\.')}$`),
        field,
      )
    }
  })
})

describe('Root system prompt: shared Script API, progress fields and runway guidance', () => {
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
    'child_verify',
  )

  test('the byte-identical static head includes the Script API and Root progress fields', () => {
    const head = staticHead(rootA)
    assert.equal(staticHead(rootB), head)
    assert.ok(head.includes(CODING_SWARM_PROOF_API_PREAMBLE), 'the Root probes and proves directly')
    assert.match(
      head,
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
