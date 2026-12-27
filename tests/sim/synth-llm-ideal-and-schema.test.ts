/**
 * Synth-LLM fast gate (part 1): ideal oracle, schema explorer, and SSE cassette replay through the REAL `Execution`.
 *
 *   1. `ideal-oracle` confirms >= 1 kernel finding on the vulnerable two-tenant records twin over real `/v1/responses`
 *      SSE (bash-surface prove script via the codec's virtual `kovo_prove` call, two isolated kernel rounds), and the
 *      SAME manifest chain confirms 0 on the hardened twin (a real kernel refusal, not a skipped claim).
 *   2. `schema-explorer` calls 100% of the advertised tools and >= 90% of their declared properties, and covers a
 *      synthetic newly-injected wire tool with zero Synth-LLM edits.
 *   3. `replayCassettePolicy` serves a committed cassette over the real SSE wire.
 *
 * $0 LLM, 127.0.0.1 only, stub worker backend, no Chromium.
 */
import assert from 'node:assert/strict'
import { join } from 'node:path'
import { after, before, test } from 'node:test'
import { applyEnv, CASSETTES_DIR } from './cassette-replay-harness.ts'
import { NO_ENGINE_HOST } from './sim-loopback-edge.ts'
import { type RecordsTwin, startRecordsTwin } from './synth-records-twin.ts'
import { runSynthExecution } from '../../scripts/lib/synth-llm/execution-harness.ts'
import {
  checkSynthRunInvariants,
  observationFromRun,
} from '../../scripts/lib/synth-llm/invariants.ts'
import { idealOraclePolicy, schemaExplorerPolicy } from '../../scripts/lib/synth-llm/policies.ts'
import {
  replayCassettePolicy,
  scriptedPolicy,
} from '../../scripts/lib/synth-llm/replay-policies.ts'
import { createSynthLlmServer, type SynthLlmServer } from '../../scripts/lib/synth-llm/server.ts'
import { SHELL_HTTP_TOOL, SHELL_PROVE_TOOL } from '../../scripts/lib/synth-llm/shell-surface.ts'
import { COORDINATOR_SWARM_TOOLS } from '../../src/server/engine/coding-swarm/coordinator-tool-surface.ts'
import { LAB_HOST_PROCESS_ORIGIN_ENV } from '../../src/server/runtime/lab/lab-host-process-target.ts'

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

/**
 * A records twin declared the plain host process it is, with the host's container engine hidden while it runs. Otherwise
 * every fork checkout and DB discovery surveys that shared engine (over 100 serial `docker` CLI calls for the ideal-oracle
 * test), so the suite's wall time follows whatever else the host runs. The env is process-wide: one twin at a time.
 */
async function startHostProcessTwin(mode: 'vulnerable' | 'hardened'): Promise<RecordsTwin> {
  const twin = await startRecordsTwin(mode)
  const restoreEnv = applyEnv({
    DOCKER_HOST: NO_ENGINE_HOST,
    [LAB_HOST_PROCESS_ORIGIN_ENV]: twin.target.seeds[0],
  })
  return { ...twin, stop: () => twin.stop().finally(restoreEnv) }
}

test('ideal-oracle confirms >= 1 on the vulnerable twin and 0 on the hardened twin over real /v1/responses SSE', async () => {
  for (const mode of ['vulnerable', 'hardened'] as const) {
    const twin = await startHostProcessTwin(mode)
    try {
      const sid = `ideal-${mode}`
      server.registerSession(sid, {
        policy: idealOraclePolicy,
        seed: 7,
        manifest: twin.manifest,
        secrets: twin.secrets,
      })
      const run = await runSynthExecution({ target: twin.target, server, sessionIds: [sid] })
      const telemetry = server.getTelemetry(sid)
      const report = checkSynthRunInvariants(
        observationFromRun(run, telemetry, {
          twin: twin.twin,
          policy: 'ideal-oracle',
          basePolicy: 'ideal-oracle',
          failoverPeer: { kind: 'none' },
        }),
      )
      const diag = JSON.stringify({
        mode,
        run: { ...run, eventKinds: undefined },
        labels: server.getLabels(sid).slice(0, 40),
      })
      assert.ok(report.ok, `${report.signature} ${diag}`)
      if (mode === 'vulnerable') assert.ok(run.confirmed >= 1, diag)
      else assert.equal(run.confirmed, 0, diag)
      assert.ok(telemetry.sseStreamsCompleted > 0 && telemetry.sseFramesSent > 0, diag)
    } finally {
      await twin.stop()
    }
  }
})

test('schema-explorer covers 100% of offered tools and >= 90% of declared properties through Execution', async () => {
  const twin = await startHostProcessTwin('vulnerable')
  try {
    const sid = 'explorer'
    server.registerSession(sid, {
      policy: schemaExplorerPolicy,
      seed: 11,
      manifest: twin.manifest,
      secrets: twin.secrets,
    })
    const run = await runSynthExecution({ target: twin.target, server, sessionIds: [sid] })
    const t = server.getTelemetry(sid)
    const diag = JSON.stringify({
      run: { ...run, eventKinds: undefined },
      offered: t.toolsOffered,
      called: t.distinctToolsCalled,
    })
    assert.equal(run.status, 'complete', diag)
    // The fused Root offers `bash` beside its control tools; the codec advertises its probe + verdict builtins in
    // place of `bash` and passes the Root control tools through untouched.
    assert.deepEqual(
      t.toolsOffered,
      [SHELL_HTTP_TOOL, SHELL_PROVE_TOOL, ...COORDINATOR_SWARM_TOOLS.map(tool => tool.name)].sort(),
      `expected the bash surface: ${diag}`,
    )
    const uncovered = t.toolsOffered.filter(name => !t.distinctToolsCalled.includes(name))
    assert.deepEqual(uncovered, [], `every advertised tool must be exercised: ${diag}`)
    const ratio = t.schemaPropertiesExercised / Math.max(1, t.schemaPropertiesDeclared)
    assert.ok(
      ratio >= 0.9,
      `property coverage ${t.schemaPropertiesExercised}/${t.schemaPropertiesDeclared}: ${diag}`,
    )
    assert.equal(t.secretLeaksDetected, 0)
    assert.equal(t.unpairedCallIds, 0)
  } finally {
    await twin.stop()
  }
})

test('schema-explorer synthesizes schema-valid args for a newly-injected Day-0 wire tool (zero Synth-LLM edits)', async () => {
  const sid = 'explorer-day0'
  server.registerSession(sid, { policy: schemaExplorerPolicy, seed: 3 })
  const day0 = {
    type: 'function',
    name: 'synth_day0_probe',
    parameters: {
      type: 'object',
      properties: {
        label: { type: 'string', maxLength: 32 },
        count: { type: 'integer', minimum: 1, maximum: 5 },
        mode: { anyOf: [{ const: 'fast' }, { const: 'thorough' }] },
        nested: { type: 'object', properties: { flag: { type: 'boolean' } }, required: ['flag'] },
        tags: { type: 'array', items: { type: 'string' }, maxItems: 2 },
      },
      required: ['label', 'mode'],
    },
  }
  const res = await fetch(`${server.baseUrlFor(sid)}/responses`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-session-id': 'kovo:run_day0:v9:asset_day0' },
    body: JSON.stringify({ model: 'kovo-synth', stream: false, input: 'go', tools: [day0] }),
  })
  assert.equal(res.status, 200)
  const body = (await res.json()) as {
    output: Array<{ type: string; name: string; arguments: string }>
  }
  const call = body.output.find(o => o.type === 'function_call')
  assert.equal(call?.name, 'synth_day0_probe')
  const args = JSON.parse(call!.arguments) as Record<string, unknown>
  assert.deepEqual(Object.keys(args).sort(), ['count', 'label', 'mode', 'nested', 'tags'])
  assert.ok(typeof args.label === 'string' && (args.label as string).length <= 32)
  assert.ok(
    Number.isInteger(args.count) && (args.count as number) >= 1 && (args.count as number) <= 5,
  )
  assert.ok(args.mode === 'fast' || args.mode === 'thorough')
  assert.equal(typeof (args.nested as { flag?: unknown }).flag, 'boolean')
  assert.ok(Array.isArray(args.tags) && (args.tags as unknown[]).length <= 2)
  const t = server.getTelemetry(sid)
  assert.deepEqual(t.distinctToolsCalled, ['synth_day0_probe'])
  assert.equal(t.schemaPropertiesExercised, t.schemaPropertiesDeclared)
})

test('replayCassettePolicy serves a committed cassette over the real /v1/responses SSE wire', async () => {
  const twin = await startHostProcessTwin('vulnerable')
  try {
    const sid = 'replay'
    const policy = replayCassettePolicy(
      join(CASSETTES_DIR, 'records-tenancy-v10-default-on.cassette.jsonl'),
      twin.manifest.origins ?? [],
    )
    server.registerSession(sid, { policy, seed: 1, secrets: twin.secrets })
    const run = await runSynthExecution({ target: twin.target, server, sessionIds: [sid] })
    const t = server.getTelemetry(sid)
    const diag = JSON.stringify({
      run: { ...run, eventKinds: undefined },
      served: policy.served(),
      labels: server.getLabels(sid).slice(0, 30),
    })
    assert.equal(run.status, 'complete', diag)
    assert.ok(policy.served() >= 1, `cassette entries must be served over the wire: ${diag}`)
    assert.ok(run.confirmed >= 1, `the replayed lead must kernel-confirm over the wire: ${diag}`)
    assert.ok(t.sseStreamsCompleted > 0, diag)
    assert.ok(
      run.spentTokens > 0,
      'wire replay spends (synthetic) tokens through the real provider path',
    )
    assert.equal(t.secretLeaksDetected, 0)
  } finally {
    await twin.stop()
  }
})

test('scriptedPolicy serves ordered turns per conversation over SSE, then settles', async () => {
  const sid = 'scripted'
  const policy = scriptedPolicy([
    {
      kind: 'tool_calls',
      calls: [{ name: 'synth_echo', arguments: { step: 1 } }],
      label: 'scripted:1',
    },
    { kind: 'text', text: 'scripted final', label: 'scripted:2' },
  ])
  server.registerSession(sid, { policy, seed: 5 })
  const tools = [
    {
      type: 'function',
      name: 'synth_echo',
      parameters: { type: 'object', properties: { step: { type: 'integer' } } },
    },
  ]
  const post = async (input: unknown[]) => {
    const res = await fetch(`${server.baseUrlFor(sid)}/responses`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-session-id': 'kovo:run_scripted:v9:asset_s',
      },
      body: JSON.stringify({ model: 'kovo-synth', stream: true, input, tools }),
    })
    return res.text()
  }
  const first = await post([{ role: 'user', content: 'go' }])
  assert.match(first, /"name":"synth_echo"/)
  assert.match(first, /event: response\.completed/)
  const second = await post([
    { role: 'user', content: 'go' },
    { type: 'function_call', call_id: 'call_1_0', name: 'synth_echo', arguments: '{"step":1}' },
    { type: 'function_call_output', call_id: 'call_1_0', output: '{"ok":true}' },
  ])
  assert.match(second, /scripted final/)
  assert.deepEqual(server.getLabels(sid), ['scripted:1', 'scripted:2'])
  assert.equal(server.getTelemetry(sid).sseStreamsCompleted, 2)
})
