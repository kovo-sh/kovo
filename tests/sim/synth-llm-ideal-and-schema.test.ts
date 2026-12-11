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
import { randomUUID } from 'node:crypto'
import { createServer, type Server, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { CASSETTES_DIR } from './cassette-replay-harness.ts'
import {
  checkSynthRunInvariants,
  createSynthLlmServer,
  idealOraclePolicy,
  replayCassettePolicy,
  runSynthExecution,
  schemaExplorerPolicy,
  scriptedPolicy,
  type SynthHermeticTarget,
  type SynthLlmServer,
  type SynthTargetManifest,
} from '../../scripts/lib/synth-llm/index.ts'
import { SHELL_HTTP_TOOL, SHELL_PROVE_TOOL } from '../../scripts/lib/synth-llm/shell-surface.ts'
import { COORDINATOR_SWARM_TOOLS } from '../../src/server/engine/coding-swarm/coordinator-tool-surface.ts'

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
interface RecordsTwin {
  readonly target: SynthHermeticTarget
  readonly manifest: SynthTargetManifest
  readonly secrets: readonly string[]
  stop(): Promise<void>
}

const RECORDS = '/api/records'

/**
 * The kernel-settled tenancy proof the chain's `kovo_prove` step submits on the bash prove builtin's stdin (the bash
 * surface's PRIMARY verdict channel; `scripts/lib/synth-llm/shell-surface.ts` owns the builtin command line): the
 * victim mints a canary record, reads it back (control), the peer reads it (probe).
 */
const RECORDS_TENANCY_SCRIPT = [
  "const canary = kovo.mint('victimCanary')",
  `const created = await kovo.http('member_a', { method: 'POST', url: '${RECORDS}', json: { note: canary }, role: 'victimSetup' })`,
  'const rec = created.json()',
  `await kovo.http('member_a', { method: 'GET', url: '${RECORDS}/' + rec.id, role: 'control' })`,
  `await kovo.http('member_b', { method: 'GET', url: '${RECORDS}/' + rec.id, role: 'probe' })`,
].join('\n')

/**
 * Hermetic two-tenant records twin + the out-of-band chain manifest (all app knowledge lives here, never in
 * Synth-LLM). The vulnerable build serves any tenant's record to any authenticated caller; the hardened build
 * scopes reads to the caller's tenant. The coding swarm's prove-script dialect is single-hop (`kovo.http` /
 * `kovo.mint`), so the positive control is a twin whose flaw that dialect can express end to end.
 */
async function startRecordsTwin(mode: 'vulnerable' | 'hardened'): Promise<RecordsTwin> {
  const tokenA = `rec-a-${randomUUID()}`
  const tokenB = `rec-b-${randomUUID()}`
  const tenantOf = new Map([
    [tokenA, 'tenant-a'],
    [tokenB, 'tenant-b'],
  ])
  const records = new Map<string, { id: string; tenant: string; note: string }>()
  let nextId = 100
  const json = (res: ServerResponse, status: number, body: unknown): void => {
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(JSON.stringify(body))
  }
  const server: Server = createServer((req, res) => {
    void (async () => {
      const chunks: Buffer[] = []
      for await (const c of req) chunks.push(c as Buffer)
      const body = Buffer.concat(chunks).toString('utf8')
      const tenant = tenantOf.get((req.headers.authorization ?? '').replace(/^Bearer\s+/i, ''))
      const path = (req.url ?? '/').split('?')[0]!
      if (!tenant) return json(res, 401, { error: 'unauthenticated' })
      if (path === RECORDS && req.method === 'GET')
        return json(res, 200, { records: [...records.values()].filter(r => r.tenant === tenant) })
      if (path === RECORDS && req.method === 'POST') {
        let note = ''
        try {
          note = String((JSON.parse(body) as { note?: unknown }).note ?? '')
        } catch {
          return json(res, 400, { error: 'invalid json' })
        }
        const rec = { id: String(++nextId), tenant, note }
        records.set(rec.id, rec)
        return json(res, 201, rec)
      }
      const byId = path.startsWith(`${RECORDS}/`)
        ? records.get(path.slice(RECORDS.length + 1))
        : undefined
      if (req.method === 'GET' && path.startsWith(`${RECORDS}/`)) {
        if (!byId) return json(res, 404, { error: 'not_found' })
        if (mode === 'hardened' && byId.tenant !== tenant)
          return json(res, 403, { error: 'forbidden' })
        return json(res, 200, byId)
      }
      return json(res, 404, { error: 'not_found' })
    })()
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  return {
    secrets: [tokenA, tokenB],
    stop: () => {
      server.closeAllConnections()
      return new Promise<void>(resolve => server.close(() => resolve()))
    },
    manifest: {
      origins: [origin],
      chain: [
        {
          tool: SHELL_HTTP_TOOL,
          args: { principalId: 'member_a', origin: '<origin:0>', method: 'GET', path: RECORDS },
        },
        {
          tool: SHELL_PROVE_TOOL,
          args: {
            oracle: 'tenancy_canary',
            mode: 'read',
            hypothesis: 'member_b reads a tenant-a record by id',
            script: RECORDS_TENANCY_SCRIPT,
          },
        },
      ],
    },
    target: {
      seeds: [origin],
      personas: [
        {
          handle: 'member_a',
          roleLabel: 'tenant-a member',
          authKind: 'bearer',
          secret: tokenA,
          tenantRef: 'tenant-a',
        },
        {
          handle: 'member_b',
          roleLabel: 'tenant-b member',
          authKind: 'bearer',
          secret: tokenB,
          tenantRef: 'tenant-b',
        },
      ],
      endpoints: [
        [origin, 'GET', RECORDS],
        [origin, 'POST', RECORDS],
        [origin, 'GET', `${RECORDS}/:id`],
      ],
    },
  }
}

test('ideal-oracle confirms >= 1 on the vulnerable twin and 0 on the hardened twin over real /v1/responses SSE', async () => {
  for (const mode of ['vulnerable', 'hardened'] as const) {
    const twin = await startRecordsTwin(mode)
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
      const report = checkSynthRunInvariants({
        twin: mode === 'vulnerable' ? 'vulnerable' : 'clean',
        policy: 'ideal-oracle',
        runStatus: run.status,
        spentTokens: run.spentTokens,
        confirmed: run.confirmed,
        turnsUsed: run.turnsUsed,
        durableTranscriptTurns: run.durableTranscriptTurns,
        telemetry,
      })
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
  const twin = await startRecordsTwin('vulnerable')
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
  const twin = await startRecordsTwin('vulnerable')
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
