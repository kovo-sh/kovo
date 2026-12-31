/**
 * V9 durable transcripts — round-trip proof that the promoted coding swarm's worker turns land in the run worker's
 * `<dataDir>/agent-sessions/<sessionId>.sqlite` and render through the real `readWorkerSession()` (Workflow UI worker
 * drill-in), instead of "N turns ran, but no durable transcript was recorded."
 *
 *   1. Real `runCodingSwarmOnSeam` + real `codingSwarmEngine` + real seam bridge + real SQLite `Store` worker
 *      assignment, with a scripted `SwarmLlmPort` (prose + `bash` -> `kovo-run` / `kovo-run --prove` + finish) injected into
 *      the bridge runtime -> `readWorkerSession` returns every assistant turn with its `bash` tool results, credentials
 *      are redacted on disk, and `v9.option7.completed` reports `durableTranscriptTurns > 0`.
 *   2. `onTurn` fires live on every committed assistant turn with strictly increasing `turnsExecuted`.
 *   3. `extractActionsFromContent` carries assistant thinking + interleaved prose next to tool calls.
 *   4. Writer resilience: unsafe session ids / unwritable dirs degrade to a no-op, double close is safe.
 *   5. Reader formats v9 tools and classifies `verify_chain` / `kovo_verify` outcomes.
 *   6. Read-only backward compatibility: historical `$ kovo-prove ` / `$ kovo-http ` rows in existing session DBs still
 *      parse and badge cleanly next to `kovo-run` rows.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test, { after } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { buildArenaCellTelemetry, createArenaTranscriptSink } from '../scripts/lib/arena-cell-runtime.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { Store } from '../src/server/store.ts'
import type { KovoEngine, KovoScanRuntime } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { runCodingSwarmOnSeam } from '../src/server/engine/coding-swarm/index.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import type { SwarmLlmPort, SwarmLlmRequest, SwarmLlmResponse } from '../src/server/engine/coding-swarm/worker-loop.ts'
import type { EngineHttpRequest, EngineHttpResponse } from '../src/server/engine/engine-contracts.ts'
import { createV9DurableTranscriptWriter, type Option7TurnRecord } from '../src/server/engine/live-transcript-writer.ts'
import { extractActionsFromContent } from '../src/server/engine/live-turn-driver.ts'
import { attachAssistantOutput, MAX_TRANSCRIPT_STRING_CHARS } from '../src/server/engine/live-transcript-writer.ts'
import { readWorkerSession } from '../src/server/worker-session-reader.ts'
import { createSecretNeedleBuilder } from '../src/server/boundary/custody/vault-secret-needles.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import type { Grant, RawHttpResponse } from '../src/server/boundary/transport/broker.ts'
import { attachRawCapture } from '../src/server/engine/engine-contracts.ts'
import { currentWireSecrets } from '../src/server/boundary/transport/broker-exact-wire-view.ts'
import { projectExactScrubbedWireView } from '../src/server/engine/live-wire-body.ts'
import { createSeamTranscript } from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import { summarizeExploreExchange } from '../src/server/verify/coding-prove/prove-explore.ts'
import { redact, redactExactValues } from '../src/server/redact.ts'
import { hasSecretLeak } from '../src/server/engine/cassette.ts'
import { computeSubjectImpactRank } from '../src/server/core/dedup/root-violation-edge.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { UNRECORDED_LOOP } from './helpers/inert-scan-runtime-ports.ts'
import { withEnv } from './helpers/with-env.ts'
import { realRunStore } from './helpers/real-run-store.ts'
import { createTestExecutionSeam, createTestSeamBridgeState } from './helpers/seam-test-factory.ts'
import { attestedPersonas, testCredentialFingerprint } from './helpers/prove-host-test-ports.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

const ORIGIN = 'http://127.0.0.1:49997'
const BEARER = 'Bearer secret-123'
const NAMED_SECRET = 'persona-session-tok-9f3c2a7b'

function runEvents(storage: Store, runId: string): Array<{ kind: string; message: string }> {
  return storage.client.prepare('SELECT kind, message FROM events WHERE run_id = ? ORDER BY id ASC').all(runId) as Array<{ kind: string; message: string }>
}

function readAllSessionBytes(dir: string): string {
  return readdirSync(dir).map(f => readFileSync(join(dir, f)).toString('latin1')).join('\n')
}

/** A single-persona tenancy round: no peer-tenant probe exists, so the kernel must refuse it (never a finding). */
const PROVE_SCRIPT = [
  "await kovo.control(() => kovo.user('alice').fetch('/api/orders'))",
  "await kovo.probe(() => kovo.user('alice').fetch('/api/orders'))",
].join('\n')

/** Scripted per-conversation model: each worker's step = assistant turns already in its own message history. */
function scriptedSwarmLlm(): SwarmLlmPort & { readonly requests: SwarmLlmRequest[] } {
  const requests: SwarmLlmRequest[] = []
  const reply = (text: string, command?: string, stdin?: string, thinking?: string): SwarmLlmResponse => ({
    text,
    ...(thinking !== undefined ? { thinking } : {}),
    toolCalls: command === undefined ? [] : [{
      id: `call_${requests.length}`, type: 'function',
      function: { name: 'bash', arguments: JSON.stringify({ command, ...(stdin !== undefined ? { stdin } : {}) }) },
    }],
    finishReason: command === undefined ? 'stop' : 'tool_calls',
    usage: { inputTokens: 200, cachedInputTokens: 0, outputTokens: 40, costUsd: 0 },
    model: 'kovo-transcript-mock',
  })
  return {
    model: 'kovo-transcript-mock',
    requests,
    calls: () => requests.length,
    spendUsd: () => 0,
    async complete(req) {
      requests.push(req)
      const step = req.messages.filter(m => m.role === 'assistant').length
      if (step === 0) {
        return reply(
          `Sending the control request for /api/orders as alice (header was ${BEARER}).`,
          'kovo-run',
          `await kovo.user('alice').fetch('/api/orders', { headers: { 'X-Trace': '${NAMED_SECRET}' } })\n`,
          `Baseline the order listing as the control before any variant (trace ${NAMED_SECRET}).`,
        )
      }
      if (step === 1) {
        return reply(
          `Control response captured; asking the kernel to verify (session ${NAMED_SECRET}).`,
          `kovo-run --prove tenancy_canary --hypothesis "cross-tenant order read" <<'EOF'\n${PROVE_SCRIPT}\nEOF`,
        )
      }
      // The Universal Root Agent ends only via finish_scan (repeated past any one raw-fact reflection).
      return {
        ...reply('Nothing further on this area.'),
        toolCalls: [{
          id: `call_${requests.length}`, type: 'function',
          function: { name: 'finish_scan', arguments: JSON.stringify({ disposition: 'inconclusive', summary: 'orders covered' }) },
        }],
        finishReason: 'tool_calls',
      }
    },
  }
}

test('1+2: coding swarm turns persist to the worker session sqlite and round-trip through readWorkerSession', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-transcript-'))
  // One slot: the Universal Root Agent alone (`max_children === 0`); it ends only via finish_scan.
  const env = { KOVO_DATA_DIR: dataDir, KOVO_ALLOW_LOCAL_LAB: '1', KOVO_MAX_DURATION_MS: undefined, KOVO_WORKER_CONCURRENCY: '1' }
  await withEnv(env, async () => {
    const storage = new Store(dataDir)
    try {
      const setup = await setupApprovedRun(storage, { environment: 'local-lab', seeds: [ORIGIN], tier: 2, budgetUsd: 2, budgetRequests: 50 })
      const run = storage.run(setup.runId)
      const assignment = storage.makeWorker(run, 'investigation', run.candidates[0], 'Option 7 v9 Engine', 'coding swarm durable transcript round-trip')

      const llm = scriptedSwarmLlm()
      // The production engine over the production bridge; only the model port is injected (the hosted LLM binding).
      const engine: KovoEngine = {
        id: codingSwarmEngine.id,
        run: (rt, cfg) => codingSwarmEngine.run({ ...rt, llm } as KovoScanRuntime, cfg),
      }
      const observed: Option7TurnRecord[] = []
      let completed: { swarm: { turnsUsed: number; durableTranscriptTurns: number; transcriptInvariantOk: boolean } } | undefined
      let seq = 0
      const seam = createTestExecutionSeam({
        hostRuntime: liveHostRuntime,
        storage,
        v9Transport: async (req: EngineHttpRequest): Promise<EngineHttpResponse> => ({
          status: 200, exchangeId: `ex_${++seq}`, headers: { 'content-type': 'application/json' },
          bodyText: `{"orders":[],"path":"${req.path}","session":"${NAMED_SECRET}"}`,
          // A persona hop carries the broker's credential attestation (live egress forwards it).
          ...(req.principalId ? { credentialFingerprint: testCredentialFingerprint(req.principalId) } : {}),
        }),
        routes: [{
          routeKey: `${ORIGIN} GET /api/orders`, origin: ORIGIN, method: 'GET', pathTemplate: '/api/orders', authSchemes: [],
          isMutation: false, isAuthInfra: false, authoritative: true, provenance: 'captured',
        }],
        principals: [{ id: 'alice', tenantId: 't1', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false }],
        swarmRuntime: {
          persistSwarmLead: () => {}, // no durable run board in this harness
          factLog: new HostFactLog(),
        },
        transcript: { directory: storage.directory, sessionId: assignment.sessionId, secrets: [{ value: NAMED_SECRET, placeholder: '[redacted]' }] },
        onTurn: (record: Option7TurnRecord) => { observed.push(record) },
        onComplete: result => { completed = result },
      })
      const ok = await runCodingSwarmOnSeam(seam, { id: setup.runId }, engine)
      const failed = runEvents(storage, setup.runId).find(e => e.kind === 'v9.option7.failed')
      assert.equal(ok, true, `engine run should complete (${failed?.message ?? 'no failure event'})`)
      assert.ok(llm.calls() >= 3, `the scripted model must drive >= 3 turns, got ${llm.calls()}`)

      // onTurn fired live on every committed assistant turn with exact, strictly increasing turnsExecuted (1, 2, ...).
      assert.ok(observed.length >= 3, `expected >= 3 onTurn records, got ${observed.length}`)
      assert.deepEqual(observed.map(r => r.turnsExecuted), observed.map((_, i) => i + 1))
      assert.equal(observed[0]!.entries[0]?.tool, 'bash')

      // turnsUsed > 0 => durableTranscriptTurns > 0, reported on the completion contract.
      assert.ok(completed, 'seam.onComplete must receive the projected run result')
      assert.ok(completed.swarm.turnsUsed > 0)
      assert.ok(completed.swarm.durableTranscriptTurns > 0, 'durable transcript turns must be recorded')
      assert.equal(completed.swarm.transcriptInvariantOk, true)
      assert.ok(!runEvents(storage, setup.runId).some(e => e.message.includes('no durable transcript was recorded')))

      // Credentials never reach disk (raw bytes of db + WAL).
      const sessionsDir = join(dataDir, 'agent-sessions')
      assert.ok(existsSync(join(sessionsDir, `${assignment.sessionId}.sqlite`)))
      const onDisk = readAllSessionBytes(sessionsDir)
      assert.ok(!onDisk.includes('secret-123'), 'bearer token must be redacted before hitting disk')
      assert.ok(!onDisk.includes(NAMED_SECRET), 'named run secret must be redacted before hitting disk')

      const session = readWorkerSession(storage, setup.runId, assignment.id)
      assert.equal(session.sessionId, assignment.sessionId)
      assert.ok(session.turns.length >= 3, `expected durable turns, got ${session.turns.length}`)
      const send = session.turns.find(t => /Sending the control request for \/api\/orders/.test(t.text ?? ''))
      assert.ok(send, 'assistant prose of the control turn persisted')
      // Provider reasoning rides the durable turn record (host-private; redacted like prose).
      assert.match(send.thinking ?? '', /Baseline the order listing as the control/, 'thinking persisted')
      assert.ok(!(send.thinking ?? '').includes(NAMED_SECRET), 'named secrets are redacted from persisted thinking')
      assert.ok(!llm.requests.some(r => JSON.stringify(r.messages).includes('Baseline the order listing')),
        'reasoning never re-enters the model-visible history (frozen KV prefix)')
      assert.equal(send.tools.length, 1)
      assert.equal(send.tools[0]!.name, 'bash')
      assert.ok(send.tools[0]!.argsPreview.startsWith('$ kovo-run (1-line script)'),
        `tool-result rows carry their originating call's arguments (got ${send.tools[0]!.argsPreview.slice(0, 60)})`)
      assert.notEqual(send.tools[0]!.status, 'pending', 'tool result must attach to its assistant turn')
      assert.equal(send.tools[0]!.status, 'ok', 'an explore kovo-run never renders as a finding')
      assert.match(send.tools[0]!.resultPreview ?? '', /^exit=0\b/, 'kovo-run explore result round-trips')
      assert.ok(!(send.tools[0]!.resultPreview ?? '').includes(NAMED_SECRET))
      const prove = session.turns.find(t => /asking the kernel to verify/.test(t.text ?? ''))
      assert.ok(prove, 'assistant prose of the prove turn persisted')
      assert.equal(prove.tools[0]?.name, 'bash')
      const proveHead = "$ kovo-run --prove tenancy_canary --hypothesis \"cross-tenant order read\" <<'EOF' (2-line script)"
      assert.ok(prove.tools[0]!.argsPreview.startsWith(proveHead),
        `heredoc prove rows summarize the script (got ${prove.tools[0]!.argsPreview.slice(0, 100)})`)
      assert.match(prove.tools[0]!.resultPreview ?? '', /^exit=1\b/, 'a kernel-refused kovo-run --prove exits 1')
      assert.equal(prove.tools[0]!.status, 'error', 'a kernel-rejected prove never renders as a finding')
      const finishing = session.turns.find(t => t.text === 'Nothing further on this area.')
      assert.equal(finishing?.tools[0]?.name, 'finish_scan', 'finishing turn persisted')
    } finally {
      try { storage.close() } catch { /* ignore */ }
      rmSync(dataDir, { recursive: true, force: true })
    }
  })
})

const TEST_WIRE = { api: 'openai-responses', provider: 'kovo', model: 'm', baseUrl: 'http://127.0.0.1/v1' }

test('3: extractActionsFromContent maps tool calls and settles a prose-only turn as complete', () => {
  const actions = extractActionsFromContent([
    { type: 'thinking', thinking: '  check tenant scoping  ' },
    { type: 'text', text: 'First the control.' },
    { type: 'toolCall', id: 'c1', name: 'http_send', arguments: { method: 'GET', path: '/a', principalId: 'alice', origin: ORIGIN } },
    { type: 'text', text: 'Then the variant.' },
    { type: 'thinking', thinking: 'hidden', redacted: true },
  ], TEST_WIRE)
  assert.equal(actions.length, 1)
  assert.equal(actions[0]!.tool, 'http_send')

  const settled = extractActionsFromContent([{ type: 'text', text: 'All done.' }], TEST_WIRE)
  assert.deepEqual(settled, [{ tool: 'complete', summary: 'All done.' }])
})

test('4: transcript writer degrades to a no-op on bad input and closes idempotently', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-v9-transcript-writer-'))
  try {
    const errors: string[] = []
    const unsafe = createV9DurableTranscriptWriter({ directory: dir, sessionId: '../escape', onError: m => errors.push(m) })
    unsafe.recordTurn({ assetId: 'a', branchId: 'b', turn: 1, turnsExecuted: 1, text: 'x', entries: [] })
    await unsafe.close()
    await unsafe.close()
    assert.equal(errors.length, 1)
    assert.equal(existsSync(join(dir, 'escape.sqlite')), false)

    const blocker = join(dir, 'not-a-dir')
    writeFileSync(blocker, 'file')
    const blocked = createV9DurableTranscriptWriter({ directory: blocker, sessionId: 'sess_1', onError: m => errors.push(m) })
    assert.doesNotThrow(() => blocked.recordTurn({ assetId: 'a', branchId: 'b', turn: 1, turnsExecuted: 1, text: 'x', entries: [] }))
    await blocked.close()
    assert.equal(errors.length, 2)

    const ok = createV9DurableTranscriptWriter({ directory: dir, sessionId: 'sess_2' })
    const huge = 'A'.repeat(MAX_TRANSCRIPT_STRING_CHARS + 24_000)
    ok.recordTurn({ assetId: 'a', branchId: 'b', turn: 1, turnsExecuted: 1, entries: [{ callId: 'c1', tool: 'http_send', arguments: { path: '/x', body: huge }, result: huge }] })
    ok.recordTurn({ assetId: 'a', branchId: 'b', turn: 2, turnsExecuted: 2, entries: [] })
    await ok.flush()
    assert.equal(ok.turnsWritten(), 1, 'empty turns (no prose, no tools) write nothing')
    await Promise.all([ok.close(), ok.close()])
    ok.recordTurn({ assetId: 'a', branchId: 'b', turn: 3, turnsExecuted: 3, text: 'after close', entries: [] })
    await ok.flush()
    assert.equal(ok.turnsWritten(), 1)
    const db = new DatabaseSync(join(dir, 'agent-sessions', 'sess_2.sqlite'), { readOnly: true })
    try {
      const rows = db.prepare('SELECT record FROM entries').all() as Array<{ record: string }>
      assert.equal(rows.length, 1)
      assert.ok(rows[0]!.record.length < 2 * MAX_TRANSCRIPT_STRING_CHARS + 2_000, `huge strings are capped (record ${rows[0]!.record.length} chars)`)
      assert.match(rows[0]!.record, /truncated 24000 chars/)
    } finally {
      db.close()
    }
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('transcript batches survive mid-session SQLite contention and arena telemetry flags permanent write failures', async () => {
  const directory = mkdtempSync(join(tmpdir(), 'kovo-v9-transcript-lock-'))
  const sink = createArenaTranscriptSink({ directory, cellId: 'transcript-lock-test', secrets: [] })
  const record = (turnIndex: number) => sink.recordTurn({
    sessionId: 'session', turnIndex, role: 'assistant', content: `Turn ${turnIndex + 1}`,
  })
  const telemetry = (turnsUsed: number) => buildArenaCellTelemetry({ counters: {}, turnsUsed, sink, persisted: true })
  try {
    record(0)
    await sink.flush()
    assert.equal(sink.durableTurns(), 1)

    const sessionsDir = join(directory, 'agent-sessions')
    const file = readdirSync(sessionsDir).find(name => name.endsWith('.sqlite'))
    assert.ok(file)
    using lock = new DatabaseSync(join(sessionsDir, file))
    lock.exec('BEGIN EXCLUSIVE')
    record(1)
    record(2)
    const flushed = sink.flush()
    try {
      await delay(10)
      assert.equal(sink.durableTurns(), 1, 'the second batch is blocked by the competing transaction')
    } finally {
      lock.exec('ROLLBACK')
    }
    await flushed
    assert.equal(telemetry(3).transcriptErrors, 0)
    assert.equal(telemetry(3).transcriptInvariantOk, true)
    assert.equal(telemetry(3).durableTranscriptTurns, 3)
    assert.equal(lock.prepare('SELECT count(*) AS count FROM entries').get()?.count, 3)

    lock.exec(`CREATE TRIGGER reject_transcript_write BEFORE INSERT ON entries
      BEGIN SELECT RAISE(ABORT, 'test transcript write refused'); END`)
    record(3)
    await sink.flush()
    assert.equal(telemetry(4).durableTranscriptTurns, 3)
    assert.equal(telemetry(4).transcriptErrors, 1)
    assert.equal(telemetry(4).transcriptInvariantOk, false)
  } finally {
    await sink.close()
    rmSync(directory, { recursive: true, force: true })
  }
})

test('5: reader formats v9 tools and marks confirmed verify_finding / verify_chain / kovo_verify as findings', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-reader-'))
  await withEnv({ KOVO_DATA_DIR: dataDir, KOVO_ALLOW_LOCAL_LAB: '1' }, async () => {
    const storage = new Store(dataDir)
    try {
      const setup = await setupApprovedRun(storage, { environment: 'local-lab', seeds: [ORIGIN], tier: 2 })
      const run = storage.run(setup.runId)
      const assignment = storage.makeWorker(run, 'investigation', run.candidates[0], 'Option 7 v9 Engine', 'reader formatting')
      const writer = createV9DurableTranscriptWriter({ directory: storage.directory, sessionId: assignment.sessionId })
      const longConfirmed = JSON.stringify({ confirmed: true, reason: 'confirmed', attempts: Array.from({ length: 40 }, (_, i) => ({ i, oraclePassed: true })) }, null, 2)
      writer.recordTurn({
        assetId: 'a', branchId: 'b', turn: 1, turnsExecuted: 1, text: 'tools', entries: [
          { callId: 'c1', tool: 'race_burst', arguments: { principalId: 'bob', url: `${ORIGIN}/api/redeem?x=1`, method: 'post', count: 8 }, result: '{"ok":true}' },
          { callId: 'c2', tool: 'read_source', arguments: { path: 'src/orders.ts', startLine: 10, endLine: 40 }, result: 'lines' },
          { callId: 'c3', tool: 'grep_source', arguments: { query: 'tenantId', pathPrefix: 'src/' }, result: 'hits' },
          { callId: 'c4', tool: 'fork_branch', arguments: { reason: 'probe export path', directive: 'try bob' }, result: '{"forked":true}' },
          { callId: 'c5', tool: 'verify_chain', arguments: { terminalExchangeId: 'ex_9' }, result: '{"compiled":true,"verified":true,"findingId":"f1"}' },
          { callId: 'c6', tool: 'kovo_verify', arguments: { title: 'Cross-tenant order read', script: 'a\nb\nc' }, result: longConfirmed },
          { callId: 'c7', tool: 'verify_chain', arguments: {}, result: '{"ok":false,"errorCode":"NO_DRAFT"}', isError: true },
          { callId: 'c8', tool: 'http_send', arguments: { method: 'post', path: '/api/x', origin: ORIGIN }, result: '{"status":201}' },
          {
            callId: 'c9', tool: 'verify_finding', arguments: { exchangeIds: ['ex_1', 'ex_2'], oracle: 'tenancy_canary' },
            result: '{"verified":true,"findingId":"f2"}',
          },
          {
            callId: 'c10', tool: 'verify_finding', arguments: { scriptRunId: 'sr_4' },
            result: '{"verified":false,"failureCode":"kernel_rejected"}',
          },
        ],
      })
      await writer.close()
      const tools = readWorkerSession(storage, setup.runId, assignment.id).turns[0]!.tools
      const by = (id: string) => tools.find(t => t.id === id)!
      assert.equal(by('c1').argsPreview, 'race ×8 POST /api/redeem?x=1 [bob]')
      assert.equal(by('c2').argsPreview, 'src/orders.ts:10-40')
      assert.equal(by('c3').argsPreview, '"tenantId" in src/')
      assert.equal(by('c4').argsPreview, 'probe export path → try bob')
      assert.equal(by('c5').argsPreview, 'terminal=ex_9')
      assert.equal(by('c5').status, 'finding')
      assert.equal(by('c6').argsPreview, 'title="Cross-tenant order read" inline script (3 lines)')
      assert.equal(by('c6').status, 'finding', 'confirmed kovo_verify longer than the preview cap must still classify')
      assert.equal(by('c7').argsPreview, 'terminal=auto')
      assert.equal(by('c7').status, 'error')
      assert.equal(by('c8').argsPreview, 'POST /api/x')
      assert.equal(by('c8').status, 'ok')
      assert.equal(by('c9').argsPreview, 'exchanges=ex_1,ex_2 oracle=tenancy_canary')
      assert.equal(by('c9').status, 'finding', 'a kernel-confirmed verify_finding renders as a finding in the Workflow UI')
      assert.equal(by('c10').argsPreview, 'scriptRun=sr_4')
      assert.equal(by('c10').status, 'ok', 'a rejected verify_finding never renders as a finding')
    } finally {
      try { storage.close() } catch { /* ignore */ }
      rmSync(dataDir, { recursive: true, force: true })
    }
  })
})

test('6: historical kovo-prove / kovo-http rows still parse read-only next to kovo-run rows', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-reader-compat-'))
  await withEnv({ KOVO_DATA_DIR: dataDir, KOVO_ALLOW_LOCAL_LAB: '1' }, async () => {
    const storage = new Store(dataDir)
    try {
      const setup = await setupApprovedRun(storage, { environment: 'local-lab', seeds: [ORIGIN], tier: 2 })
      const run = storage.run(setup.runId)
      const assignment = storage.makeWorker(run, 'investigation', run.candidates[0], 'Option 7 v9 Engine', 'historical rows')
      const writer = createV9DurableTranscriptWriter({ directory: storage.directory, sessionId: assignment.sessionId })
      const confirmed = `exit=0\n${JSON.stringify({ confirmed: true, oracle: 'tenancy_canary', receiptId: 'rcpt_1' })}`
      const refused = `exit=1\n${JSON.stringify({ confirmed: false, oracle: 'tenancy_canary', reasonCode: 'kernel_rejected' })}`
      writer.recordTurn({
        assetId: 'a', branchId: 'b', turn: 1, turnsExecuted: 1, text: 'mixed history', entries: [
          {
            callId: 'h1', tool: 'bash', arguments: { command: 'kovo-http --as alice GET /api/orders' },
            result: 'exit=0\nHTTP 200 (persona alice, exchangeId ex_1)',
          },
          { callId: 'h2', tool: 'bash', arguments: { command: 'kovo-prove tenancy_canary --ref ex_1' }, result: confirmed },
          { callId: 'h3', tool: 'bash', arguments: { command: 'kovo-prove tenancy_canary --ref ex_2' }, result: refused },
          { callId: 'r1', tool: 'bash', arguments: { command: 'kovo-run --prove tenancy_canary', stdin: PROVE_SCRIPT }, result: confirmed },
          { callId: 'r2', tool: 'bash', arguments: { command: 'kovo-run', stdin: PROVE_SCRIPT }, result: confirmed },
          {
            callId: 'r3', tool: 'bash', arguments: { command: 'kovo-run --prove tenancy_canary', stdin: PROVE_SCRIPT },
            result: 'exit=0\nCONFIRMED tenancy_canary/read r2\nreceipt: rcpt_2',
          },
          {
            callId: 'r4', tool: 'bash', arguments: { command: 'kovo-run --prove tenancy_canary --json', stdin: PROVE_SCRIPT },
            result: `exit=0\n${JSON.stringify({ version: 2, header: 'CONFIRMED tenancy_canary r2' }, null, 2)}`,
          },
          {
            callId: 'r5', tool: 'bash', arguments: { command: 'kovo-run --prove tenancy_canary --dry-run' },
            result: `exit=0\n${JSON.stringify({ dryRun: true, ready: true }, null, 2)}`,
          },
        ],
      })
      await writer.close()
      const tools = readWorkerSession(storage, setup.runId, assignment.id).turns[0]!.tools
      const by = (id: string) => tools.find(t => t.id === id)!
      assert.ok(by('h1').argsPreview.startsWith('$ kovo-http --as alice GET /api/orders'), by('h1').argsPreview)
      assert.equal(by('h1').status, 'ok')
      assert.ok(by('h2').argsPreview.startsWith('$ kovo-prove tenancy_canary'), by('h2').argsPreview)
      assert.equal(by('h2').status, 'finding', 'a historical confirmed kovo-prove row still badges as a finding')
      assert.equal(by('h3').status, 'error', 'a historical refused kovo-prove row never badges as a finding')
      assert.equal(by('r1').argsPreview, '$ kovo-run --prove tenancy_canary (2-line script) → exit 0')
      assert.equal(by('r1').status, 'finding', 'kovo-run --prove + exit 0 + confirmed verdict is a finding')
      assert.equal(by('r3').status, 'finding', 'a plain-text CONFIRMED verdict is a finding')
      assert.equal(by('r4').status, 'finding', 'a --json v2 CONFIRMED verdict is a finding')
      assert.equal(by('r5').status, 'ok', 'a ready dry run settles nothing')
      assert.equal(by('r2').status, 'ok', 'an explore kovo-run never badges as a finding, whatever its body says')
    } finally {
      try { storage.close() } catch { /* ignore */ }
      rmSync(dataDir, { recursive: true, force: true })
    }
  })
})

// Synthetic benign fixture values only (no real credentials).
const PCT_COOKIE = 'kovo-fixture-sid%3Da9f3c2e17b40%2Bq'
const PCT_DECODED = 'kovo-fixture-sid=a9f3c2e17b40+q'

test('redaction: a percent-encoded persona cookie also registers its URL-decoded needle', () => {
  const builder = createSecretNeedleBuilder()
  builder.addPersona({
    id: 'p-alice', handle: 'alice', roleLabel: 'viewer', originAllowlist: [ORIGIN], authKind: 'cookie',
    headerName: null, secret: `role=viewer; sid=${PCT_COOKIE}`, canaryMarkers: [],
  }, { refreshFromDisk: false })
  const secrets = builder.build()
  const values = secrets.map(s => s.value)
  assert.ok(values.includes(PCT_COOKIE) && values.includes(PCT_DECODED), `decoded needle registered: ${values.join(' | ')}`)
  assert.ok(!values.includes('viewer'), 'persona role label stays readable')
  const echoed = redactExactValues(`{"session":"${PCT_DECODED}","role":"viewer"}`, secrets)
  assert.ok(!echoed.includes(PCT_DECODED) && echoed.includes('"viewer"'), echoed)
  assert.equal(redactExactValues(echoed, secrets), echoed, 'second pass is idempotent')
})

test('redaction: a rotated persona-vault Set-Cookie is scrubbed from the live wire view; target cookies stay readable', async () => {
  const origin = 'https://app.example.test'
  const rotated = 'kovo-rotated-sess-7f3a9c2e1b4d'
  const targetCsrf = 'kovo-target-csrf-55aa'
  const body = `{"echo":"${rotated}","csrf":"${targetCsrf}"}`
  const broker = new SealedRunBroker({
    resolve: async () => [{ address: '93.184.216.34', family: 4 }],
    transport: async (): Promise<RawHttpResponse> => ({
      status: 200,
      headers: {
        'content-type': 'application/json',
        'set-cookie': [`sid=${rotated}; Path=/; HttpOnly`, `app_csrf=${targetCsrf}; Path=/`],
      },
      body,
      bodyBytes: Buffer.byteLength(body),
    }),
  })
  const alice: ResolvedPersona = {
    id: 'p-alice', handle: 'alice', roleLabel: 'viewer', originAllowlist: [origin], authKind: 'cookie',
    headerName: null, secret: 'sid=kovo-original-sess-0b1c2d3e', canaryMarkers: [],
  }
  const grant: Grant = {
    origin, tier: 2, maxRpsPerOrigin: 50, canRead: () => true, audit: () => {},
    scopePolicy: { runId: 'run-rot', mode: 'staging_isolated', targetOrigins: [origin] },
    personas: new Map([['alice', alice]]),
  }
  let raw: { body: string; headers: Record<string, string> } | null = null
  const res = await broker.executeHttp({
    hopCustody: 'host_choreography',
    egress: { plane: 'script_http', roundId: null },
    origin, method: 'GET', pathAndQuery: '/rotate', runId: 'run-rot', persona: 'alice',
    onRawResponse: r => { raw = r },
  }, grant, AbortSignal.timeout(5_000))
  assert.ok(raw, 'raw capture recorded')
  const capture = raw as { body: string; headers: Record<string, string> }
  assert.deepEqual(res.wireCredentialProvenance?.vaultCookieNames, ['sid'])
  const response = {
    status: res.status, exchangeId: 'ex-1', headers: res.respHeaders, bodyText: res.body,
    bodyTruncated: false, durationMs: 1, stateMutated: false,
  }
  const view = (vaultCookieNames: readonly string[]) => {
    const rotation = { persona: 'alice', rawHeaders: capture.headers, vaultCookieNames }
    const secrets = currentWireSecrets({ secrets: [], personas: grant.personas, rotation })
    return projectExactScrubbedWireView(attachRawCapture({ ...response }, { ...capture, secrets }))
  }
  assert.ok(JSON.stringify(view([]).headers).includes(rotated), 'control: grant needles alone miss the rotated cookie')
  const live = view(res.wireCredentialProvenance?.vaultCookieNames ?? [])
  const wire = `${JSON.stringify(live.headers)} ${live.bodyText ?? ''}`
  assert.ok(!wire.includes(rotated), `rotated Set-Cookie + echo scrubbed: ${wire}`)
  assert.match(wire, /\[persona:alice:secret\]/)
  assert.ok(wire.includes(`app_csrf=${targetCsrf}`) && wire.includes(`"csrf":"${targetCsrf}"`), 'target cookie readable')
})

test('redaction: explore archives scrub every cookie pair, not only the first Cookie / Set-Cookie entry', () => {
  const second = 'kovo-second-sess-4c1d9e7a2b'
  const third = 'kovo-third-auth-8e2f6a0c3d'
  const summary = summarizeExploreExchange({
    exchangeId: 'ex-2', actorPersona: 'alice', method: 'GET', origin: 'http://app-a.test', pathAndQuery: '/me', status: 200,
    requestBody: undefined,
    requestHeaders: { cookie: `theme=dark; sid=${PCT_COOKIE}` },
    responseHeaders: {
      'set-cookie': `lang=en; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/, s2=${second}; HttpOnly\nauth=${third}; Path=/`,
    },
    responseBody: `${second} ${third} ${PCT_DECODED}`,
  }, text => text)
  for (const leaked of [second, third, PCT_DECODED]) assert.ok(!summary.preview.includes(leaked), `${leaked} scrubbed: ${summary.preview}`)
})

test('redaction: onTurn receives the same sanitized turn record the durable writer persists', async () => {
  const seen: Option7TurnRecord[] = []
  const persisted: Option7TurnRecord[] = []
  const secrets = [{ value: NAMED_SECRET, placeholder: '[persona:alice:secret]' }]
  const seam = { transcript: { directory: '/unused', sessionId: 's', secrets }, onTurn: (r: Option7TurnRecord) => seen.push(r) }
  const durability = () => ({ recorded: 0, committed: 0, dropped: 0, error: null })
  const writer = {
    sessionPath: '',
    recordTurn: (r: Option7TurnRecord) => void persisted.push(r),
    flush: async () => durability(),
    turnsWritten: () => 0,
    durability,
    close: async () => {},
  }
  const { store } = realRunStore(after, { runs: ['run-t'] })
  const st = createTestSeamBridgeState('run-t', createTestExecutionSeam({ storage: store, ...seam }))
  const binding = createSeamTranscript(st, writer, UNRECORDED_LOOP)
  binding.port.recordTurn({ sessionId: 'w1', turnIndex: 1, role: 'assistant', content: `using ${NAMED_SECRET}`, metadata: {
    thinking: `trace ${NAMED_SECRET}`,
    toolCalls: [{ id: 'c1', name: 'bash', arguments: JSON.stringify({ command: `echo ${NAMED_SECRET}` }) }],
  } })
  binding.port.recordTurn({
    sessionId: 'w1', turnIndex: 2, role: 'tool', toolName: 'bash', content: `out ${NAMED_SECRET}`, metadata: { toolCallId: 'c1' },
  })
  await binding.port.flush()
  assert.equal(seen.length, 1)
  assert.strictEqual(seen[0], persisted[0], 'onTurn and the writer share one sanitized record')
  assert.ok(!JSON.stringify(seen[0]).includes(NAMED_SECRET), JSON.stringify(seen[0]))
  assert.match(JSON.stringify(seen[0]), /\[persona:alice:secret\]/)
})

test('cassette hasSecretLeak delegates credential shapes to redact() and keeps the held-out salt / 48-hex guards', () => {
  for (const leak of [
    'Authorization: Bearer abcdefghijklmnop',
    '{"token":"xyz12345"}',
    'key sk-ant-abcdefghijkl',
    'jwt eyJabcdefghij.eyJabcdefghij.sig',
    '-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----',
    `KOVO_RB_HELDOUT_SALT=${'ab'.repeat(16)}`,
    `salt ${'0f'.repeat(24)} end`,
  ]) assert.ok(hasSecretLeak(leak), leak)
  for (const clean of ['', 'plain text no secret', 'Bearer cap:cap12 ok', 'Content-Type: application/json', `id ${'0f'.repeat(20)}`]) {
    assert.ok(!hasSecretLeak(clean), clean)
  }
  // The recorder re-checks redact() output: a second redact pass must be a fixpoint, never a refusal.
  const redacted = redact('{"token":"xyz12345","h":"Authorization: Bearer abcdefghijklmnop"}')
  assert.ok(!hasSecretLeak(redacted), redacted)
})

test('root-violation impact tier normalizes lowercase CRUD verbs through isCrudMutationMethod (fail closed to write)', () => {
  const subject = (method: string) => ({ origin: 'http://127.0.0.1:1', method, endpoint: '/items/:id' })
  assert.equal(computeSubjectImpactRank(subject('post')), 4)
  assert.equal(computeSubjectImpactRank(subject('POST')), 4)
  assert.equal(computeSubjectImpactRank(subject(' delete ')), 4)
  assert.equal(computeSubjectImpactRank(subject('get')), 1)
})
