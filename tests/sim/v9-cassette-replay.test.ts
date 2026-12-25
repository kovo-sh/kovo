/**
 * V9 Bounded LLM Cassette Record & Replay Regression Suite (auto-run by `scripts/sim-gate.sh`).
 *
 * Enforces the hard bloat & secret-free ratchets over `tests/sim/cassettes/*` and verifies the
 * record -> replay round-trip (origin port normalization, `<exchange:last>` binding, secret-guard rejection). Replay is served by Synth-LLM's `replayCassettePolicy` over the real `/v1/responses` SSE wire —
 * there is no in-process cassette player. Committed cassettes (`recallProfile: 'v10-default-on'`) replay end to
 * end through the real `Execution` in `./recall-default-on-replay.test.ts`.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import {
  createCassetteRecorder,
  hasSecretLeak,
  loadCassetteFile,
  normalizeLoopbackOrigins,
} from '../../src/server/engine/cassette.ts'
import type { Option7TurnRequest } from '../../src/server/engine/engine-contracts.ts'
import { replayCassettePolicy } from '../../scripts/lib/synth-llm/replay-policies.ts'
import { createSynthLlmServer } from '../../scripts/lib/synth-llm/server.ts'
import { discoverCassettes } from './cassette-replay-harness.ts'

type WireOutput = { output: Array<{ type: string; name?: string; arguments?: string }> }

/** One non-streaming `/v1/responses` call on a Synth replay session; returns the emitted function calls. */
async function replayTurn(baseUrl: string, input: unknown[]): Promise<Array<{ name: string; args: Record<string, unknown> }>> {
  const tools = ['http_send', 'verify_finding', 'complete'].map(name => ({ type: 'function', name, parameters: { type: 'object' } }))
  const res = await fetch(`${baseUrl}/responses`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-session-id': 'kovo:run_cassette_rt:v9:asset_ledger' },
    body: JSON.stringify({ model: 'kovo-synth', input, tools }),
  })
  const body = await res.json() as WireOutput
  return body.output.filter(i => i.type === 'function_call')
    .map(i => ({ name: String(i.name), args: JSON.parse(i.arguments ?? '{}') as Record<string, unknown> }))
}

function stubTurnReq(assetId: string, turn: number): Option7TurnRequest {
  return { asset: { assetId }, branchId: 'root', turn, messages: [], toolNames: ['http_send', 'verify_finding', 'complete'] }
}

test('committed cassettes are non-empty, secret-free, and carry a valid manifest', () => {
  const files = discoverCassettes().map(c => c.path)
  assert.ok(files.length >= 1, 'expected at least 1 committed seed cassette under tests/sim/cassettes/')
  for (const file of files) {
    assert.ok(statSync(file).size > 0, `cassette ${file} is empty`)
    const raw = readFileSync(file, 'utf8')
    assert.equal(hasSecretLeak(raw), false, `cassette ${file} failed fail-closed secret scan`)
    const parsed = loadCassetteFile(file)
    assert.ok(parsed.manifest, `cassette ${file} missing kovo-v9-cassette-v1 manifest header`)
    assert.ok(typeof parsed.manifest.app === 'string' && parsed.manifest.app.length > 0, `cassette ${file} missing manifest.app`)
    assert.ok(parsed.entries.length > 0, `cassette ${file} has zero turn entries`)
  }
})

test('cassette unit: record -> SSE-wire replay round-trip, origin port normalization, and secret guard', async () => {
  const scratchDir = mkdtempSync(join(tmpdir(), 'kovo-v9-cassette-unit-'))
  try {
    const filePath = join(scratchDir, 'roundtrip.cassette.jsonl')
    const recOrigins = ['http://127.0.0.1:41001', 'http://127.0.0.1:41002']
    const namedSecret = 'tok_super_secret_persona_value_998877'
    const syntheticApiKey = ['sk', 'or', 'v1', 'deadbeefcafe1234567890'].join('-')
    const syntheticBearer = `Bearer ${'a'.repeat(24)}`
    const syntheticJwt = `eyJhbGciOiJIUzI1NiJ9.${'e'.repeat(16)}.${'s'.repeat(16)}`
    const syntheticSalt = 'a1b2c3d4e5f60718293a4b5c6d7e8f901122334455667788'

    assert.equal(hasSecretLeak(syntheticApiKey), true)
    assert.equal(hasSecretLeak(syntheticBearer), true)
    assert.equal(hasSecretLeak(syntheticJwt), true)
    assert.equal(hasSecretLeak(syntheticSalt), true)
    assert.equal(hasSecretLeak('Bearer cap:cap1'), false, 'opaque v9 capability handle must remain allowed')
    assert.equal(hasSecretLeak('Bearer [redacted]'), false, 'redacted placeholder must remain allowed')

    const norm = normalizeLoopbackOrigins('GET http://127.0.0.1:49999 and http://127.0.0.1:41002 and http://127.0.0.1:41001', recOrigins)
    assert.equal(norm, 'GET <origin:2> and <origin:1> and <origin:0>')

    const recorder = createCassetteRecorder(filePath, {
      knownOrigins: recOrigins,
      secrets: [{ value: namedSecret, placeholder: '[secret:persona]' }],
      manifest: { mode: 'v9-option7' },
    })
    recorder.recordTurn(stubTurnReq('asset_planner', 0), [
      { tool: 'complete', summary: JSON.stringify([{ title: 'Probe plan', routes: ['GET /items'], steps: ['1. call GET http://127.0.0.1:41001/items'] }]) },
    ], 'stop')
    recorder.recordTurn(stubTurnReq('asset_ledger', 0), [
      {
        tool: 'http_send', principalId: 'member_b', origin: 'http://127.0.0.1:41002', method: 'POST', path: '/items',
        headers: { authorization: syntheticBearer, 'x-note': syntheticApiKey },
        body: JSON.stringify({ note: namedSecret, jwt: syntheticJwt }),
      },
    ], 'toolUse')
    const recordedResult = { role: 'tool' as const, content: JSON.stringify({ exchangeId: 'ex-rec-999' }) }
    recorder.recordTurn({ ...stubTurnReq('asset_ledger', 1), messages: [recordedResult] }, [
      { tool: 'verify_finding', exchangeIds: ['ex-rec-999'] },
    ], 'toolUse')
    recorder.recordTurn(stubTurnReq('asset_ledger', 2), [
      { tool: 'complete', summary: 'done' },
    ], 'stop')

    const rawOnDisk = readFileSync(filePath, 'utf8')
    assert.equal(rawOnDisk.includes('41001'), false, 'raw recorded port 41001 must be normalized out')
    assert.equal(rawOnDisk.includes('41002'), false, 'raw recorded port 41002 must be normalized out')
    assert.equal(rawOnDisk.includes('ex-rec-999'), false, 'ephemeral exchangeId must normalize to <exchange:last>')
    assert.equal(rawOnDisk.includes('<exchange:last>'), true)
    assert.equal(rawOnDisk.includes(namedSecret), false, 'named secret must be scrubbed before disk write')
    assert.equal(rawOnDisk.includes(syntheticApiKey), false, 'API key must be scrubbed before disk write')
    assert.equal(rawOnDisk.includes(syntheticJwt), false, 'JWT must be scrubbed before disk write')
    assert.equal(hasSecretLeak(rawOnDisk), false, 'recorded cassette file must pass fail-closed secret scan')

    const legacyPath = join(scratchDir, 'legacy.cassette.jsonl')
    writeFileSync(legacyPath, rawOnDisk.replace('"callKind":"turn"', '"callKind":"wb_plan"'))
    assert.deepEqual(
      [filePath, legacyPath].map(f => loadCassetteFile(f).entries[0]?.callKind), ['turn', 'wb_plan'],
      'the recorder writes only `turn`; a legacy `wb_plan` entry still loads',
    )

    const liveOrigins = ['http://127.0.0.1:59001', 'http://127.0.0.1:59002']
    const synth = await createSynthLlmServer()
    try {
      const policy = replayCassettePolicy(filePath, liveOrigins)
      synth.registerSession('rt', { policy, seed: 1 })
      const base = synth.baseUrlFor('rt'), kickoff = { role: 'user', content: 'go' }
      const [t1] = await replayTurn(base, [kickoff])
      assert.equal(t1?.name, 'http_send')
      assert.equal(t1.args.origin, 'http://127.0.0.1:59002', '<origin:k> rebinds to the live origin on the wire')
      const t2 = await replayTurn(base, [
        kickoff,
        { type: 'function_call', call_id: 'c1', name: 'http_send', arguments: JSON.stringify(t1.args) },
        { type: 'function_call_output', call_id: 'c1', output: JSON.stringify({ exchangeId: 'ex-live-777' }) },
      ])
      assert.equal(t2[0]?.name, 'verify_finding')
      assert.deepEqual(t2[0].args.exchangeIds, ['ex-live-777'], '<exchange:last> binds to the observed exchange')
      assert.equal(synth.getTelemetry('rt').secretLeaksDetected, 0)
      assert.ok(policy.served() >= 2)
      assert.deepEqual(policy.divergence(), { unmatched: 0, outOfOrder: 0, droppedCalls: 0 })
    } finally {
      await synth.close()
    }

  } finally {
    rmSync(scratchDir, { recursive: true, force: true })
  }
})
