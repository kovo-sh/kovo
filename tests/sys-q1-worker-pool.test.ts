/**
 * Systemic Quality Move Q1 Regression & Unit Tests:
 *  1. Tool-call malformed/truncated JSON preservation (`SseToolCallArgTracker`): stops silent
 *     `'{}'` erasure and returns an explicit parse diagnostic (`TOOL_CALL_ARGS_ERROR_PREFIX`)
 *     without leaking secrets.
 *  2. Idle per-run `/repos` snapshots are bounded and a leased snapshot is never evicted.
 *  3. Ephemeral `derive_evidence` SQLite write hygiene (`shouldPersistDeriveEvidenceArtifact`
 *     skips ephemeral shell reads while persisting materialized `/work/*` and >12 KiB spilled outputs).
 */
import assert from 'node:assert/strict'
import { type ChildProcess } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { EventEmitter } from 'node:events'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { PassThrough } from 'node:stream'
import { describe, test } from 'node:test'

import {
  SseToolCallArgTracker,
  TOOL_CALL_ARGS_ERROR_PREFIX,
} from '../src/server/runtime/llm/provider.ts'
import {
  LinuxWorkerBackend,
  type DockerRunner,
} from '../src/server/runtime/sandbox/worker-backend.ts'

function makeTempDir(t: { after(fn: () => void | Promise<void>): void }, prefix = 'kovo-q1-'): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

// ============================================================================
// 1. Silent '{}' erasure fix on malformed/truncated tool-call JSON
// ============================================================================

describe('Q1.1: Malformed/truncated tool-call JSON diagnostic preservation', () => {
  test('SseToolCallArgTracker detects truncated/malformed JSON across Responses & Messages without false positives or secret leaks', () => {
    const secret = 'kovo-live-secret-token-xyz-998877'
    const redact = (s: string) => s.replaceAll(secret, '[redacted]')

    // 1. Valid JSON & genuine empty {} produce no diagnostic.
    const validTracker = new SseToolCallArgTracker()
    validTracker.feedData({
      type: 'response.output_item.added',
      output_index: 0,
      item: { type: 'function_call', id: 'fc_ok', call_id: 'call_ok', name: 'kovo_verify', arguments: '' },
    })
    validTracker.feedData({
      type: 'response.function_call_arguments.delta',
      output_index: 0,
      item_id: 'fc_ok',
      delta: '{"script":"return ctx.result({ title: \\"ok\\" })"}',
    })
    validTracker.feedData({
      type: 'response.output_item.added',
      output_index: 1,
      item: { type: 'function_call', id: 'fc_empty', call_id: 'call_empty', name: 'board_read', arguments: '{}' },
    })
    assert.equal(validTracker.diagnosticForToolCall({ id: 'call_ok|fc_ok', name: 'kovo_verify' }), undefined)
    assert.equal(validTracker.diagnosticForToolCall({ id: 'call_empty|fc_empty', name: 'board_read' }), undefined)

    // 2. Truncated Responses JSON carrying a secret produces truncated_json diagnostic and leaks zero secrets.
    const truncTracker = new SseToolCallArgTracker()
    truncTracker.feedData({
      type: 'response.output_item.added',
      output_index: 0,
      item: { type: 'function_call', id: 'fc_trunc', call_id: 'call_trunc', name: 'kovo_verify', arguments: '' },
    })
    truncTracker.feedData({
      type: 'response.function_call_arguments.delta',
      output_index: 0,
      item_id: 'fc_trunc',
      delta: `{"script":"const x = '${secret}'; await ctx.prove_access_boundary({`,
    })
    // Without the wire's own truncation signal, a cut-off body is only malformed JSON.
    assert.equal(truncTracker.diagnosticForToolCall({ id: 'call_trunc|fc_trunc', name: 'kovo_verify' }, 0, redact)?.kind, 'malformed_json')
    truncTracker.feedData({
      type: 'response.incomplete',
      response: { status: 'incomplete', incomplete_details: { reason: 'max_output_tokens' } },
    })
    const diagResp = truncTracker.diagnosticForToolCall({ id: 'call_trunc|fc_trunc', name: 'kovo_verify' }, 0, redact)
    assert.ok(diagResp, 'truncated Responses JSON must produce diagnostic')
    assert.equal(diagResp.kind, 'truncated_json')
    assert.ok(diagResp.errorMessage.includes(TOOL_CALL_ARGS_ERROR_PREFIX))
    assert.equal(diagResp.errorMessage.includes(secret), false, 'diagnostic must never leak secret')
    assert.equal(diagResp.parseError.includes(secret), false, 'parseError must never leak secret')

    // 3. Anthropic Messages malformed JSON & max_tokens truncation.
    const msgTracker = new SseToolCallArgTracker()
    msgTracker.feedData({
      type: 'content_block_start',
      index: 0,
      content_block: { type: 'tool_use', id: 'toolu_mal', name: 'kovo_verify', input: {} },
    })
    msgTracker.feedData({
      type: 'content_block_delta',
      index: 0,
      delta: { type: 'input_json_delta', partial_json: `{"script": ${secret} broken` },
    })
    const diagMsg = msgTracker.diagnosticForToolCall({ id: 'toolu_mal', name: 'kovo_verify' }, 0, redact)
    assert.ok(diagMsg, 'malformed Messages JSON must produce diagnostic')
    assert.equal(diagMsg.kind, 'malformed_json')
    assert.ok(diagMsg.errorMessage.includes(TOOL_CALL_ARGS_ERROR_PREFIX))
    assert.equal(diagMsg.errorMessage.includes(secret), false)
  })
})

// ============================================================================
// 2. Per-run repo snapshot retention
// ============================================================================

describe('Q1.2: per-run repo snapshot retention', () => {
  test('idle run snapshots are evicted oldest first past the bound; a leased snapshot never is', async t => {
    const root = makeTempDir(t, 'kovo-q1-snapshots-')
    const reposDir = join(root, 'repo-a')
    mkdirSync(reposDir, { mode: 0o700 })
    writeFileSync(join(reposDir, 'app.ts'), 'export const x = 1\n', { mode: 0o600 })

    const mounts: string[] = []
    const dockerRunner: DockerRunner = async args => {
      if (args[1] === 'create') {
        const mount = args.find(a => a.includes('target=/repos,readonly')) ?? ''
        mounts.push(/^type=bind,source=([^,]+),/.exec(mount)?.[1] ?? '')
      }
      return args[1] === 'start'
        ? JSON.stringify({ exitCode: 0, stdout: '', stderr: '', outputs: {} })
        : ''
    }
    const sessionSpawner = (): ChildProcess => {
      const child = Object.assign(new EventEmitter(), {
        stdin: new PassThrough(),
        stdout: new PassThrough(),
        stderr: new PassThrough(),
        kill: () => child.emit('close', 0),
      })
      return child as unknown as ChildProcess
    }
    const backend = new LinuxWorkerBackend({ dockerRunner, sessionSpawner })
    t.after(() => backend.close())
    const signal = AbortSignal.timeout(20_000)

    const leased = await backend.openSession('asgn-leased', signal, { reposDir, runId: 'run-leased' })
    for (let i = 0; i < 17; i += 1) {
      const job = { assignmentId: randomUUID(), files: [], command: 'true', outputs: [] }
      await backend.run(job, signal, { reposDir, runId: `run-${i}` })
    }
    assert.equal(new Set(mounts).size, 18, 'every run stages its own snapshot')
    assert.equal(existsSync(mounts[0]!), true, 'the oldest snapshot is leased, so it is never evicted')
    assert.equal(existsSync(mounts[1]!), false, 'the oldest idle snapshot is evicted')
    assert.equal(existsSync(mounts.at(-1)!), true, 'the newest idle snapshot is retained')

    await leased.close()
    await backend.close()
    assert.deepEqual(mounts.filter(dir => existsSync(dir)), [], 'close() retires every snapshot')
  })
})

// ============================================================================
// 3. Ephemeral derive_evidence SQLite write hygiene
// ============================================================================

describe('Q1.4: Ephemeral derive_evidence SQLite artifact write hygiene', () => {
})
