/**
 * Golden characterization: worker ↔ host bridge protocol (`worker/protocol.ts`).
 *
 * Locks in, hermetically (no network / Docker / LLM; the only child processes are local
 * `node worker/bridge.ts` sandboxes over stdin/stdout):
 *  1. Compile-time parity between `worker/protocol.ts` and the types re-exported by `worker/bridge.ts`.
 *  2. Host Zod schema behavior (`src/server/runtime/sandbox/worker-backend.ts`) on protocol-typed `shell_exec` payloads.
 *  3. JSON round-trips of every `SessionMessage` variant.
 *  4. Live NDJSON session + one-shot exchanges with the real worker bridge.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'

import { shellExecRequestSchema } from '../src/server/runtime/sandbox/worker-backend.ts'
import type * as Bridge from '../worker/bridge.ts'
import type * as P from '../worker/protocol.ts'
import { assertTrue, jsonRoundTrip, type Equal } from './golden/type-parity.ts'

// ---------------------------------------------------------------------------
// 1. Compile-time parity (fails `tsc --noEmit` on drift; runtime no-ops)
// ---------------------------------------------------------------------------

// `worker/bridge.ts` re-exports the protocol types unchanged.
assertTrue<Equal<Bridge.ShellExecRequest, P.ShellExecRequest>>()
assertTrue<Equal<Bridge.ShellExecResult, P.ShellExecResult>>()
assertTrue<Equal<P.OneShotInput, P.WorkerJob>>()
assertTrue<Equal<P.SessionOp, 'shell_exec' | 'shutdown'>>()

// ---------------------------------------------------------------------------
// 2–3. Session message variants (+ host schema on the embedded request)
// ---------------------------------------------------------------------------

const SESSION_MESSAGES: { [Op in P.SessionOp]: Extract<P.SessionMessage, { op: Op }> } = {
  shell_exec: { id: 'm-shell', op: 'shell_exec', command: 'true', cwd: '/tmp', timeoutMs: 1_000, maxInlineBytes: 4_096 },
  shutdown: { id: 'm-shutdown', op: 'shutdown' },
}

describe('golden: session message variants', () => {
  test('every op has exactly one fixture and survives NDJSON serialization', () => {
    assert.deepEqual(Object.keys(SESSION_MESSAGES), ['shell_exec', 'shutdown'])
    for (const message of Object.values(SESSION_MESSAGES)) {
      const line = JSON.stringify(message)
      assert.equal(line.includes('\n'), false)
      assert.deepEqual(jsonRoundTrip(message), message)
    }
  })

  test('the shell_exec request embedded in a session message satisfies the strict host schema', () => {
    const { id: _id, op: _op, ...req } = SESSION_MESSAGES.shell_exec
    assert.deepEqual(shellExecRequestSchema.parse(req), req)
    assert.equal(shellExecRequestSchema.safeParse({ ...req, outputs: [] }).success, false, 'unknown fields fail closed')
  })
})

// ---------------------------------------------------------------------------
// 4. Live bridge exchanges (local sandbox, no network)
// ---------------------------------------------------------------------------

const BRIDGE = join(import.meta.dirname, '..', 'worker', 'bridge.ts')

function runBridge(args: string[], input: string, env?: NodeJS.ProcessEnv): { status: number | null; stdout: string } {
  const out = spawnSync(process.execPath, [BRIDGE, ...args], { input, encoding: 'utf8', timeout: 20_000, ...(env ? { env } : {}) })
  return { status: out.status, stdout: out.stdout }
}

describe('golden: live worker bridge', () => {
  test('session NDJSON exchange: shell_exec, malformed, unsupported, retired ops, shutdown', () => {
    const retired = ['stage', 'exec', 'script', 'verify', 'ast_verify', 'analyze', 'sast', 'call_graph']
    const lines = [
      JSON.stringify({ id: 'sh1', op: 'shell_exec', command: 'printf done' } satisfies P.SessionMessage),
      'not-json',
      JSON.stringify({ id: 'u1', op: 'unsupported_op' }),
      ...retired.map(op => JSON.stringify({ id: `retired-${op}`, op })),
      JSON.stringify(SESSION_MESSAGES.shutdown),
      JSON.stringify({ id: 'after-shutdown', op: 'shutdown' }),
    ]
    const { status, stdout } = runBridge(['--session'], lines.join('\n') + '\n')
    assert.equal(status, 0)
    const responses = stdout.trim().split('\n').map(line => JSON.parse(line) as P.SessionResponse)
    const shell = responses[0] as { id: string; ok: true; result: P.ShellExecResult }
    assert.equal(shell.id, 'sh1')
    assert.equal(shell.ok, true)
    assert.equal(shell.result.truncated, false)
    assert.equal(shell.result.stdout, 'done')
    assert.equal(shell.result.exitCode, 0)
    assert.deepEqual(responses.slice(1), [
      { id: 'parse', ok: false, error: 'Invalid NDJSON command.' },
      { id: 'u1', ok: false, error: 'Unsupported worker operation.' },
      ...retired.map(op => ({ id: `retired-${op}`, ok: false, error: 'Unsupported worker operation.' })),
      { id: 'm-shutdown', ok: true },
    ])
  })

  test('one-shot exec job returns a WorkerResult', () => {
    const job = {
      assignmentId: '00000000-0000-4000-8000-000000000001',
      files: [{ name: 'a.txt', content: 'abc' }],
      command: 'cat /evidence/a.txt > r.txt',
      outputs: ['r.txt'],
    } satisfies P.WorkerJob
    const { status, stdout } = runBridge([], JSON.stringify(job satisfies P.OneShotInput))
    assert.equal(status, 0)
    const result = JSON.parse(stdout) as P.WorkerResult
    assert.deepEqual(result, { exitCode: 0, stdout: '', stderr: '', outputs: { 'r.txt': 'abc' }, timedOut: false })
  })

  test('one-shot exec output is secret-masked and byte-bounded with an explicit truncation notice', t => {
    const ipcDir = mkdtempSync(join(tmpdir(), 'kovo-golden-ipc-'))
    t.after(() => rmSync(ipcDir, { recursive: true, force: true }))
    const token = 'gh' + 'p_' + 'Ab3dE5gH7jK9mN2pQ4sT6vW8yZ0Ab3dE5gH'
    const big = `${token}\n${'é'.repeat(200_000)}`
    const job = {
      assignmentId: '00000000-0000-4000-8000-000000000002',
      files: [{ name: 'big.txt', content: big }],
      command: 'cat /evidence/big.txt',
      outputs: [],
    } satisfies P.OneShotInput
    const { status, stdout } = runBridge([], JSON.stringify(job), { ...process.env, KOVO_IPC_DIR: ipcDir })
    assert.equal(status, 0)
    const reply = JSON.parse(stdout) as P.WorkerResult | { resultRef: P.WorkerResultRef }
    assert.ok('resultRef' in reply, 'an oversized one-shot result spills to /kovo-ipc')
    const result = JSON.parse(readFileSync(reply.resultRef.path, 'utf8')) as P.WorkerResult
    const out = result.stdout
    assert.equal(out.includes(token), false, 'credential shapes are masked in exec stdout')
    const notice = /\n\[kovo: stdout truncated — showing (\d+) of (\d+) bytes\]\n$/.exec(out)
    assert.ok(notice, 'truncation is never silent')
    assert.equal(Number(notice[2]), Buffer.byteLength(big), 'notice reports the raw byte total')
    assert.equal(Number(notice[1]), Buffer.byteLength(out.slice(0, notice.index)), 'notice reports the kept head in bytes')
    assert.ok(Buffer.byteLength(out) <= 256 * 1024, `exec stdout stays within the byte budget (${Buffer.byteLength(out)} bytes)`)
    assert.equal(out.includes('\uFFFD'), false, 'the head is cut on a code-point boundary')
  })
})
