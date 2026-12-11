/**
 * Golden characterization: worker ↔ host bridge protocol (`worker/protocol.ts`).
 *
 * Locks in, hermetically (no network / Docker / LLM; the only child processes are local
 * `node worker/bridge.ts` sandboxes over stdin/stdout):
 *  1. Compile-time parity between `worker/protocol.ts`, the types re-exported by
 *     `worker/bridge.ts`, and the documented wire ↔ host-view relationships.
 *  2. Host Zod schema behavior (`src/server/runtime/sandbox/worker-backend.ts`) on protocol-typed
 *     payloads: valid payloads accepted (and round-tripped), malformed payloads rejected, and
 *     worker-only / host-injected wire fields stripped by the host view.
 *  3. JSON round-trips of every `SessionMessage` variant.
 *  4. Live NDJSON session + one-shot exchanges with the real worker bridge.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'

import {
  astVerifyRequestSchema,
  astVerifyResultSchema,
  offlineScriptRequestSchema,
  offlineScriptResultSchema,
  verifyScriptRequestSchema,
  verifyScriptResultSchema,
} from '../src/server/runtime/sandbox/worker-backend.ts'
import type * as Bridge from '../worker/bridge.ts'
import { runVerifyScript } from '../worker/bridge.ts'
import type * as P from '../worker/protocol.ts'
import { assertTrue, jsonRoundTrip, type Equal, type Parity } from './golden/type-parity.ts'

// ---------------------------------------------------------------------------
// 1. Compile-time parity (fails `tsc --noEmit` on drift; runtime no-ops)
// ---------------------------------------------------------------------------

// `worker/bridge.ts` re-exports the protocol types unchanged.
assertTrue<Equal<Bridge.OfflineScriptRequest, P.OfflineScriptRequest>>()
assertTrue<Equal<Bridge.OfflineScriptResult, P.OfflineScriptResult>>()
assertTrue<Equal<Bridge.VerifyScriptRequest, P.VerifyScriptRequest>>()
assertTrue<Equal<Bridge.VerifyScriptResult, P.VerifyScriptResult>>()
assertTrue<Equal<Bridge.AstVerifyRequest, P.AstVerifyRequest>>()
assertTrue<Equal<Bridge.AstVerifyResult, P.AstVerifyResult>>()

// Documented wire ↔ host-view relationships.
assertTrue<Parity<
  Omit<P.VerifyScriptRequest, 'sdkFiles' | 'rpcSocket' | 'rpcTokenFile' | 'rpcContextFile'>,
  Omit<P.HostVerifyScriptRequest, 'title'>
>>()
assertTrue<P.WorkerJob extends Extract<P.OneShotInput, { files: unknown }> ? true : false>()
assertTrue<Equal<P.SessionOp, 'stage' | 'exec' | 'shell_exec' | 'script' | 'verify' | 'ast_verify' | 'shutdown'>>()

// ---------------------------------------------------------------------------
// 2. Host Zod schema parity
// ---------------------------------------------------------------------------

describe('golden: script schemas', () => {
  test('offline script request/result round-trip and runtime gate', () => {
    const req = { runtime: 'python', code: 'print(1)', timeoutMs: 1_000 } satisfies P.OfflineScriptRequest
    const res = { runtime: 'node', exitCode: 0, stdout: '1\n', stderr: '', durationMs: 5, timedOut: false } satisfies P.OfflineScriptResult
    assert.deepEqual(offlineScriptRequestSchema.parse(req), req)
    assert.deepEqual(offlineScriptResultSchema.parse(res), res)
    assert.equal(offlineScriptRequestSchema.safeParse({ ...req, runtime: 'ruby' }).success, false)
    assert.equal(offlineScriptRequestSchema.safeParse({ ...req, code: '' }).success, false)
    assert.equal(offlineScriptRequestSchema.safeParse({ ...req, timeoutMs: 60_001 }).success, false)
  })

  test('verify request: host view keeps title; host-injected wire fields are stripped', () => {
    const host = { runtime: 'ts', code: 'export {}', nonce: 'a1b2c3d4e5f60718', title: 'Benign canary verification', timeoutMs: 2_000 } satisfies P.HostVerifyScriptRequest
    assert.deepEqual(verifyScriptRequestSchema.parse(host), host)
    const wire = {
      runtime: 'ts', code: 'export {}', nonce: 'a1b2c3d4e5f60718', timeoutMs: 2_000,
      sdkFiles: [{ name: 'kovo_verify.ts', content: 'export {}' }],
      rpcSocket: '/run/kovo/rpc.sock', rpcTokenFile: '/run/kovo/token', rpcContextFile: '/run/kovo/context.json',
    } satisfies P.VerifyScriptRequest
    assert.deepEqual(Object.keys(verifyScriptRequestSchema.parse(wire)).sort(), ['code', 'nonce', 'runtime', 'timeoutMs'])
    assert.equal(verifyScriptRequestSchema.safeParse({ ...host, nonce: 'short' }).success, false)
    assert.equal(verifyScriptRequestSchema.safeParse({ ...host, nonce: 'z'.repeat(16) }).success, false)
    assert.equal(verifyScriptRequestSchema.safeParse({ ...host, runtime: 'node' }).success, false)
  })

  test('verify result accepts any proof document', () => {
    const res = { runtime: 'ts', exitCode: 0, result: { claims: [{ kind: 'canary_reflected', ok: true }] }, stdout: '', stderr: '', durationMs: 9, timedOut: false } satisfies P.VerifyScriptResult
    assert.deepEqual(verifyScriptResultSchema.parse(res), res)
    assert.equal(verifyScriptResultSchema.safeParse({ ...res, timedOut: undefined }).success, false)
  })
})

describe('golden: AST verify schemas', () => {
  const AST_REQUEST = {
    repo: 'acme/web', file: 'src/app/orders.ts', startLine: 3, endLine: 9, engine: 'ast-grep', ruleOrPattern: 'db.query($X)', timeoutMs: 5_000,
  } satisfies P.AstVerifyRequest

  test('AST verify request bounds', () => {
    assert.deepEqual(astVerifyRequestSchema.parse(AST_REQUEST), AST_REQUEST)
    assert.equal(astVerifyRequestSchema.safeParse({ ...AST_REQUEST, endLine: 2 }).success, false)
    assert.equal(astVerifyRequestSchema.safeParse({ ...AST_REQUEST, startLine: 0 }).success, false)
    assert.equal(astVerifyRequestSchema.safeParse({ ...AST_REQUEST, engine: 'bandit' }).success, false)
    assert.equal(astVerifyRequestSchema.safeParse({ ...AST_REQUEST, timeoutMs: 60_001 }).success, false)
  })

  test('AST verify result round-trip', () => {
    const res = {
      verified: true, engine: 'ast-grep', repo: 'acme/web', file: 'src/app/orders.ts', startLine: 3, endLine: 9,
      matchedLines: [9], codeExcerpt: 'db.query(****)', matchCount: 1, durationMs: 7,
    } satisfies P.AstVerifyResult
    assert.deepEqual(astVerifyResultSchema.parse(res), res)
    assert.equal(astVerifyResultSchema.safeParse({ ...res, matchedLines: [0] }).success, false)
  })
})

// ---------------------------------------------------------------------------
// 3. Session message variants
// ---------------------------------------------------------------------------

const SESSION_MESSAGES: { [Op in P.SessionOp]: Extract<P.SessionMessage, { op: Op }> } = {
  stage: { id: 'm-stage', op: 'stage', name: 'note.txt', content: 'hello' },
  exec: { id: 'm-exec', op: 'exec', command: 'true', outputs: [], timeoutMs: 1_000 },
  shell_exec: { id: 'm-shell', op: 'shell_exec', command: 'true', cwd: '/tmp', timeoutMs: 1_000, maxInlineBytes: 4_096 },
  script: { id: 'm-script', op: 'script', runtime: 'node', code: 'console.log(1)' },
  verify: { id: 'm-verify', op: 'verify', runtime: 'ts', code: 'export {}', nonce: 'a1b2c3d4e5f60718' },
  ast_verify: { id: 'm-ast', op: 'ast_verify', repo: 'acme/web', file: 'a.ts', startLine: 1, endLine: 1, engine: 'opengrep', ruleOrPattern: 'rule' },
  shutdown: { id: 'm-shutdown', op: 'shutdown' },
}

describe('golden: session message variants', () => {
  test('every op has exactly one fixture and survives NDJSON serialization', () => {
    assert.deepEqual(Object.keys(SESSION_MESSAGES), ['stage', 'exec', 'shell_exec', 'script', 'verify', 'ast_verify', 'shutdown'])
    for (const message of Object.values(SESSION_MESSAGES)) {
      const line = JSON.stringify(message)
      assert.equal(line.includes('\n'), false)
      assert.deepEqual(jsonRoundTrip(message), message)
    }
  })

  test('request payloads embedded in session messages satisfy the host schemas', () => {
    const { id: _a, op: _ao, ...ast } = SESSION_MESSAGES.ast_verify
    assert.equal(astVerifyRequestSchema.safeParse(ast).success, true)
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
  test('session NDJSON exchange: stage, exec, malformed, unsupported, retired ops, shutdown', () => {
    const lines = [
      JSON.stringify(SESSION_MESSAGES.stage),
      JSON.stringify({ id: 'e1', op: 'exec', command: 'cat /evidence/note.txt > out.txt; echo done', outputs: ['out.txt', 'missing.txt'] } satisfies P.SessionMessage),
      'not-json',
      JSON.stringify({ id: 'u1', op: 'unsupported_op' }),
      ...['analyze', 'sast', 'call_graph'].map(op => JSON.stringify({ id: `retired-${op}`, op })),
      JSON.stringify(SESSION_MESSAGES.shutdown),
      JSON.stringify({ id: 'after-shutdown', op: 'shutdown' }),
    ]
    const { status, stdout } = runBridge(['--session'], lines.join('\n') + '\n')
    assert.equal(status, 0)
    const responses = stdout.trim().split('\n').map(line => JSON.parse(line) as P.SessionResponse)
    assert.deepEqual(responses, [
      { id: 'm-stage', ok: true, path: '/evidence/note.txt' },
      { id: 'e1', ok: true, result: { exitCode: 0, stdout: 'done\n', stderr: '', outputs: { 'out.txt': 'hello' }, timedOut: false } },
      { id: 'parse', ok: false, error: 'Invalid NDJSON command.' },
      { id: 'u1', ok: false, error: 'Unsupported worker operation.' },
      ...['analyze', 'sast', 'call_graph'].map(op => ({ id: `retired-${op}`, ok: false, error: 'Unsupported worker operation.' })),
      { id: 'm-shutdown', ok: true },
    ])
    const execResult = (responses[1] as { result: P.WorkerResult }).result
    assert.deepEqual(Object.keys(execResult).sort(), ['exitCode', 'outputs', 'stderr', 'stdout', 'timedOut'])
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

  test('session exec output is secret-masked and byte-bounded with an explicit truncation notice', t => {
    const ipcDir = mkdtempSync(join(tmpdir(), 'kovo-golden-ipc-'))
    t.after(() => rmSync(ipcDir, { recursive: true, force: true }))
    const token = 'gh' + 'p_' + 'Ab3dE5gH7jK9mN2pQ4sT6vW8yZ0Ab3dE5gH'
    const big = `${token}\n${'é'.repeat(200_000)}`
    const lines = [
      JSON.stringify({ id: 's1', op: 'stage', name: 'big.txt', content: big } satisfies P.SessionMessage),
      JSON.stringify({ id: 'e1', op: 'exec', command: 'cat /evidence/big.txt', outputs: [] } satisfies P.SessionMessage),
      JSON.stringify(SESSION_MESSAGES.shutdown),
    ]
    const { status, stdout } = runBridge(['--session'], lines.join('\n') + '\n', { ...process.env, KOVO_IPC_DIR: ipcDir })
    assert.equal(status, 0)
    const exec = stdout.trim().split('\n').map(line => JSON.parse(line) as P.SessionResponse).find(r => r.id === 'e1')!
    const payload = 'resultRef' in exec
      ? JSON.parse(readFileSync(exec.resultRef.path, 'utf8')) as { result: P.WorkerResult }
      : exec as { result: P.WorkerResult }
    const out = payload.result.stdout
    assert.equal(out.includes(token), false, 'credential shapes are masked in exec stdout')
    const notice = /\n\[kovo: stdout truncated — showing (\d+) of (\d+) bytes; no spill file\]\n$/.exec(out)
    assert.ok(notice, 'truncation is never silent')
    assert.equal(Number(notice[2]), Buffer.byteLength(big), 'notice reports the raw byte total')
    assert.equal(Number(notice[1]), Buffer.byteLength(out.slice(0, notice.index)), 'notice reports the kept head in bytes')
    assert.ok(Buffer.byteLength(out) <= 256 * 1024, `exec stdout stays within the byte budget (${Buffer.byteLength(out)} bytes)`)
    assert.equal(out.includes('\uFFFD'), false, 'the head is cut on a code-point boundary')
  })
})

describe('golden: worker tool exec reaps the whole process group', () => {
  // The tool prints its pid (= process-group id, it is spawned detached) and the pid of a background
  // `sleep` that inherits the tool's stdout/stderr pipes, so the pipes stay open after the tool exits.
  const script = (tail: string) =>
    [
      "import { spawn } from 'node:child_process'",
      "const bg = spawn('sleep', ['30'], { stdio: 'inherit' })",
      'console.log(JSON.stringify({ pgid: process.pid, bg: bg.pid }))',
      tail,
      '',
    ].join('\n')
  const gone = (pid: number): boolean => {
    try {
      process.kill(pid, 0)
      return false
    } catch (error) {
      return (error as NodeJS.ErrnoException).code === 'ESRCH'
    }
  }
  const assertReaped = async (pids: { pgid: number; bg: number }) => {
    // The killed `sleep` is re-parented to init; allow a short window for its zombie to be reaped.
    const deadline = Date.now() + 1_000
    while (!(gone(-pids.pgid) && gone(pids.bg)) && Date.now() < deadline) await new Promise(r => setTimeout(r, 20))
    assert.equal(gone(-pids.pgid), true, 'tool process group is gone (ESRCH)')
    assert.equal(gone(pids.bg), true, 'background descendant is gone (ESRCH)')
  }
  const run = async (tail: string) => {
    const startedAt = Date.now()
    const res = await runVerifyScript({ runtime: 'ts', code: script(tail), nonce: '0123456789abcdef', timeoutMs: 1_000 })
    return { res, elapsedMs: Date.now() - startedAt, pids: JSON.parse(res.stdout.trim()) as { pgid: number; bg: number } }
  }

  test('tool exits while a background descendant holds its stdio pipes -> settles promptly, group reaped', async () => {
    const { res, elapsedMs, pids } = await run('process.exit(0)')
    assert.ok(elapsedMs < 2_500, `settled in ${elapsedMs}ms`)
    assert.equal(res.timedOut, false)
    assert.equal(res.exitCode, 0)
    await assertReaped(pids)
  })

  test('tool hangs past its timeout -> timed out within ~timeout, group reaped', async () => {
    const { res, elapsedMs, pids } = await run('setInterval(() => {}, 1_000)')
    assert.ok(elapsedMs < 2_500, `settled in ${elapsedMs}ms`)
    assert.equal(res.timedOut, true)
    assert.equal(res.exitCode, 124)
    await assertReaped(pids)
  })
})
