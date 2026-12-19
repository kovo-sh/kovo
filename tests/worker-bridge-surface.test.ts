/**
 * Worker bridge surface guard: the sandboxed bridge serves exactly one-shot `run` plus the `--session` ops
 * `shell_exec` / `shutdown` (and the untyped `ping` liveness handshake). The retired verify-RPC, offline-script, AST-verify,
 * and just-bash session `stage` / `exec` runners must not come back. Hermetic, <2s: a real `node worker/bridge.ts --session`
 * child on stdio, no Docker.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createInterface } from 'node:readline'
import { test } from 'node:test'
import ts from 'typescript-v6'

import type { SessionMessage, SessionOp } from '../worker/protocol.ts'
import { spawnDisposable } from './helpers/disposable.ts'

const ROOT = join(import.meta.dirname, '..')
const BRIDGE = join(ROOT, 'worker', 'bridge.ts')

type Equal<A, B> =
  (<T>() => T extends A ? 1 : 2) extends <T>() => T extends B ? 1 : 2 ? true : false
const sessionOpsAreExact: Equal<SessionOp, 'shell_exec' | 'shutdown'> = true

const RETIRED_RUNNERS = [
  'runVerifyScript',
  'runOfflineScript',
  'runAstVerify',
  'execTool',
  'createAstGrepCommands',
  'astGrepInvocationViolation',
  'WORKER_AST_GREP_COMMANDS',
  'maskProofDocument',
] as const

/** Every top-level declared name in `worker/bridge.ts` (functions, classes, variables), read from its AST. */
function bridgeDeclarations(): Set<string> {
  const sf = ts.createSourceFile(
    BRIDGE,
    readFileSync(BRIDGE, 'utf8'),
    ts.ScriptTarget.Latest,
    false,
    ts.ScriptKind.TS,
  )
  const names = new Set<string>()
  for (const stmt of sf.statements) {
    if ((ts.isFunctionDeclaration(stmt) || ts.isClassDeclaration(stmt)) && stmt.name)
      names.add(stmt.name.text)
    if (ts.isVariableStatement(stmt)) {
      for (const decl of stmt.declarationList.declarations)
        if (ts.isIdentifier(decl.name)) names.add(decl.name.text)
    }
  }
  return names
}

test('protocol SessionMessage ops are exactly shell_exec + shutdown', () => {
  assert.equal(sessionOpsAreExact, true)
  const ops = (['shell_exec', 'shutdown'] as const satisfies readonly SessionOp[]).slice().sort()
  assert.deepEqual(ops, ['shell_exec', 'shutdown'])
})

test('worker/bridge.ts declares none of the retired verify/script/AST runners', async () => {
  const declared = bridgeDeclarations()
  assert.ok(
    declared.has('runSession') && declared.has('runOneShot'),
    'AST scan sees the live entry points',
  )
  for (const name of RETIRED_RUNNERS)
    assert.equal(declared.has(name), false, `${name} must stay deleted`)
  const exported = Object.keys(await import('../worker/bridge.ts')).sort()
  // BRIDGE_WORKER_LIMITS: the drift-locked staging-budget mirror (tests/worker-bridge-staged-file-limit-unit-parity.test.ts).
  assert.deepEqual(exported, ['BRIDGE_WORKER_LIMITS', 'maskSecretValue', 'secretMask'])
})

test(
  'a real --session bridge rejects a retired op cleanly, still serves shell_exec, and shuts down',
  { timeout: 15_000 },
  async t => {
    const scratch = mkdtempSync(join(tmpdir(), 'kovo-bridge-surface-'))
    t.after(() => rmSync(scratch, { recursive: true, force: true }))
    const { child } = spawnDisposable(t, process.execPath, [BRIDGE, '--session'], {
      env: {
        PATH: process.env.PATH,
        HOME: scratch,
        KOVO_SCRATCH: scratch,
        KOVO_IPC_DIR: join(scratch, 'ipc'),
      },
      stdio: ['pipe', 'pipe', 'pipe'],
    })
    const replies: Array<Record<string, unknown>> = []
    const lines = createInterface({ input: child.stdout! })
    lines.on('line', line => replies.push(JSON.parse(line) as Record<string, unknown>))
    const exited = new Promise<number | null>(resolve => child.once('close', code => resolve(code)))
    const shell = { id: 'sh', op: 'shell_exec', command: 'printf ok' } satisfies SessionMessage
    for (const msg of [
      { id: 'v', op: 'verify' },
      { id: 'st', op: 'stage', name: 'a.txt', content: 'x' },
      shell,
      { id: 'bye', op: 'shutdown' } satisfies SessionMessage,
    ]) {
      child.stdin!.write(JSON.stringify(msg) + '\n')
    }
    child.stdin!.end()
    assert.equal(await exited, 0, 'shutdown ends the session with a clean exit')
    const byId = new Map(replies.map(reply => [reply.id, reply]))
    for (const id of ['v', 'st']) {
      assert.deepEqual(byId.get(id), { id, ok: false, error: 'Unsupported worker operation.' })
    }
    const shellReply = byId.get('sh') as {
      ok: boolean
      result: { exitCode: number; stdout: string }
    }
    assert.equal(shellReply.ok, true)
    assert.equal(shellReply.result.exitCode, 0)
    assert.equal(shellReply.result.stdout, 'ok')
    assert.deepEqual(byId.get('bye'), { id: 'bye', ok: true })
    assert.deepEqual(
      replies.map(reply => reply.id),
      ['v', 'st', 'sh', 'bye'],
      'one reply per request, in order',
    )
  },
)
