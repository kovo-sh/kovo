/**
 * Worker bridge input-dir disposal: a host-run bridge (no `/evidence` symlink) mints a `kovo-inputs-*` dir under
 * `$TMPDIR` per one-shot run and must remove it once the run ends, on both the success and the staging-failure
 * path. A `--session` `shell_exec` must not leave one behind either. Hermetic, <5s: real `node worker/bridge.ts`
 * children with `TMPDIR` pointed at a fresh temp dir, no Docker.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readdirSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'

import type { OneShotInput, SessionMessage } from '../worker/protocol.ts'
import { spawnDisposable } from './helpers/disposable.ts'

const BRIDGE = join(import.meta.dirname, '..', 'worker', 'bridge.ts')

function freshTmp(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-bridge-cleanup-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function leakedInputDirs(dir: string): string[] {
  return readdirSync(dir).filter(name => name.startsWith('kovo-inputs-'))
}

async function runBridge(
  t: TestContext,
  tmp: string,
  args: string[],
  stdin: string,
): Promise<{ code: number | null; stdout: string; stderr: string }> {
  const { child } = spawnDisposable(t, process.execPath, [BRIDGE, ...args], {
    env: {
      PATH: process.env.PATH,
      HOME: tmp,
      TMPDIR: tmp,
      KOVO_SCRATCH: join(tmp, 'scratch'),
      KOVO_IPC_DIR: join(tmp, 'ipc'),
    },
    stdio: ['pipe', 'pipe', 'pipe'],
  })
  let stdout = ''
  let stderr = ''
  child.stdout!.on('data', chunk => (stdout += String(chunk)))
  child.stderr!.on('data', chunk => (stderr += String(chunk)))
  const closed = new Promise<number | null>(resolve => child.once('close', resolve))
  child.stdin!.end(stdin)
  const code = await closed
  return { code, stdout, stderr }
}

function oneShotJob(files: OneShotInput['files']): string {
  const job: OneShotInput = {
    assignmentId: 'cleanup',
    files,
    command: 'cat /evidence/a.txt',
    outputs: [],
    timeoutMs: 5_000,
  }
  return JSON.stringify(job)
}

test(
  'a one-shot bridge run removes its kovo-inputs dir after a successful exec',
  { timeout: 15_000 },
  async t => {
    const tmp = freshTmp(t)
    const { code, stdout } = await runBridge(
      t,
      tmp,
      [],
      oneShotJob([{ name: 'a.txt', content: 'staged-ok' }]),
    )
    assert.equal(code, 0)
    const result = JSON.parse(stdout) as { exitCode: number; stdout: string }
    assert.equal(result.exitCode, 0)
    assert.equal(result.stdout, 'staged-ok', 'the staged input was readable during the exec')
    assert.deepEqual(leakedInputDirs(tmp), [])
  },
)

test(
  'a one-shot bridge run removes its kovo-inputs dir when staging fails',
  { timeout: 15_000 },
  async t => {
    const tmp = freshTmp(t)
    const { code, stderr } = await runBridge(
      t,
      tmp,
      [],
      oneShotJob([{ name: '../escape', content: 'x' }]),
    )
    assert.equal(code, 1)
    assert.match(stderr, /could not execute the operation/)
    assert.deepEqual(leakedInputDirs(tmp), [])
  },
)

test('a --session shell_exec leaves no kovo-inputs dir behind', { timeout: 15_000 }, async t => {
  const tmp = freshTmp(t)
  const messages: SessionMessage[] = [
    { id: 'sh', op: 'shell_exec', command: 'printf ok' },
    { id: 'bye', op: 'shutdown' },
  ]
  const { code, stdout } = await runBridge(
    t,
    tmp,
    ['--session'],
    messages.map(m => JSON.stringify(m) + '\n').join(''),
  )
  assert.equal(code, 0)
  const replies = stdout
    .trim()
    .split('\n')
    .map(line => JSON.parse(line) as { id: string; ok: boolean })
  assert.deepEqual(
    replies.map(reply => [reply.id, reply.ok]),
    [
      ['sh', true],
      ['bye', true],
    ],
  )
  assert.deepEqual(leakedInputDirs(tmp), [])
})
