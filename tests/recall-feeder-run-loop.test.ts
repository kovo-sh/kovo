/**
 * `recall-feeder.mjs run`: a throwing tick never kills the continuous feeder. A transient tick error is logged as
 * `TICK_ERROR` and the next interval runs; only a corrupt queue stops the loop (exit 2). Real-process: the actual
 * script runs against a temp queue and a local-only compute pool.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { spawnDisposable } from './helpers/disposable.ts'

const FEEDER = resolve(dirname(fileURLToPath(import.meta.url)), '../scripts/recall-feeder.mjs')

function runFeeder(
  t: TestContext,
  dir: string,
  queuePath: string,
  onStdout: (text: string) => void = () => undefined,
): Promise<{ readonly code: number | null; readonly stdout: string; readonly stderr: string }> {
  const args = [FEEDER, 'run', '--queue', queuePath, '--interval-sec', '1', '--stop-when-empty']
  const { child } = spawnDisposable(t, process.execPath, args, {
    cwd: dir,
    stdio: ['ignore', 'pipe', 'pipe'],
    env: { ...process.env, KOVO_COMPUTE_POOL: 'local', KOVO_GATE_STATE_DIR: join(dir, 'gate') },
  })
  let stdout = ''
  let stderr = ''
  child.stdout?.on('data', (chunk: Buffer) => {
    stdout += chunk.toString()
    onStdout(stdout)
  })
  child.stderr?.on('data', (chunk: Buffer) => (stderr += chunk.toString()))
  return new Promise(done => child.once('close', code => done({ code, stdout, stderr })))
}

function tempDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-recall-feeder-loop-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  mkdirSync(join(dir, 'gate'))
  return dir
}

describe('recall-feeder run loop', () => {
  test('a transient tick error logs TICK_ERROR and the next tick still runs', async t => {
    const dir = tempDir(t)
    const blocker = join(dir, 'queue-home')
    writeFileSync(blocker, 'a file where the queue directory belongs') // the queue store cannot be created
    let cleared = false
    const r = await runFeeder(t, dir, join(blocker, 'recall-queue.json'), stdout => {
      if (cleared || !stdout.includes('TICK_ERROR')) return
      cleared = true
      rmSync(blocker)
    })
    assert.equal(r.code, 0, `feeder survived the failed tick (stderr: ${r.stderr})`)
    assert.match(r.stdout, /TICK_ERROR /)
    assert.match(
      r.stdout,
      /TICK_ERROR [^\n]*\n[^\n]*AIMD cwnd=/,
      'a later tick completed against the recovered queue store',
    )
  })

  test('a corrupt queue stops the loop with exit 2 instead of retrying', async t => {
    const dir = tempDir(t)
    const queue = join(dir, 'recall-queue.json')
    writeFileSync(queue, '{ not json')
    const r = await runFeeder(t, dir, queue)
    assert.equal(r.code, 2)
    assert.match(r.stderr, /is not valid JSON/)
    assert.doesNotMatch(r.stdout, /TICK_ERROR/)
  })
})
