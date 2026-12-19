import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { once } from 'node:events'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { signalDrainerWake } from '../scripts/lib/drainer-wake.mts'
import { spawnDisposable } from './helpers/disposable.ts'

const stampFile = (dir: string) => join(dir, 'drainer-wake.stamp')
const pidFile = (dir: string) => join(dir, 'coord-backlog-drainer.pid')
const stamp = (dir: string) => JSON.parse(readFileSync(stampFile(dir), 'utf8'))
// Hang guards, never speed budgets: each bound sits at the contention-safe floors of
// scripts/check-no-brittle-test-timeouts.mts (case >= 25s, sync child >= 15s).
const timeout = 25_000
const childTimeout = 15_000

function fixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-drainer-wake-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

async function receiver(t: TestContext, dir: string) {
  const { child } = spawnDisposable(
    t,
    process.execPath,
    [
      '--eval',
      "process.on('SIGUSR1', () => process.exit(0)); process.stdin.resume(); console.log('ready')",
    ],
    { stdio: ['pipe', 'pipe', 'inherit'] },
  )
  const closed = once(child, 'close')
  assert.ok(child.stdout)
  const [ready] = await once(child.stdout, 'data', { signal: t.signal })
  assert.equal(String(ready).trim(), 'ready')
  assert.ok(child.pid)
  writeFileSync(pidFile(dir), `${child.pid}\n`)
  return { closed }
}

test('sends SIGUSR1 to the running drainer PID', { timeout }, async t => {
  const dir = fixture(t)
  const { closed } = await receiver(t, dir)
  signalDrainerWake({ reason: 'train-landed:agents/fast', env: { KOVO_STATE_DIR: dir } })
  assert.deepEqual(await closed, [0, null])
  assert.equal(stamp(dir).reason, 'train-landed:agents/fast')
})

test('writes the stamp and returns cleanly with a missing or dead drainer PID', { timeout }, t => {
  const dir = fixture(t)
  assert.doesNotThrow(() => signalDrainerWake({ stateDir: dir, reason: 'missing' }))
  assert.equal(stamp(dir).reason, 'missing')

  const child = spawnSync(process.execPath, ['--eval', ''], { timeout: childTimeout })
  assert.equal(child.status, 0)
  assert.throws(() => process.kill(child.pid, 0), { code: 'ESRCH' })
  writeFileSync(pidFile(dir), String(child.pid))
  assert.doesNotThrow(() => signalDrainerWake({ stateDir: dir, reason: 'dead' }))
  assert.equal(stamp(dir).reason, 'dead')
})
