/**
 * Rule-6 systemic fix of the P0 / flaky start watchdog (2026-12-17: 8 `no start marker` kills on a load-21 devbox):
 * a dispatcher process group is live while its log grows OR its summed CPU grows. A silent child burning CPU is never
 * SIGTERMed; a silent idle one is, with the CPU sample named in the reason. Real processes on a file-backed stdio.
 */
import assert from 'node:assert/strict'
import { type ChildProcess } from 'node:child_process'
import { closeSync, mkdtempSync, openSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { spawnDisposable } from './helpers/disposable.ts'
import * as p0 from '../scripts/lib/post-merge-p0-dispatch.mts'
import { watchGroupLiveness } from '../scripts/lib/process-group-liveness.mts'

const IDLE_MS = 400
const POLL_MS = 20

/** Busy-loops silently for `burnMs`, then prints the start marker iff `start` and idles. */
const silentBurner = (burnMs: number, start: boolean) => `
  const t0 = Date.now()
  while (Date.now() - t0 < ${burnMs}) {}
  if (${start}) process.stderr.write(${JSON.stringify(p0.START_MARKER)} + 'jobs=1\\n')
  setTimeout(() => {}, 60_000)
`

function spawnSilent(
  t: TestContext,
  script: string,
): { child: ChildProcess; attempt: p0.AttemptLog } {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-pg-liveness-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = join(dir, 'dispatch.log')
  const fd = openSync(file, 'a', 0o600)
  // spawnDisposable spawns detached: the child leads its own process group, as the dispatchers do.
  const { child } = spawnDisposable(t, process.execPath, ['-e', script], {
    stdio: ['ignore', fd, fd],
  })
  closeSync(fd)
  return { child, attempt: { file, offset: 0 } }
}

const exited = (child: ChildProcess) =>
  child.exitCode !== null || child.signalCode !== null
    ? Promise.resolve(child.signalCode)
    : new Promise<NodeJS.Signals | null>(r => child.once('exit', (_c, sig) => r(sig)))

test('a silent dispatcher burning CPU for several windows is not killed and reaches its start marker', async t => {
  const { child, attempt } = spawnSilent(t, silentBurner(3 * IDLE_MS, true))
  const t0 = Date.now()
  const r = await p0.awaitStart(child, attempt, { timeoutMs: IDLE_MS, pollMs: POLL_MS })
  assert.deepEqual(r, { ok: true })
  assert.ok(
    Date.now() - t0 >= 2 * IDLE_MS,
    'started past two windows with an empty log: CPU kept it live',
  )
})

test('a silent idle dispatcher is SIGTERMed after the window, the reason naming the CPU sample', async t => {
  const { child, attempt } = spawnSilent(t, 'setTimeout(() => {}, 60_000)')
  const r = await p0.awaitStart(child, attempt, { timeoutMs: IDLE_MS, pollMs: POLL_MS })
  assert.equal(r.ok, false)
  const reason = (r as { reason: string }).reason
  assert.match(reason, new RegExp(`no start marker: dispatcher silent for ${IDLE_MS}ms`))
  assert.match(reason, /no CPU progress \(group cpu ticks=\d+ procs=1\)/)
  assert.equal(await exited(child), 'SIGTERM')
})

test('a dispatcher that burns CPU then hangs idle is killed once a whole window passes without CPU growth', async t => {
  const { child, attempt } = spawnSilent(t, silentBurner(IDLE_MS, false))
  const r = await p0.awaitStart(child, attempt, { timeoutMs: IDLE_MS, pollMs: POLL_MS })
  assert.equal(r.ok, false)
  assert.match((r as { reason: string }).reason, /no CPU progress/)
  assert.equal(await exited(child), 'SIGTERM')
})

test('CPU of any group member counts: an idle leader whose grandchild burns CPU stays live', async t => {
  const burner = JSON.stringify(silentBurner(60_000, false))
  const leader = `require('node:child_process').spawn(process.execPath, ['-e', ${burner}], { stdio: 'ignore' })
    setTimeout(() => {}, 60_000)`
  const { child } = spawnSilent(t, leader)
  const watch = watchGroupLiveness(child.pid, IDLE_MS)
  const until = Date.now() + 3 * IDLE_MS
  while (Date.now() < until) {
    assert.deepEqual(watch.tick(false), { kind: 'live' })
    await new Promise(r => setTimeout(r, POLL_MS))
  }
})

test('log growth alone keeps a group live; no pid gives no CPU signal and stalls on silence', async () => {
  const watch = watchGroupLiveness(undefined, IDLE_MS)
  const until = Date.now() + 2 * IDLE_MS
  while (Date.now() < until) {
    assert.deepEqual(watch.tick(true), { kind: 'live' })
    await new Promise(r => setTimeout(r, POLL_MS))
  }
  assert.deepEqual(watch.tick(false), { kind: 'live' })
  await new Promise(r => setTimeout(r, IDLE_MS + POLL_MS))
  assert.deepEqual(watch.tick(false), {
    kind: 'stalled',
    note: 'no CPU progress (group cpu unavailable: no pid)',
  })
})
