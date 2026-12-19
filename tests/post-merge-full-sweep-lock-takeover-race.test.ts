/**
 * post-merge-full-sweep runner lock: racing takeovers of a DEAD holder's lock (QA bug hunt a51aed10e), real processes.
 * Several taker processes call `acquireSweepLock` at the same instant on a lock naming a dead pid, round after round,
 * while this process polls the lock path the whole time. Every round must end with exactly one owner (the lock names
 * the one taker that won), and the lock file must never be missing in between: a takeover never leaves a gap in
 * which a third runner could create its own lock.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { pathToFileURL } from 'node:url'
import { spawnDisposable } from './helpers/disposable.ts'

const LOCK_MODULE = pathToFileURL(
  join(import.meta.dirname, '..', 'scripts', 'lib', 'post-merge-full-sweep-lock.mts'),
).href
const TAKERS = 4
const ROUNDS = 6
const ROUND_DEADLINE_MS = 3_000

/** Taker: per round, wait for `go-<r>`, race for the lock, record won/lost; a winner releases on `end-<r>`. */
const TAKER = `
import { existsSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
const { acquireSweepLock, releaseSweepLock } = await import(${JSON.stringify(LOCK_MODULE)})
const [lock, dir, id, rounds] = process.argv.slice(1)
const nap = new Int32Array(new SharedArrayBuffer(4))
const until = f => { while (!existsSync(join(dir, f))) Atomics.wait(nap, 0, 0, 1) }
writeFileSync(join(dir, 'ready-' + id), '')
for (let r = 0; r < Number(rounds); r++) {
  until('go-' + r)
  const won = acquireSweepLock(lock)
  writeFileSync(join(dir, 'res-' + r + '-' + id), won ? 'won ' + process.pid : 'lost')
  if (won) {
    until('end-' + r)
    releaseSweepLock(lock)
  }
}
`

/** The pid of a process that has already exited (reaped: `kill -0` reports ESRCH). */
function deadPid(): number {
  const r = spawnSync(process.execPath, ['-e', 'process.stdout.write(String(process.pid))'], {
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, r.stderr)
  return Number(r.stdout)
}

const sleep = (ms: number) => new Promise(r => setTimeout(r, ms))

test(
  'racing takeovers of a dead sweep lock: exactly one owner, the lock file exists throughout',
  { timeout: 15_000 },
  async t => {
    const dir = mkdtempSync(join(tmpdir(), 'post-merge-sweep-takeover-race-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const lock = join(dir, 'sweep.lock')
    const takers = Array.from({ length: TAKERS }, (_, i) => {
      const { child } = spawnDisposable(
        t,
        process.execPath,
        ['--input-type=module', '-e', TAKER, lock, dir, String(i), String(ROUNDS)],
        { stdio: ['ignore', 'ignore', 'pipe'] },
      )
      let stderr = ''
      child.stderr!.setEncoding('utf8').on('data', (d: string) => (stderr += d))
      const exited = new Promise<number | null>(ok => child.on('close', ok))
      return { exited, stderr: () => stderr }
    })
    const file = (name: string) => join(dir, name)
    const takerErrors = () => takers.map(k => k.stderr()).join('\n')
    while (!takers.every((_, i) => existsSync(file(`ready-${i}`)))) await sleep(10)

    for (let r = 0; r < ROUNDS; r++) {
      writeFileSync(lock, String(deadPid()))
      writeFileSync(file(`go-${r}`), '')
      // Synchronous poll of the lock path for the whole race (the takers are separate processes).
      let missing = 0
      let polls = 0
      const deadline = Date.now() + ROUND_DEADLINE_MS
      const results = () => Array.from({ length: TAKERS }, (_, i) => file(`res-${r}-${i}`))
      while (!results().every(f => existsSync(f))) {
        polls++
        if (!existsSync(lock)) missing++
        assert.ok(Date.now() < deadline, `round ${r}: takers never finished:\n${takerErrors()}`)
      }
      if (!existsSync(lock)) missing++
      assert.equal(missing, 0, `round ${r}: the lock file went missing ${missing}/${polls} polls`)
      const outcomes = results().map(f => readFileSync(f, 'utf8'))
      const winners = outcomes.filter(o => o.startsWith('won '))
      assert.equal(
        winners.length,
        1,
        `round ${r}: exactly one owner, got ${JSON.stringify(outcomes)}`,
      )
      assert.equal(
        readFileSync(lock, 'utf8'),
        winners[0]!.slice('won '.length),
        'the lock names the winner',
      )
      writeFileSync(file(`end-${r}`), '')
      while (existsSync(lock)) {
        assert.ok(Date.now() < deadline + ROUND_DEADLINE_MS, `round ${r}: winner never released`)
        await sleep(5)
      }
    }
    const codes = await Promise.all(takers.map(k => k.exited))
    assert.deepEqual(codes, Array(TAKERS).fill(0), takerErrors())
  },
)
