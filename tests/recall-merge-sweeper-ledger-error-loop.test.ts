/**
 * scripts/recall-merge-sweeper.mjs `run`: a sweep whose ledger read throws (here the queue path is a directory: EISDIR)
 * gated no head, so the loop logs an `ERROR` sweep and sweeps again next interval instead of dying; once the ledger
 * reads again the loop carries on (`--stop-when-idle` then exits 0). A corrupt queue (invalid JSON) is the one ledger
 * error that ends the loop (every later sweep fails alike): exit 2. Real CLI process, real files. < 3s.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { spawnDisposable } from './helpers/disposable.ts'

const SWEEPER = join(
  resolve(dirname(fileURLToPath(import.meta.url)), '..'),
  'scripts',
  'recall-merge-sweeper.mjs',
)

function run(t: TestContext, setup: (queue: string) => void) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-sweeper-ledger-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const queue = join(dir, 'recall-queue.json')
  setup(queue)
  const args = ['run', '--interval-sec', '0.05', '--stop-when-idle', '--queue', queue]
  const { child } = spawnDisposable(
    t,
    process.execPath,
    [SWEEPER, ...args, '--state-dir', join(dir, 'state'), '--repo', dir],
    {
      stdio: ['ignore', 'pipe', 'pipe'],
    },
  )
  let out = ''
  let err = ''
  child.stdout!.on('data', c => (out += c))
  child.stderr!.on('data', c => (err += c))
  const exited = new Promise<number | null>(res => child.once('exit', code => res(code)))
  return { queue, exited, out: () => out, err: () => err }
}

test('a ledger read error is an ERROR sweep; the loop keeps sweeping and recovers', async t => {
  const r = run(t, queue => mkdirSync(queue))
  const deadline = Date.now() + 2500
  while (!r.out().includes('"action":"ERROR"')) {
    assert.ok(Date.now() < deadline, `no ERROR sweep: ${r.out()} ${r.err()}`)
    await new Promise(res => setTimeout(res, 10))
  }
  rmSync(r.queue, { recursive: true })
  writeFileSync(r.queue, '[]\n')
  assert.equal(await r.exited, 0, r.err())
  assert.match(r.out(), /EISDIR/)
})

test('clean twin: a corrupt queue still ends the loop (exit 2)', async t => {
  const r = run(t, queue => writeFileSync(queue, '{ not json'))
  assert.equal(await r.exited, 2, r.out())
  assert.match(r.err(), /JSON/)
})
