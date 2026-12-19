/**
 * A dead claimant's in-flight ticket is reclaimed (scripts/lib/merge-train-batch-size.mts reclaimDeadClaims, run by
 * merge-train-queue dequeueReadyBatch) as a `crash` infra fault on the claimed head, settled through the fault-kind
 * table (merge-infra-verdict settleRow): the attempt is refunded but the head is charged `infraFaults`, so a head
 * that keeps killing its consumer ends `failed` after RETRY_BUDGET reclaims. It used to refund and re-queue forever.
 * Clean twin: a live claimant's ticket is never reclaimed or charged. Real queue file + real dequeue. < 1s.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { spawnDisposable } from './helpers/disposable.ts'

const LIB = join(resolve(dirname(fileURLToPath(import.meta.url)), '..'), 'scripts', 'lib')
const q = await import(pathToFileURL(join(LIB, 'merge-train-queue.mjs')).href)
const { RETRY_BUDGET } = await import(pathToFileURL(join(LIB, 'merge-infra-verdict.mts')).href)

type Entry = Record<string, unknown>
const SHA = 'a'.repeat(40)

function queueFile(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-dead-claim-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = join(dir, 'merge-train-queue.json')
  const at = '2026-12-14T00:00:00.000Z'
  const entry = {
    branch: 'agents/poison',
    sha: SHA,
    stream: 'poison',
    state: 'queued',
    attempts: 0,
  }
  const entries = [{ ...entry, infraFaults: 0, enqueuedAt: at, updatedAt: at, status: null }]
  writeFileSync(file, `${JSON.stringify({ schema: q.QUEUE_SCHEMA, updatedAt: null, entries })}\n`)
  const ticket = () => (JSON.parse(readFileSync(file, 'utf8')).entries as Entry[])[0] as Entry
  return { file, ticket }
}

/** dequeueReadyBatch with merge-train-queue's stderr captured. */
function claim(file: string, claimant: number) {
  const lines: string[] = []
  const write = process.stderr.write
  process.stderr.write = ((s: string) => (
    lines.push(String(s)),
    true
  )) as typeof process.stderr.write
  try {
    return { claimed: q.dequeueReadyBatch({ file, claimant }) as Entry[], log: lines.join('') }
  } finally {
    process.stderr.write = write
  }
}

test('a head whose consumer keeps dying ends failed after RETRY_BUDGET reclaims, never re-claimed forever', t => {
  const f = queueFile(t)
  const dead = spawnSync(process.execPath, ['-e', '']).pid as number
  assert.equal(claim(f.file, dead).claimed.length, 1, 'first claim by a consumer that then dies')
  const once = claim(f.file, dead)
  assert.match(once.log, new RegExp(`RECLAIMED n=1 from_pid=${dead}`))
  assert.equal(once.claimed.length, 1, 'one reclaim: re-queued and claimed again')
  assert.deepEqual(
    [f.ticket().infraFaults, f.ticket().attempts],
    [1, 1],
    'charged, attempt refunded',
  )
  for (let i = 1; i < RETRY_BUDGET; i += 1) claim(f.file, dead)
  const it = f.ticket()
  assert.equal(it.state, 'failed')
  assert.equal(it.status, 'UNRESOLVED')
  assert.equal(it.infraFaults, RETRY_BUDGET)
  assert.equal(it.claimedBy, null)
  assert.match(String(it.reason), new RegExp(`budget exhausted after ${RETRY_BUDGET} dead claim`))
  const after = claim(f.file, dead)
  assert.equal(after.claimed.length, 0, 'an exhausted head is never claimed again')
})

test('clean twin: a live claimant keeps its claim; nothing is reclaimed or charged', t => {
  const f = queueFile(t)
  assert.equal(claim(f.file, process.pid).claimed.length, 1)
  const again = claim(f.file, process.pid)
  assert.equal(again.claimed.length, 0)
  assert.doesNotMatch(again.log, /RECLAIMED/)
  assert.deepEqual([f.ticket().state, f.ticket().infraFaults], ['in_flight', 0])
})

/** A real claimant process: claims as itself (claimant = its own pid), reports `claimed`, then idles until killed. */
async function realClaimant(t: TestContext, file: string) {
  const src =
    `const q = await import(${JSON.stringify(pathToFileURL(join(LIB, 'merge-train-queue.mjs')).href)});` +
    `const c = q.dequeueReadyBatch({ file: ${JSON.stringify(file)} });` +
    `process.stdout.write(c.length + ' claimed\\n'); setInterval(() => {}, 1000)`
  const { child } = spawnDisposable(t, process.execPath, ['--input-type=module', '-e', src], {
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  let out = ''
  let err = ''
  child.stderr!.on('data', c => (err += c))
  await new Promise<void>((res, rej) => {
    child.stdout!.on('data', c => ((out += c), out.includes('claimed') && res()))
    child.once('exit', code => rej(new Error(`claimant exited ${code} before claiming: ${err}`)))
  })
  assert.match(out, /^1 claimed/)
  const stop = (signal: NodeJS.Signals) =>
    new Promise<string | null>(res => {
      child.once('exit', (_code, sig) => res(sig))
      child.kill(signal)
    })
  return { pid: child.pid as number, stop, stderr: () => err }
}

test("the consumer's own restart (claimant stopped by SIGTERM) re-queues its claim uncharged", async t => {
  const f = queueFile(t)
  const claimant = await realClaimant(t, f.file)
  assert.equal(f.ticket().state, 'in_flight')
  assert.equal(await claimant.stop('SIGTERM'), 'SIGTERM', 'still terminates by the signal')
  assert.equal(f.ticket().claimStop, 'SIGTERM', 'the claimant recorded who ended it')
  const r = claim(f.file, process.pid)
  assert.match(r.log, new RegExp(`RECLAIMED n=1 from_pid=${claimant.pid} cause=stop`))
  assert.equal(r.claimed.length, 1, 'reclaimed and claimed again')
  const it = f.ticket()
  assert.deepEqual(
    [it.infraFaults, it.attempts, it.claimStop],
    [0, 1, undefined],
    'never charged, attempt refunded',
  )
})

test('clean twin: a claimant killed without a stop record (SIGKILL) is a charged crash', async t => {
  const f = queueFile(t)
  const claimant = await realClaimant(t, f.file)
  assert.equal(await claimant.stop('SIGKILL'), 'SIGKILL')
  const r = claim(f.file, process.pid)
  assert.match(r.log, new RegExp(`RECLAIMED n=1 from_pid=${claimant.pid} cause=crash`))
  assert.equal(f.ticket().infraFaults, 1)
})

test('a reclaim-exhausted head is never re-armed by a same-sha enqueue until main moves', t => {
  const f = queueFile(t)
  const dead = spawnSync(process.execPath, ['-e', '']).pid as number
  for (let i = 0; i <= RETRY_BUDGET; i += 1) claim(f.file, dead)
  assert.equal(f.ticket().state, 'failed')
  const main = 'b'.repeat(40)
  const enqueue = (mainSha: string) =>
    q.enqueueBranch({ branch: 'agents/poison', sha: SHA, mainSha }, { file: f.file }) as Entry
  for (let i = 0; i < 2; i += 1) {
    const r = enqueue(main)
    assert.equal(r.enqueued, false, `same head, same main (enqueue ${i + 1}): stays failed`)
    assert.deepEqual([f.ticket().state, f.ticket().infraFaults], ['failed', RETRY_BUDGET])
  }
  const moved = enqueue('c'.repeat(40))
  assert.equal(moved.enqueued, true, 'main moved: the head is re-armed once')
  assert.deepEqual([f.ticket().state, f.ticket().infraFaults], ['queued', 0])
})
