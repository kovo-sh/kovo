/**
 * Merge-gate coordinator (scripts/lib/gate-batch-dispatch.mts + gate-shard-balance.mts `planDynamicShards`):
 *   - a delivered batch the shard never announced DONE for (fail-fast KILLED, or silence) stays claimed and the
 *     final exact-cover check over heads + done batches rejects it; DONE moves it into the cover;
 *   - the plan hands shards their files longest first: every head and every tail batch, and batches slowest first;
 *   - markers with the shard's appended ` t=<ms>` stamp and old markers without it parse alike, and every answered
 *     WANT records its delivery latency (`deliveries`, END included).
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { appendFileSync, mkdtempSync, rmSync } from 'node:fs'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createBatchDispatch } from '../scripts/lib/gate-batch-dispatch.mts'
import { planDynamicShards } from '../scripts/lib/gate-shard-balance.mts'

const { verifyExactCover } = createRequire(import.meta.url)(
  '../scripts/lib/remote-sharded-gate.mjs',
) as {
  verifyExactCover(
    files: readonly string[],
    shards: readonly (readonly string[])[],
  ): { ok: boolean }
}

test('the final cover check rejects a delivered batch without DONE (KILLED never counts)', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-gbd-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const token = 'gbd-1'
  const log = join(dir, 'shard.log')
  const inbox = `${dir}/.kovo/gate-batches/${token}`
  const head = ['tests/h.test.ts']
  const batches = [['tests/b1.test.ts'], ['tests/b2.test.ts']]
  const delivered: number[] = []
  const dispatch = createBatchDispatch(
    [{ token, logPath: log, host: 'local' }],
    batches,
    async (_s, _i, n) => {
      delivered.push(n)
      return true
    },
  )
  const say = (line: string) => appendFileSync(log, `[gate-batch] ${line}\n`)
  const cover = () =>
    verifyExactCover(
      [...head, ...batches.flat()],
      [head, ...dispatch.ledgers[0].done.map(d => d.files)],
    ).ok
  say(`WANT ${token} 1 ${inbox}`)
  say(`WANT ${token} 2 ${inbox}`)
  assert.deepEqual(await dispatch.poll(), [])
  assert.deepEqual(delivered, [1, 2])
  say(`DONE ${token} 1 files=1 rc=0`)
  say(`KILLED ${token} 2 files=1 rc=143`)
  assert.deepEqual(await dispatch.poll(), [])
  assert.deepEqual(
    dispatch.ledgers[0].claimed.map(c => c.n),
    [2],
  )
  assert.equal(cover(), false, 'a claimed batch without DONE is never a pass')
  say(`DONE ${token} 2 files=1 rc=0`)
  await dispatch.poll()
  assert.equal(cover(), true)
})

test('the dynamic plan lists every head and tail batch longest first, batches slowest first', () => {
  const files = Array.from(
    { length: 40 },
    (_, i) => `tests/p-${String(i).padStart(2, '0')}.test.ts`,
  )
  const ms = new Map(files.map((f, i) => [f, 1000 - 17 * ((i * 7) % 40)]))
  const plan = planDynamicShards(files, [1, 1], ms)
  const desc = (list: readonly string[]) =>
    list.every((f, i) => i === 0 || (ms.get(list[i - 1]) ?? 0) >= (ms.get(f) ?? 0))
  for (const h of plan.heads) assert.ok(desc(h.files), JSON.stringify(h.files))
  assert.ok(plan.batches.length >= 2)
  for (const b of plan.batches) assert.ok(desc(b), JSON.stringify(b))
  assert.ok(desc(plan.batches.map(b => b[0])), 'batches slowest first')
  assert.deepEqual(
    [...plan.heads.flatMap(h => h.files), ...plan.batches.flat()].sort(),
    [...files].sort(),
  )
})

test('markers with and without the t= stamp parse alike; each answered WANT records its delivery ms', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-gbd-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const token = 'gbd-2'
  const log = join(dir, 'shard.log')
  const inbox = `${dir}/.kovo/gate-batches/${token}`
  const dispatch = createBatchDispatch(
    [{ token, logPath: log, host: 'local' }],
    [['tests/b1.test.ts'], ['tests/b2.test.ts']],
    async () => (await new Promise(res => setTimeout(res, 30)), true),
  )
  const say = (line: string) => appendFileSync(log, `[gate-batch] ${line}\n`)
  say(`WANT ${token} 1 ${inbox}`) // old shard: no stamp
  say(`WANT ${token} 2 ${inbox} t=41`)
  assert.deepEqual(await dispatch.poll(), [])
  say(`DONE ${token} 1 files=1 rc=0`)
  say(`DONE ${token} 2 files=1 rc=0 t=97`)
  say(`WANT ${token} 3 ${inbox} t=98`)
  assert.deepEqual(await dispatch.poll(), [])
  const l = dispatch.ledgers[0]
  assert.equal(l.lost, null)
  assert.deepEqual(
    l.done.map(d => d.n),
    [1, 2],
  )
  assert.deepEqual(
    l.deliveries.map(d => d.n),
    [1, 2, 3],
  )
  assert.ok(
    l.deliveries.every(d => d.ms >= 25 && d.ms < 2000),
    JSON.stringify(l.deliveries),
  )
})
