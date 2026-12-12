/**
 * Long-lived merge-train ticket waits follow fresh merge-train code (scripts/lib/merge-train-fresh-wait.mts):
 * a fingerprint change mid-wait logs WAITER_CODE_RELOADED, re-imports the wait module cache-busted and continues
 * the SAME ticket wait to the same outcome; an unchanged fingerprint never reloads. The static guard pins every
 * merge wait loop to the between-polls freshness check and every wait call site to the shared follower.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import type { WaitDeps, WaitTicket } from '../scripts/lib/merge-train-dag-wait.mts'
import * as staticDagWait from '../scripts/lib/merge-train-dag-wait.mts'
import {
  createFreshMergeWait,
  type DagWaitModule,
  importFreshDagWait,
} from '../scripts/lib/merge-train-fresh-wait.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const BRANCH = 'agents/fresh-wait'
const SHA = 'a'.repeat(40)

interface Outcome {
  readonly status: string
  readonly exit: number
}

/** A ticket that stays queued for `landAfter` reads, then lands; fingerprint flips after `flipAfter` checks. */
function world(opts: { landAfter: number; flipAfter: number | null; failLoads?: number }) {
  let reads = 0
  let checks = 0
  let failLoads = opts.failLoads ?? 0
  const loads: string[] = []
  const lines: string[] = []
  const follow = createFreshMergeWait({
    fingerprint: () => {
      checks++
      return opts.flipAfter !== null && checks > opts.flipAfter ? 'f'.repeat(40) : 'e'.repeat(40)
    },
    load: async fp => {
      loads.push(fp)
      if (failLoads-- > 0) throw new Error('fresh module mid-write')
      return importFreshDagWait(fp)
    },
    initial: { fingerprint: 'e'.repeat(40), impl: staticDagWait },
  })
  const impls: DagWaitModule[] = []
  const wait = () =>
    follow({ lockTimeoutMs: 60_000, now: () => 0, say: l => lines.push(l) }, step => {
      impls.push(step.impl)
      const deps: WaitDeps<Outcome> = {
        readTicket: (): WaitTicket => ({
          sha: SHA,
          state: ++reads > opts.landAfter ? 'landed' : 'queued',
          status: reads > opts.landAfter ? 'MERGED' : null,
          reason: '',
          logPath: null,
        }),
        kick: async () => ({ status: 'IDLE' }),
        redLock: () => null,
        sweepDriver: () => 'standing consumer pid=1',
        backoffCapMs: 1,
        outcome: (_b, status, exit) => ({ status, exit }),
        say: l => lines.push(l),
        checkCode: step.checkCode,
        now: () => 0,
        sleep: async () => {},
        lockTimeoutMs: step.lockTimeoutMs,
        lockPollMs: 1,
      }
      return step.impl.waitForTicket(BRANCH, SHA, deps)
    })
  return { wait, loads, lines, impls, reads: () => reads }
}

describe('followFreshMergeWait', () => {
  test('fingerprint change mid-wait -> WAITER_CODE_RELOADED, fresh module, same ticket outcome', async () => {
    const steady = world({ landAfter: 5, flipAfter: null })
    const expected = await steady.wait()
    const w = world({ landAfter: 5, flipAfter: 2 })
    const r = await w.wait()
    assert.deepEqual(r, expected)
    assert.deepEqual(r, { status: 'MERGED', exit: 0 })
    assert.deepEqual(w.loads, ['f'.repeat(40)])
    assert.ok(
      w.lines.includes(
        `[kovo-dispatch] merge-train: WAITER_CODE_RELOADED ${'e'.repeat(12)} ${'f'.repeat(12)}`,
      ),
      w.lines.join('\n'),
    )
    assert.equal(w.impls.length, 2)
    assert.equal(w.impls[0], staticDagWait)
    assert.notEqual(w.impls[1], staticDagWait, 'second entry runs the cache-busted fresh module')
    assert.equal(w.reads(), 6, 'the same ticket wait continues: no extra or lost polls')
    // A later wait in the same process reuses the reloaded generation: no second load.
    await w.wait()
    assert.equal(w.loads.length, 1)
    assert.equal(w.impls[2], w.impls[1])
  })

  test('unchanged fingerprint -> no reload, the loaded module runs the whole wait', async () => {
    const w = world({ landAfter: 5, flipAfter: null })
    assert.deepEqual(await w.wait(), { status: 'MERGED', exit: 0 })
    assert.deepEqual(w.loads, [])
    assert.deepEqual(w.impls, [staticDagWait])
    assert.ok(!w.lines.some(l => l.includes('WAITER_CODE_RELOAD')), w.lines.join('\n'))
  })

  test('fresh module that fails to import is logged and retried at the next poll', async () => {
    const w = world({ landAfter: 5, flipAfter: 1, failLoads: 1 })
    assert.deepEqual(await w.wait(), { status: 'MERGED', exit: 0 })
    assert.equal(w.loads.length, 2)
    assert.ok(
      w.lines.some(l => l.includes('WAITER_CODE_RELOAD_FAILED')),
      w.lines.join('\n'),
    )
    assert.ok(
      w.lines.some(l => l.includes('WAITER_CODE_RELOADED')),
      w.lines.join('\n'),
    )
  })
  test(
    'a fresh module that keeps failing to import never hot-loops: one retry per poll, wait still lands',
    { timeout: 5_000 },
    async () => {
      let loads = 0
      let sleeps = 0
      let reads = 0
      const follow = createFreshMergeWait({
        fingerprint: () => 'f'.repeat(40),
        load: async () => {
          if (++loads > 50) throw new Error('hot loop: reload retried without a poll in between')
          throw new Error('fresh module mid-write')
        },
        initial: { fingerprint: 'e'.repeat(40), impl: staticDagWait },
      })
      const out = await follow({ lockTimeoutMs: 60_000, now: () => 0, say: () => {} }, step =>
        step.impl.waitForTicket(BRANCH, SHA, {
          readTicket: (): WaitTicket => ({
            sha: SHA,
            state: ++reads > 5 ? 'landed' : 'queued',
            status: reads > 5 ? 'MERGED' : null,
            reason: '',
            logPath: null,
          }),
          kick: async () => ({ status: 'IDLE' }),
          redLock: () => null,
          sweepDriver: () => 'standing consumer pid=1',
          backoffCapMs: 1,
          outcome: (_b: string, status: string, exit: number): Outcome => ({ status, exit }),
          say: () => {},
          checkCode: step.checkCode,
          now: () => 0,
          sleep: async () => {
            sleeps++
          },
          lockTimeoutMs: step.lockTimeoutMs,
          lockPollMs: 1,
        }),
      )
      assert.deepEqual(out, { status: 'MERGED', exit: 0 })
      assert.ok(loads <= sleeps + 1, `${loads} reload attempts across ${sleeps} polls`)
    },
  )
})

describe('static guard: merge waits run only with the freshness check', () => {
  test('every merge wait loop starts each poll with deps.checkCode()', () => {
    const src = readFileSync(join(ROOT, 'scripts/lib/merge-train-dag-wait.mts'), 'utf8')
    const loops = src.split('for (;;) {').length - 1
    const checked = src.split(/for \(;;\) \{\n\s*deps\.checkCode\(\)/).length - 1
    assert.ok(loops >= 2, 'waitForTicket + waitForRepairLanding loops found')
    assert.equal(checked, loops, 'a merge wait loop polls without deps.checkCode()')
  })

  test('every wait call site goes through followFreshMergeWait, never a static wait import', () => {
    const lib = join(ROOT, 'scripts/lib')
    const files = [
      ...readdirSync(lib).map(f => join(lib, f)),
      ...readdirSync(join(ROOT, 'scripts')).map(f => join(ROOT, 'scripts', f)),
    ].filter(f => /\.m[jt]s$/.test(f) && !/merge-train-(dag|fresh)-wait\.mts$/.test(f))
    const callers: string[] = []
    for (const f of files) {
      const src = readFileSync(f, 'utf8')
      if (!/\bwaitFor(Ticket|RepairLanding)\b/.test(src)) continue
      const rel = f.slice(ROOT.length + 1)
      const valueImport =
        /import\s*\{[^}]*\b(?<!type\s)waitFor(Ticket|RepairLanding)\b[^}]*\}\s*from/
      assert.ok(!valueImport.test(src), `${rel} imports the wait loop directly`)
      if (/\.waitFor(Ticket|RepairLanding)\b/.test(src)) {
        callers.push(rel)
        assert.ok(src.includes('followFreshMergeWait('), `${rel} waits without the follower`)
      }
    }
    assert.ok(callers.includes('scripts/lib/merge-train-queue.mjs'))
    assert.ok(callers.includes('scripts/lib/kovo-dispatch-repair-claim.mts'))
  })
})
