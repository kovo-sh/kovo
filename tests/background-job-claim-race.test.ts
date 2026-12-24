/**
 * QA P2 `systemic-49a386a068`: `awaitJob` never starts two copies of one background job. Its `<name>.claim` is taken
 * through the shared race-free lock primitive of `setup-lock.mjs` (`acquireLockFile`). Each interleaving drives the
 * real `awaitJob` and runs a second caller at the exact racy instant by patching the builtin `fs` exports
 * (`syncBuiltinESMExports`), mirroring tests/setup-lock-takeover-race.test.ts:
 *
 * 1. publication window: caller A's whole claim is written but not yet linked to `<name>.claim`; caller B runs.
 * 2. shared stale owner: A and B both judged the same dead claim stale; A wins the whole takeover before B takes the
 *    takeover guard, and B's compare-before-unlink must leave A's fresh claim alone.
 * 3. A runs while B holds the takeover guard, right before B unlinks the stale claim.
 * 4. an unreadable claim from this boot is busy (an older CLI's create in flight); one older than this boot is stale.
 * 5. a takeover guard left by a caller that died mid-takeover does not wedge `awaitJob`.
 */
import assert from 'node:assert/strict'
import fs from 'node:fs'
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const JOB = 'lab-a'
const DEAD_PID = 0x3fffffff // above any Linux pid_max: process.kill(pid, 0) -> ESRCH

interface JobPoll {
  kind: string
}
interface BackgroundJobModule {
  awaitJob(
    ctx: { now: () => number; sleep: (ms: number) => Promise<void> },
    home: string,
    name: string,
    task: object,
    options: {
      spawnJob: () => Promise<number>
      deadline: number
      yieldOn: () => boolean
      keep: () => boolean
      onRunning: 'report' | 'wait'
    },
  ): Promise<JobPoll>
}
const loadBackgroundJob = async (): Promise<BackgroundJobModule> =>
  (await import(
    pathToFileURL(join(ROOT, 'packages/cli/src/background-job.mjs')).href
  )) as BackgroundJobModule

function freshHome(t: TestContext): { home: string; claimFile: string } {
  const home = mkdtempSync(join(tmpdir(), 'kovo-job-claim-race-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  mkdirSync(join(home, 'run'), { recursive: true, mode: 0o700 })
  return { home, claimFile: join(home, 'run', `${JOB}.claim`) }
}

const deadClaim = () =>
  `${JSON.stringify({ pid: DEAD_PID, step: null, startedAt: new Date(0).toISOString() })}\n`

/** One `awaitJob` caller on a fake clock; every caller shares the spawn counter. */
function jobCaller(mod: BackgroundJobModule, home: string, spawns: { count: number }) {
  return () => {
    let offset = 0
    const base = Date.now()
    const ctx = {
      now: () => base + offset,
      sleep: async (ms: number) => {
        offset += ms
      },
    }
    return mod.awaitJob(
      ctx,
      home,
      JOB,
      { app: 'app-a' },
      {
        spawnJob: async () => {
          spawns.count += 1
          return process.pid // alive: the spawned job stays `running`
        },
        deadline: ctx.now(),
        yieldOn: () => false,
        keep: () => true,
        onRunning: 'wait',
      },
    )
  }
}

type FsKey = 'linkSync' | 'unlinkSync'
/** Replace one builtin `fs` export for the duration of the test (ESM named imports see it via sync). */
function patchFs<K extends FsKey>(t: TestContext, key: K, impl: (typeof fs)[K]): (typeof fs)[K] {
  const original = fs[key]
  fs[key] = impl
  syncBuiltinESMExports()
  t.after(() => {
    fs[key] = original
    syncBuiltinESMExports()
  })
  return original
}

const runFiles = (home: string) => readdirSync(join(home, 'run')).sort()

test('job claim: a caller publishing its claim is not taken over, and the claim is never empty', async t => {
  const mod = await loadBackgroundJob()
  const { home, claimFile } = freshHome(t)
  const spawns = { count: 0 }
  const call = jobCaller(mod, home, spawns)
  let callerB: Promise<JobPoll> | null = null
  let seenInWindow: string | null = null
  const realLink = patchFs(t, 'linkSync', ((from: fs.PathLike, to: fs.PathLike) => {
    if (to === claimFile && callerB === null) {
      // Caller A: claim written, not yet linked -> caller B runs in this window.
      callerB = new Promise(() => {})
      callerB = call()
      seenInWindow = readFileSync(claimFile, 'utf8')
    }
    return realLink(from, to)
  }) as typeof fs.linkSync)

  const a = await call()
  assert.ok(callerB, 'caller B ran inside caller A publication window')
  const b = await (callerB as Promise<JobPoll>)
  assert.equal(
    JSON.parse(seenInWindow ?? '').pid,
    process.pid,
    'the published claim is always a whole record',
  )
  assert.equal(spawns.count, 1, 'exactly one job is started')
  assert.deepEqual([a.kind, b.kind], ['running', 'running'])
  assert.deepEqual(runFiles(home), [`${JOB}.json`], 'the claim and tmp files are removed')
})

test('job claim: two callers taking over the same stale claim never both start the job', async t => {
  const mod = await loadBackgroundJob()
  const { home, claimFile } = freshHome(t)
  writeFileSync(claimFile, deadClaim(), { mode: 0o600 })
  const spawns = { count: 0 }
  const call = jobCaller(mod, home, spawns)
  let callerA: Promise<JobPoll> | null = null
  let claimAfterA: string | null = null
  const realLink = patchFs(t, 'linkSync', ((from: fs.PathLike, to: fs.PathLike) => {
    if (String(to).startsWith(`${claimFile}.takeover-`) && callerA === null) {
      // Caller B judged the dead claim stale; caller A wins the whole takeover before B takes the guard.
      callerA = new Promise(() => {}) // non-null before the nested caller re-enters this patch
      callerA = call()
      claimAfterA = readFileSync(claimFile, 'utf8')
    }
    return realLink(from, to)
  }) as typeof fs.linkSync)

  const b = await call()
  assert.ok(callerA, 'caller A ran between caller B stale check and its takeover')
  const a = await (callerA as Promise<JobPoll>)
  assert.equal(JSON.parse(claimAfterA ?? '').pid, process.pid, 'caller A holds a fresh claim')
  assert.equal(spawns.count, 1, 'caller B leaves caller A claim alone and starts no second job')
  assert.deepEqual([a.kind, b.kind], ['running', 'running'])
  assert.deepEqual(runFiles(home), [`${JOB}.json`])
})

test('job claim: a caller arriving mid-takeover is busy, never a second starter', async t => {
  const mod = await loadBackgroundJob()
  const { home, claimFile } = freshHome(t)
  writeFileSync(claimFile, deadClaim(), { mode: 0o600 })
  const spawns = { count: 0 }
  const call = jobCaller(mod, home, spawns)
  let callerA: Promise<JobPoll> | null = null
  let spawnsInWindow = -1
  const realUnlink = patchFs(t, 'unlinkSync', ((path: fs.PathLike) => {
    if (path === claimFile && callerA === null) {
      // Caller B holds the takeover guard and is about to unlink the stale claim.
      callerA = new Promise(() => {})
      callerA = call()
      spawnsInWindow = spawns.count
    }
    return realUnlink(path)
  }) as typeof fs.unlinkSync)

  const b = await call()
  assert.ok(callerA, 'caller A ran inside caller B takeover')
  const a = await (callerA as Promise<JobPoll>)
  assert.equal(spawnsInWindow, 0, 'caller A sees the takeover guard as busy and starts nothing')
  assert.equal(spawns.count, 1, 'exactly one job is started')
  assert.deepEqual([a.kind, b.kind], ['running', 'running'])
  assert.deepEqual(runFiles(home), [`${JOB}.json`], 'the takeover guard and tmp files are removed')
})

test('job claim: an unreadable claim from this boot is busy; one older than this boot is stale', async t => {
  const mod = await loadBackgroundJob()
  const { home, claimFile } = freshHome(t)
  writeFileSync(claimFile, '', { mode: 0o600 })
  const spawns = { count: 0 }
  const call = jobCaller(mod, home, spawns)
  const busy = await call()
  assert.equal(busy.kind, 'running', 'the caller reports the in-flight start as progress')
  assert.equal(spawns.count, 0, 'an empty claim written now may be another create in flight')
  assert.equal(readFileSync(claimFile, 'utf8'), '', 'the in-flight claim is left alone')

  utimesSync(claimFile, new Date(0), new Date(0))
  await call()
  assert.equal(spawns.count, 1, 'an unreadable claim older than this boot is stale and taken over')
  assert.deepEqual(runFiles(home), [`${JOB}.json`])
})

test('job claim: a takeover guard left by a caller that died mid-takeover does not wedge awaitJob', async t => {
  const mod = await loadBackgroundJob()
  const { home, claimFile } = freshHome(t)
  writeFileSync(claimFile, deadClaim(), { mode: 0o600 })
  const ino = statSync(claimFile, { bigint: true }).ino
  writeFileSync(`${claimFile}.takeover-${ino}`, deadClaim(), { mode: 0o600 })
  const spawns = { count: 0 }
  const result = await jobCaller(mod, home, spawns)()
  assert.equal(result.kind, 'running')
  assert.equal(spawns.count, 1)
  assert.deepEqual(
    runFiles(home),
    [`${JOB}.json`],
    'stale claim, dead guard and tmp files are all removed',
  )
})
