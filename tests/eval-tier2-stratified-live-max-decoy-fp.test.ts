import assert from 'node:assert/strict'
import { join } from 'node:path'
import { test } from 'node:test'
import {
  runStratifiedTrials,
  shuffleWithSeed,
} from '../scripts/lib/tier2-stratified-live-runner.mts'
import { spawnAsync } from './helpers/spawn-async.ts'

test('the seeded shuffle preserves every trial and mixes apps and strata', () => {
  const apps = ['app-a', 'app-b', 'app-c']
  const strata = ['open', 'write', 'violation']
  const jobsPerApp = 12
  const jobs = Object.freeze(
    apps.flatMap(app =>
      Array.from({ length: jobsPerApp }, (_, index) => ({
        id: `${app}-${index}`,
        app,
        stratum: strata[Math.floor(index / 4)],
      })),
    ),
  )
  const first = shuffleWithSeed(jobs, 42)
  assert.deepEqual(first, shuffleWithSeed(jobs, 42))
  assert.notDeepEqual(first, shuffleWithSeed(jobs, 43))
  assert.deepEqual(
    first.toSorted((a, b) => jobs.indexOf(a) - jobs.indexOf(b)),
    jobs,
  )
  for (let offset = 0; offset < first.length; offset += jobsPerApp) {
    const batch = first.slice(offset, offset + jobsPerApp)
    assert.deepEqual([...new Set(batch.map(job => job.app))].sort(), apps)
    assert.deepEqual([...new Set(batch.map(job => job.stratum))].sort(), strata.toSorted())
  }
})

test('the second decoy conviction stops the queue and drains all started trials', async () => {
  const jobs = Array.from({ length: 30 }, (_, id) => ({ id, isDecoy: id < 2 }))
  const first = Promise.withResolvers<void>()
  const second = Promise.withResolvers<void>()
  const fifthStarted = Promise.withResolvers<void>()
  const started: number[] = []
  const aborted: number[] = []
  const cleaned: number[] = []
  const saved: number[] = []
  const pending = runStratifiedTrials(
    jobs,
    async ({ id }, signal) => {
      started.push(id)
      try {
        if (id === 0) await first.promise
        else if (id === 1) await second.promise
        else
          await new Promise<never>((_, reject) => {
            signal.addEventListener(
              'abort',
              () => {
                aborted.push(id)
                reject(id === 2 ? new DOMException('Aborted', 'AbortError') : signal.reason)
              },
              { once: true },
            )
            if (id === 4) fifthStarted.resolve()
          })
        return { id, outcome: 'convicted' as const }
      } finally {
        cleaned.push(id)
      }
    },
    {
      concurrency: 4,
      maxDecoyFp: 1,
      wallSignal: new AbortController().signal,
      onSettled: job => {
        saved.push(job.id)
      },
    },
  )
  assert.deepEqual(started, [0, 1, 2, 3])
  first.resolve()
  await fifthStarted.promise
  second.resolve()
  const result = await pending
  assert.deepEqual(started, [0, 1, 2, 3, 4])
  assert.deepEqual(aborted, [2, 3, 4])
  assert.deepEqual(
    cleaned.toSorted((a, b) => a - b),
    started,
  )
  assert.deepEqual(saved, [0, 1])
  assert.deepEqual(result, {
    trials: [
      { id: 0, outcome: 'convicted' },
      { id: 1, outcome: 'convicted' },
    ],
    abortedEarly: true,
    abortReason: 'Open-decoy convictions exceeded --max-decoy-fp 1',
    settledTrialCount: 2,
    totalTrialCount: 30,
    settledDecoyConvictions: 2,
  })
})

test('zero stops on the first decoy conviction and leaves other outcomes out of the count', async () => {
  const jobs = [
    { isDecoy: false, outcome: 'convicted' },
    { isDecoy: true, outcome: 'held_medium' },
    { isDecoy: true, outcome: 'convicted' },
    { isDecoy: true, outcome: 'convicted' },
  ] as const
  const run = (maxDecoyFp?: number) =>
    runStratifiedTrials(jobs, async job => job, {
      concurrency: 1,
      wallSignal: new AbortController().signal,
      maxDecoyFp,
    })
  const early = await run(0)
  assert.equal(early.abortedEarly, true)
  assert.deepEqual(early.trials, jobs.slice(0, 3))
  assert.equal(early.settledDecoyConvictions, 1)
  const full = await run()
  assert.equal(full.abortedEarly, false)
  assert.equal(full.abortReason, null)
  assert.deepEqual(full.trials, jobs)
  assert.equal(full.settledDecoyConvictions, 2)
})

test('the real CLI accepts zero with a seed and rejects invalid thresholds offline', async t => {
  const root = join(import.meta.dirname, '..')
  const dry = (...args: string[]) =>
    spawnAsync(
      t,
      process.execPath,
      ['scripts/eval-tier2-stratified-live.mts', '--dry-run', ...args],
      { cwd: root, signal: t.signal },
    )
  const [valid, ...invalid] = await Promise.all([
    dry('--max-decoy-fp', '0', '--shuffle-seed', '42'),
    dry('--max-decoy-fp', '-1'),
    dry('--max-decoy-fp', 'abc'),
  ])
  assert.equal(valid!.status, 0, valid!.stderr)
  assert.match(valid!.stdout, /dry run OK/)
  for (const result of invalid) assert.deepEqual([result.status, result.stdout], [2, ''])
})
