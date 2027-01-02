/**
 * QA bug-hunt p4 guard: held-out seeds executed under the `'smoke'` HMAC domain are recorded in the
 * exposure registry, so a later `--certify --seeds` reuse of an exposed smoke seed is refused and a
 * certify draw never re-issues it.
 */
// @watches-folder: it watches the state folder to see the lock of a running process
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, watch, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  defaultExposedSeedsPath,
  drawUnburnedHeldoutSeedsWithMeta,
  loadExposedSeedState,
} from '../scripts/bench-ledger.ts'
import { parseMatrixArgs } from '../scripts/benchmark-agentic-matrix.ts'
import { parseRealisticArgs } from '../scripts/benchmark-realistic-args.ts'
import { withFileLock } from '../scripts/lib/file-lock.mts'
import { recordMatrixSeedExposure } from '../scripts/lib/heldout-seed-exposure.ts'
import { spawnAsync, type SpawnAsyncResult } from './helpers/spawn-async.ts'

const REPO = resolve(fileURLToPath(new URL('..', import.meta.url)))

const env = { KOVO_RB_HELDOUT_SALT: 'synthetic-test-salt-0123456789ab' }

// Explicit registries union in the host-wide store: isolate it so this suite stays hermetic.
const hostStateDir = mkdtempSync(join(tmpdir(), 'heldout-smoke-host-'))
process.env.KOVO_BENCH_STATE_DIR = hostStateDir
after(() => rmSync(hostStateDir, { recursive: true, force: true }))

function withRegistry(run: (path: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), 'heldout-smoke-exposure-'))
  try {
    run(join(dir, 'exposed.json'))
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

test('smoke matrix draw records its seed under domain smoke; --certify --seeds reuse is refused', () => {
  withRegistry(registry => {
    const smoke = parseMatrixArgs(['--held-out', '--smoke', '--exposed-seeds', registry], env)
    assert.equal(smoke.heldoutDraw?.domain, 'smoke')
    assert.equal(smoke.seeds.length, 1)
    recordMatrixSeedExposure(smoke, 'smoke-run', 'deadbeef')

    const stored = JSON.parse(readFileSync(registry, 'utf8')) as {
      highestIndex: number
      records: { domain: string; seeds: number[] }[]
    }
    assert.deepEqual(
      stored.records.map(r => [r.domain, r.seeds]),
      [['smoke', smoke.seeds]],
    )
    assert.equal(stored.highestIndex, -1, 'smoke never advances the certify cursor')
    assert.ok(loadExposedSeedState(registry).exposedSeeds.has(smoke.seeds[0]!))

    const fresh = parseMatrixArgs(['--held-out', '--exposed-seeds', registry], env)
    assert.ok(!fresh.seeds.includes(smoke.seeds[0]!), 'certify draw skips the exposed smoke seed')

    const reuse = [smoke.seeds[0]!, ...fresh.seeds.slice(0, 2)].join(',')
    assert.throws(
      () => parseMatrixArgs(['--certify', '--seeds', reuse, '--exposed-seeds', registry], env),
      /--certify refuses held-out seeds already exposed by an earlier run/,
    )
  })
})

test('realistic child re-recording a verified smoke claim is a no-op after the parent record', () => {
  withRegistry(registry => {
    const smoke = parseMatrixArgs(['--held-out', '--smoke', '--exposed-seeds', registry], env)
    recordMatrixSeedExposure(smoke, 'parent-run', 'deadbeef')
    const draw = smoke.heldoutDraw!
    const child = parseRealisticArgs(
      [
        '--held-out',
        '--seeds',
        smoke.seeds.join(','),
        '--heldout-smoke-draw',
        `${draw.startIndex}:${draw.endIndex}`,
        '--exposed-seeds',
        registry,
      ],
      env,
    )
    recordMatrixSeedExposure(
      {
        seeds: child.seeds,
        certifying: false,
        heldoutDraw: { domain: 'smoke', ...child.heldoutSmokeDraw! },
        exposedSeedsPath: registry,
      },
      'child-run',
      'deadbeef',
    )
    assert.equal(loadExposedSeedState(registry).records.length, 1)
  })
})

test('c60: a fresh checkout never re-issues held-out seeds another checkout already drew as certifying', () => {
  const stateDir = mkdtempSync(join(tmpdir(), 'heldout-host-store-'))
  const checkoutA = mkdtempSync(join(tmpdir(), 'heldout-checkout-a-'))
  const checkoutB = mkdtempSync(join(tmpdir(), 'heldout-checkout-b-'))
  const prior = process.env.KOVO_BENCH_STATE_DIR
  process.env.KOVO_BENCH_STATE_DIR = stateDir
  try {
    const salt = env.KOVO_RB_HELDOUT_SALT
    const first = drawUnburnedHeldoutSeedsWithMeta(3, salt, undefined, checkoutA, {
      recordExposure: true,
      certificateId: 'checkout-a-cert',
    })
    assert.equal(first.startIndex, 0)
    assert.equal(defaultExposedSeedsPath().startsWith(stateDir), true)

    // Checkout B has no per-checkout registry or ledger: only the host-wide store carries history.
    const second = drawUnburnedHeldoutSeedsWithMeta(3, salt, undefined, checkoutB)
    assert.ok(second.startIndex > first.endIndex, 'fresh checkout resumes after the host cursor')
    assert.deepEqual(
      second.seeds.filter(seed => first.seeds.includes(seed)),
      [],
      'fresh checkout never re-issues an exposed certifying seed',
    )
    assert.ok(
      first.seeds.every(seed => loadExposedSeedState(undefined, checkoutB).exposedSeeds.has(seed)),
    )
  } finally {
    if (prior === undefined) delete process.env.KOVO_BENCH_STATE_DIR
    else process.env.KOVO_BENCH_STATE_DIR = prior
    for (const dir of [stateDir, checkoutA, checkoutB])
      rmSync(dir, { recursive: true, force: true })
  }
})

test('two concurrent --certify draws: the second record refuses the overlapping seeds', () => {
  withRegistry(registry => {
    // Both runs draw before either records (the race window): the draws are identical.
    const first = parseMatrixArgs(['--certify', '--exposed-seeds', registry], env)
    const second = parseMatrixArgs(['--certify', '--exposed-seeds', registry], env)
    assert.equal(first.heldoutDraw?.domain, 'certify')
    assert.deepEqual(second.seeds, first.seeds)

    recordMatrixSeedExposure(first, 'certify-run-a', 'deadbeef')
    assert.throws(
      () => recordMatrixSeedExposure(second, 'certify-run-b', 'deadbeef'),
      (err: Error) =>
        err.name === 'HeldoutSeedOverlapError' &&
        /already exposed by another run/.test(err.message),
    )
    const state = loadExposedSeedState(registry)
    assert.deepEqual(
      // The suite-wide host store also holds earlier tests' records: compare this test's runs only.
      state.records.map(r => r.certificateId).filter(id => id.startsWith('certify-run-')),
      ['certify-run-a'],
      'the refused run records nothing',
    )

    const third = parseMatrixArgs(['--certify', '--exposed-seeds', registry], env)
    assert.ok(
      third.seeds.every(s => !first.seeds.includes(s)),
      'a re-run draws fresh seeds',
    )
    recordMatrixSeedExposure(third, 'certify-run-c', 'deadbeef')
  })
})

/**
 * Two real matrix processes that both pass the unlocked parse-time exposure check before either one
 * records: the test holds the host store lock until each process is seen waiting on it (a contender
 * writes `<store>.lock.<pid>.*` side files). `--out-dir` is a plain file, so a process that gets past
 * the claim stops at EEXIST and no cell ever boots.
 */
async function raceMatrixRuns(t: TestContext, flags: readonly string[]) {
  const dir = mkdtempSync(join(tmpdir(), 'heldout-explicit-race-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const stateDir = join(dir, 'state')
  mkdirSync(stateDir)
  const outFile = join(dir, 'out-file')
  writeFileSync(outFile, '')
  const store = defaultExposedSeedsPath({ KOVO_BENCH_STATE_DIR: stateDir })
  const matrix = join(REPO, 'scripts/benchmark-agentic-matrix.ts')
  const argv = [matrix, ...flags, '--no-llm', '--no-ledger', '--out-dir', outFile]

  const lock = { staleMs: 60_000, timeoutMs: 30_000, retryMs: 25, label: 'test', busyCode: 'BUSY' }
  const runs = await withFileLock(
    store,
    async () => {
      const waiting = new Set<string>()
      const bothWaiting = Promise.withResolvers<void>()
      const watcher = watch(stateDir, (_event, name) => {
        const pid = /\.lock\.(\d+)\./.exec(name ?? '')?.[1]
        if (pid !== undefined && pid !== String(process.pid)) waiting.add(pid)
        if (waiting.size === 2) bothWaiting.resolve()
      })
      try {
        const spawned = [0, 1].map(() =>
          spawnAsync(t, process.execPath, argv, {
            cwd: REPO,
            env: { ...process.env, ...env, KOVO_BENCH_STATE_DIR: stateDir },
            signal: t.signal,
          }),
        )
        const early = Promise.race(spawned).then(r => {
          throw new Error(`a matrix run exited before reaching the store lock:\n${r.stderr}`)
        })
        await Promise.race([bothWaiting.promise, early])
        early.catch(() => {}) // once both wait on the lock, exiting is the expected outcome
        return { settled: Promise.all(spawned) }
      } finally {
        watcher.close()
      }
    },
    lock,
  )
  const results: SpawnAsyncResult[] = await runs.settled
  const stored = JSON.parse(readFileSync(store, 'utf8')) as { records: { seeds: number[] }[] }
  return {
    refused: results.filter(r => r.status === 2),
    passedClaim: results.filter(r => /EEXIST/.test(r.stderr)),
    recordedSeeds: stored.records.map(r => r.seeds),
  }
}

test('two concurrent --certify --seeds runs: one claims the seeds, the other stops naming them', async t => {
  const seeds = [1000201, 1000202, 1000203]
  const race = await raceMatrixRuns(t, ['--certify', '--seeds', seeds.join(',')])
  assert.equal(race.passedClaim.length, 1, 'exactly one run goes on to score the worlds')
  assert.equal(race.refused.length, 1)
  assert.match(
    race.refused[0]!.stderr,
    /held-out seed\(s\) 1000201,1000202,1000203 were already exposed by another run/,
  )
  assert.deepEqual(race.recordedSeeds, [seeds], 'the refused run records nothing')
})

test('two concurrent non-certifying --seeds runs both proceed and record the seeds once', async t => {
  const seeds = [1000301, 1000302]
  const race = await raceMatrixRuns(t, ['--held-out', '--seeds', seeds.join(',')])
  assert.equal(race.passedClaim.length, 2)
  assert.deepEqual(race.recordedSeeds, [seeds])
})
