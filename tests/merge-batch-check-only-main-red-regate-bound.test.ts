/**
 * Merge-train re-gate bound for a MAIN_RED verdict caused only by gate CHECKS (no failing test file).
 *
 * Scenario: a dated baseline expires on main, so every gate fails only a `static:` phase. settleFail sees
 * createMainRedClassifier's `withBaseChecks` red arm (`{ mainRed: true, tests: [] }`) and settles every member
 * MAIN_RED. The post-run lock step reads `mainRed.redOn(base)`, which lists the TEST memo only, so no
 * `main-red.lock` is stamped. MAIN_RED is a NEUTRAL status: the queue re-queues the ticket with its attempt
 * refunded, and drainRollingTrain (no red lock, dequeued > 0) claims and re-gates it again with no bound.
 *
 * Correct behavior asserted: a check-only MAIN_RED either locks main (the drain then stops: BLOCKED_RED_LOCK,
 * and red-revert / fix-forward can start) or bounds the free re-queues. Clean twin: a static check that PASSES
 * on base is branch blame (GATE_FAILED), never MAIN_RED and never a lock. The same verdict of a typecheck, and of a base
 * re-run that never ran, is at the end.
 * Hermetic: real runMergeBatch over a temp git repo, fake gate and base re-runs (no network, no LLM).
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const mb = await import(pathToFileURL(join(ROOT, 'scripts', 'merge-batch.mjs')).href)
const { RETRY_BUDGET } = await import(
  pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-infra-verdict.mts')).href
)
const q = {
  ...(await import(pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-settlement.mts')).href)),
  ...(await import(
    pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-queue-store.mts')).href
  )),
  ...(await import(pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')).href)),
  ...(await import(
    pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-queue-store.mts')).href
  )),
}

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'regate',
  GIT_AUTHOR_EMAIL: 'regate@test.local',
  GIT_COMMITTER_NAME: 'regate',
  GIT_COMMITTER_EMAIL: 'regate@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
const BRANCH = 'feat-a'
const PHASE = 'static: unwired-ratchet'
/** Generous ceiling: a bounded re-queue (or a lock) settles far below it; an unbounded refund never does. */
const CYCLE_CEILING = 4 * q.MAX_ATTEMPTS + 4

function setup(t: TestContext) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-chkred-repo-'))
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-chkred-state-'))
  t.after(() => {
    rmSync(repo, { recursive: true, force: true })
    rmSync(stateDir, { recursive: true, force: true })
  })
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  mkdirSync(join(repo, 'src'), { recursive: true })
  writeFileSync(join(repo, 'src/lib.ts'), 'export const v = 1\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  git('checkout', '-q', '-b', BRANCH, 'main')
  writeFileSync(join(repo, `${BRANCH}.md`), `${BRANCH}\n`)
  git('add', '-A')
  git('commit', '-q', '-m', BRANCH)
  const sha = git('rev-parse', 'HEAD')
  git('checkout', '-q', 'main')
  const queueFile = join(stateDir, 'merge-train-queue.json')
  return { repo, stateDir, sha, queueFile, lockFile: join(stateDir, 'main-red.lock') }
}

/** One merge-batch run whose gate fails ONLY the static phase (no failing test file named). */
async function runOnce(
  env: ReturnType<typeof setup>,
  baseRed: boolean | 'unplaced',
  log = `worker-gate: FAILED_PHASES=${PHASE}\n`,
) {
  let gates = 0
  const asked: string[] = []
  const gate = async () => {
    gates += 1
    const logPath = join(env.stateDir, `gate-${Date.now()}-${gates}.log`)
    writeFileSync(logPath, log)
    return { ok: false, logPath }
  }
  const realWrite = process.stderr.write
  process.stderr.write = (() => true) as typeof process.stderr.write
  try {
    const s = await mb.runMergeBatch(
      {
        repo: env.repo,
        branches: [BRANCH],
        base: 'main',
        remoteGate: 'off',
        stateDir: env.stateDir,
        opusReview: false,
      },
      {
        gate,
        kernelReview: () => ({ ok: true }),
        landingChecks: async () => ({ ok: true, reason: '' }),
        skipSync: true,
        rerunOnBase: async () => ({ kind: 'conclusive', value: {} }),
        rerunChecksOnBase: async ({ phases }: { phases: readonly string[] }) => {
          asked.push(...phases)
          return baseRed === 'unplaced'
            ? { kind: 'inconclusive', fault: 'unplaced', detail: 'no node' }
            : { kind: 'conclusive', value: { failing: new Map(phases.map(p => [p, baseRed])) } }
        },
      },
    )
    return { s, gates, asked }
  } finally {
    process.stderr.write = realWrite
  }
}

const statusOf = (s: { results: { branch: string; status: string }[] }) =>
  s.results.find(r => r.branch === BRANCH)?.status

test('a check-only MAIN_RED stamps main-red.lock (else nothing stops the drain re-gating it)', async t => {
  const env = setup(t)
  const { s } = await runOnce(env, true)
  assert.equal(statusOf(s), 'MAIN_RED', 'precondition: the base-red static check settles MAIN_RED')
  assert.ok(
    existsSync(env.lockFile),
    'MAIN_RED settled from gate checks alone but no main-red.lock was written (redOn reads the test memo only)',
  )
})

test('a check-only MAIN_RED head is not re-claimed and re-gated forever by the train', async t => {
  const env = setup(t)
  q.enqueueBranch({ branch: BRANCH, sha: env.sha }, { file: env.queueFile })
  let cycles = 0
  let gates = 0
  // drainRollingTrain's loop: stop on a red lock, stop when nothing is claimable, else claim -> gate -> settle.
  while (cycles < CYCLE_CEILING && !existsSync(env.lockFile)) {
    const claimed = q.dequeueReadyBatch({ file: env.queueFile, soloSlots: 4 })
    if (!claimed.length) break
    cycles += 1
    const r = await runOnce(env, true)
    gates += r.gates
    q.applyBatchResults(claimed, r.s.results, { file: env.queueFile, mainSha: env.sha })
  }
  const e = q.readQueue(env.queueFile).entries.find((x: { branch: string }) => x.branch === BRANCH)
  assert.ok(
    existsSync(env.lockFile) || e.state !== 'queued',
    `after ${cycles} cycles (${gates} full gates) the check-only MAIN_RED ticket is still queued ` +
      `(attempts=${e.attempts}, status=${e.status}) and no main-red.lock stops the drain`,
  )
})

test('clean twin: a static check passing on base is branch blame (GATE_FAILED), never a lock', async t => {
  const env = setup(t)
  const { s } = await runOnce(env, false)
  assert.equal(statusOf(s), 'GATE_FAILED')
  assert.ok(!existsSync(env.lockFile), 'a branch-caused check failure never locks main')
})

test('a base re-run no node took is charged to no head, however often it repeats', async t => {
  const env = setup(t)
  q.enqueueBranch({ branch: BRANCH, sha: env.sha }, { file: env.queueFile })
  for (let i = 0; i <= RETRY_BUDGET; i += 1) {
    const claimed = q.dequeueReadyBatch({ file: env.queueFile, soloSlots: 4 })
    assert.equal(claimed.length, 1, `cycle ${i}: still queued`)
    const { s } = await runOnce(env, 'unplaced')
    assert.equal(statusOf(s), 'GATE_UNAVAILABLE')
    q.applyBatchResults(claimed, s.results, { file: env.queueFile, mainSha: env.sha })
  }
  const e = q.readQueue(env.queueFile).entries.find((x: { branch: string }) => x.branch === BRANCH)
  assert.equal(e.state, 'queued', JSON.stringify(e))
})

const tscLog = (file: string) =>
  `== typecheck\n${file}(1,14): error TS2322: Type 'number' is not assignable.\n\n` +
  `== phase summary\nworker-gate: FAILED_PHASES=typecheck\n`

test("type errors in a line the ticket never changed: main's own lock main, else the ticket's", async t => {
  const red = setup(t)
  const onRed = await runOnce(red, true, tscLog('src/lib.ts'))
  assert.equal(statusOf(onRed.s), 'MAIN_RED')
  assert.ok(existsSync(red.lockFile), 'a main that fails its own typecheck is locked')

  const green = setup(t)
  const onGreen = await runOnce(green, false, tscLog('src/lib.ts'))
  assert.deepEqual([statusOf(onGreen.s), onGreen.asked], ['GATE_FAILED', ['typecheck']])
  assert.ok(!existsSync(green.lockFile))
})

test('type errors in a line the ticket wrote are its own: main is never asked', async t => {
  const env = setup(t)
  const { s, asked } = await runOnce(env, true, tscLog(`${BRANCH}.md`))
  assert.deepEqual([statusOf(s), asked], ['GATE_FAILED', []])
})
