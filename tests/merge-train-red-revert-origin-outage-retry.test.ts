/**
 * An origin outage while the red-revert publishes is no verdict on the red lock.
 *
 * merge-batch reports the revert `FF_FAILED` with wire `outcome: 'infra_fault'` when origin is unreachable, and
 * `FF_FAILED` with `outcome: 'violation'` when origin refuses the landing's content. Only the second is a verdict: the
 * first must be ledgered INFRA_RETRY and land once origin is back, never a FAIL_CLOSED that idles the train on the lock.
 * Real production deps (`defaultRedRevertDeps`) spawning the real merge-batch child (hermetic gate command) over a real
 * git repo and bare origin; only the bisect probes' base re-run, the green bound and the clock are faked.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, realpathSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { readLandingPushIncident } from '../scripts/lib/merge-batch-push-incident.mts'
import { conclusive } from '../scripts/lib/merge-infra-verdict.mts'
import {
  attemptRedRevert,
  defaultRedRevertDeps,
  type RedRevertDeps,
} from '../scripts/lib/merge-train-red-revert.mts'
import { PRIVATE_SOURCES } from './helpers/private-sources.ts'

const TEST_FILE = 'tests/x.test.ts'

// This file's own process: no inherited git / train settings, a fixed identity for the revert's own git calls.
for (const k of Object.keys(process.env)) if (/^(GIT|KOVO)_/.test(k)) delete process.env[k]
Object.assign(process.env, {
  KOVO_PRIVATE_SOURCES: PRIVATE_SOURCES,
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@example.invalid',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@example.invalid',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
})

/** The merge-batch child's env: a gate that passes, and every state path inside `root`. */
function gateEnv(root: string, stateDir: string) {
  const pool = join(root, 'pool.json')
  writeFileSync(pool, JSON.stringify({ nodes: [{ name: 'local', local: true }] }))
  return {
    ...process.env,
    KOVO_MERGE_BATCH_GATE_CMD: 'true',
    KOVO_NO_OPUS_REVIEW: '1',
    KOVO_STATE_DIR: stateDir,
    KOVO_GATE_STATE_DIR: stateDir,
    KOVO_TMPDIR: join(root, 'tmp'),
    KOVO_POOL_CONFIG: pool,
    KOVO_POOL_LEASES_PATH: join(root, 'leases.json'),
  }
}

/** `main` (also on origin) turned red by one landed ticket, its lock and queue. */
async function rig(t: TestContext) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'red-revert-origin-outage-')))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const stateDir = join(root, 'state')
  mkdirSync(stateDir)
  const repo = join(root, 'repo')
  const origin = join(root, 'origin.git')
  for (const d of ['tests', 'scripts']) mkdirSync(join(repo, d), { recursive: true })
  const git = (...args: string[]) =>
    execFileSync('git', args, { cwd: repo, encoding: 'utf8', stdio: 'pipe' }).trim()
  git('init', '-q', '-b', 'main')
  // The scoped runner merge-batch proves the lock's test with after a landing.
  writeFileSync(
    join(repo, 'scripts/run-fast-tests.sh'),
    `if grep -q broken ${TEST_FILE}; then echo "TEST_FAIL ${TEST_FILE}: 1 of 1 test(s) failed: case"; exit 1; fi\n` +
      `echo "PASS ${TEST_FILE}: 1 passed"\n`,
  )
  writeFileSync(join(repo, TEST_FILE), 'ok\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'green')
  const green = git('rev-parse', 'HEAD')
  git('checkout', '-q', '-b', 'agents/culprit')
  writeFileSync(join(repo, TEST_FILE), 'broken\n')
  git('commit', '-q', '-am', 'culprit change')
  const ticketHead = git('rev-parse', 'HEAD')
  git('checkout', '-q', 'main')
  git('merge', '-q', '--no-ff', '-m', 'Merge agents/culprit', 'agents/culprit')
  const red = git('rev-parse', 'HEAD')
  git('init', '-q', '--bare', '-b', 'main', origin)
  git('remote', 'add', 'origin', origin)
  git('push', '-q', 'origin', 'main')

  const queueFile = join(root, 'queue.json')
  const ticket = { branch: 'agents/culprit', sha: ticketHead, state: 'landed', landedSha: red }
  writeFileSync(
    queueFile,
    JSON.stringify({ schema: 'kovo.merge-train-queue/v1', updatedAt: null, entries: [ticket] }),
  )
  const lockFile = join(stateDir, 'main-red.lock')
  writeFileSync(
    lockFile,
    `source=merge_batch_main_red\nsha=${red}\nfailed_tests=${TEST_FILE}\nreason=red\n`,
  )

  const clock = { nowMs: Date.now() }
  const lines: string[] = []
  const signal = new AbortController().signal
  const production = await defaultRedRevertDeps(
    { repo, base: 'main', remoteGate: 'local', push: true },
    {
      lockFile,
      stateDir,
      queueFile,
      env: gateEnv(root, stateDir),
      acquireLock: () => ({ release() {} }),
      log: l => lines.push(l),
      abortSignal: signal,
    },
  )
  const deps: RedRevertDeps = {
    ...production, // runMergeBatch stays the production adapter over the real child
    greenBound: () => green,
    rerunOnBase: async req => {
      req.ranOn(req.scope.kind === 'any' ? 'h1' : 'h2')
      const failed: Record<string, readonly string[]> =
        git('show', `${req.baseSha}:${TEST_FILE}`) === 'broken' ? { [TEST_FILE]: ['case'] } : {}
      return conclusive(failed)
    },
    landingWait: {
      budgetMs: 0,
      pollMs: 1,
      nowMs: () => clock.nowMs,
      sleep: async () => {},
      signal,
    },
    now: () => new Date(clock.nowMs).toISOString(),
  }
  const originMain = () => git('--git-dir', origin, 'rev-parse', 'refs/heads/main')
  return { deps, git, red, origin, originMain, stateDir, lines, clock }
}

describe('red-revert publish refused by origin', { concurrency: true }, () => {
  test('attemptRedRevert: an origin outage at the push is retried and lands once origin is back', async t => {
    const { deps, git, red, origin, originMain, stateDir, lines, clock } = await rig(t)
    renameSync(origin, `${origin}.down`)
    const first = await attemptRedRevert(deps)
    const seen = `${JSON.stringify(first)}\n${lines.join('\n')}`
    // The scenario itself: the gate passed, and only the push hit an unreachable origin.
    assert.equal(readLandingPushIncident(stateDir)?.reason, 'transport', seen)
    assert.equal(git('rev-parse', 'main'), red, 'nothing landed')
    assert.ok(first !== null && first.outcome !== 'REVERTED', seen)
    assert.ok(
      lines.some(l => l.startsWith(`RED_REVERT_CULPRIT sha=${red.slice(0, 8)} `)),
      seen,
    )

    assert.equal(
      first.outcome,
      'INFRA_RETRY',
      `an origin outage is no verdict on the lock: ${seen}`,
    )

    renameSync(`${origin}.down`, origin)
    clock.nowMs += 61_000 // past the first retry's 60s backoff
    const second = await attemptRedRevert(deps)
    assert.equal(second?.outcome, 'REVERTED', `${JSON.stringify(second)}\n${lines.join('\n')}`)
    assert.equal(git('show', `${originMain()}:${TEST_FILE}`), 'ok', 'origin main is green again')
  })

  test('attemptRedRevert: a ref lock another git process holds is retried and lands once it is free', async t => {
    const { deps, git, red, originMain, lines, clock } = await rig(t)
    const busy = join(deps.repo, '.git/refs/notes/merge-gate.lock')
    mkdirSync(join(deps.repo, '.git/refs/notes'), { recursive: true })
    writeFileSync(busy, '')
    const first = await attemptRedRevert(deps)
    const seen = `${JSON.stringify(first)}\n${lines.join('\n')}`
    assert.equal(first?.outcome, 'INFRA_RETRY', seen)
    assert.match(seen, /FF_FAILED fault=setup/)
    assert.equal(git('rev-parse', 'main'), red, 'nothing landed')
    rmSync(busy)
    clock.nowMs += 61_000
    const second = await attemptRedRevert(deps)
    assert.equal(second?.outcome, 'REVERTED', `${JSON.stringify(second)}\n${lines.join('\n')}`)
    assert.equal(git('show', `${originMain()}:${TEST_FILE}`), 'ok')
  })

  test('attemptRedRevert: a landing whose content origin refuses stays a FAIL_CLOSED verdict', async t => {
    const { deps, red, origin, originMain, stateDir, lines, clock } = await rig(t)
    writeFileSync(join(origin, 'hooks', 'pre-receive'), '#!/bin/sh\necho declined >&2\nexit 1\n', {
      mode: 0o755,
    })
    const rec = await attemptRedRevert(deps)
    const seen = `${JSON.stringify(rec)}\n${lines.join('\n')}`
    assert.equal(readLandingPushIncident(stateDir)?.reason, 'push_protection', seen)
    assert.equal(rec?.outcome, 'FAIL_CLOSED', seen)
    assert.equal(originMain(), red)
    clock.nowMs += 61_000
    assert.equal(await attemptRedRevert(deps), null, 'a verdict on the lock is never re-attempted')
  })
})
