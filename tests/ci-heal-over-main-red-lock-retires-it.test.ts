/**
 * A CI heal that lands over a `source=merge_batch_main_red` lock leaves main green, so the lock must not outlive it:
 * main moved, so the lock owes a proof on the new head, and the merge train's next red-lock wake runs it.
 * Otherwise every normal ticket stays blocked behind a lock on a main that already passes what the lock names.
 *   - the heal repairs the test the lock names, the gate passes, main is pushed: after one red-lock wake (the standing
 *     consumer's order: fix-forward lane, then red-revert lane) the lock is gone;
 *   - also when the red-revert lane already settled that lock before the heal landed (it judges a lock once);
 *   - clean twin: the heal does not repair that test, the gate rejects it: main does not move and the lock stays;
 *   - a lock another writer stamped meanwhile stays, and a train ledger that cannot be written never fails the heal;
 *   - a heal that finds the repair already on main (HEAL_ALREADY_ON_MAIN) lands nothing, and the lock clears all the same;
 *   - a repair pushed past the train: also when the red-revert lane found it (`head_healed`).
 * Real processes: scripts/ci-auto-heal.mjs --heal and the real scripts/merge-stream.sh over a temp repo with a bare
 * origin. Stubbed: `gh`, the heal worker dispatch, and the gate command (the repo's own one-test runner). The wake runs
 * the real lane functions in process; only their base re-run is faked (it reads the test file at the probed commit).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, rmSync, rmdirSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { readRedLock } from '../scripts/lib/main-red-lock-ownership.mts'
import { clearProvenRedLock, lastRedLockProof } from '../scripts/lib/main-red-lock-proof.mts'
import { type RerunOnBase, writeMainRedLock } from '../scripts/lib/merge-batch-main-red.mts'
import { conclusive } from '../scripts/lib/merge-infra-verdict.mts'
import { attemptRedFixForward } from '../scripts/lib/merge-train-red-fix-forward.mts'
import { readRedRevertRecord } from '../scripts/lib/merge-train-red-revert-record.mts'
import type { ClearProvenLock } from '../scripts/lib/merge-train-red-revert-landing.mts'
import { attemptRedRevert } from '../scripts/lib/merge-train-red-revert.mts'
import { formatNoCommitsLine } from '../scripts/lib/no-commits-outcome.mts'
import { markLanded } from '../scripts/lib/merge-train-settlement.mts'
import { enqueueBranch } from '../scripts/lib/merge-train-queue-store.mts'
import { PRIVATE_SOURCES } from './helpers/private-sources.ts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'

const SCRIPTS = join(import.meta.dirname, '..', 'scripts')
const RUN_ID = 50377221448
const HEAL_BRANCH = `agents/ci-heal-${RUN_ID}`
const RED_TEST = 'tests/x.test.ts'
const RUNNER = 'scripts/run-fast-tests.sh'

/** main: green -> a ticketed landing that broke RED_TEST (locked). The heal branch writes `healFile`. */
function setup(t: TestContext, healFile: string, checks: readonly string[] = []) {
  const root = mkdtempSync(join(tmpdir(), 'ci-heal-red-lock-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const state = seedThisHostTrainRecord(join(root, 'state'))
  const inherited = Object.entries(process.env).filter(([k]) => !/^(KOVO|GIT)_/.test(k))
  const env: NodeJS.ProcessEnv = {
    ...Object.fromEntries(inherited),
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_AUTHOR_NAME: 't',
    GIT_AUTHOR_EMAIL: 't@example.invalid',
    GIT_COMMITTER_NAME: 't',
    GIT_COMMITTER_EMAIL: 't@example.invalid',
    KOVO_GH_BIN: join(root, 'fake-gh'),
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_CI_HEAL_STATE_DIR: state,
    KOVO_CI_HEAL_PROMPT_DIR: join(root, 'prompts'),
    KOVO_COMPUTE_POOL: JSON.stringify({ nodes: ['local'] }),
    KOVO_POOL_OFF: '1',
    KOVO_MERGE_LOCK_DIR: join(state, 'merge.lock'),
    KOVO_MERGE_LOCK_WAIT_SEC: '5',
    KOVO_MERGE_WARM_SLOTS: '0',
    KOVO_NO_REMOTE_SYNC: '1',
    KOVO_PRIVATE_SOURCES: PRIVATE_SOURCES,
    KOVO_TSC_CACHE_FILE: join(state, 'seed.tsbuildinfo'),
  }
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, env, encoding: 'utf8' })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (file: string, body: string) => {
    writeFileSync(join(repo, file), body)
    git('add', '-A')
    git('commit', '-q', '-m', `write ${file}`)
    return git('rev-parse', 'HEAD')
  }
  for (const d of ['scripts/lib', 'tests']) mkdirSync(join(repo, d), { recursive: true })
  git('init', '-q', '-b', 'main')
  git('config', 'user.name', 't') // the train's own commits run without this helper's env, and a gate worker has no identity
  git('config', 'user.email', 't@example.invalid')
  writeFileSync(join(repo, 'scripts/kovo-dispatch.mjs'), '') // the heal worker: its branch is already committed
  writeFileSync(
    join(repo, 'scripts/kernel-manifest.json'),
    JSON.stringify({ files: ['src/server/kernel/k.ts'] }),
  )
  writeFileSync(
    join(repo, RUNNER),
    `if grep -q broken ${RED_TEST}; then echo "TEST_FAIL ${RED_TEST}: 1 of 1 test(s) failed: case"; exit 1; fi\n` +
      `echo "PASS ${RED_TEST}: 1 passed"\n`,
  )
  // The real merge-stream.sh with the heal's own argv; only the gate command and the review lane are hermetic.
  writeFileSync(
    join(repo, 'scripts/merge-stream.sh'),
    `exec bash '${join(SCRIPTS, 'merge-stream.sh')}' "$@" --skip-kernel-review --gate-cmd 'bash ${RUNNER}'\n`,
  )
  const green = commit(RED_TEST, 'ok\n')
  git('checkout', '-q', '-b', 'agents/culprit')
  const culprit = commit(RED_TEST, 'broken\n')
  git('checkout', '-q', 'main')
  git('merge', '-q', '--no-ff', '--no-edit', 'agents/culprit')
  const red = git('rev-parse', 'main')
  for (const branch of [HEAL_BRANCH, `${HEAL_BRANCH}-owned`]) {
    git('checkout', '-q', '-b', branch, 'main')
    commit(healFile, 'repaired\n')
  }
  git('checkout', '-q', 'main')
  git('init', '-q', '--bare', '-b', 'main', join(root, 'origin.git'))
  git('remote', 'add', 'origin', join(root, 'origin.git'))
  git('push', '-q', 'origin', 'main')

  const queueFile = join(state, 'merge-train-queue.json')
  enqueueBranch(
    { branch: 'agents/culprit', sha: culprit, priority: 'normal', nonKernel: true },
    { file: queueFile, repo },
  )
  assert.equal(markLanded('agents/culprit', culprit, { file: queueFile, landedSha: red }), true)

  const lockFile = join(state, 'main-red.lock')
  const at = new Date().toISOString()
  writeMainRedLock(lockFile, { base: 'main', baseSha: red, tests: [RED_TEST], checks, at })

  const run = {
    databaseId: RUN_ID,
    headSha: red,
    status: 'completed',
    conclusion: 'failure',
    createdAt: '2026-12-18T20:08:00Z',
    url: `https://example.invalid/runs/${RUN_ID}`,
    attempt: 1,
  }
  const steps = [{ name: 'Run tests', conclusion: 'failure' }]
  const replies = {
    list: JSON.stringify([run]),
    jobs: JSON.stringify({ jobs: [{ name: 'test', conclusion: 'failure', steps }] }),
    '--log-failed': 'test\tRun tests\t2026-12-18T20:09:00.000Z error: case failed\n',
  }
  writeFileSync(
    join(root, 'fake-gh'),
    `#!${process.execPath}\nconst replies = ${JSON.stringify(replies)}\n` +
      "const key = process.argv[3] === 'list' ? 'list' : process.argv.at(-1)\n" +
      'if (!(key in replies)) process.exit(1)\nprocess.stdout.write(replies[key])\n',
    { mode: 0o755 },
  )
  return { repo, state, env, git, green, red, queueFile, lockFile }
}
type Env = ReturnType<typeof setup>

function heal(e: Env) {
  const argv = ['--root', e.repo, '--heal', '--max-attempts', '1', '--json']
  const r = spawnSync(process.execPath, [join(SCRIPTS, 'ci-auto-heal.mjs'), ...argv], {
    cwd: e.repo,
    env: e.env,
    encoding: 'utf8',
    timeout: 60_000,
  })
  const json = JSON.parse(r.stdout.trim().split('\n').at(-1) || '{}') as { status?: string }
  return { status: json.status, ctx: `exit=${r.status}\n${r.stdout}\n${r.stderr}` }
}

/** One red-lock wake of the standing consumer (merge-queue-consumer.mts): fix-forward lane, then red-revert lane. */
async function redLockWake(
  e: Env,
  redCheck: string | null = null,
  lanes: 'both' | 'revert' = 'both',
): Promise<string[]> {
  const lines: string[] = []
  const log = (l: string) => void lines.push(l)
  const now = () => new Date(Date.now() + 3_600_000).toISOString() // past any owed proof's backoff
  const rerunOnBase: RerunOnBase = async r =>
    conclusive(
      Object.fromEntries(
        r.files
          .filter(f => e.git('show', `${r.baseSha}:${f}`) === 'broken')
          .map(f => [f, ['case']]),
      ),
    )
  const rerunChecksOnBase = async () =>
    conclusive({ failing: new Map<string, boolean>(redCheck === null ? [] : [[redCheck, true]]) })
  const { repo, lockFile, queueFile } = e
  const clearProvenLock: ClearProvenLock = (owns, sha) =>
    clearProvenRedLock({ repo, lockFile, rerunOnBase, rerunChecksOnBase, say: log, now }, sha, owns)
  const signal = new AbortController().signal
  const shared = {
    ...{ repo, base: 'main', push: true, lockFile, stateDir: e.state, queueFile, log, now },
    acquireLock: () => ({ release() {} }),
    clearProvenLock,
  }
  if (lanes === 'both')
    await attemptRedFixForward({
      ...shared,
      abortSignal: signal,
      runMergeBatch: async () => assert.fail('no emergency ticket is queued'),
    })
  if (!existsSync(lockFile)) return lines
  await attemptRedRevert({
    ...shared,
    greenBound: () => e.green,
    rerunOnBase,
    runMergeBatch: async () => ({
      ...{ verdict: 'reported', status: 'GATE_FAILED', sha: '', note: 'not landed here' },
      fault: null,
    }),
    landingWait: { budgetMs: 0, pollMs: 1, nowMs: Date.now, sleep: async () => {}, signal },
  })
  return lines
}

describe('a CI heal over a merge_batch_main_red lock', { concurrency: true }, () => {
  test('whose push could not be checked for private content is not dispatched and spends no attempt', async t => {
    const e = setup(t, RED_TEST)
    e.env.KOVO_PRIVATE_SOURCES = join(e.state, 'none.json')
    for (let tick = 0; tick < 3; tick++) {
      const r = heal(e)
      assert.equal(r.status, 'HEAL_DEFERRED', r.ctx)
      assert.match(r.ctx, /private content not checked/)
    }
    assert.equal(e.git('rev-parse', 'main'), e.red, 'main did not move')
    e.env.KOVO_PRIVATE_SOURCES = PRIVATE_SOURCES
    const healed = heal(e)
    assert.equal(healed.status, 'HEALED', `its one attempt is still there: ${healed.ctx}`)
  })

  test('that lands the repair retires the lock: at the landing, or by the next red-lock wake', async t => {
    const e = setup(t, RED_TEST)
    const token = readRedLock(e.lockFile)?.token
    const r = heal(e)
    assert.equal(r.status, 'HEALED', r.ctx)
    const head = e.git('rev-parse', 'main')
    assert.notEqual(head, e.red, 'the heal landed')
    assert.equal(e.git('ls-remote', 'origin', 'refs/heads/main').split('\t')[0], head, 'and pushed')
    assert.equal(e.git('show', `main:${RED_TEST}`), 'repaired', 'main passes what the lock names')

    const lines = await redLockWake(e)
    const revert = readRedRevertRecord(e.state)
    assert.notEqual(
      readRedLock(e.lockFile)?.token,
      token,
      `main-red.lock outlived the heal that repaired main; red-revert=${JSON.stringify(revert)}\n${lines.join('\n')}`,
    )
  })

  test('clean twin: a heal that leaves the named test failing never lands and never retires the lock', async t => {
    const e = setup(t, 'other.txt')
    const token = readRedLock(e.lockFile)?.token
    const r = heal(e)
    assert.equal(r.status, 'COORDINATOR_ESCALATE', r.ctx)
    assert.equal(e.git('rev-parse', 'main'), e.red, 'main did not move')
    await redLockWake(e)
    assert.equal(readRedLock(e.lockFile)?.token, token, 'main is still red: the lock stays')
  })

  test('retires it also when the red-revert lane had already settled that lock', async t => {
    const e = setup(t, RED_TEST)
    await redLockWake(e) // before the heal: the revert is built, its gate refuses it, the lock's one attempt is spent
    const settled = readRedRevertRecord(e.state)
    assert.equal(
      settled?.outcome === 'FAIL_CLOSED' && settled.reason,
      'land_failed',
      JSON.stringify(settled),
    )
    assert.ok(readRedLock(e.lockFile))
    const r = heal(e)
    assert.equal(r.status, 'HEALED', r.ctx)
    const lock = readRedLock(e.lockFile)
    assert.ok(lock, 'the heal itself never clears the lock')
    assert.equal(lastRedLockProof(e.lockFile, lock)?.sha, e.red, 'proven red before the heal only')
    const lines = await redLockWake(e)
    assert.equal(readRedLock(e.lockFile), null, lines.join('\n'))
    const head = e.git('rev-parse', 'main').slice(0, 12)
    assert.match(lines.join('\n'), new RegExp(`RED_LOCK_PROVE .*head=${head}`))
  })

  test('a lock another writer stamped before the push ended owes no proof and stays', async t => {
    const e = setup(t, RED_TEST)
    const hold = 'reason=operator hold\nlocked_at=2026-12-29T00:00:00Z\n'
    const stamp = `node '${join(SCRIPTS, 'lib/main-red-lock-ownership.mts')}' hold --file '${e.lockFile}'`
    mkdirSync(join(e.repo, '.git/hooks'), { recursive: true })
    writeFileSync(
      join(e.repo, '.git/hooks/pre-push'),
      `#!/bin/sh\nprintf '${hold.replaceAll('\n', '\\n')}' | ${stamp.replace('node', `'${process.execPath}'`)}\n`,
      { mode: 0o755 },
    )
    const r = heal(e)
    assert.equal(r.status, 'HEALED', r.ctx)
    const lock = readRedLock(e.lockFile)
    assert.match(lock?.text ?? '', /operator hold/, r.ctx)
    await redLockWake(e)
    assert.equal(existsSync(join(e.state, 'main-red-proof.json')), false, r.ctx)
    assert.equal(readRedLock(e.lockFile)?.token, lock?.token)
  })

  test('a proof that cannot be recorded never fails the heal, is not run unpaced, and clears once it can', async t => {
    const e = setup(t, RED_TEST)
    mkdirSync(join(e.state, 'main-red-proof.json')) // the atomic rename onto a directory fails
    const r = heal(e)
    assert.equal(r.status, 'HEALED', r.ctx)
    assert.match(
      (await redLockWake(e)).join('\n'),
      /RED_LOCK_PROVE_FAILED|RED_LOCK_KEPT .*reason=fault/,
    )
    assert.ok(readRedLock(e.lockFile))
    rmdirSync(join(e.state, 'main-red-proof.json'))
    const lines = await redLockWake(e)
    assert.equal(readRedLock(e.lockFile), null, lines.join('\n'))
  })

  test('HEAL_ALREADY_ON_MAIN over the lock: nothing lands, and the next red-lock wake clears it', async t => {
    const e = setup(t, RED_TEST)
    await redLockWake(e) // the lock's one revert attempt is spent on the red main
    assert.ok(readRedLock(e.lockFile))
    e.git('merge', '-q', '--ff-only', HEAL_BRANCH) // the same repair lands first, by hand
    const stream = HEAL_BRANCH.replace('agents/', '')
    const proof = formatNoCommitsLine(stream, {
      kind: 'already_on_main',
      verifiedBy: 'cited_ancestor_and_deliverable',
      citedSha: e.git('rev-parse', 'main'),
    })
    writeFileSync(
      join(e.repo, 'scripts/kovo-dispatch.mjs'),
      `process.stderr.write(${JSON.stringify(`${proof}\n`)})\n`,
    )
    const r = heal(e)
    assert.equal(r.status, 'HEAL_ALREADY_ON_MAIN', r.ctx)
    assert.ok(readRedLock(e.lockFile), 'the heal itself never clears the lock')
    const lines = await redLockWake(e)
    assert.equal(readRedLock(e.lockFile), null, lines.join('\n'))
  })

  for (const redCheck of [null, 'static: a'])
    test(`a repair pushed past the train: head_healed ${redCheck ? 'keeps the lock of a red check' : 'clears the lock'}`, async t => {
      const e = setup(t, RED_TEST, redCheck ? [redCheck] : [])
      e.git('merge', '-q', '--ff-only', HEAL_BRANCH) // no heal, no ticket, no owed proof
      const lines = await redLockWake(e, redCheck, 'revert')
      const rec = readRedRevertRecord(e.state)
      assert.equal(rec?.outcome === 'FAIL_CLOSED' && rec.reason, 'head_healed', lines.join('\n'))
      assert.equal(readRedLock(e.lockFile) !== null, redCheck !== null, lines.join('\n'))
      if (redCheck)
        assert.match(lines.join('\n'), /RED_LOCK_KEPT .*reason=still_red checks=static: a/)
    })

  test('a repair pushed past the train: a full wake clears the lock before any bisect', async t => {
    const e = setup(t, RED_TEST)
    e.git('merge', '-q', '--ff-only', HEAL_BRANCH)
    const lines = await redLockWake(e)
    assert.equal(readRedLock(e.lockFile), null, lines.join('\n'))
    assert.equal(readRedRevertRecord(e.state), null, 'nothing left to revert')
  })
})
