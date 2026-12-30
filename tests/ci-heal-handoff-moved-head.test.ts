/**
 * A CI heal handed to the merge train stays in flight when its ticket head moves: the enqueue autofix commits an oxfmt
 * fix on top of the heal, or the train rebases the ticket onto a new main. The next `ci-auto-heal --heal` tick must
 * wait on that live ticket, never read it as rejected and dispatch a second heal worker. A failed ticket whose branch a
 * live repair owner holds (its stream claim) is still pending too; without a live owner it is rejected as before.
 * Real processes: scripts/ci-auto-heal.mjs and the real merge-train-queue.mjs CLI (its pre-enqueue check is unplaced on
 * a pool with no local node, so it defers) against a sandbox git repo; only `gh` and kovo-dispatch.mjs are stubs. No network.
 */
import assert from 'node:assert/strict'
import { execFile, execFileSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'
import { acquireRepairClaim, repairClaimPath } from '../scripts/lib/kovo-dispatch-repair-claim.mts'
import { MERGE_LOCK_TIMEOUT_MS } from '../scripts/lib/kovo-dispatch-merge-lock.mjs'
import { MERGE_STATUS } from '../scripts/lib/merge-status.mts'
import { dequeueReadyBatch } from '../scripts/lib/merge-train-queue.mjs'
import { readQueue, withQueue } from '../scripts/lib/merge-train-queue-store.mts'
import { applyBatchResults, markFailed } from '../scripts/lib/merge-train-settlement.mts'
import {
  rebaseConflictSiblings,
  type SiblingRebaseQueue,
} from '../scripts/lib/merge-train-sibling-rebase.mts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'

const run = promisify(execFile)
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const RUN = 501
const HEAL_BRANCH = `agents/ci-heal-${RUN}`
const FAILING_TEST = 'tests/ui/a-ux.test.ts'
const FORMATTED = 'export const fixed = { a: 1 }\n'
const UNFORMATTED = 'export const fixed = {a:1};\n'

function sandbox(t: TestContext, fixText: string) {
  const dir = mkdtempSync(join(tmpdir(), 'ci-heal-moved-head-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const root = join(dir, 'repo')
  const state = join(dir, 'state')
  const dispatchLog = join(dir, 'dispatch.log')
  const repliesFile = join(dir, 'gh-replies.json')
  const gh = join(dir, 'fake-gh')
  const env: Record<string, string | undefined> = {
    ...Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('KOVO_'))),
    GIT_AUTHOR_NAME: 't',
    GIT_AUTHOR_EMAIL: 't@example.invalid',
    GIT_COMMITTER_NAME: 't',
    GIT_COMMITTER_EMAIL: 't@example.invalid',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    KOVO_GH_BIN: gh,
    KOVO_CI_HEAL_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_STATE_DIR: seedThisHostTrainRecord(state),
    KOVO_TMPDIR: join(dir, 'scratch'),
    KOVO_CI_HEAL_PROMPT_DIR: join(dir, 'prompts'),
    KOVO_COMPUTE_POOL: JSON.stringify({ nodes: [{ name: 'peer', host: 'peer.invalid' }] }),
    // This machine has the npm packages: the enqueue autofix formats here, not on the unreachable peer.
    KOVO_POOL_REMOTE: '1',
    KOVO_POST_JOB_REMOTE_WAIT_MAX_MS: '0',
  }
  mkdirSync(join(dir, 'scratch'))
  const write = (rel: string, text: string) => {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  write(
    'scripts/kovo-dispatch.mjs',
    `import { appendFileSync } from 'node:fs'\nappendFileSync(${JSON.stringify(dispatchLog)}, 'dispatch\\n')\n`,
  )
  // The tick resolves the queue CLI under its --root: hand every call to this checkout's real CLI.
  write(
    'scripts/lib/merge-train-queue.mjs',
    [
      "import { spawnSync } from 'node:child_process'",
      `const cli = ${JSON.stringify(join(REPO_ROOT, 'scripts/lib/merge-train-queue.mjs'))}`,
      "const r = spawnSync(process.execPath, [cli, ...process.argv.slice(2)], { stdio: 'inherit' })",
      'process.exitCode = r.status ?? 1',
    ].join('\n'),
  )
  write('scripts/kernel-manifest.json', JSON.stringify({ files: [] }))
  const git = (...args: string[]) =>
    execFileSync('git', args, { cwd: root, env, encoding: 'utf8' }).trim()
  const commit = (rel: string, text: string) => {
    write(rel, text)
    git('add', '-A')
    git('commit', '-q', '-m', `change ${rel}`)
    return git('rev-parse', 'HEAD')
  }
  git('init', '-q', '-b', 'main')
  const head = commit('README.md', 'base\n')
  git('update-ref', 'refs/remotes/origin/main', head)
  /** The heal worker's commit: a source fix, so only the heal record (not the diff) names the test it repairs. */
  const healCommit = (branch: string, from: string) => {
    git('checkout', '-q', '-b', branch, from)
    const sha = commit('scripts/fix.mts', fixText)
    git('checkout', '-q', 'main')
    return sha
  }
  const healSha = healCommit(HEAL_BRANCH, head)
  /** The newest completed CI run: red on `headSha`, its one shard failing FAILING_TEST. */
  const red = (id: number, headSha: string) => {
    const step = 'Run tests/ui Playwright tier'
    const ciRun = {
      databaseId: id,
      headSha,
      status: 'completed',
      conclusion: 'failure',
      createdAt: `2026-12-23T09:00:0${id % 10}Z`,
      url: `https://example.invalid/runs/${id}`,
      attempt: 1,
    }
    const job = { name: 'e2e-ui (1)', conclusion: 'failure' }
    const jobs = [{ ...job, steps: [{ name: step, conclusion: 'failure' }] }]
    const log = `e2e-ui (1)\t${step}\t2026-12-23T09:01:00.000Z   FAIL ${FAILING_TEST} (1 unlisted / 2 cases)\n`
    const replies = {
      list: JSON.stringify([ciRun]),
      jobs: JSON.stringify({ jobs }),
      '--log-failed': log,
    }
    writeFileSync(repliesFile, JSON.stringify(replies))
  }
  red(RUN, head)
  writeFileSync(
    gh,
    [
      `#!${process.execPath}`,
      "const { readFileSync } = await import('node:fs')",
      `const replies = JSON.parse(readFileSync(${JSON.stringify(repliesFile)}, 'utf8'))`,
      "const key = process.argv[3] === 'list' ? 'list' : process.argv.at(-1)",
      'if (!(key in replies)) process.exit(1)',
      'process.stdout.write(replies[key])',
    ].join('\n'),
    { mode: 0o755 },
  )
  const queueFile = join(state, 'merge-train-queue.json')
  return {
    ...{ git, commit, head, healSha, queueFile, env },
    /** One `--heal` tick (async: the cases run concurrently). */
    async heal() {
      const cli = join(REPO_ROOT, 'scripts/ci-auto-heal.mjs')
      const args = [cli, '--root', root, '--heal', '--max-attempts', '5', '--json']
      // A non-zero tick rejects with the same stdout / stderr fields: the status assertion judges it.
      const { stdout, stderr } = await run(process.execPath, args, { env, timeout: 60_000 }).catch(
        (err: { stdout: string; stderr: string }) => err,
      )
      const json = JSON.parse(stdout.trim().split('\n').at(-1) || '{}')
      return { json, why: `${JSON.stringify(json)}\n${stderr}` }
    },
    /** `mainSha` is pushed and its CI run is red on the same test, whose fix is still queued. */
    nextRedRun(mainSha: string) {
      git('update-ref', 'refs/remotes/origin/main', mainSha)
      healCommit(`agents/ci-heal-${RUN + 1}`, mainSha)
      red(RUN + 1, mainSha)
    },
    /** The consumer's settlement of a batch that deferred the heal ticket: the real claim, rebase and queue writes. */
    trainRebase(mainSha: string): string {
      const file = queueFile
      const claims = dequeueReadyBatch({ file })
      const lines: string[] = []
      rebaseConflictSiblings(
        claims,
        [{ branch: HEAL_BRANCH, status: MERGE_STATUS.CONFLICT_DEFERRED }],
        rows => applyBatchResults(claims, rows, { file, mainSha }),
        {
          queue: { withQueue, markFailed } as unknown as SiblingRebaseQueue,
          repo: root,
          file,
          mainSha,
          log: l => void lines.push(l),
        },
      )
      return lines.join('\n')
    },
    ticket: () => readQueue(queueFile).entries.find(e => e.branch === HEAL_BRANCH),
    dispatches: () =>
      existsSync(dispatchLog) ? readFileSync(dispatchLog, 'utf8').trim().split('\n').length : 0,
  }
}

describe('a handed-off CI heal whose ticket head moved', { concurrency: true }, () => {
  it('control: a heal queued at its own head is waited on, and covers its test on the next red run', async t => {
    const sb = sandbox(t, FORMATTED)
    const first = await sb.heal()
    assert.equal(first.json.status, 'HEAL_ENQUEUED', first.why)
    assert.deepEqual([sb.ticket()?.sha, sb.ticket()?.state], [sb.healSha, 'queued'], first.why)
    const next = await sb.heal()
    assert.equal(next.json.status, 'NOOP_HEAL_ENQUEUED', next.why)
    sb.nextRedRun(sb.commit('other.txt', 'landed\n'))
    const covered = await sb.heal()
    assert.equal(covered.json.status, 'NOOP_FIX_QUEUED', covered.why)
    assert.equal(sb.dispatches(), 1)
  })

  it('moved by the enqueue autofix: still in the train, no second dispatch', async t => {
    const sb = sandbox(t, UNFORMATTED)
    const first = await sb.heal()
    assert.equal(first.json.status, 'HEAL_ENQUEUED', first.why)
    const ticket = sb.ticket()
    assert.equal(ticket?.state, 'queued', first.why)
    assert.notEqual(ticket?.sha, sb.healSha, 'premise: the autofix commit moved the ticket head')
    assert.equal(sb.git('rev-parse', `${ticket?.sha}^`), sb.healSha)
    const next = await sb.heal()
    assert.equal(next.json.status, 'NOOP_HEAL_ENQUEUED', next.why)
    assert.equal(sb.dispatches(), 1, 'the live heal is never dispatched again')
  })

  it('moved by the train sibling rebase: still covers its test, the next red run gets no second worker', async t => {
    const sb = sandbox(t, FORMATTED)
    const first = await sb.heal()
    assert.equal(first.json.status, 'HEAL_ENQUEUED', first.why)
    // Another branch lands; the train rebases the claimed heal ticket onto the new main.
    const mainSha = sb.commit('other.txt', 'landed\n')
    const said = sb.trainRebase(mainSha)
    const ticket = sb.ticket()
    assert.equal(ticket?.state, 'queued', said)
    assert.notEqual(ticket?.sha, sb.healSha, `premise: the train rebased it\n${said}`)
    sb.nextRedRun(mainSha)
    const next = await sb.heal()
    assert.equal(next.json.status, 'NOOP_FIX_QUEUED', next.why)
    assert.equal(sb.dispatches(), 1, 'the queued fix is never dispatched again')
  })

  it('moved, then rejected by the train: healed again', async t => {
    const sb = sandbox(t, UNFORMATTED)
    const first = await sb.heal()
    assert.equal(first.json.status, 'HEAL_ENQUEUED', first.why)
    const ticket = sb.ticket()
    assert.ok(ticket)
    const failure = { status: 'GATE_FAILED', reason: 'gate', mainSha: sb.head }
    assert.equal(markFailed(HEAL_BRANCH, ticket.sha, { file: sb.queueFile, ...failure }), true)
    // The second worker's new commit (a same-head re-enqueue would be refused).
    sb.git('checkout', '-q', HEAL_BRANCH)
    sb.commit('scripts/fix2.mts', FORMATTED)
    sb.git('checkout', '-q', 'main')
    const next = await sb.heal()
    assert.deepEqual([next.json.status, next.json.attempt], ['HEAL_ENQUEUED', 2], next.why)
    assert.equal(sb.dispatches(), 2)
  })
})

/** A handed-off heal whose ticket the train failed, with the next heal worker's new commit ready to enqueue. */
async function failedHeal(t: TestContext) {
  const sb = sandbox(t, FORMATTED)
  const first = await sb.heal()
  assert.equal(first.json.status, 'HEAL_ENQUEUED', first.why)
  const failure = { status: 'GATE_FAILED', reason: 'gate', mainSha: sb.head }
  assert.equal(markFailed(HEAL_BRANCH, sb.healSha, { file: sb.queueFile, ...failure }), true)
  const stream = `ci-heal-${RUN}`
  const claim = repairClaimPath(stream, sb.env)
  const healsAgain = async () => {
    sb.git('checkout', '-q', HEAL_BRANCH)
    sb.commit('scripts/fix2.mts', FORMATTED)
    sb.git('checkout', '-q', 'main')
    const next = await sb.heal()
    assert.deepEqual([next.json.status, next.json.attempt], ['HEAL_ENQUEUED', 2], next.why)
    assert.equal(sb.dispatches(), 2)
    return next
  }
  return { ...sb, stream, claim, healsAgain }
}

describe('a failed CI heal ticket under repair', { concurrency: true }, () => {
  it('is pending while the repair owner holds the claim or lives between passes, rejected once it ended', async t => {
    const sb = await failedHeal(t)
    const owner = acquireRepairClaim(sb.stream, { env: sb.env })
    assert.ok(owner)
    for (const kind of ['holding', 'between_passes']) {
      if (kind === 'between_passes') owner.release()
      const next = await sb.heal()
      assert.equal(next.json.status, 'NOOP_HEAL_ENQUEUED', next.why)
      assert.deepEqual(next.json.repair, { kind, pid: String(process.pid) }, next.why)
      assert.equal(sb.dispatches(), 1, 'no second worker beside the live repair')
    }
    const ended = Number(
      execFileSync(process.execPath, ['-p', 'process.pid'], { encoding: 'utf8' }),
    )
    writeFileSync(`${sb.claim}.holder`, `pid=${ended}\n`)
    await sb.healsAgain()
  })

  it('an unreadable owner is pending with a log line, until the repair waiters deadline', async t => {
    const sb = await failedHeal(t)
    mkdirSync(dirname(sb.claim), { recursive: true })
    writeFileSync(sb.claim, '')
    writeFileSync(`${sb.claim}.holder`, 'torn')
    const next = await sb.heal()
    assert.equal(next.json.status, 'NOOP_HEAL_ENQUEUED', next.why)
    assert.match(
      next.why,
      /HEAL_REPAIR_OWNER_UNREADABLE .*verdict=pending .*malformed holder record/,
    )
    assert.equal(sb.dispatches(), 1)
    withQueue(sb.queueFile, q => {
      const e = q.entries.find(x => x.branch === HEAL_BRANCH)
      assert.ok(e)
      e.updatedAt = new Date(Date.now() - MERGE_LOCK_TIMEOUT_MS).toISOString()
    })
    const late = await sb.healsAgain()
    assert.match(late.why, /HEAL_REPAIR_OWNER_UNREADABLE .*verdict=rejected/)
  })
})
