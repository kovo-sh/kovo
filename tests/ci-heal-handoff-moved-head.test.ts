/**
 * A CI heal handed to the merge train stays in flight when its ticket head moves: the enqueue autofix commits an oxfmt
 * fix on top of the heal, or the train rebases the ticket onto a new main. The next `ci-auto-heal --heal` tick must
 * wait on that live ticket, never read it as rejected and dispatch a second heal worker. A failed ticket whose branch a
 * live repair owner holds (its stream claim) is still pending too; without a live owner it is rejected as before.
 * scripts/ci-auto-heal.mjs (the control's first tick and those beside a live repair claim are real processes, the
 * others call the same `main` in this one, whose load costs more CPU than a tick) and the real merge-train-
 * queue.mjs CLI (its pre-enqueue check is unplaced on a pool with no local node, so it defers) against a sandbox
 * git repo; only `gh` and kovo-dispatch.mjs are stubs. No network. Every enqueue is that CLI; its `status` is too,
 * except in the autofix case and the two repair cases: they print the queue file the CLI and the train wrote
 * (loading the whole CLI for one JSON line).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, it, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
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
import { fakeGh } from './helpers/fake-gh.ts'
import { COPYABLE, copyPrepared, gitScript } from './helpers/git-script.ts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'
import { exactEnv, runCliInProcess, type CliMain } from './helpers/run-cli-in-process.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const { main: healMain } = (await import('../scripts/ci-auto-heal.mjs' as string)) as {
  main: CliMain
}
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const RUN = 501
const HEAL_BRANCH = `agents/ci-heal-${RUN}`
const FAILING_TEST = 'tests/ui/a-ux.test.ts'
const FORMATTED = 'export const fixed = { a: 1 }\n'
const UNFORMATTED = 'export const fixed = {a:1};\n'

const GIT_ENV = {
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@example.invalid',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@example.invalid',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
/** `$1` branch, `$2` start, `$3` text: the heal worker's commit, a source fix, so only the heal record names its test. */
const HEAL_COMMIT = `git checkout -q -b "$1" "$2"
printf %s "$3" > scripts/fix.mts
git add -A; git commit -q -m 'change scripts/fix.mts'; git rev-parse HEAD; git checkout -q main`

/** The repository every case copies: the stub dispatcher, which logs beside the repo, and the queue CLI's stand-in. */
function prepare() {
  const dir = mkdtempSync(join(tmpdir(), 'ci-heal-moved-head-base-'))
  after(() => rmSync(dir, { recursive: true, force: true }))
  const root = join(dir, 'repo')
  mkdirSync(join(root, 'scripts/lib'), { recursive: true })
  writeFileSync(
    join(root, 'scripts/kovo-dispatch.mjs'),
    "import { appendFileSync } from 'node:fs'\n" +
      "appendFileSync(new URL('../../dispatch.log', import.meta.url), 'dispatch\\n')\n",
  )
  // The tick resolves the queue CLI under its --root: this process becomes this checkout's real CLI.
  const cli = join(REPO_ROOT, 'scripts/lib/merge-train-queue.mjs')
  writeFileSync(
    join(root, 'scripts/lib/merge-train-queue.mjs'),
    `import { existsSync, readFileSync } from 'node:fs'
if (process.argv[2] === 'status' && process.env.KOVO_TEST_QUEUE_STATUS === 'file') {
  const file = new URL('../../../state/merge-train-queue.json', import.meta.url)
  const queue = existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')) : { entries: [] }
  process.stdout.write(JSON.stringify(queue) + '\\n')
} else {
  process.argv[1] = ${JSON.stringify(cli)}
  await import(${JSON.stringify(pathToFileURL(cli).href)})
}
`,
  )
  writeFileSync(join(root, 'scripts/kernel-manifest.json'), JSON.stringify({ files: [] }))
  writeFileSync(join(root, 'README.md'), 'base\n')
  const init = `git init -q -b main\n${COPYABLE}\ngit add -A; git commit -q -m base
git update-ref refs/remotes/origin/main HEAD; git rev-parse HEAD`
  return { root, head: gitScript({ cwd: root, env: { ...process.env, ...GIT_ENV } }, init) }
}
const base = prepare()

function sandbox(t: TestContext, fixText: string, status: 'cli' | 'file' = 'file') {
  const dir = mkdtempSync(join(tmpdir(), 'ci-heal-moved-head-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const root = join(dir, 'repo')
  const state = join(dir, 'state')
  const dispatchLog = join(dir, 'dispatch.log')
  const gh = fakeGh(dir)
  const env: Record<string, string | undefined> = {
    ...Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('KOVO_'))),
    ...GIT_ENV,
    KOVO_GH_BIN: gh.bin,
    KOVO_TEST_QUEUE_STATUS: status,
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
  copyPrepared(base.root, root)
  const { head } = base
  const at = { cwd: root, env }
  const git = (...args: string[]) => gitScript(at, 'exec git "$@"', ...args)
  const commit = (rel: string, text: string) => {
    write(rel, text)
    return gitScript(at, 'git add -A; git commit -q -m "$1"; git rev-parse HEAD', `change ${rel}`)
  }
  const healCommit = (branch: string, from: string) =>
    gitScript(at, HEAL_COMMIT, branch, from, fixText)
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
    gh.reply({
      list: JSON.stringify([ciRun]),
      jobs: JSON.stringify({ jobs }),
      '--log-failed': log,
    })
  }
  red(RUN, head)
  const queueFile = join(state, 'merge-train-queue.json')
  return {
    ...{ git, commit, head, healSha, queueFile, env },
    /** One `--heal` tick; `real` starts the script as its own process. */
    async heal({ real = false } = {}) {
      const argv = ['--root', root, '--heal', '--max-attempts', '5', '--json']
      const cli = join(REPO_ROOT, 'scripts/ci-auto-heal.mjs')
      const child = { cwd: process.cwd(), env, timeout: 60_000 }
      const { stdout, stderr } = real
        ? await spawnAsync(t, process.execPath, [cli, ...argv], child)
        : await runCliInProcess(healMain, argv, { env: exactEnv(env) })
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

describe('a handed-off CI heal whose ticket head moved', () => {
  it('control: a heal queued at its own head is waited on, and covers its test on the next red run', async t => {
    const sb = sandbox(t, FORMATTED, 'cli')
    const first = await sb.heal({ real: true })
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
    const sb = sandbox(t, FORMATTED, 'cli')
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
    const sb = sandbox(t, UNFORMATTED, 'cli')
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

describe('a failed CI heal ticket under repair', () => {
  it('is pending while the repair owner holds the claim or lives between passes, rejected once it ended', async t => {
    const sb = await failedHeal(t)
    const owner = acquireRepairClaim(sb.stream, { env: sb.env })
    assert.ok(owner)
    t.after(() => owner.release()) // a failure here never leaves the claim held for the next case
    for (const kind of ['holding', 'between_passes']) {
      if (kind === 'between_passes') owner.release()
      // This process holds the claim, so only another one reads it from the kernel lock table.
      const next = await sb.heal({ real: true })
      assert.equal(next.json.status, 'NOOP_HEAL_ENQUEUED', next.why)
      assert.deepEqual(next.json.repair, { kind, pid: String(process.pid) }, next.why)
      assert.equal(sb.dispatches(), 1, 'no second worker beside the live repair')
    }
    const ended = spawnSync('/bin/true').pid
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
