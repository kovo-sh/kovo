/**
 * A post-merge P0 fix-forward always rides the critical lane:
 *   - merge-train-queue.mjs `enqueueBranch` floors a head whose commits claim an OPEN post-merge P0 (`claimedP0s`) to
 *     `critical` whatever the caller passed (logged PRIORITY_FLOOR); a closed / deferred P0 or no claim keeps its lane;
 *   - merge-train-orphan-sweep.mts copies the failed ticket's lane into the repair DAG's `mergePriority`;
 *   - real process: `merge-train-queue.mjs enqueue --priority normal` on a `Fixes-post-merge:` head enqueues `critical`.
 * Hermetic: temp state dirs / queue files / git repo.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import * as ledger from '../scripts/lib/post-merge-review-ledger.mts'
import * as sup from '../scripts/lib/post-merge-p0-superseded.mts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const QUEUE_CLI = join(ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')
type Entry = { branch: string; sha: string; priority: string; state: string }
type Env = Record<string, string | undefined>
const q = (await import(pathToFileURL(QUEUE_CLI).href)) as {
  enqueueBranch(t: Record<string, unknown>, o: { file: string; env?: Env }): Entry
  markFailed(b: string, s: string, o: Record<string, unknown>): unknown
  readQueue(file: string): { entries: Entry[] }
  withQueue(
    file: string,
    fn: (q: { entries: { branch: string; logPath: string | null }[] }) => void,
  ): unknown
}
const sweep = (await import(
  pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-orphan-sweep.mts')).href
)) as { sweepOrphanRepairs(deps: Record<string, unknown>): unknown[] }

const ID = 'pmr-37132df2787e'
const BRANCH = `agents/${sup.p0Stream(ID)}`
const SHA_A = 'a'.repeat(40)
const SHA_B = 'b'.repeat(40)
const HERMETIC = Object.fromEntries(
  Object.entries(process.env).filter(([k]) => !/^KOVO_(?:GATE_)?STATE_DIR$/.test(k)),
)

function setup(t: TestContext, severity: 'P0' | 'P1' = 'P0') {
  const stateDir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-p0-floor-')))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const env: Env = {
    ...HERMETIC,
    KOVO_GATE_STATE_DIR: stateDir,
    KOVO_STATE_DIR: seedThisHostTrainRecord(stateDir),
  }
  const file = ledger.ledgerPath(stateDir)
  const ts = new Date().toISOString()
  ledger.appendLedger(file, [
    {
      kind: 'finding',
      id: ID,
      reviewId: 'r1',
      severity,
      ruleId: 'R1',
      file: 'src/server/x.ts',
      line: 1,
      edge: null,
      proof: 'p',
      branch: null,
      blame: '',
      landed: [],
      base: SHA_A,
      head: SHA_B,
      status: 'open',
      ts,
    },
  ])
  const queueFile = join(stateDir, 'merge-train-queue.json')
  const enqueue = (ticket: Record<string, unknown>) =>
    q.enqueueBranch({ sha: SHA_A, ...ticket }, { file: queueFile, env })
  return {
    stateDir,
    env,
    queueFile,
    enqueue,
    close: () =>
      ledger.appendLedger(file, [
        { kind: 'close', id: ID, by: SHA_B, verdict: { kind: 'fix' }, ts },
      ]),
    defer: () =>
      ledger.appendLedger(file, [{ kind: 'p0_deferred', id: ID, ticket: 'T-1', reason: 'r', ts }]),
  }
}

describe('enqueueBranch open-P0 critical floor', () => {
  test('open P0 fix-forward enqueued at normal (or no lane) comes out critical, also on a same-SHA bump', t => {
    const s = setup(t)
    const claim = { claimedP0s: [ID] }
    assert.equal(s.enqueue({ branch: BRANCH, ...claim, priority: 'normal' }).priority, 'critical')
    assert.equal(s.enqueue({ branch: BRANCH, ...claim, priority: 'low' }).priority, 'critical') // same sha
    assert.equal(s.enqueue({ branch: BRANCH, ...claim, sha: SHA_B }).priority, 'critical') // lane-less
    const other = 'agents/repair-x'
    assert.equal(
      s.enqueue({ branch: other, ...claim, priority: 'p2' }).priority,
      'critical',
      'a renamed branch keeps its trailer claim',
    )
    assert.deepEqual(
      q.readQueue(s.queueFile).entries.map(e => [e.branch, e.priority]),
      [
        [BRANCH, 'critical'],
        [other, 'critical'],
      ],
    )
  })

  test('closed / deferred / non-P0 findings and non-P0 branches keep the caller lane', t => {
    const s = setup(t)
    assert.equal(s.enqueue({ branch: 'agents/feature-x', priority: 'normal' }).priority, 'normal')
    s.close()
    const claim = { claimedP0s: [ID] }
    assert.equal(s.enqueue({ branch: BRANCH, ...claim, priority: 'normal' }).priority, 'normal')
    const d = setup(t)
    d.defer()
    assert.equal(d.enqueue({ branch: BRANCH, ...claim, priority: 'high' }).priority, 'high')
    const p1 = setup(t, 'P1')
    assert.equal(p1.enqueue({ branch: BRANCH, ...claim }).priority, 'normal')
    const named = setup(t)
    assert.equal(
      named.enqueue({ branch: BRANCH, priority: 'normal' }).priority,
      'normal',
      'a fix-p0 branch name alone claims nothing',
    )
  })

  test('real process: queue CLI enqueue --priority normal on a Fixes-post-merge head logs the floor', t => {
    const s = setup(t)
    const repo = join(s.stateDir, 'repo')
    const git = (...a: string[]) =>
      spawnSync('git', a, {
        cwd: s.stateDir,
        encoding: 'utf8',
        env: { ...s.env, GIT_CONFIG_GLOBAL: '/dev/null' },
      })
    git('init', '-q', '-b', 'main', repo)
    const inRepo = (...a: string[]) =>
      git('-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@t', ...a)
    inRepo('commit', '-q', '--allow-empty', '-m', 'base')
    inRepo('checkout', '-q', '-b', BRANCH)
    inRepo('commit', '-q', '--allow-empty', '-m', `fix\n\nFixes-post-merge: ${ID}`)
    const r = spawnSync(
      process.execPath,
      [
        QUEUE_CLI,
        'enqueue',
        '--branch',
        BRANCH,
        '--repo',
        repo,
        '--priority',
        'normal',
        '--skip-check',
      ],
      { cwd: repo, encoding: 'utf8', env: s.env, timeout: 10_000 },
    )
    assert.equal(r.status, 0, r.stderr)
    assert.equal(JSON.parse(r.stdout).priority, 'critical')
    assert.match(
      r.stderr,
      new RegExp(`PRIORITY_FLOOR branch=${BRANCH} from=normal to=critical reason=open_p0 id=${ID}`),
    )
  })
})

describe('orphan-repair DAG keeps the ticket lane', () => {
  test('a failed critical ticket dispatches mergePriority critical; a normal one normal', t => {
    const stateDir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-p0-floor-orphan-')))
    t.after(() => rmSync(stateDir, { recursive: true, force: true }))
    const file = join(stateDir, 'merge-train-queue.json')
    const env = { KOVO_STATE_DIR: seedThisHostTrainRecord(stateDir), KOVO_GATE_STATE_DIR: stateDir }
    // A leased ticket whose gate log names one failing test: the bounded gate-repair decision dispatches one round.
    // Each is leased to its own docs subtree: one repair's subsystem lock never holds the other's keys.
    const logPath = join(stateDir, 'gate.log')
    writeFileSync(
      logPath,
      'worker-gate: FAILED_PHASES=fast-tests\nFAIL tests/p0-floor-fixture.test.ts\n',
    )
    const fail = (branch: string, sha: string, priority: string) => {
      const lease = [`docs/${branch.split('/').at(-1)}/**`]
      q.enqueueBranch(
        { branch, sha, priority, criticalReason: 'merge-infra', lease },
        { file, env },
      )
      q.markFailed(branch, sha, { file, status: 'GATE_FAILED', reason: 'r', mainSha: SHA_B })
      q.withQueue(file, qq => {
        qq.entries.find(e => e.branch === branch)!.logPath = logPath
      })
    }
    fail('agents/hot-fix', SHA_A, 'critical')
    fail('agents/plain-fix', 'c'.repeat(40), 'normal')
    const launched: { args: string[] }[] = []
    sweep.sweepOrphanRepairs({
      file,
      env,
      repo: stateDir,
      intervalMs: 60_000,
      now: () => Date.now() + 120_000,
      say: () => {},
      processTable: () => [],
      acquireClaim: () => ({ release() {} }),
      kernelDiff: () => [],
      spawnDispatch: (job: { args: string[] }) => {
        launched.push(job)
        return 4242
      },
    })
    const lanes = launched.map(j => {
      const m = JSON.parse(readFileSync(j.args[j.args.indexOf('--dag') + 1], 'utf8'))
      return [m.jobs[0].stream, m.jobs[0].mergePriority]
    })
    assert.deepEqual(lanes.sort(), [
      ['hot-fix', 'critical'],
      ['plain-fix', 'normal'],
    ])
  })
})
