/**
 * A P0 fix-forward is floored to the `high` lane by its commit trailers, never its branch or stream name
 * (STRICT-CRITICAL: a post-merge P0 is not critical): merge-train-git-facts.mts `branchLaneFacts` reads every
 * `Fixes-post-merge:` id of the real `main..head` commits (`claimedP0s`, stored on the ticket)
 * and `admitTicketLane` floors the first open, non-deferred P0 among them to `high`. Real process: the queue CLI over a temp git repo (relaunched-branch case: a `-nr1` name carrying no
 * P0 id). Hermetic: temp state dir / queue file / repo.
 * Also `branchNeedsDocker`, asked when a landing check gave no pass: does a branch's landing run a live-Docker suite.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { branchNeedsDocker } from '../scripts/lib/merge-train-git-facts.mts'
import * as ledger from '../scripts/lib/post-merge-review-ledger.mts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const QUEUE_CLI = join(ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')
const OPEN_ID = 'kernel-r305-fix-p0-readonly-fb5b93e03fed-p0-d20b86ccd9'
const CLOSED_ID = 'pmr-0123456789ab'
const DEFERRED_ID = 'pmr-ba9876543210'
const BRANCH = 'agents/fix-p0-d20b86ccd9-nr1'
const HERMETIC = Object.fromEntries(
  Object.entries(process.env).filter(([k]) => !/^KOVO_(?:GATE_)?STATE_DIR$/.test(k)),
)

function setup(t: TestContext) {
  const stateDir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-p0-trailers-')))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const env = {
    ...HERMETIC,
    KOVO_GATE_STATE_DIR: stateDir,
    KOVO_STATE_DIR: seedThisHostTrainRecord(stateDir),
    GIT_CONFIG_GLOBAL: '/dev/null',
  }
  const ts = new Date().toISOString()
  const finding = (id: string) => ({
    kind: 'finding' as const,
    id,
    reviewId: 'r1',
    severity: 'P0' as const,
    ruleId: 'R1',
    file: 'src/server/x.ts',
    line: 1,
    edge: null,
    proof: 'p',
    branch: null,
    blame: '',
    landed: [],
    base: 'a'.repeat(40),
    head: 'b'.repeat(40),
    status: 'open' as const,
    ts,
  })
  ledger.appendLedger(ledger.ledgerPath(stateDir), [
    finding(OPEN_ID),
    finding(CLOSED_ID),
    finding(DEFERRED_ID),
    { kind: 'close', id: CLOSED_ID, by: 'b'.repeat(40), verdict: { kind: 'fix' }, ts },
    { kind: 'p0_deferred', id: DEFERRED_ID, ticket: 'T-1', reason: 'r', ts },
  ])
  const repo = join(stateDir, 'repo')
  const git = (...a: string[]) => {
    const r = spawnSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@t', ...a], {
      encoding: 'utf8',
      env,
    })
    assert.equal(r.status, 0, r.stderr)
    return r.stdout.trim()
  }
  spawnSync('git', ['init', '-q', '-b', 'main', repo], { env })
  git('commit', '-q', '--allow-empty', '-m', 'base')
  const branchWith = (branch: string, message: string) => {
    git('checkout', '-q', '-b', branch, 'main')
    git('commit', '-q', '--allow-empty', '-m', message)
  }
  /** Commit `files` (path -> text) on `branch`, made from main when new. */
  const commit = (branch: string, files: Readonly<Record<string, string>>) => {
    if (branch !== 'main') git('checkout', '-q', '-B', branch, 'main')
    else git('checkout', '-q', 'main')
    for (const [path, text] of Object.entries(files)) {
      mkdirSync(dirname(join(repo, path)), { recursive: true })
      writeFileSync(join(repo, path), text)
    }
    git('add', '-A')
    git('commit', '-q', '-m', `change ${branch}`)
  }
  const enqueue = (branch: string, priority: string) => {
    const r = spawnSync(
      process.execPath,
      [
        QUEUE_CLI,
        'enqueue',
        '--branch',
        branch,
        '--repo',
        repo,
        '--priority',
        priority,
        '--skip-check',
      ],
      { cwd: repo, encoding: 'utf8', env, timeout: 30_000 },
    )
    assert.equal(r.status, 0, r.stderr)
    return {
      ticket: JSON.parse(r.stdout) as {
        priority: string
        claimedP0s: string[]
        laneAdmission: { kind: string; id?: string; via?: { kind: string; id?: string } }
      },
      stderr: r.stderr,
    }
  }
  const needsDocker = (ref: string) => branchNeedsDocker(repo, 'main', ref)
  return { branchWith, commit, enqueue, needsDocker }
}

const trailers = (...lines: string[]) =>
  `fix\n\nbody\n\n${lines.join('\n')}\nCo-Authored-By: t <t@t>`

describe('P0 lane admission from commit trailers', () => {
  test('a branch named without a P0 id whose commit fixes an open P0 is capped to high', t => {
    const s = setup(t)
    s.branchWith(BRANCH, trailers(`Fixes-post-merge: ${OPEN_ID}`))
    const { ticket, stderr } = s.enqueue(BRANCH, 'critical')
    assert.equal(ticket.priority, 'high')
    assert.deepEqual(ticket.claimedP0s, [OPEN_ID])
    assert.equal(ticket.laneAdmission.kind, 'p0_floor')
    assert.equal(ticket.laneAdmission.id, OPEN_ID)
    assert.match(stderr, /PRIORITY_CAPPED branch=\S+ from=critical to=high reason=open_p0 /)
  })

  test('the first OPEN claim wins over closed / deferred ones', t => {
    const s = setup(t)
    s.branchWith(
      'agents/multi',
      trailers(`Fixes-post-merge: ${CLOSED_ID}`, `Fixes-post-merge: ${OPEN_ID}`),
    )
    const { ticket, stderr } = s.enqueue('agents/multi', 'normal')
    assert.equal(ticket.priority, 'high')
    assert.equal(ticket.laneAdmission.id, OPEN_ID)
    assert.match(
      stderr,
      new RegExp(
        `PRIORITY_FLOOR branch=agents/multi from=normal to=high reason=open_p0 id=${OPEN_ID}`,
      ),
    )
  })

  test('a closed or deferred claimed id stays capped', t => {
    const s = setup(t)
    s.branchWith('agents/closed', trailers(`Fixes-post-merge: ${CLOSED_ID}`))
    const closed = s.enqueue('agents/closed', 'critical')
    assert.equal(closed.ticket.priority, 'high')
    assert.equal(closed.ticket.laneAdmission.kind, 'capped')
    s.branchWith('agents/deferred', trailers(`Fixes-post-merge: ${DEFERRED_ID}`))
    const deferred = s.enqueue('agents/deferred', 'critical')
    assert.equal(deferred.ticket.priority, 'high')
    assert.match(
      deferred.stderr,
      /PRIORITY_CAPPED branch=agents\/deferred from=critical to=high reason=not_fix_forward/,
    )
  })

  test('a branch with no trailers is unchanged: capped when asking critical, as requested otherwise', t => {
    const s = setup(t)
    s.branchWith('agents/plain', 'plain change')
    const asked = s.enqueue('agents/plain', 'critical')
    assert.equal(asked.ticket.priority, 'high')
    assert.deepEqual(asked.ticket.claimedP0s, [])
    s.branchWith('agents/plain-normal', 'another plain change')
    assert.equal(s.enqueue('agents/plain-normal', 'normal').ticket.priority, 'normal')
  })
})

describe('branchNeedsDocker: does the landing of the branch run a live-Docker suite', () => {
  const SUITE = 'tests/lab-x-docker.test.ts'
  const TAGGED = '/**\n * @landing-docker-images postgres:16-alpine\n */\n'

  test('yes for a Docker source path and a tagged suite file, no for an unrelated diff, null when git cannot read it', t => {
    const s = setup(t)
    s.commit('main', { [SUITE]: TAGGED, 'tests/plain.test.ts': '// plain\n' })
    s.commit('agents/source', { 'src/server/runtime/lab/lab-fork-pg-server.ts': '1\n' })
    s.commit('agents/suite', { [SUITE]: `${TAGGED}// changed\n` })
    s.commit('agents/other', { 'src/ui/x.ts': '1\n', 'tests/plain.test.ts': '// changed\n' })
    const facts = ['agents/source', 'agents/suite', 'agents/other', 'e'.repeat(40)].map(
      s.needsDocker,
    )
    assert.deepEqual(facts, [true, true, false, null])
  })

  test("only the branch's own diff counts, not what main gained since", t => {
    const s = setup(t)
    s.commit('agents/other', { 'src/ui/x.ts': '1\n' })
    s.commit('main', { 'worker/Dockerfile': '1\n' }) // main moved on, by a Docker path
    assert.equal(s.needsDocker('agents/other'), false)
  })
})
