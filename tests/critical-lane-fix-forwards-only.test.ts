/**
 * TRAIN-SPEED-2: the merge train's critical lane admits only fix-forwards. merge-train-priority.mts
 * `admitTicketLane` is the one admission point (merge-train-queue.mjs `enqueueBranch`, every enqueue path):
 *   - a head whose commits claim an OPEN, non-deferred post-merge P0 (`claimedP0s`) rides critical (requested or raised);
 *   - a requested `critical` is admitted while `main-red.lock` is present (a main-red fix-forward);
 *   - the queue CLI's `--priority critical --critical-reason merge-infra|main-red|p0` is the operator lane;
 *   - any other requested `critical` (a wave branch, a closed / deferred P0's branch) is capped to `high`, logged
 *     `PRIORITY_CAPPED ... reason=not_fix_forward` and shown by `status`.
 * Hermetic: temp state dir / queue file; KOVO_*STATE_DIR from the host env are stripped (the host may be red).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import * as ledger from '../scripts/lib/post-merge-review-ledger.mts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const QUEUE_CLI = join(ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')
type Env = Record<string, string | undefined>
type Entry = {
  branch: string
  priority: string
  laneAdmission: { kind: string; via?: { kind: string; reason?: string; id?: string } }
}
const q = (await import(pathToFileURL(QUEUE_CLI).href)) as {
  enqueueBranch(t: Record<string, unknown>, o: { file: string; env: Env }): Entry
  readQueue(file: string): { entries: Entry[] }
}

const ID = 'pmr-5a1e0c2f9b7d'
const P0_BRANCH = 'agents/relaunched-fix-nr1' // the claim rides the commit trailers, not the name
const WAVE = 'agents/c99-w1-b3-wave'
const sha = (c: string) => c.repeat(40)
const HERMETIC = Object.fromEntries(
  Object.entries(process.env).filter(([k]) => !/^KOVO_(?:GATE_)?STATE_DIR$/.test(k)),
)

function setup(t: TestContext) {
  const stateDir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-crit-lane-')))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const env: Env = {
    ...HERMETIC,
    KOVO_GATE_STATE_DIR: stateDir,
    KOVO_STATE_DIR: seedThisHostTrainRecord(stateDir),
  }
  const file = join(stateDir, 'merge-train-queue.json')
  const ledgerFile = ledger.ledgerPath(stateDir)
  const ts = new Date().toISOString()
  const openP0 = () =>
    ledger.appendLedger(ledgerFile, [
      {
        kind: 'finding',
        id: ID,
        reviewId: 'r1',
        severity: 'P0',
        ruleId: 'R1',
        file: 'src/server/x.ts',
        line: 1,
        edge: null,
        proof: 'p',
        branch: null,
        blame: '',
        landed: [],
        base: sha('a'),
        head: sha('b'),
        status: 'open',
        ts,
      },
    ])
  const cli = (...args: string[]) =>
    spawnSync(process.execPath, [QUEUE_CLI, ...args], {
      cwd: stateDir,
      encoding: 'utf8',
      env,
      timeout: 10_000,
    })
  return {
    env,
    file,
    cli,
    openP0,
    enqueue: (ticket: Record<string, unknown>) =>
      q.enqueueBranch({ sha: sha('a'), ...ticket }, { file, env }),
    redLock: () => writeFileSync(join(stateDir, 'main-red.lock'), 'run=1 sha=x\n'),
    close: () =>
      ledger.appendLedger(ledgerFile, [
        { kind: 'close', id: ID, by: sha('b'), verdict: { kind: 'fix' }, ts },
      ]),
    defer: () =>
      ledger.appendLedger(ledgerFile, [
        { kind: 'p0_deferred', id: ID, ticket: 'T-1', reason: 'r', ts },
      ]),
  }
}

describe('critical lane admits only fix-forwards', () => {
  test('a wave enqueue at critical is stored high, logged PRIORITY_CAPPED, and status shows it', t => {
    const s = setup(t)
    const enq = s.cli(
      'enqueue',
      '--branch',
      WAVE,
      '--sha',
      sha('c'),
      '--priority',
      'critical',
      '--skip-check',
    )
    assert.equal(enq.status, 0, enq.stderr)
    assert.equal(JSON.parse(enq.stdout).priority, 'high')
    assert.match(
      enq.stderr,
      new RegExp(`PRIORITY_CAPPED branch=${WAVE} from=critical to=high reason=not_fix_forward`),
    )
    const st = s.cli('status')
    assert.equal(st.status, 0, st.stderr)
    assert.match(
      st.stderr,
      new RegExp(
        `^${WAVE} state=queued sha=c{12} priority=high capped=critical reason=not_fix_forward$`,
        'm',
      ),
    )
    // A non-critical lane is stored as requested, uncapped.
    assert.equal(s.enqueue({ branch: 'agents/feature', priority: 'p2' }).priority, 'normal')
  })

  test('a head claiming an open P0 is critical, requested critical or not', t => {
    const s = setup(t)
    s.openP0()
    const e = s.enqueue({ branch: P0_BRANCH, claimedP0s: [ID], priority: 'critical' })
    assert.equal(e.priority, 'critical')
    assert.deepEqual(e.laneAdmission.via, { kind: 'open_p0', id: ID })
    assert.equal(
      s.enqueue({ branch: P0_BRANCH, sha: sha('b'), claimedP0s: [ID], priority: 'low' }).priority,
      'critical',
    )
  })

  test('with main-red.lock present a requested critical is admitted', t => {
    const s = setup(t)
    s.redLock()
    const e = s.enqueue({ branch: 'agents/fix-main', priority: 'critical' })
    assert.equal(e.priority, 'critical')
    assert.deepEqual(e.laneAdmission.via, { kind: 'main_red' })
    // The red lock never raises a lane nobody asked to be critical.
    assert.equal(
      s.enqueue({ branch: 'agents/other', sha: sha('b'), priority: 'high' }).priority,
      'high',
    )
  })

  test('CLI --critical-reason merge-infra is admitted; without it capped; an unknown reason is refused', t => {
    const s = setup(t)
    const enqueue = (branch: string, c: string, ...extra: string[]) =>
      s.cli(
        'enqueue',
        '--branch',
        branch,
        '--sha',
        sha(c),
        '--priority',
        'critical',
        '--skip-check',
        ...extra,
      )
    const ok = enqueue('agents/infra-fix', 'd', '--critical-reason', 'merge-infra')
    assert.equal(ok.status, 0, ok.stderr)
    assert.equal(JSON.parse(ok.stdout).priority, 'critical')
    assert.deepEqual(JSON.parse(ok.stdout).laneAdmission.via, {
      kind: 'operator',
      reason: 'merge-infra',
    })
    assert.match(
      ok.stderr,
      /PRIORITY_ADMITTED branch=agents\/infra-fix to=critical reason=operator:merge-infra/,
    )
    const capped = enqueue('agents/no-reason', 'e')
    assert.equal(capped.status, 0, capped.stderr)
    assert.equal(JSON.parse(capped.stdout).priority, 'high')
    const bad = enqueue('agents/bad-reason', 'f', '--critical-reason', 'urgent')
    assert.equal(bad.status, 1)
    assert.match(
      bad.stderr,
      /critical reason must be one of merge-infra\|main-red\|p0 \(got 'urgent'\)/,
    )
    // A lane-less re-enqueue keeps the stored operator lane; a new non-critical request drops it.
    const kept = s.enqueue({ branch: 'agents/infra-fix', sha: sha('d') })
    assert.equal(kept.priority, 'critical')
    assert.equal(
      s.enqueue({ branch: 'agents/infra-fix', sha: sha('d'), priority: 'normal' }).priority,
      'normal',
    )
  })

  test('a head claiming a closed or deferred P0 asking critical is capped', t => {
    const closed = setup(t)
    closed.openP0()
    closed.close()
    assert.equal(
      closed.enqueue({ branch: P0_BRANCH, claimedP0s: [ID], priority: 'critical' }).priority,
      'high',
    )
    const deferred = setup(t)
    deferred.openP0()
    deferred.defer()
    const e = deferred.enqueue({ branch: P0_BRANCH, claimedP0s: [ID], priority: 'critical' })
    assert.equal(e.priority, 'high')
    assert.equal(e.laneAdmission.kind, 'capped')
  })
})
