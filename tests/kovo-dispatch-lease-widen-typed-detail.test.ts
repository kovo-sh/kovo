/**
 * QA bug-hunt b6536c6c8 (P1): the lease-widen retry keyed on `detail === 'no-commits'`, a string job-done stopped
 * writing, so the LEASE_WIDEN retry and the hard-fence escalation were unreachable. The decision now decodes the row's
 * detail to its typed NoCommitsOutcome kind (`noCommitsKindOfDetail`, the producer's own slug table). Proof: the real
 * `kovo-dispatch.mjs job-done` hook writes the detail, and that row reaches both the widen and the hard-fence branch.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { decideLeaseWiden } from '../scripts/lib/kovo-dispatch-lease-widen.mts'
import {
  noCommitsKindOfDetail,
  noCommitsResult,
  type NoCommitsOutcome,
} from '../scripts/lib/no-commits-outcome.mts'
import { noCommitsFixture } from './helpers/no-commits-fixture.ts'

const REPO_ROOT = join(import.meta.dirname, '..')
const f = noCommitsFixture()
after(() => f.dispose())
mkdirSync(join(f.repo, 'scripts', 'lib'), { recursive: true }) // a widen target needs an existing directory

/** Run the real job-done hook on an empty `agents/feat` branch whose worker relayed `resultText`. */
function jobDone(resultText: string): { exit: number; detail: string | null } {
  const dir = join(f.root, `run-${Math.random().toString(16).slice(2)}`)
  const resultsDir = join(dir, 'results')
  mkdirSync(resultsDir, { recursive: true })
  const ctxJob = {
    stream: 'feat',
    mode: 'implement',
    branch: 'agents/feat',
    baseSha: f.base,
    lease: ['scripts/lib/a.mts'],
    localWorktree: null,
    promptFile: f.brief(null),
    out: null,
    autoMerge: false,
    deferMerge: false,
  }
  const ctxFile = join(dir, 'ctx.json')
  writeFileSync(ctxFile, JSON.stringify({ repoRoot: f.repo, resultsDir, jobs: { feat: ctxJob } }))
  const log = join(dir, 'job.log')
  const result = `[kovo-dispatch] RESULT b64=${Buffer.from(resultText).toString('base64')}\n`
  writeFileSync(log, `${result}[kovo-dispatch] DONE status=clean exit=0 stream=feat\n`)
  const r = spawnSync(
    process.execPath,
    [join(REPO_ROOT, 'scripts/kovo-dispatch.mjs'), 'job-done', '--ctx', ctxFile],
    {
      cwd: f.repo,
      encoding: 'utf8',
      timeout: 30_000,
      env: {
        HOME: process.env.HOME,
        PATH: process.env.PATH,
        KOVO_STATE_DIR: join(dir, 'state'),
        KOVO_TMPDIR: join(dir, 'tmp'),
        JOB_NAME: 'feat',
        JOB_LOG: log,
        JOB_EXIT: '0',
        JOB_NODE: 'local',
      },
    },
  )
  assert.equal(r.status, 0, r.stderr)
  return JSON.parse(readFileSync(join(resultsDir, 'feat.json'), 'utf8'))
}

const decide = (detail: string | null, text: string) =>
  decideLeaseWiden(
    { stream: 'feat', mode: 'implement', detail, log: '/job.log' },
    ['scripts/lib/a.mts'],
    {
      repo: f.repo,
      readResult: () => ({ kind: 'result', text }),
      inLease: (file, lease) => lease.includes(file),
    },
  )

describe('lease-widen keys on the typed NoCommitsOutcome kind', () => {
  it('job-done blocked-lease detail reaches the widen branch', () => {
    const text = 'Need one more file.\nLEASE_WIDEN: scripts/lib/b.mts'
    const row = jobDone(text)
    assert.equal(row.exit, 1)
    assert.equal(noCommitsKindOfDetail(row.detail), 'blocked_lease')
    const d = decide(row.detail, text)
    assert.equal(d.kind, 'widen')
    assert.deepEqual(d.kind === 'widen' && d.added, ['scripts/lib/b.mts'])
  })

  it('job-done blocked-lease detail on a hard-fenced path reaches the hard-fence branch', () => {
    const text = 'LEASE_WIDEN: src/server/kernel/k.ts'
    const row = jobDone(text)
    const d = decide(row.detail, text)
    assert.deepEqual(d, {
      kind: 'hard-fence',
      requested: ['src/server/kernel/k.ts'],
      fenced: ['src/server/kernel/k.ts'],
    })
  })

  it('every producer detail decodes to its own kind; only blocked_lease is applicable', () => {
    const outcomes: NoCommitsOutcome[] = [
      { kind: 'already_on_main', verifiedBy: 'merge_resolved_to_main', tip: 'abc' },
      { kind: 'blocked_lease', requestedPaths: ['scripts/lib/b.mts'] },
      { kind: 'blocked_missing_prereq', missing: ['x.ts'] },
      { kind: 'non_repro_or_fp_guard', summary: 'clean' },
      { kind: 'empty_unexpected', reason: 'none' },
      { kind: 'unverified', reason: 'no manifest' },
    ]
    for (const o of outcomes) {
      const { detail } = noCommitsResult(o)
      assert.equal(noCommitsKindOfDetail(detail), o.kind, detail)
      const want = o.kind === 'blocked_lease' ? 'widen' : 'not-applicable'
      assert.equal(decide(detail, 'LEASE_WIDEN: scripts/lib/b.mts').kind, want, detail)
    }
    // The retired string and foreign details are no NoCommitsOutcome: never applicable.
    for (const detail of ['no-commits', 'merge-failed', null]) {
      assert.equal(noCommitsKindOfDetail(detail), null)
      assert.equal(decide(detail, 'LEASE_WIDEN: scripts/lib/b.mts').kind, 'not-applicable')
    }
  })
})
