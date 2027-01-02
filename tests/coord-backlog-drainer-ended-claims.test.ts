/**
 * A claimed backlog row never stays claimed without a word once its job has ended by itself. Each test leaves what a real
 * dispatch leaves (the manifest, its output by the real formatters, the job's log, the saved review report), and the real
 * drainer process, paused so that it starts nothing, settles it over its own state folder.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, dirname, join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { type BacklogItem, generatedBrief, readBacklog } from '../scripts/lib/coord-backlog.mts'
import { briefLintSkip } from '../scripts/lib/coord-backlog-drainer-brief.mts'
import { claimSettler } from '../scripts/lib/coord-backlog-drainer-claims.mts'
import { persistReviewReject, reviewRejectsDir } from '../scripts/lib/kernel-review-reject-log.mts'
import { formatDagSummary } from '../scripts/lib/kovo-dispatch-dag-run.mts'
import { RESULT_MARKER } from '../scripts/lib/kovo-dispatch-job-log.mts'
import { jobDoneHeavyRunner } from '../scripts/lib/job-done-offload.mts'
import { spawnGitRun } from '../scripts/lib/landed-on-main.mts'
import { INFRA_FAULT_EXIT } from '../scripts/lib/merge-infra-verdict.mts'
import { formatSummary } from '../scripts/lib/kovo-dispatch-results.mjs'
import { suiteStateEnv } from '../scripts/lib/kovo-state-dir.mts'
import {
  classifyNoCommits,
  noCommitsResult,
  type NoCommitsOutcome,
} from '../scripts/lib/no-commits-outcome.mts'
import { unfiledBacklogP0s } from '../scripts/lib/post-merge-review-backlog-p0.mts'
import { loadPendingSignoffs, pendingSignoffsPath } from '../scripts/pending-signoffs.mts'
import { compileCacheEnv, runNode } from './helpers/drainer-fixture.ts'

const ROOT = join(import.meta.dirname, '..')
const STAMP = '2026-12-15T00:00:00.000Z'
const DRAINER = 'coord-backlog-drainer'
const ID = 'ended-a'
const timeout = 60_000 // Hang guard, never a speed budget.
const HEADS = ['a', 'b', 'c'].map(c => c.repeat(40))

const claimed = (over: Partial<BacklogItem> = {}): BacklogItem => ({
  ...{ id: ID, source: 'room-filer', track: 'qa', priority: 'p1', urgency: 'pull' },
  ...{ summary: 'Check the fixture contracts.', files: ['scripts/fixture-a.mts'] },
  ...{ status: 'claimed', claimedBy: DRAINER, createdAt: STAMP, updatedAt: STAMP },
  ...over,
})

function fixture(t: TestContext, first: BacklogItem = claimed()) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-drainer-ended-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const put = (path: string, text: string) => {
    mkdirSync(dirname(join(dir, path)), { recursive: true })
    writeFileSync(join(dir, path), text)
    return join(dir, path)
  }
  const backlog = join(dir, 'coord-backlog.jsonl')
  const claim = (row: BacklogItem) => void put('coord-backlog.jsonl', `${JSON.stringify(row)}\n`)
  claim(first)
  const paused = { schema: 'kovo_drainer_policy_v1', mode: 'paused', resumeMode: 'balanced' }
  put('drainer-policy.json', JSON.stringify({ ...paused, updatedAt: STAMP }))
  const env = {
    ...suiteStateEnv(dir),
    ...compileCacheEnv(),
    ...{ PATH: process.env.PATH, HOME: dir, TMPDIR: dir, KOVO_TMPDIR: dir },
    ...{ KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'), KOVO_WARM_FARM_AUTO_PAUSE: '0' },
  }
  const jobLog = join(dir, 'job.log')
  /** The job ends with `detail` and optional final worker text. `short` leaves the job's row out of the output. */
  const ends = (r: { exit: number; detail: string }, said = '', short = false) => {
    const result = said === '' ? '' : `${RESULT_MARKER}${Buffer.from(said).toString('base64')}\n`
    writeFileSync(jobLog, result)
    put(`${DRAINER}/${ID}/wave.dag.json`, JSON.stringify({ jobs: [{ stream: ID }] }))
    const job = { ...r, stream: ID, mode: 'implement', model: 'opus', log: jobLog }
    const jobRows = formatSummary([job], r.exit)
    const status = r.exit === 0 ? ('ok' as const) : ('failed' as const)
    const dag = formatDagSummary(
      [{ id: ID, kind: 'job' }] as unknown as Parameters<typeof formatDagSummary>[0],
      new Map([[ID, { status, ...r }]]) as Parameters<typeof formatDagSummary>[1],
      r.exit,
    )
    const transcript = put('transcript.log', jobRows + dag)
    const footer = `[kovo-dispatch] LOG path=${transcript}\n`
    put(`${DRAINER}/${ID}/dispatch.stdout.log`, (short ? '' : jobRows) + dag + footer)
  }
  const stops = (o: NoCommitsOutcome, said = '', short = false) =>
    ends(noCommitsResult(o), said, short)
  const row = () => readBacklog(backlog)[0]!
  /** One tick of the real drainer; returns what it says about ended claims. */
  const tick = async () => {
    const cli = join(ROOT, 'scripts/coord-backlog-drainer.mts')
    const r = await runNode(t, [cli, '--once', '--json'], env)
    assert.equal(r.code, 0, r.stderr)
    const events = r.stdout.trim().split('\n')
    return events.map(l => JSON.parse(l)).filter(e => e.status === 'claim-ended')
  }
  /** A saved refusal of the head `n`, by the real writer. */
  const refused = (n: number) => {
    const text = `KERNEL_REVIEW_REJECT\ncounterexample: owner ${n} reads the row of owner 9`
    const rec = { stream: ID, branch: `agents/${ID}`, head: HEADS[n]!, reviewerModel: 'opus' }
    const verdict = { kind: 'missing' } as unknown as Parameters<
      typeof persistReviewReject
    >[0]['verdict']
    const all = { ...rec, detail: 'reviewer rejected', excerpt: text, stdout: text, verdict }
    persistReviewReject(all, () => {}, reviewRejectsDir(env))
    return join(dir, 'review-rejects', `${ID}-${HEADS[n]!.slice(0, 12)}.md`)
  }
  return { dir, env, backlog, jobLog, claim, ends, stops, row, tick, refused }
}

describe('nothing to change', { concurrency: 2 }, () => {
  test('the row is closed with the reason and the log; its room is told', { timeout }, async t => {
    const f = fixture(t, claimed({ originRooms: ['room-jam'] }))
    f.stops({ kind: 'non_repro_or_fp_guard', summary: 'the count is right' })
    const [said] = await f.tick()
    const { status, resolutionNote } = f.row()
    const why = 'non-repro-fp-guard: the count is right'
    assert.equal(status, 'done')
    assert.equal(resolutionNote, `Nothing to change: ${why} (log: ${f.jobLog})`)
    assert.deepEqual([said.ending, said.source], ['nothing_to_change', 'room-filer'])
    assert.deepEqual(said.originRooms, ['room-jam'])
    const due = loadPendingSignoffs(pendingSignoffsPath(f.env))
    assert.deepEqual(
      due.map(d => [d.originRoom, d.status]),
      [['room-jam', 'SIGNOFF_DUE']],
    )
  })

  test('the work is on main already', { timeout }, async t => {
    const f = fixture(t, claimed({ defect: 'wrong_confirmation' }))
    f.stops({ kind: 'already_on_main', verifiedBy: 'merge_resolved_to_main', tip: HEADS[0]! })
    await f.tick()
    assert.equal(f.row().status, 'done')
  })

  test('only the word of a worker never closes a wrong confirmation', { timeout }, async t => {
    const f = fixture(t, claimed({ defect: 'wrong_confirmation' }))
    f.stops({ kind: 'non_repro_or_fp_guard', summary: 'the count is right' })
    const [said] = await f.tick()
    assert.equal(said.ending, 'needs_person')
    assert.equal(f.row().status, 'claimed')
  })
})

describe('more files needed', { concurrency: 2 }, () => {
  const ASKED = ['scripts/fixture-b.mts', 'tests/fixture-b.test.ts']
  const asks = (paths: readonly string[]) => paths.map(p => `LEASE_WIDEN: ${p}`).join('\n')

  for (const [name, short] of [
    ['the output of the dispatch names the log of the job', false],
    ['only its transcript does', true],
  ] as const)
    test(`the row is open with them: ${name}`, { timeout }, async t => {
      const f = fixture(t)
      const paths = [...ASKED, 'scripts/fixture-a.mts']
      f.stops({ kind: 'blocked_lease', requestedPaths: paths }, asks(paths), short)
      const [said] = await f.tick()
      assert.deepEqual([said.ending, said.added], ['needs_files', ASKED])
      assert.equal(f.row().status, 'open')
      assert.deepEqual(f.row().files, ['scripts/fixture-a.mts', ...ASKED])
    })

  for (const [name, path] of [
    ['a protected file', 'src/server/kernel/fixture.ts'],
    ['a file it has already', 'scripts/fixture-a.mts'],
  ] as const)
    test(`${name} is never added: a person decides`, { timeout }, async t => {
      const f = fixture(t)
      f.stops({ kind: 'blocked_lease', requestedPaths: [path] }, asks([path]))
      const [said] = await f.tick()
      assert.equal(said.ending, 'needs_person')
      assert.deepEqual([f.row().status, f.row().files], ['claimed', ['scripts/fixture-a.mts']])
    })

  test('one protected file among others adds none of them', { timeout }, async t => {
    const f = fixture(t)
    const paths = [ASKED[0]!, 'src/server/kernel/fixture.ts']
    f.stops({ kind: 'blocked_lease', requestedPaths: paths }, asks(paths))
    await f.tick()
    assert.deepEqual([f.row().status, f.row().files], ['claimed', ['scripts/fixture-a.mts']])
  })
})

describe('the kernel review refused it', { concurrency: 2 }, () => {
  const REFUSED = { exit: 1, detail: 'kernel-review-failed' }

  test('each new report opens the row, until the tries are used', { timeout }, async t => {
    const f = fixture(t)
    for (const n of [0, 1]) {
      const report = f.refused(n)
      f.ends(REFUSED)
      const [said] = await f.tick()
      assert.deepEqual([said.ending, said.report], ['kernel_refused', report])
      const row = f.row()
      assert.equal(row.status, 'open')
      const brief = readFileSync(row.briefPath ?? '', 'utf8')
      assert.ok(brief.startsWith(generatedBrief(claimed()).trimEnd()), brief)
      for (let past = 0; past <= n; past++)
        assert.ok(brief.includes(`owner ${past} reads the row of owner 9`), brief)
      assert.ok(brief.includes(`/review-rejects/${basename(report)}`), brief)
      assert.equal(briefLintSkip(row, true), null, 'the dispatcher accepts the brief')
      f.claim({ ...row, status: 'claimed', claimedBy: DRAINER })
    }
    f.refused(2)
    f.ends(REFUSED)
    const [said] = await f.tick()
    assert.equal(said.ending, 'needs_person')
    assert.match(said.reason, /refused again after 2 tries/)
    assert.equal(f.row().status, 'claimed')
  })

  test('without a saved report a person decides', { timeout }, async t => {
    const f = fixture(t)
    f.ends(REFUSED)
    const [said] = await f.tick()
    assert.match(said.reason, /no saved review report/)
    assert.equal(f.row().status, 'claimed')
  })
})

test('a transient job with no result reopens its claim on the next tick', { timeout }, async t => {
  const f = fixture(t)
  f.ends({ exit: INFRA_FAULT_EXIT, detail: 'job-log-infra-fault' })
  const [said] = await f.tick()
  assert.equal(said.ending, 'retry')
  assert.equal(f.row().status, 'open')
  assert.equal(f.row().claimedBy, undefined)
})

/** In this process, over a repository of its own: what holds an ended job back, and how often it is told. */
describe('the settler', () => {
  const settler = (f: ReturnType<typeof fixture>, branch: string) => {
    const repoDir = join(f.dir, 'repo')
    mkdirSync(join(repoDir, 'scripts'), { recursive: true })
    const git = (...args: string[]) => {
      const who = ['-c', 'user.name=t', '-c', 'user.email=t@example.invalid']
      const r = spawnSync('git', ['-C', repoDir, ...who, ...args], { encoding: 'utf8' })
      assert.equal(r.status, 0, r.stderr)
      return r.stdout.trim()
    }
    git('init', '-q', '-b', 'main')
    git('commit', '-q', '--allow-empty', '-m', 'start')
    git('branch', branch)
    const events: unknown[] = []
    const settle = claimSettler(event => events.push(event))
    const asked = { env: f.env, backlog: f.backlog, repoDir, stateDir: f.dir, running: new Set('') }
    return { events, git, repoDir, settle: () => settle(asked) }
  }

  /** The worker cites a commit older than its dispatch base, which touches no leased file; the real classifier rules. */
  const citesOldCommit = async (t: TestContext, row: Partial<BacklogItem>) => {
    const f = fixture(t, claimed({ priority: 'p0', ...row }))
    const branch = `agents/${ID}`
    const s = settler(f, branch)
    const sha = s.git('rev-parse', 'HEAD')
    s.git('commit', '-q', '--allow-empty', '-m', 'advance main')
    const baseSha = s.git('rev-parse', 'HEAD')
    s.git('branch', '-f', branch, baseSha)
    const said = `ALREADY_ON_MAIN: ${sha.slice(0, 12)}`
    const job = { branch, baseSha, promptFile: null, lease: null, alreadyFixedAfterSha: null }
    const git = spawnGitRun(s.repoDir)
    const outcome = await classifyNoCommits(job, said, {
      repoRoot: s.repoDir,
      git: (_cwd, args) => {
        const { status, stdout } = git(args)
        return { code: status ?? 1, stdout }
      },
      env: f.env,
      inLease: () => false,
      say: () => {},
      runHeavy: jobDoneHeavyRunner(),
    })
    assert.equal(outcome.kind, 'empty_unexpected')
    f.stops(outcome, said)
    const { detail } = noCommitsResult(outcome)
    const blocks = () => {
      const { blocking, fixed } = unfiledBacklogP0s(f.backlog, [])
      assert.deepEqual(fixed, [], 'no release passes on the cited commit')
      return blocking.map(p => p.reason)
    }
    return { f, s, branch, detail, blocks }
  }
  const told = { status: 'claim-ended', id: ID, source: 'room-filer', originRooms: [] }

  test('a citation from before dispatch closes the row, and is never recorded as its fix', async t => {
    const { f, s, detail, blocks } = await citesOldCommit(t, {})
    assert.equal(s.settle(), true)
    const { status, landedSha, resolutionNote } = f.row()
    assert.deepEqual([status, landedSha], ['done', undefined])
    assert.equal(resolutionNote, `Nothing to change: ${detail} (log: ${f.jobLog})`)
    assert.deepEqual(s.events, [
      { ...told, ending: 'nothing_to_change', reason: detail, log: f.jobLog },
    ])
    assert.deepEqual(blocks(), ['no_fix_named'])
  })

  test('a citation from before dispatch never closes a wrong confirmation', async t => {
    const cited = await citesOldCommit(t, { defect: 'wrong_confirmation' })
    const { f, s, branch, detail, blocks } = cited
    assert.equal(s.settle(), false)
    s.git('branch', '-D', branch) // While it exists, the branch holds the claim and nothing is told.
    assert.equal(s.settle(), false)
    assert.deepEqual([f.row().status, f.row().landedSha], ['claimed', undefined])
    assert.deepEqual(s.events, [{ ...told, ending: 'needs_person', reason: detail, log: f.jobLog }])
    assert.deepEqual(blocks(), ['unfinished'])
  })

  test('a transient exit reopens an empty branch claim and preserves an unpublished commit', t => {
    for (const hasCommit of [false, true]) {
      const f = fixture(t)
      const s = settler(f, `agents/${ID}`)
      if (hasCommit) {
        s.git('switch', '-q', `agents/${ID}`)
        s.git('commit', '-q', '--allow-empty', '-m', 'unpublished')
      }
      f.ends({ exit: INFRA_FAULT_EXIT, detail: 'job-log-infra-fault' })
      assert.equal(s.settle(), !hasCommit)
      assert.equal(f.row().status, hasCommit ? 'claimed' : 'open')
    }
  })

  test('a transient exit with a final result stays claimed', t => {
    const f = fixture(t)
    f.ends({ exit: INFRA_FAULT_EXIT, detail: 'job-log-infra-fault' }, 'Worker left a result.')
    const s = settler(f, 'other')
    assert.equal(s.settle(), false)
    assert.equal(f.row().status, 'claimed')
  })

  test('a refused branch of its own does not hold the row; a follow-up does', t => {
    for (const [branch, status] of [
      [`agents/${ID}`, 'open'],
      [`agents/${ID}-r2`, 'claimed'],
    ] as const) {
      const f = fixture(t)
      f.refused(0)
      f.ends({ exit: 1, detail: 'kernel-review-failed' })
      const s = settler(f, branch)
      assert.equal(s.settle(), status === 'open')
      assert.equal(f.row().status, status, branch)
    }
  })

  test('any other failure stays claimed and is told once', t => {
    const f = fixture(t)
    f.ends({ exit: 1, detail: 'test-failed' })
    const s = settler(f, 'other')
    assert.deepEqual([s.settle(), s.settle()], [false, false])
    const end = { status: 'claim-ended', id: ID, ending: 'needs_person', source: 'room-filer' }
    const reason = 'failed exit 1: test-failed'
    assert.deepEqual(s.events, [{ ...end, originRooms: [], reason, log: f.jobLog }])
    assert.equal(f.row().status, 'claimed')
  })
})
