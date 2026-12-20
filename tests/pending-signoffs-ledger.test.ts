/**
 * Durable sign-off ledger (scripts/pending-signoffs.mts) and its two producers: kovo-dispatch `originRoom` /
 * `milestoneId` (launch registers, landing marks SIGNOFF_DUE) and coord-backlog `done` (an originRoom's last item).
 * Every case isolates the ledger with KOVO_PENDING_SIGNOFFS_PATH in a temp dir; the CLIs run as real processes and
 * the landing proof runs against a real temp git repo.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { runKovoDispatchCli } from './helpers/dispatch-cli.ts'
import { branchLandedOnMainline } from '../scripts/lib/kovo-dispatch-dag-landed.mts'
import { landedOnMain, spawnGitRun } from '../scripts/lib/landed-on-main.mts'
import { REVERT_OF_TRAILER_KEY } from '../scripts/lib/merge-train-red-revert-record.mts'

const REPO = resolve(fileURLToPath(new URL('..', import.meta.url)))
const LEDGER_CLI = join(REPO, 'scripts', 'pending-signoffs.mts')
const BACKLOG_CLI = join(REPO, 'scripts', 'coord-backlog.mts')
const DISPATCH = join(REPO, 'scripts', 'kovo-dispatch.mjs')
const SIGNOFF_WIRING = join(REPO, 'scripts', 'lib', 'kovo-dispatch-signoff.mts')
const { loadPendingSignoffs, markSignoffDue, registerPendingSignoff } = (await import(
  pathToFileURL(LEDGER_CLI).href
)) as typeof import('../scripts/pending-signoffs.mts')
const { createDispatchSignoffs, rejectAppendSignoffOrigin } = (await import(
  pathToFileURL(SIGNOFF_WIRING).href
)) as typeof import('../scripts/lib/kovo-dispatch-signoff.mts')
const { parseDispatchArgs } = (await import(pathToFileURL(DISPATCH).href)) as {
  parseDispatchArgs(
    argv: string[],
    o: { env: Record<string, string>; cwd: string },
  ): { jobs: { stream: string; originRoom?: string; milestoneId?: string }[] }
}

const root = mkdtempSync(join(tmpdir(), 'pending-signoffs-'))
after(() => rmSync(root, { recursive: true, force: true }))
let seq = 0
const fresh = (): string => {
  const dir = join(root, `case-${++seq}`)
  mkdirSync(dir, { recursive: true })
  return dir
}
const baseEnv = (dir: string) => ({
  PATH: process.env.PATH ?? '',
  HOME: dir,
  KOVO_POOL_OFF: '1',
  KOVO_PENDING_SIGNOFFS_PATH: join(dir, 'ledger', 'pending-signoffs.jsonl'),
})

function run(script: string, args: string[], env: Record<string, string>, cwd = REPO) {
  const r = spawnSync(process.execPath, [script, ...args], { cwd, env, encoding: 'utf8' })
  return { code: r.status, stdout: r.stdout, stderr: r.stderr }
}

const minutesAgo = (m: number): string => new Date(Date.now() - m * 60_000).toISOString()

function gitRepo(dir: string) {
  const env = {
    PATH: process.env.PATH ?? '',
    HOME: dir,
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_AUTHOR_NAME: 't',
    GIT_AUTHOR_EMAIL: 't@example.invalid',
    GIT_COMMITTER_NAME: 't',
    GIT_COMMITTER_EMAIL: 't@example.invalid',
  }
  const git = (...args: string[]): string => {
    const r = spawnSync('git', ['-C', dir, ...args], { env, encoding: 'utf8' })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  writeFileSync(join(dir, 'a.txt'), 'a\n')
  git('add', '.')
  git('commit', '-qm', 'base')
  const base = git('rev-parse', 'HEAD')
  git('checkout', '-qb', 'agents/jam-work')
  writeFileSync(join(dir, 'b.txt'), 'b\n')
  git('add', '.')
  git('commit', '-qm', 'work')
  const tip = git('rev-parse', 'HEAD')
  git('checkout', '-q', 'main')
  const land = (): void => {
    git('merge', '-q', '--no-ff', '-m', 'Merge agents/jam-work', 'agents/jam-work')
    git('update-ref', 'refs/remotes/origin/main', 'HEAD')
  }
  return { base, tip, land }
}

describe('pending-signoffs ledger CLI', () => {
  it('register is idempotent on originRoom + milestoneId and merges new branches / run ids', () => {
    const dir = fresh()
    const env = baseEnv(dir)
    const reg = (...extra: string[]) =>
      run(LEDGER_CLI, ['register', '--room', 'jam-a', '--milestone', 'm1', ...extra], env)
    const first = reg('--branches', 'agents/x', '--dag', 'run-1', '--note', 'wave one')
    assert.equal(first.code, 0, first.stderr)
    assert.match(
      first.stdout,
      /^registered open {2}room=jam-a {2}milestone=m1 {2}branches=agents\/x/,
    )
    assert.match(reg('--branches', 'agents/x', '--dag', 'run-1').stdout, /^unchanged /)
    assert.match(
      reg('--branches', 'agents/x,agents/y').stdout,
      /^updated .*branches=agents\/x,agents\/y/,
    )
    const [r, ...rest] = loadPendingSignoffs(env.KOVO_PENDING_SIGNOFFS_PATH)
    assert.equal(rest.length, 0)
    assert.deepEqual(r?.expectedBranches, ['agents/x', 'agents/y'])
    assert.deepEqual(r?.dagRunIds, ['run-1'])
    assert.equal(r?.note, 'wave one')
    assert.equal(r?.status, 'open')
    const bad = run(LEDGER_CLI, ['register', '--room', '  ', '--milestone', 'm1'], env)
    assert.equal(bad.code, 2)
    assert.match(bad.stderr, /--room must be a non-empty string/)
  })

  it('mark-due flips open -> SIGNOFF_DUE; overdue honours the 15-minute threshold; accept clears it', () => {
    const dir = fresh()
    const env = baseEnv(dir)
    const file = env.KOVO_PENDING_SIGNOFFS_PATH
    const common = { expectedBranches: [], dagRunIds: [], baseSha: null, note: null }
    for (const m of ['old', 'young'])
      registerPendingSignoff(
        { ...common, originRoom: 'jam-b', milestoneId: m, now: minutesAgo(60) },
        file,
      )
    const due = (m: string, at: string) =>
      markSignoffDue(
        { originRoom: 'jam-b', milestoneId: m, landedShas: ['abc1234'], dagRunIds: [], now: at },
        file,
      )
    assert.equal(due('old', minutesAgo(20))[0]?.status, 'SIGNOFF_DUE')
    due('young', minutesAgo(5))
    const overdue = run(LEDGER_CLI, ['overdue', '--json'], env)
    assert.equal(overdue.code, 0, overdue.stderr)
    const rows = JSON.parse(overdue.stdout) as { reason: string; record: { milestoneId: string } }[]
    assert.deepEqual(
      rows.map(o => [o.record.milestoneId, o.reason]),
      [['old', 'due_elapsed']],
    )
    const wide = JSON.parse(run(LEDGER_CLI, ['overdue', '--minutes', '1', '--json'], env).stdout)
    assert.equal(wide.length, 2)
    // A repeat mark-due keeps the original dueAt (the overdue clock never resets).
    const again = run(
      LEDGER_CLI,
      ['mark-due', '--room', 'jam-b', '--milestone', 'old', '--sha', 'def5678'],
      env,
    )
    assert.equal(again.stdout, 'SIGNOFF_DUE room=jam-b milestone=old shas=abc1234,def5678\n')
    assert.match(
      run(LEDGER_CLI, ['overdue'], env).stdout,
      /OVERDUE reason=due_elapsed SIGNOFF_DUE {2}room=jam-b {2}milestone=old/,
    )
    const accept = run(
      LEDGER_CLI,
      ['accept', '--room', 'jam-b', '--milestone', 'old', '--sha', 'def5678'],
      env,
    )
    assert.equal(accept.stdout, 'ACCEPTED room=jam-b milestone=old\n')
    assert.equal(run(LEDGER_CLI, ['overdue'], env).stdout, 'no overdue sign-offs\n')
    const none = run(LEDGER_CLI, ['accept', '--room', 'jam-b', '--milestone', 'old'], env)
    assert.equal(none.code, 2)
    assert.match(none.stderr, /no open or due sign-off for room=jam-b milestone=old/)
    const listed = run(LEDGER_CLI, ['list', '--status', 'ACCEPTED', '--json'], env)
    assert.deepEqual(
      (JSON.parse(listed.stdout) as { milestoneId: string }[]).map(r => r.milestoneId),
      ['old'],
    )
  })

  it('overdue --check-git surfaces an open record once every expected branch landed on origin/main', () => {
    const dir = fresh()
    const env = baseEnv(dir)
    const repo = join(dir, 'repo')
    mkdirSync(repo)
    const g = gitRepo(repo)
    const reg = run(
      LEDGER_CLI,
      [
        'register',
        '--room',
        'jam-c',
        '--milestone',
        'm',
        '--branches',
        'agents/jam-work',
        '--base',
        g.base,
      ],
      env,
    )
    assert.equal(reg.code, 0, reg.stderr)
    const check = () => run(LEDGER_CLI, ['overdue', '--check-git', '--repo', repo], env).stdout
    assert.equal(check(), 'no overdue sign-offs\n')
    assert.equal(run(LEDGER_CLI, ['overdue'], env).stdout, 'no overdue sign-offs\n')
    g.land()
    assert.match(check(), /^OVERDUE reason=branches_landed open {2}room=jam-c {2}milestone=m/)
  })
})

describe('kovo-dispatch originRoom / milestoneId', () => {
  const dir = fresh()
  const env = baseEnv(dir)
  const manifest = (
    name: string,
    top: Record<string, unknown>,
    job: Record<string, unknown> = {},
  ) => {
    for (const id of ['a', 'b'])
      writeFileSync(
        join(dir, `${id}.md`),
        `# Task ${id}\n\nAdd a small helper and one focused test.\n`,
      )
    const jobs = ['a', 'b'].map(id => ({
      id,
      stream: `signoff-${id}`,
      promptFile: `${id}.md`,
      ...(id === 'a' ? job : {}),
    }))
    const path = join(dir, name)
    writeFileSync(path, JSON.stringify({ ...top, jobs }))
    return path
  }

  it('--validate accepts the pair on the manifest object and on a job (real process)', () => {
    const top = manifest('top.json', { originRoom: 'jam-d', milestoneId: 'm-top' })
    const v = run(DISPATCH, ['--validate', '--dag', top], env)
    assert.equal(v.code, 0, v.stderr)
    assert.equal(JSON.parse(v.stdout).ok, true)
    const job = manifest(
      'job.json',
      { originRoom: 'jam-d', milestoneId: 'm-top' },
      { originRoom: 'jam-x', milestoneId: 'm-job' },
    )
    assert.equal(run(DISPATCH, ['--validate', '--dag', job], env).code, 0)
    const parsed = parseDispatchArgs(['--dag', job], { env, cwd: REPO }).jobs
    assert.deepEqual(
      parsed.map(j => [j.stream, j.originRoom, j.milestoneId]),
      [
        ['signoff-a', 'jam-x', 'm-job'],
        ['signoff-b', 'jam-d', 'm-top'],
      ], // a job's own pair wins over the manifest's
    )
  })

  it('--validate rejects non-string, blank or unpaired fields as DAG_INVALID / ARGV_INVALID', async () => {
    const cases: [string, Record<string, unknown>, Record<string, unknown>, RegExp][] = [
      [
        'num.json',
        {},
        { originRoom: 7, milestoneId: 'm' },
        /originRoom must be a non-empty string/,
      ],
      [
        'blank.json',
        { originRoom: 'jam-d', milestoneId: '   ' },
        {},
        /milestoneId must be a non-empty string/,
      ],
      ['unpaired.json', { originRoom: 'jam-d' }, {}, /declared together \(milestoneId missing\)/],
    ]
    for (const [name, top, job, why] of cases) {
      const v = await runKovoDispatchCli(['--validate', '--dag', manifest(name, top, job)], {
        cwd: REPO,
        env,
      })
      assert.equal(v.code, 2, name)
      assert.match(v.stderr, /PREFLIGHT_FAIL code=DAG_INVALID/, name)
      assert.match(v.stderr, why, name)
    }
    writeFileSync(
      join(dir, 'single.md'),
      '# Task single\n\nAdd a small helper and one focused test.\n',
    )
    const single = [
      '--validate',
      '--stream',
      'signoff-single',
      '--prompt-file',
      join(dir, 'single.md'),
    ]
    const lone = await runKovoDispatchCli([...single, '--origin-room', 'jam-d'], { cwd: REPO, env })
    assert.equal(lone.code, 2)
    assert.match(lone.stderr, /PREFLIGHT_FAIL code=ARGV_INVALID .*declared together/)
    const paired = [...single, '--origin-room', 'jam-d', '--milestone-id', 'm-single']
    assert.equal((await runKovoDispatchCli(paired, { cwd: REPO, env })).code, 0)
  })

  it('--append refuses the pair (the launching run owns the ledger row)', () => {
    assert.throws(
      () => rejectAppendSignoffOrigin([{ stream: 's' }], { originRoom: 'r' }, Error),
      /--append/,
    )
    assert.throws(() => rejectAppendSignoffOrigin([{ milestoneId: 'm' }], {}, Error), /--append/)
    rejectAppendSignoffOrigin([{ stream: 's' }], {}, Error)
  })

  it('launch registers the milestone; settle marks it due only once its branch landed on the mainline', () => {
    const caseDir = fresh()
    const caseEnv = baseEnv(caseDir)
    const repo = join(caseDir, 'repo')
    mkdirSync(repo)
    const g = gitRepo(repo)
    const lines: string[] = []
    const jobs = [
      { stream: 'jam-work', mode: 'implement', originRoom: 'jam-e', milestoneId: 'm1' },
      { stream: 'jam-notes', mode: 'research', originRoom: 'jam-e', milestoneId: 'm1' },
      { stream: 'unrelated', mode: 'implement' },
    ]
    const make = () => createDispatchSignoffs(jobs, { env: caseEnv, say: l => lines.push(l) })
    const early = make()
    early.launch({ runId: 'run-9', baseSha: g.base })
    assert.match(
      lines[0] ?? '',
      /SIGNOFF_REGISTERED room=jam-e milestone=m1 action=registered branches=agents\/jam-work$/,
    )
    early.settle({ repoRoot: repo })
    assert.match(
      lines.at(-1) ?? '',
      /SIGNOFF_PENDING room=jam-e milestone=m1 unlanded=agents\/jam-work/,
    )
    g.land()
    const done = make()
    done.launch({ runId: 'run-9', baseSha: g.base })
    done.settle({ repoRoot: repo })
    assert.equal(lines.at(-1), `[kovo-dispatch] SIGNOFF_DUE room=jam-e milestone=m1 shas=${g.tip}`)
    const [r] = loadPendingSignoffs(caseEnv.KOVO_PENDING_SIGNOFFS_PATH)
    assert.equal(r?.status, 'SIGNOFF_DUE')
    assert.deepEqual(r?.dagRunIds, ['run-9'])
    assert.deepEqual(r?.landedShas, [g.tip])
  })
})

describe('coord-backlog done -> SIGNOFF_DUE', () => {
  it('fires only when the last open item of an originRoom closes (real process)', () => {
    const dir = fresh()
    const env = baseEnv(dir)
    const store = join(dir, 'backlog.jsonl')
    const add = (id: string, file: string) =>
      run(
        BACKLOG_CLI,
        [
          'add',
          '--file',
          store,
          '--id',
          id,
          '--source',
          'jam-f',
          '--track',
          'systemic',
          '--priority',
          'p2',
          '--urgency',
          'pull',
          '--files',
          file,
          '--summary',
          `item ${id}`,
          '--origin-room',
          'jam-f',
        ],
        env,
      )
    assert.equal(add('jam-f-1', 'scripts/one.mts').code, 0)
    assert.equal(add('jam-f-2', 'scripts/two.mts').code, 0)
    assert.match(readFileSync(store, 'utf8'), /"originRoom":"jam-f"/)
    const first = run(BACKLOG_CLI, ['done', '--file', store, 'jam-f-1', '--sha', 'aaaaaaa'], env)
    assert.equal(first.code, 0, first.stderr)
    assert.equal(first.stdout, 'done jam-f-1 @aaaaaaa\n')
    const last = run(BACKLOG_CLI, ['done', '--file', store, 'jam-f-2', '--sha', 'bbbbbbb'], env)
    assert.equal(last.code, 0, last.stderr)
    assert.equal(
      last.stdout,
      'done jam-f-2 @bbbbbbb\nSIGNOFF_DUE room=jam-f milestone=jam-f shas=aaaaaaa,bbbbbbb\n',
    )
    const [r] = loadPendingSignoffs(env.KOVO_PENDING_SIGNOFFS_PATH)
    assert.equal(r?.status, 'SIGNOFF_DUE')
  })
})

/**
 * QA 558fcd95b defect 2: gate repairs and P0 fix-forwards write a full-sha `Revert-of: <merge>` trailer on PARTIAL
 * reverts (a subset of the landing's files). The one landed-on-main predicate counts a landing reverted only when a
 * live mainline commit undoes its WHOLE change, so a partial revert keeps it landed and its milestone still reaches
 * SIGNOFF_DUE (dispatch settle in-process, `overdue --check-git` as a real process). Twin: the same trailer on a
 * revert of every file vetoes the landing on every path.
 */
describe('a partial Revert-of: revert keeps the landing landed', () => {
  const STREAM = 'partial-x'
  const BRANCH = `agents/${STREAM}`

  /** A two-file landing merged --no-ff onto main; `revertFiles` lands a full-sha fix-forward on main + origin/main. */
  function landedRepo() {
    const dir = fresh()
    const repo = join(dir, 'repo')
    mkdirSync(repo)
    const env = baseEnv(dir)
    const id = { GIT_AUTHOR_NAME: 't', GIT_AUTHOR_EMAIL: 't@example.invalid', GIT_CONFIG_NOSYSTEM: '1' }
    const gitEnv = { ...env, ...id, GIT_COMMITTER_NAME: 't', GIT_COMMITTER_EMAIL: 't@example.invalid' }
    const git = (...args: string[]): string => {
      const r = spawnSync('git', ['-C', repo, ...args], { env: gitEnv, encoding: 'utf8' })
      assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
      return r.stdout.trim()
    }
    git('init', '-q', '-b', 'main')
    writeFileSync(join(repo, 'a.txt'), 'a\n')
    git('add', '.')
    git('commit', '-qm', 'base')
    const base = git('rev-parse', 'HEAD')
    git('checkout', '-qb', BRANCH)
    writeFileSync(join(repo, 'one.txt'), 'one\n')
    writeFileSync(join(repo, 'two.txt'), 'two\n')
    git('add', '.')
    git('commit', '-qm', 'work')
    const tip = git('rev-parse', 'HEAD')
    git('checkout', '-q', 'main')
    git('merge', '-q', '--no-ff', '-m', `Merge ${BRANCH} (merge batch)`, BRANCH)
    const merge = git('rev-parse', 'HEAD')
    const revertFiles = (...files: string[]) => {
      git('rm', '-q', ...files)
      git('commit', '-qm', `fix-forward ${files.join(',')}\n\n${REVERT_OF_TRAILER_KEY} ${merge}`)
      git('update-ref', 'refs/remotes/origin/main', 'HEAD')
    }
    return { env, repo, base, tip, revertFiles }
  }
  type Landed = ReturnType<typeof landedRepo>

  const probes = (r: Landed) => ({
    v: landedOnMain(
      {
        branch: BRANCH,
        tipRefs: [`refs/heads/${BRANCH}`],
        mainRefs: ['refs/heads/main', 'refs/remotes/origin/main'],
        landingRecords: [],
        witnessedTip: null,
        freshness: { kind: 'exact-tip', tip: r.tip },
      },
      spawnGitRun(r.repo),
    ),
    dag: branchLandedOnMainline({ repoRoot: r.repo, branch: BRANCH, baseSha: r.base }),
  })

  /** Dispatch launch + settle of one implement job's milestone; the ledger row status and the say lines. */
  function settle(r: Landed) {
    const lines: string[] = []
    const job = { stream: STREAM, mode: 'implement', originRoom: 'room-p', milestoneId: 'm' }
    const s = createDispatchSignoffs([job], { env: r.env, say: l => lines.push(l) })
    s.launch({ runId: 'run-1', baseSha: r.base })
    s.settle({ repoRoot: r.repo })
    return { status: loadPendingSignoffs(r.env.KOVO_PENDING_SIGNOFFS_PATH)[0]?.status, lines }
  }

  /** `overdue --check-git` (real process) over the ledger. */
  const checkGit = (r: Landed) =>
    run(LEDGER_CLI, ['overdue', '--check-git', '--repo', r.repo], r.env).stdout

  it('single-file fix-forward: landed on every probe, milestone reaches SIGNOFF_DUE', () => {
    const r = landedRepo()
    r.revertFiles('one.txt')
    const { v, dag } = probes(r)
    assert.equal(v.kind === 'landed' && v.via, 'merge', JSON.stringify(v))
    assert.equal(dag.kind, 'landed', JSON.stringify(dag))
    const s = settle(r)
    assert.equal(s.status, 'SIGNOFF_DUE', s.lines.join('\n'))
    assert.ok(s.lines.some(l => l.includes('SIGNOFF_DUE room=room-p milestone=m')))
  })

  it('twin: the same trailer on a revert of every file vetoes the landing on every probe', () => {
    const r = landedRepo()
    r.revertFiles('one.txt', 'two.txt')
    const { v, dag } = probes(r)
    assert.deepEqual(v, { kind: 'pending', tip: r.tip, reason: 'reverted_on_mainline' })
    assert.deepEqual(dag, { kind: 'not_landed', reason: 'reverted_on_mainline' })
    const s = settle(r)
    assert.equal(s.status, 'open')
    assert.ok(s.lines.some(l => l.includes(`SIGNOFF_PENDING room=room-p milestone=m unlanded=${BRANCH}`)))
    assert.equal(checkGit(r), 'no overdue sign-offs\n')
  })

  it('overdue --check-git (real process) surfaces the partially reverted milestone as branches_landed', () => {
    const r = landedRepo()
    r.revertFiles('two.txt')
    const reg = run(
      LEDGER_CLI,
      ['register', '--room', 'room-p', '--milestone', 'm', '--branches', BRANCH, '--base', r.base],
      r.env,
    )
    assert.equal(reg.code, 0, reg.stderr)
    assert.match(checkGit(r), /^OVERDUE reason=branches_landed open {2}room=room-p {2}milestone=m/)
  })
})
