/**
 * kovo-dispatch queue mode (scripts/lib/kovo-dispatch-lease-queue.mts): `--after-branch`, `--wait-leases`, per-job
 * `"afterBranches"` and `--append-window-sec`. In-process: live-PID lease conflicts block until released, dead-PID
 * descriptors are pruned (never deadlock), after-branch waits flip on a real git merge, the wait ceiling fails
 * closed. Real process: the actual CLI parks a `--dag` node on an unlanded branch while its sibling runs at t=0, and
 * a dispatch-wide `--after-branch` times out with exit 75. Every run uses an isolated temp KOVO_STATE_DIR + git repo.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { spawnDisposable } from './helpers/disposable.ts'
import {
  QUEUE_WAIT_TIMEOUT_EXIT_CODE,
  findConflictingActiveLeases,
  isBranchLandedOnMain,
  waitForQueuePreconditions,
} from '../scripts/lib/kovo-dispatch-lease-queue.mts'
import { type LandingRecord, spawnGitRun } from '../scripts/lib/landed-on-main.mts'
import { dagRunsDir, openDagRun, readDagRunMeta } from '../scripts/lib/kovo-dispatch-dag-inbox.mts'
import { acquireRepairClaim } from '../scripts/lib/kovo-dispatch-repair-claim.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')
type Fn = (...a: any[]) => any
const lib = (rel: string) => new URL(`../scripts/${rel}`, import.meta.url).href
const { normalizeJob, parseDispatchArgs } = (await import(lib('kovo-dispatch.mjs'))) as Record<
  string,
  Fn
>
const { parseDagEntry } = (await import(lib('lib/kovo-dispatch-dag.mjs'))) as Record<string, Fn>
const { KovoDispatchUsageError } = (await import(lib('lib/kovo-dispatch-results.mjs'))) as {
  KovoDispatchUsageError: new (message: string) => Error
}

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
const sleep = (ms: number) => new Promise(r => setTimeout(r, ms))

async function until(cond: () => boolean, what: string, ms = 8000) {
  const deadline = Date.now() + ms
  while (!cond()) {
    assert.ok(Date.now() < deadline, `timed out waiting for ${what}`)
    await sleep(15)
  }
}

function fixture() {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-lease-queue-')))
  roots.push(root)
  const repo = join(root, 'repo')
  mkdirSync(repo)
  const git = (...a: string[]) =>
    execFileSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@t', ...a], {
      encoding: 'utf8',
    })
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'README.md'), 'x\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'init')
  const state = join(root, 'state')
  const env: Record<string, string> = {
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_WORKTREES_DIR: join(root, 'worktrees'),
    HOME: root,
  }
  /** `agents/<name>` with one own commit, not merged into main. */
  const branch = (name: string) => {
    git('switch', '-q', '-c', `agents/${name}`)
    writeFileSync(join(repo, `${name}.txt`), `${name}\n`)
    git('add', '-A')
    git('commit', '-q', '-m', `work ${name}`)
    git('switch', '-q', 'main')
  }
  const land = (name: string) =>
    git('merge', '-q', '--no-ff', '-m', `Merge agents/${name} (merge batch)`, `agents/${name}`)
  return { root, repo, state, env, git, branch, land, runs: dagRunsDir(env) }
}
type Fx = ReturnType<typeof fixture>

/** A `--dag` run descriptor as openDagRun / the inbox sync writes it. */
function writeRun(
  fx: Fx,
  runId: string,
  pid: number,
  nodes: { stream: string; status: string; lease: string[] | null; exclusive?: boolean }[],
) {
  const dir = join(fx.runs, runId)
  mkdirSync(dir, { recursive: true })
  const meta = {
    version: 1,
    runId,
    pid,
    startTs: Date.now(),
    repo: fx.repo,
    ownerRoom: null,
    baseRef: 'HEAD',
    waveTitle: '',
    appendDeadlineTs: null,
    closed: false,
    closedTs: null,
    nodes: nodes.map(n => ({ id: n.stream, mode: null, dependsOn: [], leaseWait: [], ...n })),
  }
  writeFileSync(join(dir, 'meta.json'), JSON.stringify(meta))
  return dir
}

const deadPid = () => spawnSync(process.execPath, ['-e', '0']).pid!

/** A freshness anchor older than every fixture commit (the reused-name case pins a newer one). */
const PAST = '2000-01-01T00:00:00.000Z'

function waitOpts(fx: Fx, lines: string[], over: Record<string, unknown> = {}) {
  return {
    registeredAt: PAST,
    afterBranches: [] as string[],
    waitLeases: false,
    requestedFiles: [] as string[],
    stateDir: fx.runs,
    repoDir: fx.repo,
    pollMs: 20,
    maxWaitSec: 5,
    log: (l: string) => lines.push(l),
    exclusive: false,
    claim: { kind: 'none' } as const,
    landingRecords: async () => [],
    env: fx.env,
    ...over,
  }
}
const landedCtx = (repo: string, registeredAt = PAST) => ({
  registeredAt,
  git: spawnGitRun(repo),
  landingRecords: [] as LandingRecord[],
  witnessed: new Map<string, string>(),
})
const count = (lines: string[], re: RegExp) => lines.filter(l => re.test(l)).length

describe('kovo-dispatch lease queue (in-process)', () => {
  it('a plain live overlap is a soft hint (no QUEUE_WAIT); our own run never blocks us', async () => {
    const fx = fixture()
    const other = process.ppid // alive, and not this process: another dispatcher's run
    writeRun(fx, 'r-soft', other, [
      { stream: 'up', status: 'active', lease: ['scripts/lib/*.mts'] },
    ])
    writeRun(fx, 'r-own', process.pid, [
      { stream: 'mine', status: 'active', lease: ['scripts/**'], exclusive: true },
    ])
    const req = { files: ['scripts/lib/a.mts'], exclusive: false, selfPid: process.pid }
    assert.deepEqual(await findConflictingActiveLeases(req, fx.runs), [])
    const lines: string[] = []
    const opts = waitOpts(fx, lines, { waitLeases: true, requestedFiles: ['scripts/lib/a.mts'] })
    const r = await waitForQueuePreconditions(opts)
    assert.equal(r.ok, true, lines.join('\n'))
    assert.equal(count(lines, /QUEUE_WAIT /), 0, lines.join('\n'))
    assert.equal(
      count(lines, /SOFT_LEASE_OVERLAP_HINT run_id=r-soft stream=up files=scripts\/lib\/a\.mts/),
      1,
    )
  })

  it('an exclusive live node blocks until released, then QUEUE_READY (one line each)', async () => {
    const fx = fixture()
    const other = process.ppid
    const busy = { stream: 'up', status: 'active', lease: ['scripts/lib/*.mts'], exclusive: true }
    writeRun(fx, 'r-live', other, [
      busy,
      { stream: 'other', status: 'active', lease: ['src/x.ts'], exclusive: true },
    ])
    const req = {
      files: ['scripts/lib/a.mts', 'docs/z.md'],
      exclusive: false,
      selfPid: process.pid,
    }
    const hits = await findConflictingActiveLeases(req, fx.runs)
    assert.deepEqual(hits, [
      { runId: 'r-live', pid: other, stream: 'up', overlappingFiles: ['scripts/lib/a.mts'] },
    ])
    const lines: string[] = []
    const opts = waitOpts(fx, lines, { waitLeases: true, requestedFiles: ['scripts/lib/a.mts'] })
    const waiting = waitForQueuePreconditions(opts)
    await until(() => count(lines, /QUEUE_WAIT /) === 1, 'QUEUE_WAIT')
    await sleep(120) // several polls: still exactly one QUEUE_WAIT line
    writeRun(fx, 'r-live', other, [{ ...busy, status: 'ok' }])
    const r = await waiting
    assert.equal(r.ok, true)
    assert.equal(count(lines, /QUEUE_WAIT /), 1, lines.join('\n'))
    assert.equal(count(lines, /QUEUE_READY waited_s=\d+/), 1, lines.join('\n'))
    assert.match(lines[0], /reason="lease:r-live\/up\(scripts\/lib\/a\.mts\)"/)
  })

  it('a dead-PID stale lease is pruned immediately (never deadlocks after a crash)', async () => {
    const fx = fixture()
    const pid = deadPid()
    const dead = { stream: 'up', status: 'active', lease: ['a.ts'], exclusive: true }
    const dir = writeRun(fx, 'r-dead', pid, [dead])
    const lines: string[] = []
    const opts = waitOpts(fx, lines, { waitLeases: true, requestedFiles: ['a.ts'], maxWaitSec: 0 })
    const r = await waitForQueuePreconditions(opts)
    assert.equal(r.ok, true, lines.join('\n'))
    assert.ok(!existsSync(dir), 'dead-PID descriptor pruned')
    assert.equal(
      count(lines, new RegExp(`DAG_RUN_PRUNED run_id=r-dead reason=dead-pid pid=${pid}`)),
      1,
    )
    assert.equal(count(lines, /QUEUE_WAIT /), 0)
    const req = { files: ['a.ts'], exclusive: true, selfPid: process.pid }
    assert.deepEqual(await findConflictingActiveLeases(req, join(fx.root, 'missing')), [])
  })

  it('--after-branch waits until the branch tip lands on main (ancestor), then releases', async () => {
    const fx = fixture()
    const fork = fx.git('rev-parse', 'main').trim()
    fx.branch('up')
    const tip = fx.git('rev-parse', 'agents/up').trim()
    assert.deepEqual(isBranchLandedOnMain('agents/up', landedCtx(fx.repo)), {
      kind: 'pending',
      reason: 'not_on_main',
      tip,
      branch: 'agents/up',
    })
    const lines: string[] = []
    const waiting = waitForQueuePreconditions(waitOpts(fx, lines, { afterBranches: ['up'] }))
    await until(() => count(lines, /QUEUE_WAIT /) === 1, 'QUEUE_WAIT')
    assert.match(lines.join('\n'), /reason="branch:up\(not_on_main\)"/)
    fx.land('up')
    const r = await waiting
    assert.equal(r.ok, true)
    assert.equal(count(lines, /QUEUE_READY/), 1)
    assert.equal(count(lines, /QUEUE_FETCH_FAILED/), 1, 'no origin: reported once, never per poll')
    assert.deepEqual(isBranchLandedOnMain('up', landedCtx(fx.repo)), {
      kind: 'landed',
      via: 'merge',
      tip,
      mainRef: 'refs/heads/main',
      base: fork,
      landedAt: fx.git('rev-parse', 'main').trim(),
      branch: 'agents/up',
    })
  })

  it('QA 05f8bdf44: a reused name whose old tip landed before registration waits for the new tip', async () => {
    const fx = fixture()
    const old = { ...process.env, GIT_COMMITTER_DATE: '2001-01-01T00:00:00Z' }
    const gitOld = (...a: string[]) =>
      execFileSync('git', ['-C', fx.repo, '-c', 'user.name=t', '-c', 'user.email=t@t', ...a], {
        env: old,
      })
    gitOld('switch', '-q', '-c', 'agents/reuse')
    writeFileSync(join(fx.repo, 'reuse-old.txt'), 'old\n')
    gitOld('add', '-A')
    gitOld('commit', '-q', '-m', 'old use of the name')
    gitOld('switch', '-q', 'main')
    fx.land('reuse')
    const registeredAt = '2010-01-01T00:00:00.000Z'
    const oldTip = fx.git('rev-parse', 'agents/reuse').trim()
    // The ref still names the old landed tip: a past use of the name, never this waiter's landing.
    assert.deepEqual(isBranchLandedOnMain('reuse', landedCtx(fx.repo, registeredAt)), {
      kind: 'pending',
      reason: 'stale_tip',
      tip: oldTip,
      branch: 'agents/reuse',
    })
    assert.equal(
      isBranchLandedOnMain('reuse', landedCtx(fx.repo)).kind,
      'landed',
      'anchor-free control',
    )
    // Re-cut with a new, unlanded tip: still not landed. It lands only once the new tip merges.
    fx.git('branch', '-q', '-D', 'agents/reuse')
    fx.branch('reuse')
    const lines: string[] = []
    const opts = waitOpts(fx, lines, { afterBranches: ['reuse'], registeredAt })
    const waiting = waitForQueuePreconditions(opts)
    await until(() => count(lines, /QUEUE_WAIT /) === 1, 'QUEUE_WAIT')
    assert.match(lines.join('\n'), /reason="branch:reuse\(not_on_main\)"/)
    fx.land('reuse')
    assert.equal((await waiting).ok, true, lines.join('\n'))
  })

  it('a deleted ref lands only via its witnessed tip; never-existing refs and in-flight streams wait', async () => {
    const fx = fixture()
    fx.branch('gone')
    const ctx = landedCtx(fx.repo)
    assert.equal(isBranchLandedOnMain('agents/gone', ctx).kind, 'pending') // witnesses the off-main tip
    fx.land('gone')
    fx.git('branch', '-q', '-D', 'agents/gone')
    // A bare `Merge agents/gone (merge batch)` subject is no proof: a fresh waiter sees a missing ref.
    assert.equal(isBranchLandedOnMain('agents/gone', landedCtx(fx.repo)).kind, 'missing')
    assert.equal(isBranchLandedOnMain('agents/gone', ctx).kind, 'landed')
    assert.deepEqual(isBranchLandedOnMain('agents/never', landedCtx(fx.repo)), {
      kind: 'missing',
      branch: 'agents/never',
    })
    // A just-cut branch (no own commits) is trivially an ancestor: a live run still working it keeps it pending.
    fx.git('branch', 'agents/fresh')
    writeRun(fx, 'r-busy', process.pid, [{ stream: 'fresh', status: 'active', lease: null }])
    const lines: string[] = []
    const r = await waitForQueuePreconditions(
      waitOpts(fx, lines, { afterBranches: ['agents/fresh'], maxWaitSec: 0 }),
    )
    assert.equal(r.ok, false)
    assert.match(lines.join('\n'), /branch:agents\/fresh\(in-flight:r-busy\)/)
  })

  it('a stream whose claim a live dispatch holds (no --dag descriptor) waits until released, even once landed', async () => {
    const fx = fixture()
    fx.git('branch', 'agents/solo') // wt-new.sh cuts agents/<stream> at main HEAD before the first commit
    assert.equal(isBranchLandedOnMain('agents/solo', landedCtx(fx.repo)).kind, 'no_own_commits')
    const claim = acquireRepairClaim('solo', { env: fx.env })
    assert.ok(claim, 'claim taken')
    const lines: string[] = []
    const waiting = waitForQueuePreconditions(
      waitOpts(fx, lines, { afterBranches: ['agents/solo'] }),
    )
    await until(() => count(lines, /QUEUE_WAIT /) === 1, 'QUEUE_WAIT')
    assert.match(
      lines.join('\n'),
      new RegExp(`branch:agents/solo\\(claim-held:pid=${process.pid}\\)`),
    )
    fx.git('branch', '-q', '-D', 'agents/solo')
    fx.branch('solo')
    fx.land('solo') // landed, but the stream is still owned: a held claim outranks the landing verdict
    await new Promise(r => setTimeout(r, 150))
    assert.equal(count(lines, /QUEUE_READY/), 0, 'held claim never releases the queue')
    claim.release()
    const r = await waiting
    assert.equal(r.ok, true, lines.join('\n'))
    assert.equal(count(lines, /QUEUE_READY/), 1)
  })

  it('pmr-989d4281eb37: an upstream committed before registration and merged while in flight releases the queue', async () => {
    for (const hold of ['claim', 'dag'] as const) {
      const fx = fixture()
      const stream = `pre-${hold}`
      const pre = { ...process.env, GIT_COMMITTER_DATE: '2001-01-01T00:00:00Z' }
      const gitPre = (...a: string[]) =>
        execFileSync('git', ['-C', fx.repo, '-c', 'user.name=t', '-c', 'user.email=t@t', ...a], {
          env: pre,
        })
      gitPre('switch', '-q', '-c', `agents/${stream}`)
      writeFileSync(join(fx.repo, `${stream}.txt`), 'x\n')
      gitPre('add', '-A')
      gitPre('commit', '-q', '-m', `work ${stream}`)
      gitPre('switch', '-q', 'main')
      // The upstream is still going through the merge gate: claim held (or DAG node active) the whole time.
      const claim = hold === 'claim' ? acquireRepairClaim(stream, { env: fx.env }) : null
      if (hold === 'claim') assert.ok(claim, 'claim taken')
      else writeRun(fx, 'r-up', process.pid, [{ stream, status: 'active', lease: null }])
      const lines: string[] = []
      // The production anchor: the moment the downstream dispatch starts waiting.
      const opts = waitOpts(fx, lines, {
        afterBranches: [`agents/${stream}`],
        registeredAt: new Date().toISOString(),
      })
      const waiting = waitForQueuePreconditions(opts)
      await until(() => count(lines, /QUEUE_WAIT /) === 1, 'QUEUE_WAIT')
      await sleep(60) // several polls while held: each one witnesses the off-main tip
      fx.land(stream)
      if (claim) claim.release()
      else writeRun(fx, 'r-up', process.pid, [{ stream, status: 'ok', lease: null }])
      const r = await waiting
      assert.equal(r.ok, true, `${hold}: ${lines.join('\n')}`)
    }
  })

  it('maxWaitSec elapsing fails closed with QUEUE_WAIT_TIMEOUT', async () => {
    const fx = fixture()
    fx.branch('slow')
    const lines: string[] = []
    let t = 0
    const r = await waitForQueuePreconditions(
      waitOpts(fx, lines, { afterBranches: ['agents/slow'], maxWaitSec: 1, now: () => (t += 400) }),
    )
    assert.deepEqual(
      { ok: r.ok, reason: !r.ok && r.reason },
      { ok: false, reason: 'timeout' },
      lines.join('\n'),
    )
    assert.equal(count(lines, /QUEUE_WAIT /), 1)
    assert.equal(count(lines, /QUEUE_WAIT_TIMEOUT waited_s=\d+ pending="branch:agents\/slow/), 1)
    assert.equal(QUEUE_WAIT_TIMEOUT_EXIT_CODE, 75)
  })

  it('--append-window-sec extends the append window; queue flags parse and validate', () => {
    const fx = fixture()
    const brief = join(fx.root, 'b.md')
    writeFileSync(brief, 'Add a unit test for the parser seam and keep it deterministic.\n')
    const dag = join(fx.root, 'dag.json')
    const job = {
      stream: 's1',
      promptFile: brief,
      lease: ['scripts/x.mts'],
      afterBranches: 'agents/a',
    }
    writeFileSync(dag, JSON.stringify([job]))
    const argv = ['--dag', dag, '--append-window-sec', '14400', '--wait-leases']
    const opts = parseDispatchArgs(
      [...argv, '--after-branch', 'agents/a,b', '--after-branch', 'c'],
      {
        cwd: fx.root,
      },
    )
    assert.equal(opts.appendWindowSec, 14400)
    assert.equal(opts.waitLeases, true)
    assert.deepEqual(opts.afterBranches, ['agents/a', 'b', 'c'])
    assert.deepEqual(opts.dag[0].afterBranches, ['agents/a'])
    let t = 1_000_000
    const live = openDagRun({
      env: fx.env,
      repo: fx.repo,
      baseRef: 'HEAD',
      waveTitle: '',
      appendWindowSec: opts.appendWindowSec,
      normalizeJob,
      UsageError: KovoDispatchUsageError,
      say: () => {},
      now: () => t,
    })
    try {
      const [runId] = readdirSync(fx.runs)
      const meta = readDagRunMeta(join(fx.runs, runId))
      assert.ok(meta.ok && meta.meta.appendDeadlineTs === t + 14400 * 1000, JSON.stringify(meta))
    } finally {
      t += 1
      live.close()
    }
    const where = { baseDir: fx.root, normalizeJob, UsageError: KovoDispatchUsageError }
    assert.throws(
      () => parseDagEntry({ ...job, afterBranches: ['../x'] }, 'job[0]', where),
      /invalid branch/,
    )
    const noLease = join(fx.root, 'nolease.json')
    writeFileSync(noLease, JSON.stringify([{ stream: 's2', promptFile: brief }]))
    assert.throws(
      () => parseDispatchArgs(['--dag', noLease, '--wait-leases'], { cwd: fx.root }),
      /--wait-leases needs a --dag whose jobs declare "lease"/,
    )
  })
})

describe('kovo-dispatch queue mode (real process)', () => {
  it(
    'a DAG node with afterBranches parks while its sibling starts at t=0, then runs once the branch lands',
    { timeout: 20_000 },
    async t => {
      const fx = fixture()
      fx.branch('up')
      const dagFile = join(fx.root, 'dag.json')
      writeFileSync(
        dagFile,
        JSON.stringify([
          { id: 'gated', cmd: 'touch gated-ran', afterBranches: ['agents/up'] },
          { id: 'free', cmd: 'touch free-ran' },
        ]),
      )
      const env = { ...process.env, ...fx.env, KOVO_POOL_OFF: '1', CI: '' }
      const argv = [SCRIPT, '--dag', dagFile, '--queue-poll-ms', '30', '--append-window-sec', '0']
      const runner = spawnDisposable(t, process.execPath, argv, {
        cwd: fx.repo,
        env,
        stdio: ['ignore', 'pipe', 'pipe'],
      })
      let out = ''
      let err = ''
      runner.child.stdout!.on('data', c => (out += c))
      runner.child.stderr!.on('data', c => (err += c))
      const exited = new Promise<number | null>(r => runner.child.on('close', code => r(code)))
      await until(() => existsSync(join(fx.repo, 'free-ran')), `free to run:\n${err}`)
      await until(() => /QUEUE_WAIT id=gated /.test(err), `gated QUEUE_WAIT:\n${err}`)
      assert.ok(!existsSync(join(fx.repo, 'gated-ran')), 'gated waits for agents/up')
      fx.land('up')
      const code = await exited
      assert.equal(code, 0, `${out}\n${err}`)
      assert.ok(existsSync(join(fx.repo, 'gated-ran')))
      assert.equal(err.match(/QUEUE_WAIT id=gated /g)?.length, 1, err)
      assert.match(err, /QUEUE_READY id=gated waited_s=\d+/)
      assert.match(out, /DAG_DONE exit=0 jobs=2 ok=2 failed=0 skipped=0/)
    },
  )

  it(
    'a single job gated by --after-branch branches from the post-landing HEAD, not the pre-park one',
    { timeout: 20_000 },
    async t => {
      const fx = fixture()
      fx.branch('up')
      const preParkHead = fx.git('rev-parse', 'HEAD').trim()
      const brief = join(fx.root, 'b.md')
      writeFileSync(brief, 'Add a unit test for the parser seam and keep it deterministic.\n')
      const noModel = join(fx.root, 'no-claude') // hermetic: the worker can never reach a real model CLI
      const env = {
        ...process.env,
        ...fx.env,
        KOVO_POOL_OFF: '1',
        CI: '',
        KOVO_DISPATCH_CLAUDE_BIN: noModel,
      }
      const argv = [SCRIPT, '--stream', 's1', '--prompt-file', brief, '--mode', 'research']
      argv.push('--after-branch', 'agents/up', '--queue-poll-ms', '30')
      const runner = spawnDisposable(t, process.execPath, argv, {
        cwd: fx.repo,
        env,
        stdio: ['ignore', 'pipe', 'pipe'],
      })
      let err = ''
      runner.child.stdout!.on('data', () => {})
      runner.child.stderr!.on('data', c => (err += c))
      const exited = new Promise<number | null>(r => runner.child.on('close', code => r(code)))
      await until(() => /QUEUE_WAIT reason="branch:agents\/up/.test(err), `QUEUE_WAIT:\n${err}`)
      fx.land('up')
      const landedHead = fx.git('rev-parse', 'HEAD').trim()
      assert.notEqual(landedHead, preParkHead)
      await exited
      const base = /\[kovo-dispatch\] start jobs=1 \S+ base=(\w+) /.exec(err)?.[1]
      assert.equal(
        base,
        landedHead.slice(0, 8),
        `job base must include the landed upstream:\n${err}`,
      )
    },
  )

  it(
    'a dispatch-wide --after-branch that never lands fails closed with exit 75',
    { timeout: 20_000 },
    () => {
      const fx = fixture()
      fx.branch('never')
      const dagFile = join(fx.root, 'dag.json')
      writeFileSync(dagFile, JSON.stringify([{ id: 'n', cmd: 'touch n-ran' }]))
      const env = { ...process.env, ...fx.env, KOVO_POOL_OFF: '1', CI: '' }
      const argv = ['--dag', dagFile, '--after-branch', 'agents/never', '--queue-max-wait-sec', '1']
      const r = spawnSync(process.execPath, [SCRIPT, ...argv, '--queue-poll-ms', '50'], {
        cwd: fx.repo,
        env,
        encoding: 'utf8',
      })
      assert.equal(r.status, QUEUE_WAIT_TIMEOUT_EXIT_CODE, r.stderr)
      assert.match(r.stderr, /QUEUE_WAIT reason="branch:agents\/never\(not_on_main\)"/)
      assert.match(r.stderr, /QUEUE_WAIT_TIMEOUT waited_s=1/)
      assert.ok(!existsSync(join(fx.repo, 'n-ran')), 'nothing dispatched')
    },
  )

  it(
    'a dispatch-wide --after-branch on a just-cut branch whose stream claim is held never reads as landed',
    { timeout: 20_000 },
    () => {
      const fx = fixture()
      fx.git('branch', 'agents/solo')
      const claim = acquireRepairClaim('solo', { env: fx.env })
      assert.ok(claim, 'claim taken')
      try {
        const dagFile = join(fx.root, 'dag.json')
        writeFileSync(dagFile, JSON.stringify([{ id: 'n', cmd: 'touch n-ran' }]))
        const env = { ...process.env, ...fx.env, KOVO_POOL_OFF: '1', CI: '' }
        const argv = [
          '--dag',
          dagFile,
          '--after-branch',
          'agents/solo',
          '--queue-max-wait-sec',
          '1',
        ]
        const r = spawnSync(process.execPath, [SCRIPT, ...argv, '--queue-poll-ms', '50'], {
          cwd: fx.repo,
          env,
          encoding: 'utf8',
        })
        assert.equal(r.status, QUEUE_WAIT_TIMEOUT_EXIT_CODE, r.stderr)
        assert.match(r.stderr, new RegExp(`branch:agents/solo\\(claim-held:pid=${process.pid}\\)`))
        assert.doesNotMatch(r.stderr, /QUEUE_READY/)
        assert.ok(!existsSync(join(fx.repo, 'n-ran')), 'nothing dispatched')
      } finally {
        claim.release()
      }
    },
  )
})
