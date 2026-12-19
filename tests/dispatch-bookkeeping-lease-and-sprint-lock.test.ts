/**
 * MASTER-PLAN-ASAP (a), three dispatch-noise fixes over real git repos / the real drainer CLI:
 *   (a) bookkeeping JSON baselines (dispatch-lease-rules.mts `BOOKKEEPING_BASELINE_FILES`) a worker commit touched land
 *       outside the lease unless a DAG sibling names the exact path; kernel-fence and colliding `src/server/**` edits
 *       still fail DAG_LEASE_VIOLATION;
 *   (b) a failed `--dag` node whose branch already landed on the mainline satisfies `dependsOn` (DAG_UPSTREAM_LANDED)
 *       instead of cascading `skipped-upstream-failed`; an unlanded or never-diverged branch still skips;
 *   (c) an active `<state>/recall-sprint-lock.json` pauses P1/P2 qa / c60 / quarry rows while P0, recall and
 *       Master-Plan stream rows keep draining.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { branchLandedOnMainline } from '../scripts/lib/kovo-dispatch-dag-landed.mts'
import {
  readRecallSprintLock,
  sprintLockSkip,
} from '../scripts/lib/coord-backlog-drainer-sprint-lock.mts'
import { planWave } from '../scripts/lib/coord-backlog-drainer.mts'
import { writeFileAtomic, type BacklogItem } from '../scripts/lib/coord-backlog.mts'
import { suiteStateEnv } from '../scripts/lib/kovo-state-dir.mts'

type Rec = Record<string, any> // eslint-disable-line @typescript-eslint/no-explicit-any
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const load = async (rel: string) => (await import(pathToFileURL(join(REPO_ROOT, rel)).href)) as Rec
const lease = await load('scripts/lib/kovo-dispatch-dag-lease.mjs')
const dag = await load('scripts/lib/kovo-dispatch-dag.mjs')

const dirs: string[] = []
after(() => dirs.forEach(d => rmSync(d, { recursive: true, force: true })))
const tmp = (tag: string) => {
  const d = mkdtempSync(join(tmpdir(), `kovo-bookkeeping-${tag}-`))
  dirs.push(d)
  return d
}

/** Git repo with a readable kernel manifest at `base`; `branch()` adds one worker commit on `agents/<stream>`. */
function repo() {
  const dir = tmp('repo')
  const git = (...a: string[]) =>
    execFileSync('git', ['-C', dir, '-c', 'user.name=t', '-c', 'user.email=t@t', ...a], {
      encoding: 'utf8',
    }).trim()
  const write = (file: string, body: string) => {
    mkdirSync(dirname(join(dir, file)), { recursive: true })
    writeFileSync(join(dir, file), body)
  }
  git('init', '-q', '-b', 'main')
  write('scripts/kernel-manifest.json', JSON.stringify({ version: 1, files: ['src/kernel.ts'] }))
  write('README.md', 'x\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'init')
  const base = git('rev-parse', 'HEAD')
  const branch = (stream: string, files: string[]) => {
    git('checkout', '-q', '-b', `agents/${stream}`, base)
    for (const f of files) write(f, `${stream}\n`)
    if (files.length) {
      git('add', '-A')
      git('commit', '-q', '-m', `work ${stream}`)
    }
    git('checkout', '-q', 'main')
  }
  return { dir, git, base, branch }
}

const envNoState = () => {
  const env = { ...process.env }
  delete env.KOVO_STATE_DIR
  return env
}
const TIMINGS = 'scripts/fast-test-timings.json'
const OBLIGATION = 'scripts/obligation-ir-pending.json'
const BL = 'scripts/bl-heuristic-baseline.json'
const NODE = { id: 'fx', lease: ['src/mine/**'], job: { mode: 'implement', stream: 'fx' } }

/** The landing gate over `agents/fx` (worker commit touching `files`) with `siblings` in the DAG. */
async function land(files: string[], siblings: Rec[], { dagKnown = true } = {}) {
  const r = repo()
  r.branch('fx', ['src/mine/a.ts', ...files])
  const plan = { repoRoot: r.dir, baseSha: r.base, jobs: [{ ...NODE.job, branch: 'agents/fx' }] }
  const lines: string[] = []
  const say = (l: string) => void lines.push(l)
  const env = envNoState()
  const overrun = dagKnown ? lease.landingOverrun({ dag: [NODE, ...siblings] }) : null
  let landed = false
  const row = { stream: 'fx', branch: 'agents/fx', exit: 0 }
  const planJob = { ...plan.jobs[0], lease: NODE.lease }
  const gated = await lease.landWithLeaseGate(row, planJob, plan, { say, env, overrun }, () => {
    landed = true
    return { ...row, merge: { exit: 0 } }
  })
  const audit = lease.auditNodeLease(NODE, plan, undefined, { overrun, say, env })
  return { gated, landed, audit, log: lines.join('\n') }
}

describe('(a) bookkeeping JSON baselines auto-admit outside the lease', () => {
  const globSibling = {
    id: 'sib',
    lease: ['scripts/**'],
    job: { mode: 'implement', stream: 'sib' },
  }

  it('worker-written timings / obligation / bl baselines land under a sibling glob (no exact claim)', async () => {
    const h = await land([TIMINGS, OBLIGATION, BL], [globSibling])
    assert.equal(h.landed, true, h.log)
    const files = [BL, TIMINGS, OBLIGATION].join(',')
    assert.ok(h.log.includes(`BOOKKEEPING_BASELINE_LEASE_ADMITTED job=fx files=${files}`), h.log)
    assert.doesNotMatch(h.log, /DAG_LEASE_VIOLATION/)
    assert.equal(h.audit.ok, true, h.audit.note)
  })

  it('also lands where the landing site does not know its DAG (strict for everything else)', async () => {
    const h = await land([TIMINGS], [], { dagKnown: false })
    assert.equal(h.landed, true, h.log)
    assert.equal(h.audit.ok, true, h.audit.note)
  })

  it('a sibling lease naming the exact path is only a soft hint: still auto-admitted', async () => {
    const holder = { id: 'own', lease: [OBLIGATION], job: { mode: 'implement', stream: 'own' } }
    const h = await land([OBLIGATION], [holder])
    assert.equal(h.landed, true, h.log)
    assert.ok(
      h.log.includes(`BOOKKEEPING_BASELINE_LEASE_ADMITTED job=fx files=${OBLIGATION}`),
      h.log,
    )
    assert.doesNotMatch(h.log, /DAG_LEASE_VIOLATION/)
    assert.equal(h.audit.ok, true, h.audit.note)
  })

  it('unauthorized kernel edits still fail beside an admitted baseline; other src/server/** edits widen', async () => {
    const kernel = await land([TIMINGS, 'src/server/kernel/oracle.ts'], [globSibling])
    assert.equal(kernel.landed, false, kernel.log)
    assert.match(
      kernel.log,
      /DAG_LEASE_VIOLATION job=fx .*reason=kernel_boundary .*src\/server\/kernel\/oracle\.ts/,
    )
    assert.doesNotMatch(kernel.log, /lease-violation[^\n]*fast-test-timings/)
    const server = {
      id: 'srv',
      lease: ['src/server/**'],
      job: { mode: 'implement', stream: 'srv' },
    }
    const collide = await land([TIMINGS, 'src/server/x.ts'], [server])
    assert.equal(collide.landed, true, collide.log)
    assert.match(collide.log, /SOFT_LEASE_WIDENED job=fx files=1 \(src\/server\/x\.ts\)/)
    const unknown = await land([TIMINGS, 'src/server/x.ts'], [], { dagKnown: false })
    assert.equal(unknown.landed, true, unknown.log)
    assert.doesNotMatch(unknown.log, /DAG_LEASE_VIOLATION/)
  })

  it('a lease-bound policy (allowLedgers: false) admits no baseline', () => {
    const r = repo()
    r.branch('fx', [TIMINGS])
    const where = { repoRoot: r.dir, baseSha: r.base, branch: 'agents/fx' }
    const strict = lease.branchLeaseVerdict({ lease: ['src/**'], allowLedgers: false }, where)
    assert.equal(strict.ok, false)
    assert.deepEqual(strict.outOfLease, [TIMINGS])
    const open = lease.branchLeaseVerdict({ lease: ['src/**'], allowLedgers: true }, where)
    assert.equal(open.ok, true)
    assert.deepEqual(open.bookkeeping, [TIMINGS])
  })
})

describe('(b) a landed upstream satisfies dependsOn', () => {
  /** `up` (exit 1 after its branch landed or not) -> `down` dependsOn up, through the real runDagDispatch. */
  async function runChain(state: 'landed' | 'unlanded' | 'no-commits' | 'origin-only') {
    const r = repo()
    r.branch('up', state === 'no-commits' ? [] : ['src/up.ts'])
    if (state === 'landed')
      r.git('merge', '-q', '--no-ff', '-m', 'merge-train: land agents/up', 'agents/up')
    if (state === 'origin-only') r.git('update-ref', 'refs/remotes/origin/main', 'agents/up')
    const nodes = dag.validateDag([
      {
        id: 'up',
        kind: 'job',
        job: { stream: 'up', mode: 'implement', model: 'opus' },
        dependsOn: [],
      },
      {
        id: 'down',
        kind: 'job',
        job: { stream: 'down', mode: 'implement', model: 'opus' },
        dependsOn: ['up'],
      },
    ])
    const ran: string[] = []
    const executePlan = async (_p: unknown, o: Rec) => {
      const stream = o.jobs[0].stream
      ran.push(stream)
      const exit = stream === 'up' ? 1 : 0
      const detail = exit ? 'post-merge-bookkeeping-warning' : null
      return {
        exitCode: exit,
        rows: [{ stream, mode: 'implement', branch: `agents/${stream}`, exit, detail }],
      }
    }
    let err = ''
    let out = ''
    const sink = (fn: (s: string) => void) => ({ write: (s: string) => void fn(s) })
    const code = await dag.runDagDispatch(
      { dag: nodes, jobs: nodes.map((n: Rec) => n.job), autoMerge: true },
      {
        planFor: (o: Rec) => ({
          repoRoot: r.dir,
          baseSha: r.base,
          jobs: [{ ...o.jobs[0], branch: `agents/${o.jobs[0].stream}` }],
        }),
        executePlan,
        poolOk: () => true,
        env: envNoState(),
        stdout: sink(s => (out += s)),
        stderr: sink(s => (err += s)),
        signalTarget: {},
      },
    )
    return { code, ran, err, out }
  }

  it('a branch already merged into main: the dependent runs; the upstream stays failed', async () => {
    const h = await runChain('landed')
    assert.deepEqual(h.ran, ['up', 'down'], h.err)
    assert.match(h.err, /DAG_UPSTREAM_LANDED id=up exit=1 branch=agents\/up ref=refs\/heads\/main/)
    assert.doesNotMatch(h.err, /DAG_SKIP/)
    assert.equal(h.code, 1, 'the failed upstream still fails the run')
    assert.match(h.out, /DAG_DONE exit=1 jobs=2 ok=1 failed=1 skipped=0/)
  })

  it('origin/main alone attests the landing', async () => {
    const h = await runChain('origin-only')
    assert.deepEqual(h.ran, ['up', 'down'], h.err)
    assert.match(h.err, /DAG_UPSTREAM_LANDED id=up .*ref=refs\/remotes\/origin\/main/)
  })

  it('an unlanded or never-diverged branch still cascades skipped-upstream-failed', async () => {
    for (const state of ['unlanded', 'no-commits'] as const) {
      const h = await runChain(state)
      assert.deepEqual(h.ran, ['up'], `${state}: ${h.err}`)
      assert.match(h.err, /DAG_SKIP id=down reason=upstream-failed upstream=up/)
      assert.doesNotMatch(h.err, /DAG_UPSTREAM_LANDED/)
    }
  })

  it('branchLandedOnMainline fails closed on missing inputs', () => {
    const r = repo()
    assert.equal(
      branchLandedOnMainline({ repoRoot: r.dir, branch: 'agents/none', baseSha: r.base }).kind,
      'not_landed',
    )
    assert.deepEqual(
      branchLandedOnMainline({ repoRoot: r.dir, branch: 'agents/x', baseSha: undefined }),
      {
        kind: 'not_landed',
        reason: 'repo_branch_or_base_unknown',
      },
    )
  })
})

describe('(c) recall sprint lock pauses P1/P2 hygiene pulls', () => {
  const CREATED = '2026-12-01T00:00:00.000Z'
  const row = (id: string, o: Partial<BacklogItem> = {}): BacklogItem => ({
    id,
    source: 'defensive-qa',
    track: 'qa',
    priority: 'p1',
    urgency: 'pull',
    summary: 'Check the fixture contracts.',
    files: [`notes/${id}.md`],
    status: 'open',
    createdAt: CREATED,
    updatedAt: CREATED,
    ...o,
  })
  const items = [
    row('qa-p1'),
    row('c60-p2', { track: 'c60', priority: 'p2' }),
    row('quarry-p1', { track: 'infra', priority: 'p1' }),
    row('slow-test-p2', { track: 'slow-test', priority: 'p2' }),
    row('qa-p0', { priority: 'p0' }),
    row('recall-p1', { track: 'recall' }),
    row('infra-merge-train', { track: 'infra' }),
    row('lease-rebase-c93-w1', { track: 'qa' }),
  ]
  const PAUSED = ['qa-p1', 'c60-p2', 'quarry-p1', 'slow-test-p2']
  const ADMITTED = ['qa-p0', 'recall-p1', 'infra-merge-train', 'lease-rebase-c93-w1']

  it('reads absent / false as inactive and true / malformed as active', () => {
    const dir = tmp('lock')
    assert.deepEqual(readRecallSprintLock(dir), { kind: 'inactive' })
    const file = join(dir, 'recall-sprint-lock.json')
    writeFileSync(file, '{"active": false}')
    assert.deepEqual(readRecallSprintLock(dir), { kind: 'inactive' })
    writeFileSync(file, '{"active": true}')
    assert.deepEqual(readRecallSprintLock(dir), { kind: 'active', path: file, problem: null })
    writeFileSync(file, 'not json')
    const bad = readRecallSprintLock(dir)
    assert.equal(bad.kind, 'active')
    assert.match(
      sprintLockSkip(row('qa-p1'), bad)!.reason,
      /recall_sprint_lock: paused p1 qa row \(unparseable/,
    )
  })

  it('planWave admits only P0 / recall / Master-Plan stream rows while the lock is active', async () => {
    const remote = {
      name: 'kovo-worker-1',
      host: 'kovo-worker-1',
      online: true,
      local: false,
      interactive: false,
      hasClaude: true,
      hasDocker: true,
      load1: 0.5,
      load5: 0.5,
      nproc: 64,
      memTotalKb: 256 * 1024 * 1024,
      memAvailKb: 240 * 1024 * 1024,
    }
    const fleet = {
      red: false,
      trainStall: { stalled: false, reasons: [] },
      liveWip: 0,
      busyJobs: [],
      starting: [],
      unleased: [],
      pool: { leases: [], lastPlacedAt: {}, gateDemand: null },
      p0Streams: [],
      sprintLock: {
        kind: 'active' as const,
        path: '/state/recall-sprint-lock.json',
        problem: null,
      },
      subsystemLocks: {
        lockDir: '/nonexistent/subsystem-locks',
        queuePath: '/nonexistent/q.json',
        owner: 'coord-backlog-drainer',
        pid: process.pid,
      },
    }
    const config = {
      maxWip: Infinity,
      repoDir: REPO_ROOT,
      stateDir: tmp('plan'),
      probe: async () => [remote],
      now: Date.parse('2026-12-13T00:00:00.000Z'),
    }
    // The recall row plans apart: proof_gt work ring-fences background slots (proof-gt-ringfence.mts).
    const recall = await planWave(
      items.filter(i => i.track === 'recall' || PAUSED.includes(i.id)),
      fleet,
      config,
    )
    assert.equal(recall.status, 'planned', JSON.stringify(recall))
    if (recall.status === 'planned')
      assert.deepEqual(
        recall.wave.items.map(i => i.id),
        ['recall-p1'],
      )
    const plain = items.filter(i => i.track !== 'recall')
    const locked = await planWave(plain, fleet, config)
    assert.equal(locked.status, 'planned', JSON.stringify(locked))
    if (locked.status !== 'planned') return
    assert.deepEqual(
      locked.wave.items.map(i => i.id).sort(),
      ADMITTED.filter(id => id !== 'recall-p1').sort(),
    )
    const paused = locked.wave.skippedBriefLint.filter(s =>
      s.reason.startsWith('recall_sprint_lock'),
    )
    assert.deepEqual(paused.map(s => s.id).sort(), [...PAUSED].sort())
    const open = await planWave(
      plain,
      { ...fleet, sprintLock: { kind: 'inactive' as const } },
      config,
    )
    assert.equal(open.status, 'planned')
    if (open.status === 'planned') assert.equal(open.wave.items.length, plain.length)
  })

  it('real drainer CLI: --once --dry-run honors the lock file under the state root', () => {
    const dir = tmp('cli')
    const bin = join(dir, 'bin')
    mkdirSync(bin)
    const probe = `echo "0.1 0.1 16 ${64 * 1024 * 1024} ${56 * 1024 * 1024} 1 1"`
    writeFileSync(join(bin, 'ssh'), `#!/bin/sh\n${probe}\n`, { mode: 0o700 })
    const env = {
      ...suiteStateEnv(dir),
      PATH: `${bin}:${process.env.PATH}`,
      HOME: dir,
      TMPDIR: dir,
      KOVO_TMPDIR: dir,
      KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
      KOVO_WORKTREES_DIR: join(dir, 'worktrees'),
      KOVO_COMPUTE_POOL: JSON.stringify([{ name: 'kovo-worker-1', host: 'drainer-fixture' }]),
    }
    const backlog = join(dir, 'coord-backlog.jsonl')
    writeFileAtomic(
      backlog,
      [row('qa-p1'), row('qa-p0', { priority: 'p0' })].map(r => `${JSON.stringify(r)}\n`).join(''),
    )
    const cli = join(REPO_ROOT, 'scripts/coord-backlog-drainer.mts')
    const events = (stdout: string) =>
      stdout
        .split('\n')
        .filter(Boolean)
        .map(l => JSON.parse(l) as Rec)
    const plannedOf = (stdout: string) => events(stdout).find(e => e.status === 'planned')!
    const run = () =>
      spawnSync(process.execPath, [cli, '--once', '--dry-run', '--json'], { env, encoding: 'utf8' })
    writeFileSync(join(dir, 'recall-sprint-lock.json'), '{"active": true}\n')
    const locked = run()
    assert.equal(locked.status, 0, locked.stderr)
    const skipped = events(locked.stdout).find(e => e.status === 'skipped-brief-lint')
    assert.match(
      JSON.stringify(skipped?.skippedBriefLint),
      /qa-p1.*recall_sprint_lock: paused p1 qa row/,
    )
    assert.deepEqual(plannedOf(locked.stdout).ids, ['qa-p0'])
    writeFileSync(join(dir, 'recall-sprint-lock.json'), '{"active": false}\n')
    const open = run()
    assert.equal(open.status, 0, open.stderr)
    assert.deepEqual(plannedOf(open.stdout).ids.sort(), ['qa-p0', 'qa-p1'])
  })
})
