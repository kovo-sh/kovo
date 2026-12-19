/**
 * A post-merge P0 fix branch the merge train already landed is progress, never "ended without commits". Once the
 * train merges `agents/fix-p0-<id>` into main, `git merge-base <branch> main` IS the branch tip, so a fork-point
 * commit count reads 0. `p0BranchProgress` (post-merge-p0-stall.mts) reports such a branch as `landed` when the
 * merge-train queue holds a `landed` ticket for the stream at the branch tip: the attempt supervisor then decides
 * `progressed` (no `p0_needs_owner`, no widened retry) and the dispatcher never reclaims the dead claim.
 * The zero-commit pin: a branch equal to the main tip with no landed ticket stays `none` (ancestor-of-main alone is
 * never progress), so `p0_needs_owner` is still written.
 * Hermetic: temp git repo + state dir (its own merge-train queue); a real-process supervisor run over a stub dispatcher.
 */
import './helpers/subsystem-lock-dir.ts' // before any env spread: a private lock dir
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { closeSync, mkdirSync, mkdtempSync, openSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import * as p0 from '../scripts/lib/post-merge-p0-dispatch.mts'
import * as ledger from '../scripts/lib/post-merge-review-ledger.mts'
import { writeP0DagManifest } from '../scripts/lib/post-merge-review-p0.mts'
import { p0BranchProgress } from '../scripts/lib/post-merge-p0-stall.mts'
import { decideP0Widen } from '../scripts/lib/post-merge-p0-widen.mts'

const { RESULT_MARKER } = (await import(
  new URL('../scripts/lib/kovo-dispatch-results.mjs', import.meta.url).href
)) as { RESULT_MARKER: string }

const ID = 'pmr-1a2b3c4d5e6f'
const STREAM = p0.p0Stream(ID)

const gitEnv: NodeJS.ProcessEnv = Object.fromEntries(
  Object.entries(process.env).filter(([k]) => !k.startsWith('GIT_')),
)
function git(repo: string, ...args: string[]): string {
  const r = spawnSync(
    'git',
    [
      '-c',
      'user.name=t',
      '-c',
      'user.email=t@example.invalid',
      '-c',
      'commit.gpgsign=false',
      ...args,
    ],
    { cwd: repo, encoding: 'utf8', env: gitEnv },
  )
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout.trim()
}
/** A pid that is provably dead: a reaped child's (spawnSync returns only after exit). */
function deadPid(): number {
  const r = spawnSync(process.execPath, ['-e', ''], { stdio: 'ignore' })
  assert.ok(r.pid !== undefined && r.pid > 0)
  return r.pid
}

type Shape = 'landed' | 'zero-commit'

/**
 * landed:      the fix branch committed and the train merged it into main (`--no-ff`, as merge batches do), with a
 *              `landed` queue ticket at the branch tip.
 * zero-commit: the fix branch is the main tip itself and the queue holds no ticket for it.
 */
function setup(t: TestContext, shape: Shape) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-p0-landed-repo-'))
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-p0-landed-state-'))
  t.after(() => {
    rmSync(repo, { recursive: true, force: true })
    rmSync(stateDir, { recursive: true, force: true })
  })
  git(repo, 'init', '-q', '-b', 'main')
  mkdirSync(join(repo, 'scripts'))
  writeFileSync(join(repo, 'scripts', 'kernel-manifest.json'), JSON.stringify({ files: [] }))
  writeFileSync(join(repo, 'feature.ts'), 'export const a = 1\n')
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', 'base')
  const head = git(repo, 'rev-parse', 'HEAD')
  const branch = `agents/${STREAM}`
  git(repo, 'branch', branch)
  if (shape === 'landed') {
    git(repo, 'checkout', '-q', branch)
    writeFileSync(join(repo, 'feature.ts'), 'export const a = 2\n')
    git(repo, 'commit', '-q', '-am', 'fix')
    git(repo, 'checkout', '-q', 'main')
    git(repo, 'merge', '-q', '--no-ff', '-m', `Merge ${branch} (merge batch)`, branch)
    const tip = git(repo, 'rev-parse', branch)
    const queue = {
      schema: 'kovo.merge-train-queue/v1',
      entries: [{ branch, sha: tip, state: 'landed' }],
    }
    writeFileSync(join(stateDir, 'merge-train-queue.json'), JSON.stringify(queue))
  }
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    [p0.AUTODISPATCH_ENV]: '1',
    KOVO_STATE_DIR: stateDir,
    KOVO_GATE_STATE_DIR: stateDir,
  }
  const finding: ledger.FindingRecord = {
    kind: 'finding',
    id: ID,
    reviewId: 'r1',
    severity: 'P0',
    ruleId: 'R6',
    file: 'feature.ts',
    line: 1,
    edge: null,
    proof: 'p',
    branch: null,
    blame: '',
    landed: [],
    base: head,
    head,
    status: 'open',
    ts: new Date().toISOString(),
  }
  const log = p0.p0DispatchLogPath(stateDir, ID)
  const ts = new Date().toISOString()
  // The claim is in transit from this test (the supervisor's dispatching parent): the supervisor counts it as ours.
  ledger.appendLedger(ledger.ledgerPath(stateDir), [
    finding,
    { kind: 'p0_claimed', id: ID, stream: STREAM, pid: process.pid, reclaim: false, ts },
    { kind: 'p0_dispatched', id: ID, stream: STREAM, pid: process.pid, log, logOffset: 0, ts },
  ])
  const claim = p0.p0ClaimPaths(stateDir, ID)
  mkdirSync(claim.stateDir, { recursive: true })
  writeFileSync(claim.pidFile, `${process.pid}\n`)
  mkdirSync(dirname(log), { recursive: true })
  writeFileSync(log, '')
  const promptFile = join(claim.stateDir, `${ID}.prompt.md`)
  writeFileSync(promptFile, '# Fix-forward for post-merge review P0\n\nFirst attempt brief.\n')
  const dagFile = join(claim.stateDir, `${ID}.dag.json`)
  writeP0DagManifest(dagFile, {
    stream: STREAM,
    promptFile,
    lease: ['feature.ts'],
    closesPostReviews: [],
  })
  return { repo, stateDir, env, finding, log, dagFile }
}

/** The first attempt's dispatch-log bytes: its summary row naming a job log whose RESULT asks for no widening. */
function attemptText(dagFile: string): string {
  const jobLog = `${dagFile}.job.log`
  const relay = `${RESULT_MARKER}${Buffer.from('Fixed and landed.').toString('base64')}`
  writeFileSync(jobLog, `--- result ---\n${relay}\n`)
  return `${STREAM} | implement | opus | local | 0 | merged | ${jobLog}\n`
}

const ownerKinds = (stateDir: string) =>
  ledger
    .readLedger(ledger.ledgerPath(stateDir))
    .records.filter(r => r.kind.startsWith('p0_'))
    .map(r => r.kind)

test('p0BranchProgress: a train-landed fix branch is landed; a zero-commit branch with no ticket is none', async t => {
  const landed = setup(t, 'landed')
  const tip = git(landed.repo, 'rev-parse', `agents/${STREAM}`)
  assert.deepEqual(await p0BranchProgress(landed.repo, STREAM, landed.env), {
    kind: 'landed',
    sha: tip,
  })
  const zero = setup(t, 'zero-commit')
  assert.deepEqual(await p0BranchProgress(zero.repo, STREAM, zero.env), { kind: 'none' })
  // A landed ticket at another sha never vouches for this tip (ancestor-of-main alone is not progress).
  const stale = { branch: `agents/${STREAM}`, sha: '0'.repeat(40), state: 'landed' }
  const queue = { schema: 'kovo.merge-train-queue/v1', entries: [stale] }
  writeFileSync(join(zero.stateDir, 'merge-train-queue.json'), JSON.stringify(queue))
  assert.deepEqual(await p0BranchProgress(zero.repo, STREAM, zero.env), { kind: 'none' })
})

test('decideP0Widen: a landed fix-forward is progressed; a zero-commit branch is not', async t => {
  const claimants = { pid: process.pid, parentPid: process.ppid }
  for (const [shape, want] of [
    ['landed', 'progressed'],
    ['zero-commit', 'no-request'],
  ] as const) {
    const s = setup(t, shape)
    const argv = ['scripts/kovo-dispatch.mjs', '--dag', s.dagFile]
    const ctx = { repo: s.repo, stateDir: s.stateDir, id: ID, argv, env: s.env }
    const decision = await decideP0Widen(ctx, attemptText(s.dagFile), claimants)
    assert.equal(decision.kind, want, `${shape}: ${JSON.stringify(decision)}`)
  }
})

test('real process: the supervisor writes no p0_needs_owner for a landed fix-forward, still does for zero commits', async t => {
  for (const shape of ['landed', 'zero-commit'] as const) {
    const s = setup(t, shape)
    // Stub dispatcher: the attempt already ran (and, for `landed`, the train merged it); it relays a plain result.
    writeFileSync(
      join(s.repo, 'scripts', 'kovo-dispatch.mjs'),
      `process.stdout.write(${JSON.stringify(attemptText(s.dagFile))})\n`,
    )
    const fd = openSync(s.log, 'a')
    const argv = p0.p0SupervisorArgv(ID, s.stateDir, [
      'scripts/kovo-dispatch.mjs',
      '--dag',
      s.dagFile,
    ])
    const r = spawnSync(process.execPath, argv, {
      cwd: s.repo,
      env: s.env,
      stdio: ['ignore', fd, fd],
      timeout: 20_000,
    })
    closeSync(fd)
    assert.equal(r.status, 0, `${shape}: ${r.stderr}`)
    const kinds = ownerKinds(s.stateDir)
    if (shape === 'landed') {
      assert.deepEqual(
        kinds,
        ['p0_claimed', 'p0_dispatched'],
        'no needs-owner row, no widened retry',
      )
    } else {
      assert.deepEqual(kinds, ['p0_claimed', 'p0_dispatched', 'p0_needs_owner'])
    }
  }
})

test('a dead claimant whose fix branch the train landed is progressed, never reclaimed', async t => {
  const s = setup(t, 'landed')
  writeFileSync(p0.p0ClaimPaths(s.stateDir, ID).pidFile, `${deadPid()}\n`)
  const said: string[] = []
  const deps = {
    env: s.env,
    spawn: (() => assert.fail('a landed fix-forward is never re-dispatched')) as never,
    isAlive: () => false,
    startTimeoutMs: 1_000,
    pollMs: 5,
    say: (m: string) => said.push(m),
  }
  const [out] = await p0.dispatchOpenP0s(
    { repo: s.repo, stateDir: s.stateDir, findings: [s.finding] },
    deps,
  )
  assert.equal(out!.status, 'progressed', JSON.stringify(out))
  const tip = git(s.repo, 'rev-parse', `agents/${STREAM}`)
  assert.deepEqual(out!.status === 'progressed' && out!.train, { kind: 'landed', sha: tip })
  assert.deepEqual(ownerKinds(s.stateDir), ['p0_claimed', 'p0_dispatched'], 'no reclaim row')
})
