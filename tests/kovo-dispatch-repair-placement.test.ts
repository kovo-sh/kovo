/**
 * Dispatcher repair placement + failure visibility (real temp repos, real git, real child processes):
 *   - auto-repair never re-dispatches a branch whose tip already landed on main (REPAIR_SKIPPED_LANDED);
 *   - a resume worktree whose `git checkout --detach` fails keeps git's stderr in the reason, clears a provably stale
 *     index.lock and retries, else stays remote via REMOTE_PULL (HEAD detached without the index), never pinned local;
 *   - every merge-batch gate log starts with `GATE_PLACEMENT node=… host=… reason=… scores=…`.
 */
import { DEFAULT_SHARD_REQUEST } from '../scripts/lib/merge-batch-shard-request.mts'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { after, describe, it } from 'node:test'
import { STALE_INDEX_LOCK_MIN_AGE_MS } from '../scripts/lib/kovo-dispatch-stale-index-lock.mts'
import {
  formatGateLogPlacement,
  localGateReason,
} from '../scripts/lib/merge-gate-log-placement.mts'

const ROOT = resolve(import.meta.dirname, '..')
const DISPATCH = pathToFileURL(join(ROOT, 'scripts', 'kovo-dispatch.mjs')).href
const PLACEMENT = pathToFileURL(
  join(ROOT, 'scripts', 'lib', 'kovo-dispatch-resume-placement.mts'),
).href
const RESULTS = pathToFileURL(join(ROOT, 'scripts', 'lib', 'kovo-dispatch-results.mjs')).href
const MERGE_BATCH = join(ROOT, 'scripts', 'merge-batch.mjs')

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
const tmp = (tag: string) => {
  const d = mkdtempSync(join(tmpdir(), `kovo-repair-placement-${tag}-`))
  roots.push(d)
  return d
}

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@t',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@t',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
function git(cwd: string, ...args: string[]): string {
  const r = spawnSync('git', ['-c', 'maintenance.auto=false', ...args], {
    cwd,
    encoding: 'utf8',
    env: GIT_ENV,
  })
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout.trim()
}
const gitCode = (cwd: string, ...args: string[]) =>
  spawnSync('git', args, { cwd, encoding: 'utf8', env: GIT_ENV }).status

/** main + a linked worktree checked out on `agents/s` one commit ahead of main. */
function fixture(): { repo: string; worktree: string; tip: string; lock: string } {
  const repo = tmp('repo')
  git(repo, 'init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'a.txt'), 'a\n')
  git(repo, 'add', '.')
  git(repo, 'commit', '-qm', 'base')
  const worktree = join(repo, 'wt')
  git(repo, 'worktree', 'add', '-q', '-b', 'agents/s', worktree)
  writeFileSync(join(worktree, 'b.txt'), 'b\n')
  git(worktree, 'add', '.')
  git(worktree, 'commit', '-qm', 'stream')
  const lock = join(git(worktree, 'rev-parse', '--absolute-git-dir'), 'index.lock')
  return { repo, worktree, tip: git(worktree, 'rev-parse', 'HEAD'), lock }
}

/** Run `body` (an async fn source taking the imported modules) in a real node child; returns its JSON + stderr log. */
function inChild(body: string): { out: Record<string, any>; log: string } {
  const src = `
    const cli = await import(${JSON.stringify(DISPATCH)})
    const placement = await import(${JSON.stringify(PLACEMENT)})
    const { defaultGit } = await import(${JSON.stringify(RESULTS)})
    const say = (line) => console.error(line)
    const out = await (${body})({ cli, placement, defaultGit, say })
    process.stdout.write(JSON.stringify(out))`
  const env: NodeJS.ProcessEnv = { ...GIT_ENV }
  delete env.NODE_TEST_CONTEXT
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', src], {
    cwd: ROOT,
    env,
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, r.stderr)
  return { out: JSON.parse(r.stdout), log: r.stderr }
}

const resumeJob = (worktree: string, tip: string) => ({
  stream: 's',
  baseSha: 'a'.repeat(40),
  resume: { branch: 'agents/s', branchTipSha: tip, worktree, detachDuringRemote: true },
  placement: { candidates: ['local', 'remote'], pinnedLocal: null, remoteEligible: true },
  remote: { transport: 'remote-exec' },
  runBatchJob: { name: 's', remoteBundle: true, remoteBranch: 'agents/s', remoteBaseRef: tip },
})

function prepareInChild(worktree: string, tip: string) {
  const job = JSON.stringify(resumeJob(worktree, tip))
  return inChild(`async ({ cli, say }) => cli.prepareResume(${job}, { say })`)
}

describe('auto-repair skips a branch that already landed on main', () => {
  it('logs REPAIR_SKIPPED_LANDED and settles the row as landed; an unlanded tip is repaired', () => {
    const { repo, tip } = fixture()
    const row = JSON.stringify({ stream: 's', branch: 'agents/s' })
    const probe = `async ({ placement, defaultGit, say }) =>
      ({ r: placement.landedRepairSkip(${row}, { repoRoot: ${JSON.stringify(repo)}, git: defaultGit, say }) })`
    const before = inChild(probe)
    assert.equal(before.out.r, null, 'a tip ahead of main still needs the repair')
    assert.doesNotMatch(before.log, /REPAIR_SKIPPED_LANDED/)

    git(repo, 'merge', '-q', '--ff-only', 'agents/s') // landed through another ticket
    const landed = inChild(probe)
    const line = `REPAIR_SKIPPED_LANDED job=s branch=agents/s tip=${tip.slice(0, 12)} on=main`
    assert.match(landed.log, new RegExp(`\\[kovo-dispatch\\] ${line}`))
    assert.deepEqual(landed.out.r, { exit: 0, detail: 'already-landed', merge: { exit: 0, line } })
  })

  it('an unresolvable branch is not treated as landed', () => {
    const { repo } = fixture()
    const { out } = inChild(`async ({ placement, defaultGit, say }) =>
      ({ r: placement.landedRepairSkip({ stream: 'x', branch: 'agents/missing' },
        { repoRoot: ${JSON.stringify(repo)}, git: defaultGit, say }) })`)
    assert.equal(out.r, null)
  })
})

describe('prepareResume: a failed detach keeps the job remote and its reason visible', () => {
  it('a stale index.lock is cleared and the detach retried; the job stays remote', () => {
    const { worktree, tip, lock } = fixture()
    writeFileSync(lock, '')
    const aged = (Date.now() - STALE_INDEX_LOCK_MIN_AGE_MS - 60_000) / 1000
    utimesSync(lock, aged, aged)
    const { out, log } = prepareInChild(worktree, tip)
    assert.match(log, /STALE_INDEX_LOCK_CLEARED path=\S+index\.lock age_ms=\d+/)
    assert.doesNotMatch(log, /RESUME_PINNED_LOCAL|RESUME_REMOTE_PULL/)
    assert.equal(existsSync(lock), false)
    assert.equal(out.runBatchJob.remoteBundle, true)
    assert.equal(out.runBatchJob.remoteBranch, 'agents/s')
    assert.notEqual(gitCode(worktree, 'symbolic-ref', '-q', 'HEAD'), 0, 'worktree detached')
  })

  it('a lock it cannot clear -> REMOTE_PULL with git stderr; the pull-back can then update the branch', () => {
    const { repo, worktree, tip, lock } = fixture()
    writeFileSync(lock, '') // too young to call stale: never removed
    const { out, log } = prepareInChild(worktree, tip)
    assert.match(
      log,
      /RESUME_REMOTE_PULL job=s worktree=\S+ reason=git checkout --detach failed: .*index\.lock/,
    )
    assert.match(log, /too young to clear/)
    assert.doesNotMatch(log, /RESUME_PINNED_LOCAL/)
    assert.deepEqual(out.resume, resumeJob(worktree, tip).resume, 'still a remote resume')
    assert.equal(out.runBatchJob.remoteBundle, true)
    assert.equal(existsSync(lock), true, 'the lock is left alone')
    assert.notEqual(
      gitCode(worktree, 'symbolic-ref', '-q', 'HEAD'),
      0,
      'HEAD detached without the index',
    )
    assert.equal(git(worktree, 'rev-parse', 'HEAD'), tip)
    // The forced pull-back (`fetch +<out>:refs/heads/agents/s`) is no longer refused as a checked-out branch.
    git(repo, 'fetch', '-q', '.', '+main:refs/heads/agents/s')
  })

  it('pins local, with git stderr in the reason, when HEAD moved off the planned tip', () => {
    const { worktree, lock } = fixture()
    writeFileSync(lock, '')
    const { out, log } = prepareInChild(worktree, 'c'.repeat(40))
    assert.match(
      log,
      /RESUME_PINNED_LOCAL job=s worktree=\S+ reason=git checkout --detach failed: .*index\.lock.*is not the planned tip c{12}/,
    )
    assert.equal(out.resume, null)
    assert.equal(out.runBatchJob.remoteBundle, false)
    assert.deepEqual(out.placement.candidates, ['local'])
    assert.equal(gitCode(worktree, 'symbolic-ref', '-q', 'HEAD'), 0, 'worktree left attached')
  })
})

describe('merge-batch gate log GATE_PLACEMENT header', () => {
  it('formats node, host, reason and pick scores (local-only scores = no remote admitted)', async () => {
    const stdout = `noise\n${JSON.stringify({
      action: 'place',
      local: true,
      node: 'local',
      reason: 'no_remote_eligible',
      scores: [
        { node: 'local', free: 5.5, reserve: 2.25 },
        { node: 'bad name', free: 1, reserve: 0 },
      ],
    })}\n`
    // One parse of the pick output: parsePickDecision carries the scores (lib/merge-gate-placement.mjs).
    const { parsePickDecision } = (await import(
      pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-gate-placement.mjs')).href
    )) as {
      parsePickDecision(s: string): { scores: { node: string; free: number; reserve: number }[] }
    }
    const scores = parsePickDecision(stdout).scores
    assert.deepEqual(scores, [{ node: 'local', free: 5.5, reserve: 2.25 }])
    assert.deepEqual(parsePickDecision('not json').scores, [])
    assert.equal(
      formatGateLogPlacement({
        node: 'local',
        host: 'local',
        reason: 'no_remote_eligible',
        scores,
      }),
      'GATE_PLACEMENT node=local host=local reason=no_remote_eligible scores=local:5.5/2.25',
    )
    assert.equal(
      formatGateLogPlacement({ node: 'w 1', host: '', reason: '', scores: [] }),
      'GATE_PLACEMENT node=unknown host=unknown reason=unknown scores=none',
    )
    const base = { remoteGateOff: false, held: false, retried: false, pickReason: undefined }
    assert.equal(localGateReason({ ...base, remoteGateOff: true, held: true }), 'remote_gate_off')
    assert.equal(localGateReason({ ...base, held: true }), 'scheduler_picked_local')
    assert.equal(
      localGateReason({ ...base, held: true, pickReason: 'no_remote_eligible' }),
      'no_remote_eligible',
    )
    assert.equal(localGateReason({ ...base, retried: true }), 'remote_unreachable')
    assert.equal(
      localGateReason({ ...base, pickReason: 'no_eligible_node' }),
      'no_remote_placeable:no_eligible_node',
    )
  })

  it('real merge-batch CLI: a local gate log starts with its GATE_PLACEMENT line', () => {
    const repo = tmp('mb')
    const stateDir = tmp('mb-state')
    git(repo, 'init', '-q', '-b', 'main')
    writeFileSync(join(repo, 'README.md'), 'base\n')
    git(repo, 'add', '-A')
    git(repo, 'commit', '-qm', 'base')
    git(repo, 'checkout', '-q', '-b', 'b1')
    writeFileSync(join(repo, 'b1.txt'), '1\n')
    git(repo, 'add', '-A')
    git(repo, 'commit', '-qm', 'b1')
    git(repo, 'checkout', '-q', 'main')
    const r = spawnSync(
      process.execPath,
      [MERGE_BATCH, 'b1', '--remote-gate', 'off', '--dry-run', '--json'],
      {
        cwd: repo,
        encoding: 'utf8',
        timeout: 5000,
        env: {
          ...GIT_ENV,
          KOVO_TMPDIR: stateDir,
          KOVO_GATE_STATE_DIR: stateDir,
          KOVO_STATE_DIR: stateDir,
          KOVO_GATE_CACHE_BYPASS: '1',
          KOVO_MERGE_BATCH_GATE_CMD: 'echo gate-ran && test -f b1.txt',
          KOVO_NO_OPUS_REVIEW: '1',
          KOVO_MERGE_AUTO_PUSH: '0',
          KOVO_MERGE_AUTO_SYNC_FARM: '0',
        },
      },
    )
    assert.equal(r.status, 0, r.stderr)
    const logs = readdirSync(stateDir, { recursive: true, withFileTypes: true })
      .filter(e => e.isFile() && e.parentPath.endsWith('merge-logs') && e.name.endsWith('.log'))
      .map(e => readFileSync(join(e.parentPath, e.name), 'utf8'))
    assert.equal(logs.length, 1, r.stderr)
    const [first, ...rest] = logs[0]!.split('\n')
    assert.equal(first, 'GATE_PLACEMENT node=local host=local reason=remote_gate_off scores=none')
    assert.ok(rest.includes('gate-ran'), logs[0])
  })

  it('remote pick, headless rescue, and sibling retry -> local each head the log (newest first)', async t => {
    const mb = (await import(pathToFileURL(MERGE_BATCH).href)) as Record<string, any>
    const repo = tmp('mb-io')
    const stateDir = tmp('mb-io-state')
    git(repo, 'init', '-q', '-b', 'main')
    writeFileSync(join(repo, 'a.txt'), 'a\n')
    git(repo, 'add', '-A')
    git(repo, 'commit', '-qm', 'base')
    const sha = git(repo, 'rev-parse', 'HEAD')
    const prev = {
      cmd: process.env.KOVO_MERGE_BATCH_GATE_CMD,
      bypass: process.env.KOVO_GATE_CACHE_BYPASS,
    }
    delete process.env.KOVO_MERGE_BATCH_GATE_CMD
    process.env.KOVO_GATE_CACHE_BYPASS = '1'
    t.after(() => {
      if (prev.cmd !== undefined) process.env.KOVO_MERGE_BATCH_GATE_CMD = prev.cmd
      if (prev.bypass === undefined) delete process.env.KOVO_GATE_CACHE_BYPASS
      else process.env.KOVO_GATE_CACHE_BYPASS = prev.bypass
    })
    const fakePool =
      (...replies: Record<string, unknown>[]) =>
      (_bin: string, argv: string[]) => {
        if (argv[1] === 'release') return { status: 0, stdout: '' }
        assert.equal(argv[1], 'pick')
        return {
          status: 0,
          stdout: `${JSON.stringify(replies.length > 1 ? replies.shift() : replies[0])}\n`,
        }
      }
    const opts = { repo, base: 'main', remoteGate: 'auto', stateDir }
    const headOf = (logPath: string) =>
      readFileSync(logPath, 'utf8')
        .split('\n')
        .filter(l => l.startsWith('GATE_PLACEMENT'))
    const scores = [
      { node: 'w1', free: 6, reserve: 0 },
      { node: 'local', free: 2, reserve: 9.5 },
    ]

    const remote = mb.makeDefaultGate(opts, {
      spawnSync: fakePool({
        action: 'place',
        local: false,
        host: 'w1',
        node: 'w1',
        leaseId: 'L1',
        scores,
      }),
      runLogged: async () => 0,
    })
    const r1 = await remote({
      baseSha: sha,
      tipSha: sha,
      label: 'r1',
      priorityLane: 'landing',
      shardRequest: DEFAULT_SHARD_REQUEST,
      hint: 'any',
    })
    assert.deepEqual(headOf(r1.logPath), [
      'GATE_PLACEMENT node=w1 host=w1 reason=placed scores=w1:6/0,local:2/9.5',
    ])

    const rescue = mb.makeDefaultGate(opts, {
      spawnSync: fakePool({
        action: 'place',
        local: true,
        host: '',
        node: 'local',
        leaseId: 'L2',
        scores,
      }),
      headlessRescue: async () => ({
        action: 'place',
        host: 'w2',
        node: 'w2',
        leaseId: 'L3',
        reason: '',
      }),
      runLogged: async () => 0,
    })
    const r2 = await rescue({
      baseSha: sha,
      tipSha: sha,
      label: 'r2',
      priorityLane: 'landing',
      shardRequest: DEFAULT_SHARD_REQUEST,
      hint: 'any',
    })
    assert.deepEqual(headOf(r2.logPath), [
      'GATE_PLACEMENT node=w2 host=w2 reason=headless_rescue:local scores=none',
    ])

    const rcs = [mb.REMOTE_UNREACHABLE, 0]
    const fallback = mb.makeDefaultGate(opts, {
      spawnSync: fakePool(
        { action: 'place', local: false, host: 'w3', node: 'w3', leaseId: 'L4', scores },
        { action: 'wait', reason: 'no_eligible_node' },
      ),
      runLogged: async () => rcs.shift(),
    })
    const r3 = await fallback({
      baseSha: sha,
      tipSha: sha,
      label: 'r3',
      priorityLane: 'landing',
      shardRequest: DEFAULT_SHARD_REQUEST,
      hint: 'any',
    })
    assert.equal(r3.host, 'local')
    assert.deepEqual(headOf(r3.logPath), [
      'GATE_PLACEMENT node=local host=local reason=remote_unreachable scores=none',
      'GATE_PLACEMENT node=w3 host=w3 reason=placed scores=w1:6/0,local:2/9.5',
    ])
    assert.match(
      readFileSync(r3.logPath, 'utf8'),
      /^GATE_PLACEMENT node=local /,
      'the final placement is the first line',
    )
  })
})
