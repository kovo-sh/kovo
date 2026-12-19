/**
 * P0 pmr-3f9d5d37f50a / pmr-b3527c45cd9b / pmr-068d9de04f66: a remote job that RAN and produced commits whose hand-back then failed
 * (out.bundle step -> REMOTE_JOB_KEPT, pull-back -> REMOTE_BUNDLE_KEPT) must never exit INFRA_FAULT_EXIT (75):
 * run-batch retries every remote-dispatch 75 elsewhere (retryElsewhere), re-running a completed job and stranding
 * its kept commits. It must not exit 1 either (fences read 1 as the job's own refusal), nor any status the one fault
 * classifier (gateVerdict) reads as a conclusive FAIL: the preflight self-repair session would be rejected. Real
 * process over ssh / scp PATH shims.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  existsSync,
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  childVerdict,
  gateVerdict,
  INFRA_FAULT_EXIT,
  RESULT_STRANDED_EXIT,
  remoteJobEndExit,
  shellExit,
} from '../scripts/lib/merge-infra-verdict.mts'
import { runRemoteSession } from '../scripts/lib/post-job-remote-session.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCHED = join(ROOT, 'scripts', 'pool-scheduler.mjs')
const RUN_BATCH = join(ROOT, 'scripts', 'run-batch.mjs')
const WORKER = 'fixture-node-a'
const SIBLING = 'fixture-node-b'
// run-batch's retryElsewhere keys on REMOTE_UNREACHABLE_EXIT_CODE === INFRA_FAULT_EXIT (75).
const RESULT_KEPT_EXIT = RESULT_STRANDED_EXIT

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-C', cwd, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
    encoding: 'utf8',
  })

/** Remote probe line (parseRemoteProbe): `load1 load5 nproc memTotalKb memAvailKb hasClaude hasDocker hasKvm`. */
const probeLine = (load: number, hasClaude: 0 | 1) =>
  `${load} ${load} 32 96468992 89128960 ${hasClaude} 0 0`
const IDLE_POOL = { [WORKER]: probeLine(0, 1), [SIBLING]: probeLine(4, 1) }

/**
 * failOn: which hand-back step the shims break (the remote `git bundle create`, or the local out.bundle scp).
 * probes: the scheduler's fixed probe source (KOVO_POOL_PROBE_FIXTURE), so placement never reads the host's live load.
 */
function fixture(failOn: 'bundle_create' | 'scp_pull', probes: Record<string, string> = IDLE_POOL) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-rexec-kept-')))
  roots.push(root)
  const local = join(root, 'local')
  mkdirSync(local)
  git(local, 'init', '-q', '-b', 'main')
  git(local, 'config', 'core.hooksPath', '/dev/null')
  writeFileSync(join(local, 'README.md'), 'x\n')
  git(local, 'add', '-A')
  git(local, 'commit', '-q', '-m', 'init')
  const remoteHome = join(root, 'remote-home')
  mkdirSync(remoteHome)
  execFileSync('git', ['clone', '-q', local, join(remoteHome, 'repo')])
  const bin = join(root, 'bin')
  const remoteBin = join(root, 'remote-bin')
  mkdirSync(bin)
  mkdirSync(remoteBin)
  const realGit = execFileSync('sh', ['-c', 'command -v git'], { encoding: 'utf8' }).trim()
  writeFileSync(
    join(remoteBin, 'git'),
    `#!/bin/sh\nfor a in "$@"; do [ "$a" = bundle ] && [ "${failOn}" = bundle_create ] && ` +
      `{ echo "bundle: disk full" >&2; exit 1; }; done\nexec ${JSON.stringify(realGit)} "$@"\n`,
  )
  const argLoop =
    'while [ $# -gt 0 ]; do case "$1" in -o) shift 2 ;; --) shift; break ;; -*) shift ;; *) break ;; esac; done'
  const remoteEnv =
    `HOME=${JSON.stringify(remoteHome)} KOVO_TMPDIR=${JSON.stringify(join(remoteHome, 'rtmp'))} ` +
    `PATH=${JSON.stringify(remoteBin)}:"$PATH"`
  writeFileSync(
    join(bin, 'ssh'),
    `#!/usr/bin/env bash
${argLoop}
shift
${remoteEnv} exec /bin/sh -c "$*"
`,
  )
  const pullFault =
    failOn === 'scp_pull' ? 'case "$1" in *out.bundle) echo "scp: reset" >&2; exit 1 ;; esac\n' : ''
  writeFileSync(
    join(bin, 'scp'),
    `#!/usr/bin/env bash\n${argLoop}\n${pullFault}cp "\${1#*:}" "\${2#*:}"\n`,
  )
  for (const f of [join(bin, 'ssh'), join(bin, 'scp'), join(remoteBin, 'git')]) chmodSync(f, 0o755)
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    KOVO_SSH_BIN: join(bin, 'ssh'),
    KOVO_SCP_BIN: join(bin, 'scp'),
    KOVO_COMPUTE_POOL: JSON.stringify([WORKER, SIBLING].map(name => ({ name, repoDir: '~/repo' }))),
    KOVO_POOL_LEASES_OFF: '1',
    KOVO_POOL_PROBE_FIXTURE: JSON.stringify(probes),
    KOVO_STATE_DIR: join(root, 'state'),
    KOVO_TMPDIR: join(root, 'local-tmp'),
  }
  // CI runners export CI=true, which run-batch reads as `--pool off`: keep the remote path under test.
  delete env.CI
  delete env.KOVO_POOL_OFF
  const run = (script: string, args: readonly string[]) => {
    const r = spawnSync(process.execPath, [script, ...args], {
      cwd: local,
      env,
      encoding: 'utf8',
      timeout: 20_000,
    })
    assert.ifError(r.error)
    return r
  }
  return { root, local, run }
}

function remoteExec(f: ReturnType<typeof fixture>, cmd: string) {
  const r = f.run(SCHED, [
    'remote-exec',
    '--host',
    WORKER,
    '--job-name',
    'regen',
    '--json',
    '--cmd',
    cmd,
  ])
  return {
    ...r,
    json: JSON.parse(r.stdout.trim().split('\n').at(-1) ?? '{}') as Record<string, unknown>,
  }
}

const COMMIT =
  'echo regen > out.json; git add out.json; git -c user.name=t -c user.email=t@t commit -qm regen'
/** merge-train-generated-reset.mts' shrink-only fence: only exit 1 is a refusal; anything else names no verdict. */
const ratchetFence = (status: number) =>
  childVerdict(shellExit(status), 'row', code => (code === 1 ? 'refused' : null)).kind
/** kovo-dispatch-preflight-review runVerdict: a remote self-repair session's scheduler status -> pass / FAIL / fault. */
const sessionVerdict = (status: number) => gateVerdict(status, 'self-repair', c => c === 0)
const assertStranded = (status: number) => {
  assert.notEqual(status, INFRA_FAULT_EXIT, 'run-batch would re-dispatch the completed job')
  assert.equal(status, RESULT_KEPT_EXIT)
  assert.equal(ratchetFence(status), 'inconclusive')
  const v = sessionVerdict(status)
  assert.equal(
    v.kind,
    'inconclusive',
    'a stranded result must never be a FAIL / rejection on the branch',
  )
  assert.equal(
    v.kind === 'inconclusive' && v.fault,
    'stranded',
    'distinct from the retryable setup fault',
  )
}

describe('remote-exec: a completed job whose commits stayed on the node is never retryable', () => {
  it('run-batch leaves a completed job on its original node when pull-back fails', () => {
    const f = fixture('scp_pull')
    const runs = join(f.root, 'runs')
    const jobs = join(f.root, 'jobs.json')
    writeFileSync(
      jobs,
      JSON.stringify([
        {
          name: 'repair',
          cmd: `echo "$KOVO_POOL_NODE" >> ${JSON.stringify(runs)}; ${COMMIT}`,
          kind: 'coding-worker',
          remoteBranch: 'agents/repair',
        },
      ]),
    )
    const r = f.run(RUN_BATCH, [
      '--pool',
      'remote',
      '--jobs-file',
      jobs,
      '--log-dir',
      join(f.root, 'logs'),
    ])
    // The job never ran when `runs` is missing: fail with run-batch's own output (CI-only failure since 75f9e90c80c).
    if (!existsSync(runs)) {
      // Exit 69 = no pool node admitted the job: show the scheduler's own view of the fixture pool.
      const status = f.run(SCHED, ['status'])
      assert.fail(
        `job never ran (exit ${r.status}):\n${r.stdout}${r.stderr}\n--- pool status ---\n${status.stdout}${status.stderr}`,
      )
    }
    assert.equal(readFileSync(runs, 'utf8'), `${WORKER}\n`, r.stdout + r.stderr)
    assert.match(r.stdout + r.stderr, /REMOTE_BUNDLE_KEPT/)
    assert.equal(r.status, RESULT_KEPT_EXIT, r.stdout + r.stderr)
  })

  it('clean twin: a pool that refuses the job exits 69 with every node refusal on the first line', () => {
    const noClaude = { [WORKER]: probeLine(0, 0), [SIBLING]: probeLine(4, 0) }
    const f = fixture('scp_pull', noClaude)
    const jobs = join(f.root, 'jobs.json')
    const job = {
      name: 'repair',
      cmd: COMMIT,
      kind: 'coding-worker',
      remoteBranch: 'agents/repair',
    }
    writeFileSync(jobs, JSON.stringify([job]))
    const r = f.run(RUN_BATCH, [
      '--pool',
      'remote',
      '--jobs-file',
      jobs,
      '--log-dir',
      join(f.root, 'logs'),
    ])
    assert.equal(r.status, 69, r.stdout + r.stderr)
    assert.equal(
      r.stdout.split('\n')[0],
      `[run-batch] POOL_REFUSED job=repair kind=coding-worker reason=no_eligible_node ` +
        `nodes=${WORKER}:requires_claude,${SIBLING}:requires_claude`,
    )
    assert.match(r.stdout.split('\n')[1] ?? '', /^\[run-batch\] DONE .* exit=69 /)
  })

  it('the fixed probe source fails closed on a node without a probe line (never a live probe)', () => {
    const r = fixture('scp_pull', { [WORKER]: probeLine(0, 1) }).run(SCHED, ['status'])
    assert.notEqual(r.status, 0, r.stdout + r.stderr)
    assert.match(
      r.stderr,
      new RegExp(`KOVO_POOL_PROBE_FIXTURE has no probe line for node "${SIBLING}"`),
    )
  })

  it('a remote repair session with stdout still has no verdict when pull-back fails', () => {
    const f = fixture('scp_pull')
    const worker = join(f.root, 'repair.mjs')
    writeFileSync(
      worker,
      `import { execSync } from 'node:child_process'\n` +
        `execSync(${JSON.stringify(COMMIT)})\nconsole.log('repair completed')\n`,
    )
    const run = runRemoteSession(
      { stream: 'repair', branch: 'main', localWorktree: f.local },
      { prompt: 'Repair the fixture', argv: () => [worker] },
      { host: WORKER, node: WORKER },
      {
        repoRoot: f.local,
        jobKind: 'coding-worker',
        scheduler: args => f.run(SCHED, args),
        git: (cwd, args) => ({ ok: true, out: git(cwd, ...args).trim(), err: '' }),
      },
    )
    assert.ok('result' in run, 'a completed remote session must not fall back locally')
    assert.equal(run.result.stdout, 'repair completed\n')
    assert.match(String(run.result.stderr), /REMOTE_BUNDLE_KEPT/)
    assert.equal(run.result.status, RESULT_KEPT_EXIT)
    assertStranded(run.result.status)
  })

  it('out.bundle step fault after a passing job exits RESULT_KEPT and keeps the job branch', () => {
    const f = fixture('bundle_create')
    const r = remoteExec(f, COMMIT)
    assert.match(r.stderr, /REMOTE_JOB_KEPT/, r.stderr)
    assert.equal(r.json.reason, 'out_bundle_failed')
    assert.ok(r.json.remoteKept, 'remoteKept reported')
    assert.equal(r.status, RESULT_KEPT_EXIT, r.stdout + r.stderr)
    assertStranded(r.status!)
  })

  it('out.bundle fault: the remote rc is the bundle step (set -e), never read as the job status', () => {
    const r = remoteExec(fixture('bundle_create'), `${COMMIT}; exit 3`)
    assert.equal(r.json.reason, 'out_bundle_failed')
    assert.equal(r.status, RESULT_KEPT_EXIT, r.stdout + r.stderr)
  })

  it("pull-back fault of a failing job keeps the job's own read-back status", () => {
    const r = remoteExec(fixture('scp_pull'), `${COMMIT}; exit 3`)
    assert.equal(r.json.reason, 'pull_bundle_failed')
    assert.equal(r.status, 3, r.stdout + r.stderr)
  })

  it('the remote-job exit vocabulary: only `not_run` is the retryable 75, `stranded` never a verdict', () => {
    assert.equal(remoteJobEndExit({ kind: 'not_run' }), INFRA_FAULT_EXIT)
    assert.equal(gateVerdict(INFRA_FAULT_EXIT, 'x', c => c).kind, 'inconclusive')
    assertStranded(remoteJobEndExit({ kind: 'stranded' }))
    assert.equal(remoteJobEndExit({ kind: 'status', code: 3 }), 3)
    assert.deepEqual(sessionVerdict(3), { kind: 'conclusive', value: false })
  })
})
