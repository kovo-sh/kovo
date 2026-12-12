/**
 * Post-job placement (scripts/lib/post-job-placement.mts): the R3-05 reviewer session, the pre-merge self-repair
 * session and the preflight gate run on a load-aware pool node (pool-scheduler `pick` + `remote-exec` /
 * `remote-gate`), on the dispatcher host only when no remote is eligible. Hermetic temp git repos; the pool and
 * remote exec are injected through spawnSync, and one case drives the real pool-scheduler.mjs over ssh/scp shims.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync, type SpawnSyncOptions } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const load = (rel: string) => import(pathToFileURL(join(REPO_ROOT, rel)).href)
const krv = await load('scripts/lib/kovo-dispatch-kernel-review.mjs')
const pr = await load('scripts/lib/kovo-dispatch-preflight-review.mjs')
const pjp = await load('scripts/lib/post-job-placement.mts')

const KERNEL_FILE = 'src/server/kernel/oracles/compute-expr.ts'
const NODE = 'kovo-worker-1'
const PLACED = {
  job: 'kernel-review',
  action: 'place',
  node: NODE,
  host: NODE,
  local: false,
  leaseId: 'lease-1',
}

function gitEnv(root: string): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    GIT_AUTHOR_NAME: 'pjp-test',
    GIT_AUTHOR_EMAIL: 'pjp@test.local',
    GIT_COMMITTER_NAME: 'pjp-test',
    GIT_COMMITTER_EMAIL: 'pjp@test.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    KOVO_GATE_STATE_DIR: join(root, 'state'),
    KOVO_STATE_DIR: join(root, 'state'),
    CI: '',
    KOVO_POOL_OFF: '',
  }
  for (const k of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'KOVO_PREFLIGHT_GATE_CMD'])
    delete env[k]
  return env
}

/** main (kernel manifest) + agents/feat checked out in its own worktree, one kernel-file commit ahead. */
function setup(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-pjp-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const wt = join(root, 'wt', 'feat')
  const env = gitEnv(root)
  const git = (cwd: string, ...args: string[]) => {
    const r = spawnSync('git', args, { cwd, encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (cwd: string, file: string, body: string) => {
    mkdirSync(dirname(join(cwd, file)), { recursive: true })
    writeFileSync(join(cwd, file), body)
    git(cwd, 'add', '-A')
    git(cwd, 'commit', '-q', '-m', `touch ${file}`)
  }
  mkdirSync(repo)
  git(repo, 'init', '-q', '-b', 'main')
  // Opt in as a pool-served repo (the guard reads POOL_REPO_GENESIS from the object store).
  git(repo, 'fetch', '-q', '--no-tags', REPO_ROOT, pjp.POOL_REPO_GENESIS)
  commit(repo, 'scripts/kernel-manifest.json', JSON.stringify({ files: [KERNEL_FILE] }))
  commit(repo, KERNEL_FILE, 'export const k = 0\n')
  const base = git(repo, 'rev-parse', 'HEAD')
  git(repo, 'worktree', 'add', '-q', '-b', 'agents/feat', wt, 'main')
  commit(wt, KERNEL_FILE, 'export const k = 1\n')
  const job = {
    stream: 'feat',
    mode: 'implement',
    branch: 'agents/feat',
    localWorktree: wt,
    baseSha: base,
  }
  return { root, repo, wt, env, git, base, job, head: () => git(repo, 'rev-parse', 'agents/feat') }
}
type Setup = ReturnType<typeof setup>
type Res = { status: number | null; stdout?: string; stderr?: string }

/**
 * Real git; scripted pool-scheduler subcommands (`pick`, `remote-exec`, `remote-gate`, `release`); every other
 * child (reviewer, check-kernel-review, gate) is recorded with the branch head it saw, never run.
 */
function fakeSpawn(
  s: Setup,
  script: { pick?: object; remote?: (args: string[]) => Res; gate?: Res },
) {
  const seen: { what: string; args: string[]; worktreeHead?: string }[] = []
  const spawn = (cmd: string, args: string[], opts: SpawnSyncOptions): Res => {
    if (cmd === 'git') return spawnSync(cmd, args, { ...opts, env: s.env, encoding: 'utf8' }) as Res
    const sub = args[0]?.endsWith('pool-scheduler.mjs') ? args[1] : null
    const line = [cmd, ...args].join(' ')
    const what =
      sub ??
      (line.includes('dispatch-worker.mjs')
        ? 'reviewer'
        : line.includes('check-kernel-review')
          ? 'check'
          : line.includes('worker-gate.sh')
            ? 'local-gate'
            : 'other')
    const worktreeHead = what === 'check' ? s.git(String(opts.cwd), 'rev-parse', 'HEAD') : undefined
    seen.push({ what, args, worktreeHead })
    if (line.includes('kernel-format-equivalence.ts')) return { status: 1, stdout: '', stderr: '' }
    if (sub === 'pick') {
      const d = script.pick ?? { action: 'wait', reason: 'no_eligible_node' }
      return {
        status: (d as { action: string }).action === 'place' ? 0 : 3,
        stdout: `${JSON.stringify(d)}\n`,
      }
    }
    if (sub === 'remote-exec') return script.remote!(args)
    if (sub === 'remote-gate') return script.gate!
    return { status: 0, stdout: '', stderr: '' }
  }
  const lines: string[] = []
  const deps = {
    repoRoot: s.repo,
    env: s.env,
    say: (l: string) => lines.push(l),
    spawnSync: spawn,
    exists: existsSync,
  }
  return { seen, lines, deps, of: (w: string) => seen.filter(c => c.what === w) }
}
const flag = (args: string[], f: string) => args[args.indexOf(f) + 1]

/** The remote session's (empty) stdout frame: remote-exec --json relays the node's output on its stderr. */
const STDOUT_FRAME = 'KOVO_POST_JOB_STDOUT_B64 '

/** A remote reviewer that committed on top of the shipped head, as REMOTE_PULL lands it on the scratch branch. */
function pullsBackPin(s: Setup) {
  return (args: string[]): Res => {
    const head = flag(args, '--base-ref')
    const tree = s.git(s.repo, 'rev-parse', `${head}^{tree}`)
    const sha = s.git(
      s.repo,
      'commit-tree',
      tree,
      '-p',
      head,
      '-m',
      'review: pin fp case\n\nReviewed-by: claude-opus-5-5 c1',
    )
    s.git(s.repo, 'update-ref', `refs/heads/${flag(args, '--branch')}`, sha)
    const res = {
      ok: true,
      exitCode: 0,
      host: NODE,
      resultSha: sha,
      resultBranch: flag(args, '--branch'),
      reason: 'pass',
    }
    return {
      status: 0,
      stdout: `${JSON.stringify(res)}\n`,
      stderr: `${STDOUT_FRAME}\n[pool-scheduler] REMOTE_PULL host=${NODE}\n`,
    }
  }
}

describe('R3-05 kernel review placement', () => {
  test('a remote is eligible: the pinned reviewer runs there and its pin is pulled back before the gates', t => {
    const s = setup(t)
    const before = s.head()
    const f = fakeSpawn(s, { pick: PLACED, remote: pullsBackPin(s) })
    const r = krv.runKernelReviewChain(s.job, f.deps)
    assert.equal(r.ok, true, f.lines.join('\n'))
    assert.ok(
      f.lines.includes(
        `[kovo-dispatch] POST_JOB_PLACEMENT job=feat kind=kernel-review host=${NODE} reason=placed`,
      ),
    )
    const pick = f.of('pick')[0].args
    assert.deepEqual(
      [flag(pick, '--job'), flag(pick, '--exclude-node')],
      ['kernel-review', 'local'],
    )
    assert.equal(f.of('reviewer').length, 0, 'no reviewer session on the dispatcher host')
    const [remote] = f.of('remote-exec')
    assert.deepEqual(
      ['--host', '--node-name', '--base-ref', '--job-kind', '--branch'].map(k =>
        flag(remote.args, k),
      ),
      [NODE, NODE, before, 'kernel-review', 'kovo-post-job/feat'],
    )
    // Same pinned argv + the same R3-05 prompt, bound to the node's worktree and prompt file.
    const cmd = flag(remote.args, '--cmd')
    assert.ok(cmd.includes(`'--expected-model' '${krv.KERNEL_REVIEW_MODEL}'`), cmd)
    assert.ok(cmd.includes(`'--worktree' "$PWD" '--prompt-file' "$KOVO_POST_JOB_PROMPT"`), cmd)
    const b64 = /printf '%s' '([A-Za-z0-9+/=]+)'/.exec(cmd)![1]
    const prompt = krv.buildKernelReviewPrompt({
      stream: 'feat',
      branch: 'agents/feat',
      kernelFiles: [KERNEL_FILE],
      fixesTrailers: [],
    })
    assert.equal(Buffer.from(b64, 'base64').toString('utf8'), prompt)
    // Pulled back onto agents/feat in the worktree; both dispatcher gates saw exactly that head.
    const pulled = s.head()
    assert.notEqual(pulled, before)
    assert.equal(s.git(s.repo, 'rev-parse', `${pulled}^`), before)
    assert.deepEqual(
      f.of('check').map(c => [c.args.slice(1).join(' '), c.worktreeHead]),
      [
        ['--base main', pulled],
        ['--fail-on-pending', pulled],
      ],
    )
    assert.equal(s.git(s.wt, 'symbolic-ref', 'HEAD'), 'refs/heads/agents/feat')
    assert.equal(
      s.git(s.repo, 'branch', '--list', 'kovo-post-job/*'),
      '',
      'scratch pull-back ref removed',
    )
    assert.equal(flag(f.of('release')[0].args, '--lease-id'), 'lease-1')
  })

  test('no eligible remote: the reviewer runs locally and the placement logs why', t => {
    const s = setup(t)
    const f = fakeSpawn(s, {})
    assert.equal(krv.runKernelReviewChain(s.job, f.deps).ok, true)
    assert.ok(
      f.lines.includes(
        '[kovo-dispatch] POST_JOB_PLACEMENT job=feat kind=kernel-review host=local reason=no_remote_eligible (pick: no_eligible_node)',
      ),
      f.lines.join('\n'),
    )
    assert.equal(f.of('remote-exec').length + f.of('release').length, 0)
    assert.equal(flag(f.of('reviewer')[0].args, '--worktree'), s.wt)
    assert.equal(f.of('check').length, 2)
    // --pool local / KOVO_POOL_OFF pin it without asking the pool.
    for (const [job, env] of [
      [{ ...s.job, postJobPool: 'local' }, s.env],
      [s.job, { ...s.env, KOVO_POOL_OFF: '1' }],
    ]) {
      const g = fakeSpawn(s, { pick: PLACED })
      assert.equal(krv.runKernelReviewChain(job, { ...g.deps, env }).ok, true)
      assert.deepEqual([g.of('pick').length, g.of('reviewer').length], [0, 1])
    }
  })

  test('a reviewer that fails on the remote fails the job closed and is never rerun locally', t => {
    const s = setup(t)
    const failed = {
      ok: false,
      exitCode: 1,
      host: NODE,
      fallbackLocal: false,
      reason: 'job_failed',
    }
    const f = fakeSpawn(s, {
      pick: PLACED,
      remote: () => ({ status: 1, stdout: `${JSON.stringify(failed)}\n`, stderr: 'unsafe diff' }),
    })
    const r = krv.runKernelReviewChain(s.job, f.deps)
    assert.deepEqual([r.ok, r.detail], [false, krv.KERNEL_REVIEW_FAILED])
    assert.match(r.reason, /^reviewer exit=1: .*unsafe diff/)
    assert.deepEqual(
      [f.of('reviewer').length, f.of('check').length, f.of('release').length],
      [0, 0, 1],
    )
  })

  test('a clean remote exit without the session stdout frame fails closed (never an empty verdict)', t => {
    const s = setup(t)
    const pass = { ok: true, exitCode: 0, host: NODE, reason: 'pass' }
    const f = fakeSpawn(s, {
      pick: PLACED,
      remote: () => ({ status: 0, stdout: `${JSON.stringify(pass)}\n`, stderr: '' }),
    })
    const r = krv.runKernelReviewChain(s.job, f.deps)
    assert.deepEqual([r.ok, r.detail], [false, krv.KERNEL_REVIEW_FAILED])
    assert.match(r.reason, /^reviewer exit=1: .*remote session stdout frame missing/)
    assert.equal(f.of('reviewer').length, 0)
  })

  test('a remote unreachable before the reviewer ran falls back to the local reviewer', t => {
    const s = setup(t)
    const down = {
      ok: false,
      exitCode: 75,
      host: NODE,
      fallbackLocal: true,
      reason: 'ssh_unreachable',
    }
    const f = fakeSpawn(s, {
      pick: PLACED,
      remote: () => ({ status: 75, stdout: `${JSON.stringify(down)}\n` }),
    })
    assert.equal(krv.runKernelReviewChain(s.job, f.deps).ok, true)
    assert.ok(
      f.lines.some(l =>
        l.endsWith(`host=local reason=no_remote_eligible (remote ${NODE} ssh_unreachable)`),
      ),
      f.lines.join('\n'),
    )
    assert.equal(f.of('reviewer').length, 1)
  })
})

describe('preflight gate placement', () => {
  const PASS = { verdict: 'PASS', findings: [] }
  const gateOk = {
    status: 0,
    stdout: `${JSON.stringify({ ok: true, exitCode: 0, host: NODE, reason: 'pass' })}\n`,
  }

  test('the preflight gate runs on the placed node against the branch head + merge-base', t => {
    const s = setup(t)
    const f = fakeSpawn(s, { pick: { ...PLACED, job: 'preflight-review' }, gate: gateOk })
    const out = pr.runPreflightReviewChain(
      { ...s.job, preflightReview: true },
      { ...f.deps, runReview: () => PASS },
    )
    assert.equal(out.ok, true, f.lines.join('\n'))
    assert.ok(
      f.lines.includes(
        `[kovo-dispatch] POST_JOB_PLACEMENT job=feat kind=preflight-review host=${NODE} reason=placed`,
      ),
    )
    assert.equal(flag(f.of('pick')[0].args, '--job'), 'preflight-review')
    const [gate] = f.of('remote-gate')
    assert.deepEqual(
      ['--host', '--sha', '--base-sha', '--base-ref', '--gate-cmd'].map(k => flag(gate.args, k)),
      [NODE, s.head(), s.base, 'main', 'bash scripts/worker-gate.sh --preflight'],
    )
    assert.equal(f.of('local-gate').length, 0, 'no preflight gate on the dispatcher host')
  })

  test('a remote gate FAIL fails the row closed; only an unreachable remote falls back to the local gate', t => {
    const s = setup(t)
    const failing = {
      status: 1,
      stdout: `${JSON.stringify({ ok: false, exitCode: 1, fallbackLocal: false })}\n`,
      stderr: 'TS2322',
    }
    const f = fakeSpawn(s, { pick: PLACED, gate: failing })
    const failed = pr.runTargetPreflightGate(s.job, f.deps)
    assert.deepEqual([failed.ok, failed.detail], [false, pr.PREFLIGHT_GATE_FAILED])
    assert.equal(f.of('local-gate').length, 0)
    const down = {
      status: 75,
      stdout: `${JSON.stringify({ ok: false, exitCode: 75, fallbackLocal: true, reason: 'ssh_unreachable' })}\n`,
    }
    const g = fakeSpawn(s, { pick: PLACED, gate: down })
    assert.equal(pr.runTargetPreflightGate(s.job, g.deps).ok, true)
    assert.equal(g.of('local-gate').length, 1)
    assert.ok(
      g.lines.some(l =>
        l.includes(
          `kind=preflight-review host=local reason=no_remote_eligible (remote ${NODE} ssh_unreachable)`,
        ),
      ),
    )
  })
})

/** Fake ssh + scp that run locally with HOME=<remoteHome> and answer the pool probe as an idle Claude node. */
function sshShims(root: string, remoteHome: string) {
  const bin = join(root, 'bin')
  mkdirSync(bin)
  const strip =
    'while [[ $# -gt 0 ]]; do case "$1" in -o) shift 2 ;; --) shift; break ;; -*) shift ;; *) break ;; esac; done'
  const ssh = `#!/usr/bin/env bash
set -euo pipefail
${strip}
shift; SCRIPT="$*"
if [[ "$SCRIPT" == *"KOVO_POOL_PROBE=1"* ]]; then echo '0.00 0.00 64 268435456 268435456 1 1 1 0'; exit 0; fi
HOME=${JSON.stringify(remoteHome)} /bin/sh -c "$SCRIPT"
`
  const scp = `#!/usr/bin/env bash
set -euo pipefail
${strip}
cp "\${1#*:}" "\${2#*:}"
`
  writeFileSync(join(bin, 'ssh'), ssh)
  writeFileSync(join(bin, 'scp'), scp)
  chmodSync(join(bin, 'ssh'), 0o755)
  chmodSync(join(bin, 'scp'), 0o755)
  return { ssh: join(bin, 'ssh'), scp: join(bin, 'scp') }
}

describe('real pool-scheduler transport', () => {
  test('pick + remote-exec over an ssh shim: the node session commits and lands on the local branch', t => {
    const s = setup(t)
    const remoteHome = join(s.root, 'remote-home')
    mkdirSync(join(remoteHome, 'guardian-lab'), { recursive: true })
    s.git(s.root, 'clone', '-q', s.repo, join(remoteHome, 'guardian-lab', 'repo'))
    const shims = sshShims(s.root, remoteHome)
    const ledger = join(s.root, 'pool-leases.json')
    const env = {
      ...s.env,
      KOVO_COMPUTE_POOL: `local,${NODE}`,
      KOVO_SSH_BIN: shims.ssh,
      KOVO_SCP_BIN: shims.scp,
      KOVO_POOL_LEASES_PATH: ledger,
      KOVO_REMOTE_REPO_DIR: '~/guardian-lab/repo',
    }
    const before = s.head()
    // The "session": node in the node's worktree, committing the prompt it was shipped.
    const code = [
      "const [wt, p] = process.argv.slice(1); const fs = require('fs'); const cp = require('child_process')",
      "fs.writeFileSync(wt + '/review-pin.txt', fs.readFileSync(p, 'utf8'))",
      "cp.execFileSync('git', ['-C', wt, 'add', 'review-pin.txt'])",
      "cp.execFileSync('git', ['-C', wt, '-c', 'user.name=pin', '-c', 'user.email=pin@t', 'commit', '-qm', 'review: pin'])",
      "process.stderr.write('reviewer diag\\n')",
      "process.stdout.write('notes\\nKERNEL_REVIEW_REJECT\\ncounterexample: ü pinned\\n')",
    ].join('\n')
    const lines: string[] = []
    const r = pjp.runPostJobSession(
      { stream: 'feat', branch: 'agents/feat', localWorktree: s.wt },
      {
        prompt: 'R3-05 prompt: pin a rejecting case\n',
        argv: (at: { worktree: string; promptFile: string }) => [
          '-e',
          code,
          at.worktree,
          at.promptFile,
        ],
        runLocal: () => assert.fail('a remote was eligible: never run on the dispatcher host'),
      },
      { repoRoot: s.repo, env, say: (l: string) => lines.push(l) },
    )
    assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}\n${lines.join('\n')}`)
    assert.ok(
      lines.includes(
        `[kovo-dispatch] POST_JOB_PLACEMENT job=feat kind=kernel-review host=${NODE} reason=placed`,
      ),
      lines.join('\n'),
    )
    assert.match(String(r.stderr), /REMOTE_PULL host=kovo-worker-1 branch=kovo-post-job\/feat/)
    // The session's own stdout (not the scheduler's JSON line) is the result's stdout, as a local run's is,
    // so the reviewer's structured rejection is read on the remote path too.
    assert.equal(r.stdout, 'notes\nKERNEL_REVIEW_REJECT\ncounterexample: ü pinned\n')
    assert.match(String(r.stderr), /reviewer diag/)
    assert.doesNotMatch(String(r.stderr), /KOVO_POST_JOB_STDOUT_B64/)
    assert.equal(krv.reviewerRejection(r), 'KERNEL_REVIEW_REJECT\ncounterexample: ü pinned')
    assert.equal(s.git(s.repo, 'rev-parse', 'agents/feat^'), before)
    assert.equal(s.git(s.wt, 'rev-parse', 'HEAD'), s.head())
    assert.equal(
      readFileSync(join(s.wt, 'review-pin.txt'), 'utf8'),
      'R3-05 prompt: pin a rejecting case\n',
    )
    assert.equal(s.git(s.repo, 'branch', '--list', 'kovo-post-job/*'), '')
    assert.equal(
      JSON.parse(readFileSync(ledger, 'utf8')).leases.length,
      0,
      'placement lease released',
    )
  })
})
