/**
 * External `--repo` remote placement (scripts/lib/kovo-dispatch-repo.mts + scripts/lib/pool-remote-worktree.mts),
 * zero live LLM calls, no real ssh.
 *
 * - Real-process dry runs: `--repo ~/dev-aux` places only on pool nodes holding a dev-aux mirror (declared
 *   `externalRepos` or a `~/dev-aux` found by the ssh probe, here a PATH-free `KOVO_SSH_BIN` shim); a repo with no
 *   mirror pins local, or fails closed (EXTERNAL_MIRROR_MISSING) when `local` is disabled.
 * - In-process dispatch with a stub run-batch: the external job ctx keeps EXTERNAL_JOB_GATES and the job-done hook
 *   skips salvage + every guardian pre-merge gate.
 * - pool-scheduler `remote-exec` through fake ssh / scp: the job runs in the node's mirror, sees the node's guardian
 *   checkout, and its commits pull back into the local `--repo` only.
 */
import { after, describe, it, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import {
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
import { fileURLToPath, pathToFileURL } from 'node:url'
import { EXTERNAL_JOB_GATES } from '../scripts/lib/kovo-dispatch-repo.mts'
import { spawnAsync } from './helpers/spawn-async.ts'

type Fn = (...args: any[]) => any
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const KOVO_DISPATCH = join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')
const load = async (rel: string) =>
  (await import(pathToFileURL(join(REPO_ROOT, rel)).href)) as Record<string, Fn>
const kd = await load('scripts/kovo-dispatch.mjs')
const pool = await load('scripts/pool-scheduler.mjs')

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
const tmp = (prefix: string) => {
  const d = realpathSync(mkdtempSync(join(tmpdir(), prefix)))
  roots.push(d)
  return d
}
const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-C', cwd, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
    encoding: 'utf8',
  }).trim()

function initRepo(dir: string, file = 'README.md') {
  mkdirSync(dir, { recursive: true })
  git(dir, 'init', '-q', '-b', 'main')
  git(dir, 'config', 'core.hooksPath', '/dev/null')
  writeFileSync(join(dir, file), 'x\n')
  git(dir, 'add', '-A')
  git(dir, 'commit', '-q', '-m', 'init')
}

const ARG_LOOP =
  'while [ $# -gt 0 ]; do case "$1" in -o) shift 2 ;; --) shift; break ;; -*) shift ;; *) break ;; esac; done'

/** Fake ssh: runs the script locally with HOME=<remoteRoot>/<host>; fake scp: `host:path` -> path copy. */
function fakeSshScp(remoteRoot: string) {
  const bin = tmp('kovo-ext-bin-')
  const ssh = join(bin, 'ssh')
  const scp = join(bin, 'scp')
  const host = 'h="$1"; shift'
  writeFileSync(
    ssh,
    `#!/usr/bin/env bash\n${ARG_LOOP}\n${host}\nHOME=${JSON.stringify(remoteRoot)}/"$h" exec /bin/sh -c "$*"\n`,
  )
  writeFileSync(scp, `#!/usr/bin/env bash\n${ARG_LOOP}\ncp "\${1#*:}" "\${2#*:}"\n`)
  chmodSync(ssh, 0o755)
  chmodSync(scp, 0o755)
  return { sshBin: ssh, scpBin: scp }
}

/** Temp HOME with external repos `dev-aux` + `other-repo`, a brief, and remote node homes for the ssh shim. */
function makeHome() {
  const home = tmp('kovo-ext-home-')
  const remoteRoot = join(home, 'remote')
  for (const name of ['dev-aux', 'other-repo']) initRepo(join(home, name))
  writeFileSync(join(home, 'brief.md'), 'Tidy the README wording.\n')
  mkdirSync(join(remoteRoot, 'kovo-worker-2'), { recursive: true }) // no mirror: the probe must reject it
  initRepo(join(remoteRoot, 'kovo-worker-3', 'dev-aux')) // the `~/dev-aux` convention mirror
  const { sshBin } = fakeSshScp(remoteRoot)
  const env: Record<string, string> = {
    HOME: home,
    KOVO_SSH_BIN: sshBin,
    KOVO_STATE_DIR: join(home, 'state'),
    KOVO_DISPATCH_LOG_DIR: join(home, 'state', 'logs'),
    KOVO_POOL_LEASES_OFF: '1',
    KOVO_WORKER_REGISTRY: '0',
    KOVO_CYBER_ENV_FILE: join(home, 'no-cyber.env'),
    KOVO_WORKTREES_DIR: '',
  }
  return { home, env, brief: join(home, 'brief.md') }
}

const registry = (localEnabled: boolean, extra: object[] = []) =>
  JSON.stringify({
    nodes: [
      { name: 'local', ...(localEnabled ? {} : { disabled: true }) },
      { name: 'omarchy', externalRepos: { 'dev-aux': '/home/omarchy-a2/dev-aux' } },
      { name: 'kovo-worker-2' },
      ...extra,
    ],
  })

type PlanJob = {
  placement: {
    pool: string
    candidates: string[]
    pinnedLocal: string | null
    externalMirror?: { repo: string; remoteRepoDir: string; nodes: string[] }
  }
  runBatchJob: {
    repoDir: string
    remoteBundle: boolean
    remoteRepoDir?: string
    remoteBranch?: string
    cmd: string
  }
}

async function dryRun(
  t: TestContext,
  h: ReturnType<typeof makeHome>,
  repo: string,
  env: Record<string, string>,
) {
  const args = ['--repo', repo, '--stream', 'ext-remote', '--prompt-file', h.brief, '--dry-run']
  const r = await spawnAsync(t, process.execPath, [KOVO_DISPATCH, ...args], {
    cwd: tmpdir(),
    env: { ...process.env, KOVO_POOL_OFF: '', CI: '', ...h.env, ...env },
    timeout: 60_000,
  })
  return { code: r.status, stdout: r.stdout, all: `${r.stdout}\n${r.stderr}` }
}

describe('kovo-dispatch --repo <external> remote placement', { concurrency: true }, () => {
  it('local disabled: --repo ~/dev-aux places only on mirror nodes (declared + verified convention)', async t => {
    const h = makeHome()
    const r = await dryRun(t, h, '~/dev-aux', {
      KOVO_COMPUTE_POOL: registry(false, [{ name: 'kovo-worker-3' }]),
    })
    assert.equal(r.code, 0, r.all)
    const job = (JSON.parse(r.stdout) as { external: boolean; jobs: PlanJob[] }).jobs[0]
    assert.equal(job.placement.pinnedLocal, null)
    assert.equal(job.placement.pool, 'remote', 'no implicit local node when local is disabled')
    assert.deepEqual(job.placement.candidates, ['remote'])
    assert.deepEqual(job.placement.externalMirror, {
      repo: 'dev-aux',
      remoteRepoDir: '~/dev-aux',
      nodes: ['omarchy', 'kovo-worker-3'],
    })
    assert.equal(
      job.runBatchJob.repoDir,
      join(h.home, 'dev-aux'),
      'pull-back lands in the local --repo',
    )
    assert.equal(job.runBatchJob.remoteRepoDir, '~/dev-aux')
    assert.equal(job.runBatchJob.remoteBundle, true)
    assert.equal(job.runBatchJob.remoteBranch, 'agents/ext-remote')
    assert.match(job.runBatchJob.cmd, /KOVO_DISPATCH_SELF="\$\{KOVO_POOL_GUARDIAN_ROOT:\?/)
  })

  it('local enabled: mirrors join local as candidates; --pool local / KOVO_POOL_OFF=1 still pins local', async t => {
    const h = makeHome()
    const r = await dryRun(t, h, '~/dev-aux', { KOVO_COMPUTE_POOL: registry(true) })
    assert.equal(r.code, 0, r.all)
    const job = (JSON.parse(r.stdout) as { jobs: PlanJob[] }).jobs[0]
    assert.deepEqual(job.placement.candidates, ['local', 'remote'])
    assert.deepEqual(job.placement.externalMirror?.nodes, ['omarchy'])
    const off = await dryRun(t, h, '~/dev-aux', {
      KOVO_COMPUTE_POOL: registry(true),
      KOVO_POOL_OFF: '1',
    })
    assert.equal(off.code, 0, off.all)
    const offJob = (JSON.parse(off.stdout) as { jobs: PlanJob[] }).jobs[0]
    assert.deepEqual(offJob.placement.candidates, ['local'])
    assert.equal(offJob.placement.externalMirror, undefined)
    assert.equal(offJob.runBatchJob.remoteBundle, false)
  })

  it('--repo ~/other-repo with no mirror pins local, and fails closed when local is disabled', async t => {
    const h = makeHome()
    const r = await dryRun(t, h, '~/other-repo', { KOVO_COMPUTE_POOL: registry(true) })
    assert.equal(r.code, 0, r.all)
    const job = (JSON.parse(r.stdout) as { jobs: PlanJob[] }).jobs[0]
    assert.deepEqual(job.placement.candidates, ['local'])
    assert.match(
      job.placement.pinnedLocal ?? '',
      /runs local only \(no remote pool node has a other-repo mirror/,
    )
    const off = await dryRun(t, h, '~/other-repo', { KOVO_COMPUTE_POOL: registry(false) })
    assert.equal(off.code, 2, off.all)
    assert.match(
      off.all,
      /EXTERNAL_MIRROR_MISSING: external repo \S+other-repo: no remote pool node has a other-repo/,
    )
    assert.match(off.all, /local is disabled in the pool registry/)
  })
})

describe('remote external-repo jobs keep the external gates', () => {
  it('the job ctx carries EXTERNAL_JOB_GATES and job-done runs no guardian gate (exit 0 and exit 42)', async () => {
    const h = makeHome()
    const repo = join(h.home, 'dev-aux')
    const env = {
      ...process.env,
      KOVO_POOL_OFF: '',
      CI: '',
      ...h.env,
      KOVO_COMPUTE_POOL: registry(false),
    }
    let err = ''
    const stderr = { write: (c: string | Buffer) => ((err += String(c)), true) }
    const seen: { pool?: string; nodes?: string[]; remoteRepoDir?: string } = {}
    const guardianCalls: string[] = []
    const spy = (name: string) => () => (guardianCalls.push(name), { ok: true })
    const runBatch = async (
      opts: { pool: string; onJobDone: string; jobs: { name: string; remoteRepoDir?: string }[] },
      deps: { poolNodes?: { name: string }[] },
    ) => {
      Object.assign(seen, {
        pool: opts.pool,
        nodes: deps.poolNodes?.map(n => n.name),
        remoteRepoDir: opts.jobs[0].remoteRepoDir,
      })
      const ctxFile = /--ctx '([^']+)'/.exec(opts.onJobDone)?.[1] ?? ''
      const ctx = JSON.parse(readFileSync(ctxFile, 'utf8')) as {
        external: boolean
        resultsDir: string
        jobs: Record<string, any>
      }
      assert.equal(ctx.external, true)
      const jc = ctx.jobs[opts.jobs[0].name]
      for (const [k, v] of Object.entries(EXTERNAL_JOB_GATES)) assert.equal(jc[k], v, k)
      assert.equal(jc.autoMerge, false)
      // The remote pull-back's commit on agents/<stream> (job-done fails an empty implement branch closed).
      git(repo, 'switch', '-q', '-c', jc.branch)
      writeFileSync(join(repo, 'work.txt'), 'w\n')
      git(repo, 'add', 'work.txt')
      git(repo, 'commit', '-q', '-m', 'work')
      git(repo, 'switch', '-q', 'main')
      const hookDeps = {
        stderr,
        runKernelReview: spy('review'),
        preGateOxfmt: spy('oxfmt'),
        startPreEnqueue: spy('pre'),
      }
      for (const exit of ['42', '0']) {
        const jobEnv = { ...env, JOB_NAME: jc.stream, JOB_EXIT: exit, JOB_NODE: 'omarchy' }
        assert.equal(
          await kd.runJobDoneWithResume(['--ctx', ctxFile], { ...hookDeps, env: jobEnv }),
          0,
        )
      }
      const res = JSON.parse(readFileSync(join(ctx.resultsDir, `${jc.stream}.json`), 'utf8')) as {
        exit: number
      }
      assert.equal(res.exit, 0, JSON.stringify(res))
      return {
        exitCode: 0,
        jobs: [{ name: jc.stream, exitCode: 0, status: 'done', node: 'omarchy' }],
      }
    }
    const args = ['--repo', repo, '--stream', 'ext-gates', '--prompt-file', h.brief]
    await kd.runKovoDispatch(args, {
      env,
      cwd: tmpdir(),
      stdout: { write: () => true },
      stderr,
      runBatch,
    })
    assert.equal(seen.pool, 'remote')
    assert.deepEqual(seen.nodes, ['omarchy'], 'run-batch only sees mirror nodes')
    assert.equal(seen.remoteRepoDir, '~/dev-aux')
    assert.match(err, /SALVAGE_SKIPPED job=ext-gates reason=external-repo/)
    assert.deepEqual(
      guardianCalls,
      [],
      'no kernel review / oxfmt pre-gate / pre-enqueue on an external repo',
    )
    assert.doesNotMatch(err, /KERNEL_MANIFEST|PRE_ENQUEUE|MERGE_DEFERRED/)
  })
})

describe('pool-scheduler remote-exec into an external mirror', () => {
  const setup = (declared: boolean) => {
    const root = tmp('kovo-ext-pull-')
    const local = join(root, 'dev-aux')
    const localGuardian = join(root, 'guardian')
    initRepo(local)
    initRepo(localGuardian, 'GUARDIAN.md')
    const remoteRoot = join(root, 'remote')
    const remoteHome = join(remoteRoot, 'omarchy')
    const mirror = declared ? join(remoteHome, 'mirrors', 'dev-aux') : join(remoteHome, 'dev-aux')
    mkdirSync(dirname(mirror), { recursive: true })
    execFileSync('git', ['clone', '-q', local, mirror])
    execFileSync('git', ['clone', '-q', localGuardian, join(remoteHome, 'guardian')])
    const node = {
      name: 'omarchy',
      layout: { repo: '~/guardian' },
      ...(declared ? { externalRepos: { 'dev-aux': mirror } } : {}),
    }
    const env = {
      ...process.env,
      KOVO_TMPDIR: join(remoteHome, 'tmp'),
      KOVO_COMPUTE_POOL: JSON.stringify({ nodes: [node] }),
    }
    return { local, localGuardian, remoteHome, mirror, env, deps: fakeSshScp(remoteRoot) }
  }
  const cmd = [
    'git config user.name t; git config user.email t@t',
    'printf "%s\\n" "$KOVO_POOL_GUARDIAN_ROOT" > guardian-root.txt',
    'git rev-parse --path-format=absolute --git-common-dir > common-dir.txt',
    'git add -A; git commit -qm "feat: external work"',
  ].join('\n')

  for (const declared of [true, false]) {
    it(`pulls the mirror's commits back into the local --repo (${declared ? 'declared' : 'convention'} mirror)`, async () => {
      const s = setup(declared)
      let err = ''
      const res = (await pool.runRemoteJob({
        host: 'omarchy',
        nodeName: 'omarchy',
        cmd,
        repoDir: s.local,
        remoteRepoDir: '~/dev-aux',
        branch: 'agents/ext-pull',
        env: s.env,
        stdout: { write: () => true },
        stderr: { write: (c: string | Buffer) => ((err += String(c)), true) },
        deps: s.deps,
      })) as { ok: boolean; remoteRepoDir: string; resultBranch: string }
      assert.equal(res.ok, true, `${JSON.stringify(res)}\n${err}`)
      assert.equal(res.remoteRepoDir, declared ? s.mirror : '~/dev-aux')
      assert.equal(
        git(s.local, 'log', '--format=%s', 'agents/ext-pull'),
        'feat: external work\ninit',
      )
      assert.equal(
        git(s.local, 'show', 'agents/ext-pull:guardian-root.txt'),
        join(s.remoteHome, 'guardian'),
      )
      assert.equal(git(s.local, 'show', 'agents/ext-pull:common-dir.txt'), join(s.mirror, '.git'))
      assert.equal(
        git(s.localGuardian, 'branch', '--list', 'agents/*'),
        '',
        'never lands in the guardian checkout',
      )
      const remoteGuardian = join(s.remoteHome, 'guardian')
      assert.equal(
        git(
          remoteGuardian,
          'for-each-ref',
          '--format=%(refname)',
          'refs/kovo-out',
          'refs/heads/kovo-job-*',
        ),
        '',
      )
    })
  }

  it('fails closed (remote_repo_missing) on a node without the mirror; the guardian checkout is never used', async () => {
    const s = setup(false)
    rmSync(s.mirror, { recursive: true, force: true })
    const res = (await pool.runRemoteJob({
      host: 'omarchy',
      nodeName: 'omarchy',
      cmd: 'exit 0',
      repoDir: s.local,
      remoteRepoDir: '~/dev-aux',
      env: s.env,
      stdout: { write: () => true },
      stderr: { write: () => true },
      deps: s.deps,
    })) as { ok: boolean; reason: string }
    assert.equal(res.ok, false)
    assert.equal(res.reason, 'remote_repo_missing')
  })
})
