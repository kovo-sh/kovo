/**
 * New-node onboarding seams, each driven through the real script against a fake ssh / PATH shim:
 *  - scripts/pool-join.sh: `git init -b <branch>` so a synced checkout sits on refs/heads/main (never the
 *    init.defaultBranch `master`), realignment of existing checkouts, REMOTE_PATH_PREFIX on remote steps,
 *    the root-only REMEDIATE line, and the required node-check (sync-warm-farm.sh --preflight) -> NOT_READY.
 *  - scripts/lib/warm-farm-topology.mjs: the no-file fallback lists every headless compute-pool node.
 *  - scripts/lib/worker-memcap.mjs: a pool-registered kovo-worker-4 resolves the headless slice caps.
 *  - scripts/run-batch.mjs: remote-bundle jobs run in the node's compute-pool `repoDir`.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const POOL_JOIN_SH = join(REPO_ROOT, 'scripts/pool-join.sh')
const SCRATCH_ROOT = process.env.KOVO_TMPDIR || join(homedir(), '.cache', 'kovo', 'tmp')
const WORKER_HASH = 'b'.repeat(40)

const BASE_ENV: NodeJS.ProcessEnv = {
  ...process.env,
  GIT_AUTHOR_NAME: 'onboard-test',
  GIT_AUTHOR_EMAIL: 'onboard@test.local',
  GIT_COMMITTER_NAME: 'onboard-test',
  GIT_COMMITTER_EMAIL: 'onboard@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
  // Pin the failure mode: a plain `git init` lands on master here, so only `init -b` yields main.
  GIT_CONFIG_COUNT: '1',
  GIT_CONFIG_KEY_0: 'init.defaultBranch',
  GIT_CONFIG_VALUE_0: 'master',
}
for (const k of [
  'KOVO_COMPUTE_POOL',
  'KOVO_STATE_DIR',
  'KOVO_WARM_FARM_HOST',
  'KOVO_WARM_FARM_TOPOLOGY',
  'KOVO_REMOTE_REPO_DIR',
  'KOVO_POOL_NODE',
  'NODE_TEST_CONTEXT',
])
  delete BASE_ENV[k]

const POOL_WITH_W4 = [
  { name: 'local', interactive: true },
  { name: 'kovo-worker-1' },
  { name: 'kovo-worker-2' },
  { name: 'kovo-worker-3' },
  { name: 'kovo-worker-4', host: 'kovo-worker-4', interactive: false, repoDir: '~/custom/repo' },
]

function tempDir(t: TestContext, prefix = 'onboard-test-'): string {
  mkdirSync(SCRATCH_ROOT, { recursive: true })
  const d = mkdtempSync(join(SCRATCH_ROOT, prefix))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

function writeExec(path: string, body: string[]) {
  writeFileSync(path, `${body.join('\n')}\n`)
  chmodSync(path, 0o755)
}

function git(cwd: string, ...args: string[]): string {
  return execFileSync('git', args, { cwd, encoding: 'utf8', env: BASE_ENV }).trim()
}

function gitRepo(dir: string, file: string): string {
  mkdirSync(dir, { recursive: true })
  git(dir, 'init', '-q', '-b', 'main')
  writeFileSync(join(dir, file), `${file}\n`)
  git(dir, 'add', '.')
  git(dir, 'commit', '-q', '-m', file)
  return git(dir, 'rev-parse', 'HEAD')
}

const PREFLIGHT_OK: Record<string, string> = {
  cpus: '32',
  ram_kb: '97000000',
  docker: 'ok',
  node: 'v99.0.0',
  git: '2.50.0',
  fstype: 'btrfs',
  cow: 'reflink',
  rsync: 'ok',
  claude: 'ok',
  qemu: 'ok',
  user: 'ops',
  linger: 'yes',
  kvm: 'rw',
  npmrc: 'ok',
  uvtoml: 'ok',
  pkg: 'pacman',
}

/**
 * Fake ssh: `FAKE_PREFLIGHT=real` runs the real step-1 probe under FAKE_HOME (and `FAKE_STOP=bootstrap` fails
 * that step to stop the run); otherwise step 1 prints FAKE_PREFLIGHT. Node-check answers come from
 * FAKE_NODE_PREFLIGHT; every other command (bootstrap, git sync, verify) runs for real under FAKE_HOME.
 */
function lab(t: TestContext) {
  const root = tempDir(t)
  const bin = join(root, 'bin')
  const home = join(root, 'home')
  const sshLog = join(root, 'ssh.log')
  mkdirSync(bin, { recursive: true })
  mkdirSync(home, { recursive: true })
  writeExec(join(bin, 'ssh'), [
    '#!/usr/bin/env bash',
    // The runtime smoke (kovo-runtime-smoke --host) ssh-es without `--`: answer its verdict first.
    `case "$*" in *kovo-runtime-smoke.mts*) echo '{"ok":true,"runtime":"podman","image":"kovo-worker:v4","elapsedMs":1}'; exit 0 ;; esac`,
    'while [[ $# -gt 0 && "$1" != "--" ]]; do shift; done; shift; host="$1"; shift',
    'printf "%s\\t%s\\n" "$host" "$(printf %s "$1" | tr "\\n" " ")" >>"$SSH_LOG"',
    'case "$1" in',
    '  *pool-join:preflight*) [[ "$FAKE_PREFLIGHT" == real ]] || { printf "%s\\n" $FAKE_PREFLIGHT; exit 0; } ;;',
    '  *pool-join:bootstrap*) [[ "$FAKE_STOP" != bootstrap ]] || exit 9 ;;',
    '  *ms-playwright*) echo "$FAKE_HOME/.cache/ms-playwright/x/chrome-headless-shell"; exit 0 ;;',
    '  *preflight-node-capabilities.ts*) echo "$FAKE_NODE_PREFLIGHT"; [[ "$FAKE_NODE_PREFLIGHT" == *\'"ok":true\'* ]]; exit ;;',
    `  *pool-join:deps*) printf 'npm=skip\\nimage=fresh\\nworker_hash=%s\\n' "$FAKE_WORKER_HASH"; exit 0 ;;`,
    'esac',
    'HOME="$FAKE_HOME" PATH="$FAKE_BIN:$PATH" exec bash -c "$1"',
  ])
  writeExec(join(bin, 'docker'), [
    '#!/usr/bin/env bash',
    'case "$1" in info) exit 0 ;; image) printf "%s\\n" "$FAKE_WORKER_HASH"; exit 0 ;; esac',
    'exit 1',
  ])
  const guardian = join(root, 'guardian')
  const foundry = join(root, 'foundry')
  const guardianSha = gitRepo(guardian, 'guardian.txt')
  const foundrySha = gitRepo(foundry, 'foundry.txt')
  const poolConfig = join(root, 'state', 'compute-pool.json')
  const run = (env: NodeJS.ProcessEnv, ...args: string[]) =>
    spawnSync(
      'bash',
      [
        POOL_JOIN_SH,
        'kovo-worker-4',
        '--repo-dir',
        guardian,
        '--foundry-dir',
        foundry,
        '--pool-config',
        poolConfig,
        ...args,
      ],
      {
        cwd: REPO_ROOT,
        encoding: 'utf8',
        timeout: 30_000,
        env: {
          ...BASE_ENV,
          KOVO_SSH_BIN: join(bin, 'ssh'),
          KOVO_TMPDIR: join(root, 'scratch'),
          KOVO_STATE_DIR: join(root, 'smoke-state'),
          SSH_LOG: sshLog,
          FAKE_HOME: home,
          FAKE_BIN: bin,
          FAKE_WORKER_HASH: WORKER_HASH,
          FAKE_PREFLIGHT: Object.entries(PREFLIGHT_OK)
            .map(([k, v]) => `${k}=${v}`)
            .join(' '),
          FAKE_NODE_PREFLIGHT: '{"ok":true,"codes":[]}',
          ...env,
        },
      },
    )
  const remoteHead = (dir: string) => git(join(home, 'guardian-lab', dir), 'symbolic-ref', 'HEAD')
  const sshCalls = () =>
    existsSync(sshLog) ? readFileSync(sshLog, 'utf8').trim().split('\n').filter(Boolean) : []
  return { home, guardian, foundry, guardianSha, foundrySha, poolConfig, run, remoteHead, sshCalls }
}

const preflightOverride = (patch: Record<string, string>) =>
  Object.entries({ ...PREFLIGHT_OK, ...patch })
    .map(([k, v]) => `${k}=${v}`)
    .join(' ')

describe('pool-join.sh branch sync (real git, fake ssh)', { concurrency: true }, () => {
  test('a fresh node is initialized on the synced branch: HEAD == refs/heads/main, never master', t => {
    const l = lab(t)
    const r = l.run({})
    assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
    assert.equal(l.remoteHead('repo'), 'refs/heads/main')
    assert.equal(l.remoteHead('foundry'), 'refs/heads/main')
    assert.equal(git(join(l.home, 'guardian-lab', 'repo'), 'rev-parse', 'HEAD'), l.guardianSha)
    assert.ok(
      r.stdout.includes(
        'BRANCH node=kovo-worker-4 guardian=refs/heads/main foundry=refs/heads/main',
      ),
      r.stdout,
    )
    assert.ok(r.stdout.includes('NODE_CHECK node=kovo-worker-4 status=PREFLIGHT_OK rc=0'), r.stdout)
    assert.ok(r.stdout.includes('pool-join: READY node=kovo-worker-4'), r.stdout)
    for (const call of l.sshCalls().filter(c => c.includes(': pool-join:'))) {
      assert.ok(
        call.includes('export PATH="$HOME/.local/bin:$HOME/.local/share/mise/shims:$PATH"'),
        call,
      )
    }
  })

  test('existing checkouts left on master (unborn and born) are realigned to main, then READY', t => {
    const l = lab(t)
    const repo = join(l.home, 'guardian-lab', 'repo')
    const foundry = join(l.home, 'guardian-lab', 'foundry')
    mkdirSync(repo, { recursive: true })
    mkdirSync(foundry, { recursive: true })
    git(repo, 'init', '-q')
    git(foundry, 'init', '-q')
    git(foundry, 'fetch', '-q', l.foundry, 'main')
    git(foundry, 'reset', '-q', '--hard', 'FETCH_HEAD')
    assert.equal(git(foundry, 'symbolic-ref', 'HEAD'), 'refs/heads/master')
    const r = l.run({})
    assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
    assert.ok(
      r.stdout.includes('BOOTSTRAP node=kovo-worker-4 repo=realigned foundry=realigned'),
      r.stdout,
    )
    assert.equal(l.remoteHead('repo'), 'refs/heads/main')
    assert.equal(l.remoteHead('foundry'), 'refs/heads/main')
    assert.equal(git(foundry, 'rev-parse', 'HEAD'), l.foundrySha)
  })

  test('a checkout AHEAD of the local ref fails fast at step 2 (no deps) unless --allow-ahead', t => {
    const l = lab(t)
    // The node holds a newer commit the coordinator knows (a side branch), while local main stays behind it.
    git(l.guardian, 'checkout', '-q', '-b', 'newer')
    writeFileSync(join(l.guardian, 'ahead.txt'), 'newer\n')
    git(l.guardian, 'add', 'ahead.txt')
    git(l.guardian, 'commit', '-q', '-m', 'ahead')
    const ahead = git(l.guardian, 'rev-parse', 'HEAD')
    git(l.guardian, 'checkout', '-q', 'main')
    const repo = join(l.home, 'guardian-lab', 'repo')
    mkdirSync(dirname(repo), { recursive: true })
    git(dirname(repo), 'clone', '-q', '-b', 'newer', l.guardian, repo)
    git(repo, 'checkout', '-q', '-B', 'main')
    const r = l.run({})
    assert.equal(r.status, 1, r.stdout)
    assert.match(r.stdout, /SYNC guardian node=kovo-worker-4 status=REMOTE_AHEAD rc=1/)
    assert.match(r.stdout, /NOT_READY node=kovo-worker-4 step=sync-guardian .*pass --allow-ahead/)
    assert.doesNotMatch(
      r.stdout,
      /^pool-join: (?:DEPS|NODE_CHECK|REGISTER) /m,
      'fails before the deps step',
    )
    assert.equal(existsSync(l.poolConfig), false)
    // --allow-ahead: left untouched, and step 4 runs its checks only (no second sync verdict to trip on).
    const ok = l.run({}, '--allow-ahead')
    assert.equal(ok.status, 0, `${ok.stdout}\n${ok.stderr}`)
    assert.match(
      ok.stdout,
      /WARN node=kovo-worker-4 guardian checkout is ahead of local main; left untouched/,
    )
    assert.ok(
      ok.stdout.includes('NODE_CHECK node=kovo-worker-4 status=PREFLIGHT_OK rc=0'),
      ok.stdout,
    )
    assert.ok(ok.stdout.includes('pool-join: READY node=kovo-worker-4'), ok.stdout)
    assert.equal(git(repo, 'rev-parse', 'HEAD'), ahead, 'never rewound')
  })

  test('node-check PREFLIGHT_FAILED -> NOT_READY (exit 1) and the node is never registered', t => {
    const l = lab(t)
    const r = l.run({ FAKE_NODE_PREFLIGHT: '{"ok":false,"codes":["playwright_missing"]}' })
    assert.equal(r.status, 1, r.stdout)
    assert.match(r.stdout, /NODE_CHECK node=kovo-worker-4 status=PREFLIGHT_FAILED rc=1/)
    assert.match(
      r.stdout,
      /NOT_READY node=kovo-worker-4 step=node-check missing=node-check\(PREFLIGHT_FAILED:playwright_missing\)/,
    )
    assert.equal(existsSync(l.poolConfig), false)
  })

  test('root-only gaps print ONE copy-paste ssh -t sudo line and stop before bootstrap', t => {
    const l = lab(t)
    const r = l.run({
      FAKE_PREFLIGHT: preflightOverride({
        rsync: 'missing',
        kvm: 'denied',
        docker: 'down',
        linger: 'no',
        pkg: 'apt-get',
      }),
    })
    assert.equal(r.status, 1, r.stdout)
    const fix = r.stdout.split('\n').filter(line => line.startsWith('ssh -t '))
    assert.deepEqual(fix, [
      "ssh -t kovo-worker-4 'sudo apt-get install -y rsync && sudo usermod -aG docker,kvm ops && sudo loginctl enable-linger ops'",
    ])
    assert.match(r.stdout, /REMEDIATE node=kovo-worker-4/)
    assert.match(
      r.stdout,
      /FAILED node=kovo-worker-4 step=preflight reason=.*rsync-missing.*kvm-not-rw.*linger-off/,
    )
    assert.doesNotMatch(r.stdout, /codex=|codex CLI/)
    assert.equal(l.sshCalls().length, 1, 'stops after the preflight probe')
  })

  test('the real step-1 probe runs with REMOTE_PATH_PREFIX and reports every prerequisite key', t => {
    const l = lab(t)
    mkdirSync(join(l.home, '.local', 'bin'), { recursive: true })
    writeExec(join(l.home, '.local', 'bin', 'claude'), ['#!/usr/bin/env bash', 'exit 0'])
    writeFileSync(join(l.home, '.npmrc'), 'ignore-scripts=true\nmin-release-age=7\n')
    mkdirSync(join(l.home, '.config', 'uv'), { recursive: true })
    writeFileSync(join(l.home, '.config', 'uv', 'uv.toml'), 'exclude-newer = "7 days"\n')
    const r = l.run({ FAKE_PREFLIGHT: 'real', FAKE_STOP: 'bootstrap' })
    const line = r.stdout.split('\n').find(s => s.startsWith('pool-join: PREFLIGHT ')) ?? ''
    assert.ok(line, `${r.stdout}\n${r.stderr}`)
    assert.match(
      line,
      / claude=ok /,
      'claude resolves only through $HOME/.local/bin (REMOTE_PATH_PREFIX)',
    )
    assert.match(line, / npmrc=ok uv_toml=ok /)
    assert.match(
      line,
      / rsync=(ok|missing) .* linger=(yes|no|unknown) kvm=(rw|denied|absent) qemu=(ok|missing) /,
    )
    assert.notEqual(
      r.status,
      0,
      'the run never completes: preflight fails here or bootstrap is stopped',
    )
  })
})

describe('warm-farm-topology fallback follows the compute-pool registry', () => {
  test('the CLI and sync-warm-farm.sh --all-pool include a newly enrolled kovo-worker-4', t => {
    const state = tempDir(t, 'onboard-topo-')
    writeFileSync(join(state, 'compute-pool.json'), JSON.stringify({ nodes: POOL_WITH_W4 }))
    const env = {
      ...BASE_ENV,
      KOVO_STATE_DIR: state,
      KOVO_WARM_FARM_TOPOLOGY: join(state, 'absent-topology.json'),
    }
    const topo = join(REPO_ROOT, 'scripts/lib/warm-farm-topology.mjs')
    const nodes = spawnSync(process.execPath, [topo, 'nodes'], { env, encoding: 'utf8' })
    assert.equal(nodes.status, 0, nodes.stderr)
    assert.deepEqual(nodes.stdout.trim().split('\n'), [
      'kovo-worker-1',
      'kovo-worker-2',
      'kovo-worker-3',
      'kovo-worker-4',
    ])
    const home = spawnSync(process.execPath, [topo, 'home', 'graphapp-twin'], {
      env,
      encoding: 'utf8',
    })
    assert.equal(home.status, 1, 'the registry fallback pins no app home (no hardcoded app table)')
    assert.match(home.stderr, /app graphapp has no home node/)

    const repo = join(state, 'repo')
    gitRepo(repo, 'r.txt')
    const ssh = join(state, 'ssh')
    writeExec(ssh, ['#!/usr/bin/env bash', 'exit 255'])
    const sync = spawnSync(
      'bash',
      [join(REPO_ROOT, 'scripts/sync-warm-farm.sh'), '--all-pool', '--dry-run'],
      {
        cwd: repo,
        env: { ...env, KOVO_SSH_BIN: ssh },
        encoding: 'utf8',
      },
    )
    assert.equal(sync.status, 75, sync.stdout + sync.stderr)
    assert.match(
      sync.stdout,
      /POOL hosts=kovo-worker-1,kovo-worker-2,kovo-worker-3,kovo-worker-4 ok=0 unreachable=4/,
    )

    writeFileSync(join(state, 'compute-pool.json'), '{"nodes": ["local", "local"]}')
    const bad = spawnSync(process.execPath, [topo, 'nodes'], { env, encoding: 'utf8' })
    assert.equal(bad.status, 1)
    assert.match(bad.stderr, /compute pool: .*duplicate node "local"/)
  })
})

describe('worker-memcap node role comes from the compute-pool registry', () => {
  test('gate-slice-argv on kovo-worker-4 prints the headless gate slice caps (real CLI, systemd PATH shims)', async t => {
    const state = tempDir(t, 'onboard-memcap-')
    writeFileSync(join(state, 'compute-pool.json'), JSON.stringify({ nodes: POOL_WITH_W4 }))
    const bin = join(state, 'bin')
    mkdirSync(bin)
    for (const tool of ['systemd-run', 'systemctl'])
      writeExec(join(bin, tool), ['#!/usr/bin/env bash', 'exit 0'])
    const cli = (node: string) =>
      spawnSync(
        process.execPath,
        [join(REPO_ROOT, 'scripts/lib/worker-memcap.mjs'), 'gate-slice-argv'],
        {
          env: {
            ...BASE_ENV,
            KOVO_STATE_DIR: state,
            KOVO_POOL_NODE: node,
            KOVO_CGROUP_ROOT: join(state, 'cg'), // never reads the host cgroup tree
            PATH: `${bin}:${process.env.PATH}`,
          },
          encoding: 'utf8',
        },
      )
    const mc = await import(pathToFileURL(join(REPO_ROOT, 'scripts/lib/worker-memcap.mjs')).href)
    // The CLI sizes its slices from this same host (os.totalmem / availableParallelism).
    for (const [node, role] of [
      ['kovo-worker-4', 'headless'],
      ['local', 'local'],
    ]) {
      const r = cli(node)
      const plan = mc.proportionalSliceCaps(role)
      if (plan.kind !== 'proportional') {
        assert.equal(r.status, 3, r.stdout + r.stderr)
        assert.match(r.stdout, /no-slice-budget/)
        continue
      }
      assert.equal(r.status, 0, r.stdout + r.stderr)
      assert.deepEqual(r.stdout.trim().split('\n'), [
        '--slice=kovo-gates.slice',
        '-p',
        `MemoryMax=${plan.gates.MemoryMax}`,
        '-p',
        `CPUQuota=${plan.gates.CPUQuota}`,
      ])
    }
  })

  test('resolveMemCapConfig gives kovo-worker-4 the headless worker slice (RAM-6G / 85% of cores)', async t => {
    const state = tempDir(t, 'onboard-memcap-')
    writeFileSync(join(state, 'compute-pool.json'), JSON.stringify({ nodes: POOL_WITH_W4 }))
    const mc = await import(pathToFileURL(join(REPO_ROOT, 'scripts/lib/worker-memcap.mjs')).href)
    const env = { KOVO_STATE_DIR: state, KOVO_POOL_NODE: 'kovo-worker-4', KOVO_WORKER_MEM_CAP: '1' }
    const cfg = mc.resolveMemCapConfig({}, env, {
      host: { totalMemBytes: 60.5 * 1024 ** 3, cpuCount: 32 },
    })
    assert.equal(cfg.role, 'headless')
    assert.equal(cfg.sliceMax, '55808M')
    assert.equal(cfg.sliceCpuQuota, '2720%')
    assert.equal(mc.nodeRole({ ...env, KOVO_POOL_NODE: 'kovo-worker-9' }), 'local')
  })
})

describe('run-batch honours the per-node compute-pool repoDir', () => {
  test('a remote-bundle job without --remote-repo-dir runs in kovo-worker-4 repoDir via pool-scheduler remote-exec', async t => {
    const mod = await import(pathToFileURL(join(REPO_ROOT, 'scripts/run-batch.mjs')).href)
    const root = tempDir(t, 'onboard-rb-')
    const localRepo = join(root, 'local')
    const remoteHome = join(root, 'rhome')
    gitRepo(localRepo, 'base.txt')
    mkdirSync(join(remoteHome, 'custom'), { recursive: true })
    execFileSync('git', ['clone', '--quiet', localRepo, join(remoteHome, 'custom', 'repo')], {
      env: BASE_ENV,
    })
    const ssh = join(root, 'ssh')
    const scp = join(root, 'scp')
    writeExec(ssh, [
      '#!/usr/bin/env bash',
      'while [[ $# -gt 0 ]]; do case "$1" in -o) shift 2 ;; --) shift; break ;; -*) shift ;; *) break ;; esac; done',
      'shift; HOME="$REMOTE_HOME" exec /bin/sh -c "$*"',
    ])
    writeExec(scp, [
      '#!/usr/bin/env bash',
      'while [[ $# -gt 0 ]]; do case "$1" in -o) shift 2 ;; --) shift; break ;; -*) shift ;; *) break ;; esac; done',
      'cp "${1#*:}" "${2#*:}"',
    ])
    const w4 = {
      name: 'kovo-worker-4',
      host: 'kovo-worker-4',
      local: false,
      interactive: false,
      repoDir: '~/custom/repo',
    }
    assert.ok(
      !mod
        .buildRemoteExecArgs(
          { name: 'j', cmd: 'x' },
          w4,
          mod.resolveRemoteBundleConfig({ name: 'j', cmd: 'x', remoteBranch: 'b' }, {}),
        )
        .includes('--remote-repo'),
    )
    const explicit = mod.buildRemoteExecArgs(
      { name: 'j', cmd: 'x' },
      w4,
      mod.resolveRemoteBundleConfig({ name: 'j', cmd: 'x' }, { remoteRepoDir: '~/x' }),
    )
    assert.equal(explicit[explicit.indexOf('--remote-repo') + 1], '~/x')

    const GB = 1024 * 1024
    const probe = async () => ({
      probedAt: Date.now(),
      nodes: [
        {
          ...w4,
          online: true,
          load1: 0,
          load5: 0,
          nproc: 32,
          memTotalKb: 92 * GB,
          memAvailKb: 85 * GB,
          hasClaude: true,
          hasDocker: true,
          hasKvm: true,
        },
      ],
    })
    const out: string[] = []
    const r = await mod.runBatch(
      {
        jobs: [
          {
            name: 'rb',
            cmd: 'git rev-parse --path-format=absolute --git-common-dir > where.txt && git add where.txt && git -c user.name=t -c user.email=t@t commit -q -m w',
            kind: 'generic',
            repoDir: localRepo,
            remoteBranch: 'agents/onboard-rb',
          },
        ],
        maxParallel: Infinity,
        logDir: join(root, 'logs'),
        pool: 'remote',
      },
      {
        env: {
          ...BASE_ENV,
          CI: 'true',
          KOVO_SSH_BIN: ssh,
          KOVO_SCP_BIN: scp,
          REMOTE_HOME: remoteHome,
          KOVO_STATE_DIR: root,
          KOVO_COMPUTE_POOL: JSON.stringify([{ name: 'local' }, w4]),
        },
        stdout: { write: (s: string) => out.push(s) },
        stderr: { write: (s: string) => out.push(String(s)) },
        poolNodes: [w4],
        probePool: probe,
        poolPollMs: 20,
      },
    )
    assert.equal(r.exitCode, 0, out.join(''))
    assert.equal(r.jobs[0].node, 'kovo-worker-4')
    assert.equal(
      git(localRepo, 'show', 'refs/heads/agents/onboard-rb:where.txt'),
      join(remoteHome, 'custom', 'repo', '.git'),
    )
  })
})
