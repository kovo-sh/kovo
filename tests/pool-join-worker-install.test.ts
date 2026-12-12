/**
 * Worker-node onboarding parity: `worker/node_modules` (worker/bridge.ts imports `just-bash`; without it `tsc` fails
 * TS2307 on a freshly joined / synced node) and the `~/foundry` local-checkout fallback.
 *
 * Real processes only: `scripts/pool-join.sh`, `scripts/kovo-pool-sync.mjs` and `scripts/preflight-node-capabilities.ts`
 * are spawned end to end. The "remote" is a fake $HOME reached through an `ssh` PATH shim; `npm`, `sandbox-dev` and
 * `docker` are PATH stubs (no network, no registry, no Docker). Scratch lives under ~/.cache/kovo/tmp.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const POOL_JOIN_SH = join(REPO_ROOT, 'scripts/pool-join.sh')
const POOL_SYNC = join(REPO_ROOT, 'scripts/kovo-pool-sync.mjs')
const PREFLIGHT = join(REPO_ROOT, 'scripts/preflight-node-capabilities.ts')
const SCRATCH_ROOT = process.env.KOVO_TMPDIR || join(homedir(), '.cache', 'kovo', 'tmp')
const WORKER_HASH = 'b'.repeat(40)
const WORKER_LOCK = '{"name":"kovo-evidence-worker","lockfileVersion":3,"packages":{}}\n'
const { buildStateScript, parseState } = (await import(pathToFileURL(POOL_SYNC).href)) as {
  buildStateScript: (o: {
    repos: { key: string; dir: string; workerDeps?: boolean }[]
    branch: string
    image: string
  }) => string
  parseState: (
    stdout: string,
    keys: string[],
  ) => { repos: Record<string, { workerDeps?: string | null }> } | null
}

const BASE_ENV: NodeJS.ProcessEnv = {
  ...process.env,
  GIT_AUTHOR_NAME: 'worker-install-test',
  GIT_AUTHOR_EMAIL: 'worker-install@test.local',
  GIT_COMMITTER_NAME: 'worker-install-test',
  GIT_COMMITTER_EMAIL: 'worker-install@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
for (const k of Object.keys(BASE_ENV))
  if (
    /^KOVO_(COMPUTE_POOL|POOL_CONFIG|STATE_DIR|FOUNDRY_DIR|DATA_DIR|REMOTE_REPO_DIR|WARM_FARM_HOST|SYNC_REPO)$/.test(
      k,
    ) ||
    k === 'KOVO_WORKER_IMAGE'
  )
    delete BASE_ENV[k]

function tempDir(t: TestContext): string {
  mkdirSync(SCRATCH_ROOT, { recursive: true })
  const d = mkdtempSync(join(SCRATCH_ROOT, 'worker-install-test-'))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

function writeExec(path: string, body: string[]): void {
  writeFileSync(path, `${body.join('\n')}\n`)
  chmodSync(path, 0o755)
}

function git(dir: string, ...args: string[]): string {
  const r = spawnSync('git', args, { cwd: dir, encoding: 'utf8', env: BASE_ENV })
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout.trim()
}

/** A one-commit repo on main holding `files` (relative path -> content). */
function gitRepo(dir: string, files: Record<string, string>): string {
  mkdirSync(dir, { recursive: true })
  git(dir, 'init', '-q', '-b', 'main')
  for (const [rel, body] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, rel)), { recursive: true })
    writeFileSync(join(dir, rel), body)
    if (rel.endsWith('.sh')) chmodSync(join(dir, rel), 0o755)
  }
  git(dir, 'add', '.')
  git(dir, 'commit', '-q', '-m', 'init')
  return git(dir, 'rev-parse', 'HEAD')
}

/** Guardian checkout with a worker lockfile and a fixture worker-source-hash.sh (prints the stub image label). */
const GUARDIAN_FILES = {
  'package-lock.json': '{"lockfileVersion":3}\n',
  'worker/package.json': '{"name":"kovo-evidence-worker","private":true}\n',
  'worker/package-lock.json': WORKER_LOCK,
  'worker/bridge.ts': "import 'just-bash'\n",
  'scripts/worker-source-hash.sh': '#!/bin/sh\necho "$FAKE_WORKER_HASH"\n',
}

/**
 * PATH stubs shared by both scripts: `npm` logs its argv and creates the tree `ci --prefix worker` would
 * (FAKE_NPM_BROKEN=1: the worker install creates nothing), `sandbox-dev` logs and execs, `docker` serves a fixed image label.
 */
function stubBin(root: string): string {
  const bin = join(root, 'bin')
  mkdirSync(bin, { recursive: true })
  writeExec(join(bin, 'npm'), [
    '#!/usr/bin/env bash',
    'printf "npm %s\\n" "$*" >>"$NPM_LOG"',
    'if [[ " $* " != *" --prefix worker "* ]]; then mkdir -p node_modules; exit 0; fi',
    '[[ "${FAKE_NPM_BROKEN:-}" == 1 ]] && exit 0',
    'rm -rf worker/node_modules; mkdir -p worker/node_modules/just-bash',
  ])
  writeExec(join(bin, 'sandbox-dev'), [
    '#!/usr/bin/env bash',
    'printf "sandbox-dev %s\\n" "$*" >>"$NPM_LOG"',
    'exec "$@"',
  ])
  writeExec(join(bin, 'docker'), [
    '#!/usr/bin/env bash',
    'case "$1" in info) exit 0 ;; image) printf "%s\\n" "$FAKE_WORKER_HASH"; exit 0 ;; esac',
    'exit 1',
  ])
  return bin
}

const sha256 = (s: string) => createHash('sha256').update(s).digest('hex')
const npmLog = (path: string) =>
  existsSync(path) ? readFileSync(path, 'utf8').trim().split('\n').filter(Boolean) : []

const PREFLIGHT_OK = [
  'cpus=32',
  'ram_kb=97000000',
  'docker=ok',
  'node=v99.0.0',
  'git=2.50.0',
  'fstype=btrfs',
  'cow=reflink',
  'rsync=ok',
  'claude=ok',
  'qemu=ok',
  'user=ops',
  'linger=yes',
  'kvm=rw',
  'npmrc=ok',
  'uvtoml=ok',
  'pkg=pacman',
].join(' ')

/** pool-join lab: the shim answers preflight + node-check, but the deps step runs FOR REAL in the fake node home. */
function joinLab(t: TestContext) {
  const root = tempDir(t)
  const bin = stubBin(root)
  const home = join(root, 'node-home')
  mkdirSync(home, { recursive: true })
  writeExec(join(bin, 'ssh'), [
    '#!/usr/bin/env bash',
    'while [[ $# -gt 0 && "$1" != "--" ]]; do shift; done; shift; shift',
    'case "$1" in',
    `  *pool-join:preflight*) printf '%s\\n' ${PREFLIGHT_OK}; exit 0 ;;`,
    '  *ms-playwright*) echo "$FAKE_HOME/.cache/ms-playwright/x/chrome-headless-shell"; exit 0 ;;',
    `  *preflight-node-capabilities.ts*) echo '{"ok":true,"codes":[]}'; exit 0 ;;`,
    'esac',
    'HOME="$FAKE_HOME" PATH="$FAKE_BIN:$PATH" exec bash -c "$1"',
  ])
  const guardian = join(root, 'guardian')
  const foundry = join(root, 'foundry')
  gitRepo(guardian, GUARDIAN_FILES)
  gitRepo(foundry, { 'README.md': 'foundry\n' })
  const log = join(root, 'npm.log')
  const env: NodeJS.ProcessEnv = {
    ...BASE_ENV,
    KOVO_SSH_BIN: join(bin, 'ssh'),
    KOVO_TMPDIR: join(root, 'scratch'),
    FAKE_HOME: home,
    FAKE_BIN: bin,
    FAKE_WORKER_HASH: WORKER_HASH,
    NPM_LOG: log,
  }
  const live = (extraEnv: NodeJS.ProcessEnv = {}) =>
    spawnSync(
      'bash',
      [
        POOL_JOIN_SH,
        'kovo-worker-9',
        '--repo-dir',
        guardian,
        '--foundry-dir',
        foundry,
        '--pool-config',
        join(root, 'state', 'compute-pool.json'),
      ],
      { cwd: REPO_ROOT, env: { ...env, ...extraEnv }, encoding: 'utf8', timeout: 30_000 },
    )
  return { root, home, remoteRepo: join(home, 'guardian-lab', 'repo'), live, log }
}

describe('pool-join: local foundry auto-detection', () => {
  test('falls back to ~/foundry only when KOVO_FOUNDRY_DIR is unset and the canonical checkout is absent', t => {
    const root = tempDir(t)
    const home = join(root, 'home')
    const guardian = join(root, 'guardian')
    gitRepo(guardian, { 'README.md': 'guardian\n' })
    gitRepo(join(home, 'foundry'), { 'README.md': 'foundry\n' })
    const plan = (extra: NodeJS.ProcessEnv = {}) => {
      const r = spawnSync(
        'bash',
        [
          POOL_JOIN_SH,
          'kovo-worker-9',
          '--repo-dir',
          guardian,
          '--pool-config',
          join(root, 'compute-pool.json'),
          '--dry-run',
        ],
        { cwd: REPO_ROOT, env: { ...BASE_ENV, HOME: home, ...extra }, encoding: 'utf8' },
      )
      assert.equal(r.status, 0, r.stderr + r.stdout)
      return r.stdout
    }
    const fallback = plan()
    assert.match(fallback, new RegExp(`PLAN .* foundry-dir=${join(home, 'foundry')}$`, 'm'))
    assert.doesNotMatch(fallback, /WARN foundry ref/, 'the ~/foundry main ref resolves')

    const pinned = plan({ KOVO_FOUNDRY_DIR: join(root, 'pinned-foundry') })
    assert.match(pinned, new RegExp(`foundry-dir=${join(root, 'pinned-foundry')}$`, 'm'))

    mkdirSync(join(home, 'guardian-lab', 'foundry'), { recursive: true })
    const canonical = plan()
    assert.match(
      canonical,
      new RegExp(`foundry-dir=${join(home, 'guardian-lab', 'foundry')}$`, 'm'),
    )
  })
})

describe('pool-join: worker/node_modules install (step 3 deps)', () => {
  test('installs worker deps once, stamps the lockfile for kovo-pool-sync, then skips', t => {
    const l = joinLab(t)
    const first = l.live()
    assert.equal(first.status, 0, first.stdout + first.stderr)
    assert.match(
      first.stdout,
      /^pool-join: DEPS node=kovo-worker-9 npm=installed worker_npm=installed /m,
    )
    assert.match(first.stdout, /^pool-join: READY node=kovo-worker-9/m)
    assert.ok(existsSync(join(l.remoteRepo, 'worker/node_modules/just-bash')))
    assert.ok(
      npmLog(l.log).includes('sandbox-dev npm ci --prefix worker --no-audit --no-fund'),
      npmLog(l.log).join('\n'),
    )
    const stamp = join(l.remoteRepo, 'worker/node_modules/.kovo-worker-lock.sha256')
    assert.equal(readFileSync(stamp, 'utf8').trim(), sha256(WORKER_LOCK))

    // The stamp contract is shared: kovo-pool-sync's state probe reads this node as converged.
    const probe = buildStateScript({
      repos: [{ key: 'guardian', dir: l.remoteRepo, workerDeps: true }],
      branch: 'main',
      image: 'kovo-worker:v4',
    })
    const st = spawnSync('sh', ['-c', probe], {
      encoding: 'utf8',
      env: { ...BASE_ENV, PATH: `${join(l.root, 'bin')}:${process.env.PATH}` },
    })
    assert.equal(parseState(st.stdout, ['guardian'])?.repos.guardian?.workerDeps, 'ok', st.stdout)

    const calls = npmLog(l.log).length
    const again = l.live()
    assert.equal(again.status, 0, again.stdout + again.stderr)
    assert.match(again.stdout, /DEPS node=kovo-worker-9 npm=skip worker_npm=skip /)
    assert.equal(npmLog(l.log).length, calls, 'a converged node runs no npm')
  })

  test('fails step=deps closed when the install leaves worker/node_modules/just-bash absent', t => {
    const l = joinLab(t)
    const r = l.live({ FAKE_NPM_BROKEN: '1' })
    assert.equal(r.status, 1, r.stdout)
    assert.match(r.stdout, /^pool-join: FAILED node=kovo-worker-9 step=deps rc=1$/m)
    assert.match(r.stderr, /worker\/node_modules\/just-bash missing after npm ci --prefix worker/)
    assert.doesNotMatch(r.stdout, /^pool-join: (?:READY|REGISTER) /m)
  })
})

describe('kovo-pool-sync: worker/node_modules parity + ~/foundry discovery', () => {
  test('--check reports worker_deps_missing, sync installs them, a re-check converges', t => {
    const root = tempDir(t)
    const bin = stubBin(root)
    const home = join(root, 'home')
    const guardian = join(root, 'guardian')
    const foundry = join(home, 'foundry') // auto-detected: no KOVO_FOUNDRY_DIR, no ~/guardian-lab/foundry
    const sha = gitRepo(guardian, GUARDIAN_FILES)
    const foundrySha = gitRepo(foundry, { 'README.md': 'foundry\n' })
    const remote = join(root, 'remote')
    mkdirSync(remote)
    git(remote, 'clone', '-q', guardian, join(remote, 'repo'))
    git(remote, 'clone', '-q', foundry, join(remote, 'foundry'))
    const pool = join(root, 'pool.json')
    writeFileSync(pool, JSON.stringify({ nodes: [{ name: 'w1', repoDir: join(remote, 'repo') }] }))
    writeExec(join(bin, 'ssh'), [
      '#!/bin/sh',
      'while [ "$#" -gt 0 ] && [ "$1" != -- ]; do shift; done',
      'shift 2',
      '[ -n "$1" ] || exit 0',
      'exec sh -c "$1"',
    ])
    const log = join(root, 'npm.log')
    const env: NodeJS.ProcessEnv = {
      ...BASE_ENV,
      HOME: home,
      PATH: `${bin}:${process.env.PATH}`,
      KOVO_POOL_CONFIG: pool,
      KOVO_STATE_DIR: join(root, 'state'),
      KOVO_SYNC_REPO: guardian,
      KOVO_SSH_BIN: join(bin, 'ssh'),
      FAKE_WORKER_HASH: git(guardian, 'rev-parse', `${sha}:worker`),
      NPM_LOG: log,
    }
    const runSync = (...args: string[]) => {
      const r = spawnSync(process.execPath, [POOL_SYNC, '--json', ...args], {
        env,
        encoding: 'utf8',
        timeout: 30_000,
      })
      return { status: r.status, stderr: r.stderr, out: JSON.parse(r.stdout || 'null') }
    }

    const check = runSync('--check')
    assert.equal(check.status, 1, check.stderr)
    assert.equal(
      check.out.local.foundry.sha,
      foundrySha,
      '~/foundry discovered as the local foundry',
    )
    const [drifted] = check.out.nodes
    assert.deepEqual(
      [drifted.status, drifted.guardian.state, drifted.guardian.detail, drifted.foundry.state],
      ['drifted', 'drift', 'worker_deps_missing', 'ok'],
    )
    assert.equal(npmLog(log).length, 0, '--check never installs')

    const sync = runSync()
    assert.equal(sync.status, 0, sync.stderr)
    const [synced] = sync.out.nodes
    assert.deepEqual(
      [synced.status, synced.guardian.state, synced.guardian.detail],
      ['synced', 'synced', 'worker_deps_installed'],
    )
    assert.deepEqual(npmLog(log), [
      'sandbox-dev npm ci --prefix worker --no-audit --no-fund',
      'npm ci --prefix worker --no-audit --no-fund',
    ])
    const stamp = join(remote, 'repo/worker/node_modules/.kovo-worker-lock.sha256')
    assert.equal(readFileSync(stamp, 'utf8').trim(), sha256(WORKER_LOCK))

    writeFileSync(stamp, 'f'.repeat(64)) // a changed worker/package-lock.json reads as stale
    const stale = runSync('--check').out.nodes[0]
    assert.deepEqual([stale.guardian.state, stale.guardian.detail], ['drift', 'worker_deps_stale'])
    assert.equal(runSync().status, 0)
    const recheck = runSync('--check')
    assert.equal(recheck.status, 0, recheck.stderr)
    assert.deepEqual(
      [recheck.out.nodes[0].status, recheck.out.nodes[0].guardian.state],
      ['converged', 'ok'],
    )
  })

  test('a failed worker install surfaces as a guardian error, never a converged node', t => {
    const root = tempDir(t)
    const bin = stubBin(root)
    const guardian = join(root, 'guardian')
    const sha = gitRepo(guardian, GUARDIAN_FILES)
    git(root, 'clone', '-q', guardian, join(root, 'remote-repo'))
    const pool = join(root, 'pool.json')
    writeFileSync(
      pool,
      JSON.stringify({ nodes: [{ name: 'w1', repoDir: join(root, 'remote-repo') }] }),
    )
    writeExec(join(bin, 'ssh'), [
      '#!/bin/sh',
      'while [ "$#" -gt 0 ] && [ "$1" != -- ]; do shift; done',
      'shift 2',
      '[ -n "$1" ] || exit 0',
      'exec sh -c "$1"',
    ])
    const r = spawnSync(process.execPath, [POOL_SYNC, '--json'], {
      env: {
        ...BASE_ENV,
        HOME: join(root, 'home'),
        PATH: `${bin}:${process.env.PATH}`,
        KOVO_POOL_CONFIG: pool,
        KOVO_STATE_DIR: join(root, 'state'),
        KOVO_SYNC_REPO: guardian,
        KOVO_SSH_BIN: join(bin, 'ssh'),
        FAKE_WORKER_HASH: git(guardian, 'rev-parse', `${sha}:worker`),
        NPM_LOG: join(root, 'npm.log'),
        FAKE_NPM_BROKEN: '1',
      },
      encoding: 'utf8',
      timeout: 30_000,
    })
    assert.equal(r.status, 1, r.stderr)
    const [n] = JSON.parse(r.stdout).nodes
    assert.deepEqual(
      [n.status, n.guardian.state, n.guardian.detail],
      ['error', 'error', 'worker_deps_exit_5'],
    )
  })
})

describe('preflight-node-capabilities: worker deps check', () => {
  test('a checkout without worker/node_modules/just-bash fails WORKER_DEPS_MISSING with the remediation', t => {
    const root = tempDir(t)
    const checkout = join(root, 'checkout')
    mkdirSync(join(checkout, 'scripts'), { recursive: true })
    writeFileSync(join(checkout, 'package.json'), '{"type":"module"}\n')
    copyFileSync(PREFLIGHT, join(checkout, 'scripts', 'preflight-node-capabilities.ts'))
    symlinkSync(join(REPO_ROOT, 'src'), join(checkout, 'src'))
    const run = () => {
      const r = spawnSync(
        process.execPath,
        [
          join(checkout, 'scripts', 'preflight-node-capabilities.ts'),
          '--json',
          '--no-docker',
          '--no-browser',
        ],
        {
          cwd: root,
          env: { ...BASE_ENV, KOVO_TMPDIR: join(root, 'tmp') },
          encoding: 'utf8',
          timeout: 15_000,
        },
      )
      return { status: r.status, report: JSON.parse(r.stdout || 'null'), stderr: r.stderr }
    }
    const missing = run()
    assert.equal(missing.status, 1, missing.stderr)
    assert.deepEqual(missing.report.codes, ['WORKER_DEPS_MISSING'])
    assert.match(missing.report.checks.workerDeps.detail, /worker\/node_modules\/just-bash missing/)
    assert.match(missing.report.checks.workerDeps.detail, /remediation: npm run worker:install/)

    mkdirSync(join(checkout, 'worker', 'node_modules', 'just-bash'), { recursive: true })
    const present = run()
    assert.equal(present.status, 0, present.stderr)
    assert.deepEqual(present.report.codes, [])
    assert.equal(present.report.checks.workerDeps.status, 'pass')
  })
})
