/**
 * Root `node_modules` parity (scripts/lib/pool-sync-deps.mts) end to end, real processes, loopback only, $0:
 *   - the primitive: lockfile SHA-256 (working tree and committed blob), declared-package sentinels, parity reasons;
 *   - its CLI in a temp checkout: hash match is a no-op, drift is repaired by `npm ci --ignore-scripts` (an `npm` PATH
 *     shim; `sandbox-dev` kept off PATH), lockfile drift is refused, the lockfile is never touched;
 *   - one installer per tree: repair waits on sync-remote-main's install lock, re-checks parity under it (no second
 *     `npm ci` after a peer install converged the tree), and runs the same command (`sandbox-dev` wraps it);
 *   - `kovo-pool-sync.mjs` through an ssh PATH-less shim: `--check` reports `drift` + `root_deps_modules_missing`,
 *     a sync run installs (`root_deps_installed`), a re-check is converged;
 *   - `preflight-node-capabilities.ts` in a fake checkout: `rootDeps` pass, then advisory `drift` (exit code kept).
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import {
  chmodSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmdirSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { pathToFileURL } from 'node:url'
import { spawnDisposable } from './helpers/disposable.ts'
import {
  checkRootDepsParity,
  computeRootLockHash,
  declaredRootPackages,
  foldRootDeps,
  NPM_INSTALL_LOCK,
  REMOTE_NPM_CI_SH,
  ROOT_DEPS_RESULT_MARKER,
  ROOT_DEPS_STAMP,
  rootDepsSpec,
  type RootDepsResult,
} from '../scripts/lib/pool-sync-deps.mts'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const DEPS_CLI = join(REPO_ROOT, 'scripts', 'lib', 'pool-sync-deps.mts')
const POOL_SYNC = join(REPO_ROOT, 'scripts', 'kovo-pool-sync.mjs')
const SYNC_MAIN = join(REPO_ROOT, 'scripts', 'sync-remote-main.mjs')
const { buildApplyScript } = (await import(pathToFileURL(SYNC_MAIN).href)) as {
  buildApplyScript: (args: Record<string, unknown>) => string
}
const PREFLIGHT = join(REPO_ROOT, 'scripts', 'preflight-node-capabilities.ts')
const PKG = { name: 'fx', dependencies: { 'left-pad': '1.0.0' }, devDependencies: { '@x/y': '1' } }
const LOCK = '{"lockfileVersion":3,"name":"fx"}\n'
const LOCK_HASH = createHash('sha256').update(LOCK).digest('hex')
const { KOVO_COMPUTE_POOL: _p, KOVO_STATE_DIR: _s, ...AMBIENT } = process.env
const GIT_ENV = {
  ...AMBIENT,
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@example.invalid',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@example.invalid',
}

const git = (cwd: string, ...args: string[]): string =>
  execFileSync('git', ['-C', cwd, ...args], { env: GIT_ENV, encoding: 'utf8' }).trim()

function tempDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-root-deps-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function writeExec(path: string, body: string): void {
  writeFileSync(path, body)
  chmodSync(path, 0o755)
}

/**
 * A committed checkout holding package.json + package-lock.json (and worker/ for the image label). `withCli` commits
 * the primitive as a symlink to this repo's copy, as a synced node would hold it.
 */
function checkout(dir: string, { withCli = false } = {}): string {
  mkdirSync(join(dir, 'worker'), { recursive: true })
  if (withCli) {
    mkdirSync(join(dir, 'scripts', 'lib'), { recursive: true })
    symlinkSync(DEPS_CLI, join(dir, 'scripts', 'lib', 'pool-sync-deps.mts'))
  }
  writeFileSync(join(dir, 'package.json'), `${JSON.stringify(PKG)}\n`)
  writeFileSync(join(dir, 'package-lock.json'), LOCK)
  writeFileSync(join(dir, 'worker', 'index.ts'), 'v1\n')
  git(dirname(dir), 'init', '-q', '-b', 'main', dir)
  git(dir, 'add', '-A')
  git(dir, 'commit', '-q', '-m', 'init')
  return dir
}

/** Install node_modules as `npm ci` would, plus the shared stamp. */
function installed(dir: string, stampHash = LOCK_HASH): void {
  for (const n of ['left-pad', '@x/y']) {
    mkdirSync(join(dir, 'node_modules', n), { recursive: true })
    writeFileSync(join(dir, 'node_modules', n, 'package.json'), '{}\n')
  }
  writeFileSync(join(dir, ROOT_DEPS_STAMP), `${stampHash}\n`)
}

/**
 * PATH = shim bin (recording `npm` that materializes the declared packages, fake `docker`) + a tools dir of only the
 * binaries the scripts need: no host `sandbox-dev` / `npm` leaks into the run.
 */
function pathEnv(root: string): { PATH: string; npmLog: string } {
  const [bin, tools] = [join(root, 'bin'), join(root, 'tools')]
  for (const d of [bin, tools]) mkdirSync(d, { recursive: true })
  const npmLog = join(root, 'npm.log')
  writeExec(
    join(bin, 'npm'),
    `#!/bin/sh\necho "npm $*" >> ${JSON.stringify(npmLog)}\n` +
      'mkdir -p node_modules/left-pad node_modules/@x/y && echo {} > node_modules/left-pad/package.json ' +
      '&& echo {} > node_modules/@x/y/package.json\n',
  )
  writeExec(
    join(bin, 'docker'),
    '#!/bin/sh\n[ "$1" = image ] && [ -s "$FAKE_DOCKER_LABEL_FILE" ] && exec cat "$FAKE_DOCKER_LABEL_FILE"\nexit 1\n',
  )
  for (const tool of ['sh', 'git', 'mkdir', 'cat', 'cut', 'grep', 'sha256sum', 'rm']) {
    const which = spawnSync('sh', ['-c', `command -v ${tool}`], { encoding: 'utf8' }).stdout.trim()
    assert.ok(which, `${tool} on PATH`)
    symlinkSync(which, join(tools, tool))
  }
  symlinkSync(process.execPath, join(tools, 'node'))
  return { PATH: `${bin}:${tools}`, npmLog }
}

const npmCalls = (log: string): string[] =>
  existsSync(log) ? readFileSync(log, 'utf8').trim().split('\n') : []

function depsCli(cwd: string, PATH: string, ...args: string[]) {
  const r = spawnSync(process.execPath, [DEPS_CLI, ...args], {
    cwd,
    env: { ...GIT_ENV, PATH },
    encoding: 'utf8',
    timeout: 10_000,
  })
  const line = r.stdout.split('\n').find(l => l.startsWith(ROOT_DEPS_RESULT_MARKER))
  assert.ok(line, `result line (rc=${r.status}): ${r.stderr}`)
  const result = JSON.parse(line.slice(ROOT_DEPS_RESULT_MARKER.length)) as RootDepsResult
  return { status: r.status, stderr: r.stderr, result }
}

describe('pool-sync-deps primitive', () => {
  test('lockfile hash (tree + blob), declared sentinels, and every parity reason', t => {
    const repo = checkout(join(tempDir(t), 'repo'))
    assert.equal(computeRootLockHash(repo), LOCK_HASH)
    assert.equal(computeRootLockHash(repo, 'HEAD'), LOCK_HASH)
    writeFileSync(join(repo, 'package-lock.json'), '{"dirty":true}\n')
    assert.equal(computeRootLockHash(repo, 'HEAD'), LOCK_HASH, 'blob read ignores the dirty tree')
    assert.notEqual(computeRootLockHash(repo), LOCK_HASH)
    git(repo, 'checkout', '--', 'package-lock.json')
    assert.deepEqual(declaredRootPackages(repo, 'HEAD'), ['@x/y', 'left-pad'])
    const spec = rootDepsSpec(repo, git(repo, 'rev-parse', 'HEAD'))
    assert.ok(
      spec && 'skipped' in spec && spec.skipped.includes('lacks scripts/lib/pool-sync-deps.mts'),
    )
    const withCli = checkout(join(dirname(repo), 'with-cli'), { withCli: true })
    assert.deepEqual(rootDepsSpec(withCli, 'HEAD'), {
      expectedHash: LOCK_HASH,
      requiredSentinels: ['@x/y', 'left-pad'],
    })
    const input = {
      repoDir: repo,
      expectedHash: LOCK_HASH,
      requiredSentinels: ['left-pad', '@x/y'],
    }
    const reason = () => {
      const p = checkRootDepsParity(input)
      return p.status === 'pass' ? 'pass' : p.reason
    }
    assert.equal(reason(), 'modules_missing')
    installed(repo, 'f'.repeat(64))
    assert.equal(reason(), 'stamp_stale')
    installed(repo)
    assert.deepEqual(checkRootDepsParity(input), { status: 'pass', hash: LOCK_HASH, sentinels: 2 })
    rmSync(join(repo, 'node_modules', '@x'), { recursive: true })
    const p = checkRootDepsParity(input)
    assert.deepEqual(p.status === 'drift' && [p.reason, p.missing], ['sentinel_missing', ['@x/y']])
    assert.equal(
      checkRootDepsParity({ ...input, expectedHash: 'a'.repeat(64) }).status === 'drift' &&
        'lock_mismatch',
      'lock_mismatch',
    )
    assert.throws(() => checkRootDepsParity({ ...input, requiredSentinels: ['$(x)'] }), /invalid/)
    const cell = { state: 'ok', detail: null }
    const drift = { action: 'none', before: p, after: p, error: null } as const
    assert.deepEqual(foldRootDeps(cell, drift, { check: true }), {
      state: 'drift',
      detail: 'root_deps_sentinel_missing',
    })
    assert.equal(foldRootDeps(cell, drift, { check: false }).state, 'error')
    assert.equal(foldRootDeps({ state: 'drift', detail: 'x' }, drift, { check: true }).detail, 'x')
  })
})

describe('pool-sync-deps CLI (real process)', () => {
  test('hash match is a no-op; drift repairs with npm ci --ignore-scripts; lock drift is refused', t => {
    const root = tempDir(t)
    const repo = checkout(join(root, 'repo'))
    const { PATH, npmLog } = pathEnv(root)
    const args = ['--expected-hash', LOCK_HASH, '--sentinel', 'left-pad', '--sentinel', '@x/y']

    const check = depsCli(repo, PATH, ...args)
    assert.equal(check.status, 1, check.stderr)
    assert.equal(
      check.result.after.status === 'drift' && check.result.after.reason,
      'modules_missing',
    )
    assert.deepEqual(npmCalls(npmLog), [], '--check never installs')

    const fix = depsCli(repo, PATH, '--repair', ...args)
    assert.equal(fix.status, 0, fix.stderr)
    assert.deepEqual([fix.result.action, fix.result.after.status], ['installed', 'pass'])
    assert.deepEqual(npmCalls(npmLog), ['npm ci --ignore-scripts --no-audit --no-fund'])
    assert.equal(readFileSync(join(repo, ROOT_DEPS_STAMP), 'utf8'), `${LOCK_HASH}\n`)
    assert.equal(readFileSync(join(repo, 'package-lock.json'), 'utf8'), LOCK, 'lockfile untouched')
    assert.ok(existsSync(join(repo, '.git', 'kovo-pool-sync-root-deps.log')))

    const again = depsCli(repo, PATH, '--repair', ...args)
    assert.deepEqual([again.status, again.result.action], [0, 'none'])
    assert.equal(npmCalls(npmLog).length, 1, 'hash match: no second install')

    rmSync(join(repo, 'node_modules', 'left-pad'), { recursive: true })
    const refused = depsCli(repo, PATH, '--repair', '--expected-hash', 'b'.repeat(64))
    assert.deepEqual([refused.status, refused.result.action], [1, 'refused'])
    assert.equal(refused.result.error, 'root_deps_lock_mismatch')
    assert.equal(npmCalls(npmLog).length, 1, 'lockfile (repo) drift never runs npm ci')
    const usage = spawnSync(process.execPath, [DEPS_CLI, '--bogus'], {
      cwd: repo,
      encoding: 'utf8',
    })
    assert.deepEqual([usage.status, usage.stdout], [2, ''])
    assert.ok(usage.stderr.includes('unknown argument: --bogus'), usage.stderr)
  })
})

/** Run `--repair` while `$G/<NPM_INSTALL_LOCK>` is held (a sync's detached install), then let `peer` finish. */
async function repairBehindHeldLock(
  t: TestContext,
  repo: string,
  PATH: string,
  npmLog: string,
  peer: () => void,
) {
  const lock = join(repo, '.git', NPM_INSTALL_LOCK)
  const npmBefore = npmCalls(npmLog)
  mkdirSync(lock)
  const args = [
    '--repair',
    '--expected-hash',
    LOCK_HASH,
    '--sentinel',
    'left-pad',
    '--sentinel',
    '@x/y',
  ]
  const { child } = spawnDisposable(t, process.execPath, [DEPS_CLI, ...args], {
    cwd: repo,
    env: { ...GIT_ENV, PATH },
  })
  let stdout = ''
  child.stdout?.on('data', (b: Buffer) => (stdout += b.toString()))
  const exited = new Promise<number | null>(res => child.on('exit', res))
  await delay(700)
  assert.equal(child.exitCode, null, 'repair waits while the install lock is held')
  assert.deepEqual(npmCalls(npmLog), npmBefore, 'no second npm ci beside the in-flight install')
  peer()
  rmdirSync(lock)
  const status = await exited
  const line = stdout.split('\n').find(l => l.startsWith(ROOT_DEPS_RESULT_MARKER)) ?? ''
  return {
    status,
    result: JSON.parse(line.slice(ROOT_DEPS_RESULT_MARKER.length)) as RootDepsResult,
  }
}

describe('pool-sync-deps one installer per tree (real process)', () => {
  test('repair waits on the sync install lock and skips npm ci once the peer converged the tree', async t => {
    const root = tempDir(t)
    const repo = checkout(join(root, 'repo'))
    const { PATH, npmLog } = pathEnv(root)
    const apply = buildApplyScript({
      repoDir: '/r',
      branch: 'main',
      remoteBundle: null,
      bundleRef: null,
      oldSha: 'a'.repeat(40),
      targetSha: 'b'.repeat(40),
      checkedOut: 'refs/heads/main',
      drift: [true, false],
      stamp: ['a', 'b'],
    })
    assert.ok(apply.includes(`$G/${NPM_INSTALL_LOCK}`), 'sync install takes the same lock')
    assert.ok(
      apply.includes(REMOTE_NPM_CI_SH.replaceAll("'", "'\\''")),
      'sync install runs the same command',
    )

    const converged = await repairBehindHeldLock(t, repo, PATH, npmLog, () => installed(repo))
    assert.equal(converged.status, 0)
    assert.deepEqual([converged.result.action, converged.result.after.status], ['none', 'pass'])
    assert.deepEqual(npmCalls(npmLog), [], 'peer install converged the tree: no npm ci')

    rmSync(join(repo, 'node_modules'), { recursive: true })
    const repaired = await repairBehindHeldLock(t, repo, PATH, npmLog, () => {})
    assert.deepEqual([repaired.status, repaired.result.action], [0, 'installed'])
    assert.deepEqual(npmCalls(npmLog), ['npm ci --ignore-scripts --no-audit --no-fund'])
    assert.ok(!existsSync(join(repo, '.git', NPM_INSTALL_LOCK)), 'repair releases the lock')

    const sandboxLog = join(root, 'sandbox.log')
    writeExec(
      join(root, 'bin', 'sandbox-dev'),
      `#!/bin/sh\necho "sandbox-dev $*" >> ${JSON.stringify(sandboxLog)}\nexec "$@"\n`,
    )
    rmSync(join(repo, 'node_modules'), { recursive: true })
    const sandboxed = await repairBehindHeldLock(t, repo, PATH, npmLog, () => {})
    assert.deepEqual([sandboxed.status, sandboxed.result.action], [0, 'installed'])
    assert.equal(readFileSync(sandboxLog, 'utf8'), 'sandbox-dev npm ci --no-audit --no-fund\n')
  })
})

describe('kovo-pool-sync root deps (real process, ssh shim)', () => {
  test('--check reports drift, a sync run installs, a re-check is converged', t => {
    const root = tempDir(t)
    const guardian = checkout(join(root, 'local-guardian'), { withCli: true })
    const remote = join(root, 'remote')
    git(root, 'clone', '-q', guardian, remote)
    const { PATH, npmLog } = pathEnv(root)
    const ssh = join(root, 'bin', 'ssh-shim')
    writeExec(
      ssh,
      '#!/bin/sh\nwhile [ "$#" -gt 0 ] && [ "$1" != -- ]; do shift; done\nshift 2\n' +
        '[ -n "$1" ] || exit 0\nexec sh -c "$1"\n',
    )
    const label = join(root, 'docker-label')
    writeFileSync(label, `${git(guardian, 'rev-parse', 'HEAD:worker')}\n`)
    const pool = join(root, 'pool.json')
    writeFileSync(pool, JSON.stringify({ nodes: ['local', { name: 'w1', repoDir: remote }] }))
    const home = join(root, 'home')
    mkdirSync(home)
    const env = {
      ...GIT_ENV,
      PATH,
      HOME: home,
      KOVO_STATE_DIR: join(root, 'state'),
      KOVO_POOL_CONFIG: pool,
      KOVO_SYNC_REPO: guardian,
      KOVO_SSH_BIN: ssh,
      FAKE_DOCKER_LABEL_FILE: label,
    }
    const run = (...args: string[]) => {
      const r = spawnSync(process.execPath, [POOL_SYNC, '--json', ...args], {
        env,
        encoding: 'utf8',
        timeout: 15_000,
      })
      const out = JSON.parse(r.stdout) as {
        nodes: Array<{ status: string; guardian: { state: string; detail: string | null } }>
      }
      const [n] = out.nodes
      return [r.status, n?.status, n?.guardian.state, n?.guardian.detail]
    }
    assert.deepEqual(run('--check'), [1, 'drifted', 'drift', 'root_deps_modules_missing'])
    assert.deepEqual(npmCalls(npmLog), [])
    assert.deepEqual(run(), [0, 'synced', 'synced', 'root_deps_installed'])
    assert.deepEqual(npmCalls(npmLog), ['npm ci --ignore-scripts --no-audit --no-fund'])
    assert.equal(readFileSync(join(remote, ROOT_DEPS_STAMP), 'utf8'), `${LOCK_HASH}\n`)
    assert.deepEqual(run('--check'), [0, 'converged', 'ok', null])
    rmSync(join(remote, 'node_modules', '@x'), { recursive: true })
    assert.deepEqual(run('--check'), [1, 'drifted', 'drift', 'root_deps_sentinel_missing'])
  })
})

describe('preflight-node-capabilities rootDeps (real process)', () => {
  test('pass on a stamped checkout, advisory drift (exit 0, no code) on a missing sentinel', t => {
    const root = tempDir(t)
    const repo = checkout(join(root, 'repo'))
    mkdirSync(join(repo, 'scripts'))
    copyFileSync(PREFLIGHT, join(repo, 'scripts', 'preflight-node-capabilities.ts'))
    symlinkSync(join(REPO_ROOT, 'scripts', 'lib'), join(repo, 'scripts', 'lib'))
    symlinkSync(join(REPO_ROOT, 'src'), join(repo, 'src'))
    mkdirSync(join(repo, 'worker', 'node_modules', 'just-bash'), { recursive: true })
    installed(repo)
    const preflight = () => {
      const script = join(repo, 'scripts', 'preflight-node-capabilities.ts')
      const r = spawnSync(process.execPath, [script, '--json', '--no-docker', '--no-browser'], {
        env: { ...AMBIENT, KOVO_TMPDIR: join(root, 'tmp') },
        encoding: 'utf8',
        timeout: 15_000,
      })
      const report = JSON.parse(r.stdout.trim().split('\n').pop() ?? '') as {
        codes: string[]
        checks: { rootDeps: { status: string; reason?: string; missing?: string[] } }
      }
      return { status: r.status, codes: report.codes, rootDeps: report.checks.rootDeps }
    }
    const ok = preflight()
    assert.deepEqual([ok.status, ok.codes, ok.rootDeps.status], [0, [], 'pass'])
    rmSync(join(repo, 'node_modules', 'left-pad'), { recursive: true })
    const drift = preflight()
    assert.deepEqual([drift.status, drift.codes], [0, []])
    assert.deepEqual(
      [drift.rootDeps.status, drift.rootDeps.reason, drift.rootDeps.missing],
      ['drift', 'sentinel_missing', ['left-pad']],
    )
  })
})
