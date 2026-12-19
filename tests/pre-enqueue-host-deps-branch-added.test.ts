/**
 * QA 8222489f9: a branch that adds a dependency is no host gap. The merged tree's worktree borrows main's
 * worker/node_modules (a symlink, as the gate links it), so a dependency only the branch declares is absent there.
 *
 * - On a pool node (`KOVO_POOL_REMOTE=1`) the real `pre-enqueue-check.mts tree` CLI installs the branch lockfile
 *   through the ONE sandboxed installer (a PATH-shimmed `sandbox-dev`) into its own worktree and continues; the
 *   shared main node_modules is never written.
 * - On the merge host it never installs: typed PRE_ENQUEUE_BRANCH_DEPS_UNPLACED.
 * - A dependency main already declares that the host lacks stays PRE_ENQUEUE_HOST_DEPS_MISSING (no install).
 * - A failing install fails typed PRE_ENQUEUE_BRANCH_DEPS_INSTALL_FAILED.
 * Hermetic: temp git repos, a shell shim for sandbox-dev, zero network (<5s).
 */
import { after, test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  PRE_ENQUEUE_BRANCH_DEPS_INSTALL_FAILED,
  PRE_ENQUEUE_BRANCH_DEPS_INSTALLED,
  PRE_ENQUEUE_BRANCH_DEPS_UNPLACED,
  PRE_ENQUEUE_HOST_DEPS_MISSING,
} from '../scripts/lib/pre-enqueue-host-deps.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CHECK_CLI = join(REPO_ROOT, 'scripts', 'lib', 'pre-enqueue-check.mts')

const roots: string[] = []
after(() => roots.forEach(r => rmSync(r, { recursive: true, force: true })))

const git = (cwd: string, args: string[]) => {
  const r = spawnSync('git', args, { cwd, encoding: 'utf8' })
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout.trim()
}
const commit = (repo: string, msg: string) => {
  git(repo, ['add', '-A'])
  git(repo, ['-c', 'user.name=t', '-c', 'user.email=t@t', 'commit', '-qm', msg])
  return git(repo, ['rev-parse', 'HEAD'])
}
const lockOf = (deps: Record<string, string>) =>
  JSON.stringify({
    lockfileVersion: 3,
    packages: {
      '': { dependencies: deps },
      ...Object.fromEntries(
        Object.entries(deps).map(([n, v]) => [`node_modules/${n}`, { version: v }]),
      ),
    },
  })
const writeWorkerDeps = (repo: string, deps: Record<string, string>) => {
  writeFileSync(
    join(repo, 'worker', 'package.json'),
    JSON.stringify({ type: 'module', dependencies: deps }),
  )
  writeFileSync(join(repo, 'worker', 'package-lock.json'), lockOf(deps))
}

/**
 * main declares worker dep `just-bash` (installed in main's worker/node_modules unless `hostGap`); the branch adds
 * `left-pad`. Returns the merged-tree worktree whose worker/node_modules borrows main's (a symlink).
 */
function fixture(opts: { hostGap?: boolean; installExit?: number } = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-branch-deps-'))
  roots.push(dir)
  const repo = join(dir, 'repo')
  mkdirSync(join(repo, 'worker'), { recursive: true })
  writeFileSync(join(repo, 'package.json'), '{"type":"module"}\n')
  writeFileSync(join(repo, '.gitignore'), 'node_modules/\n')
  writeWorkerDeps(repo, { 'just-bash': '3.6.1' })
  git(repo, ['init', '-q', '-b', 'main'])
  const main = commit(repo, 'main')
  const shared = join(repo, 'worker', 'node_modules')
  mkdirSync(shared, { recursive: true })
  if (!opts.hostGap) {
    mkdirSync(join(shared, 'just-bash'))
    writeFileSync(join(shared, 'just-bash', 'package.json'), '{"name":"just-bash"}\n')
  }
  git(repo, ['checkout', '-qb', 'agents/s'])
  writeWorkerDeps(repo, { 'just-bash': '3.6.1', 'left-pad': '1.3.0' })
  const tip = commit(repo, 'branch adds left-pad')
  git(repo, ['checkout', '-q', 'main'])
  const wt = join(dir, 'wt')
  git(repo, ['worktree', 'add', '-q', '--detach', wt, tip])
  symlinkSync(shared, join(wt, 'worker', 'node_modules'))
  // sandbox-dev shim: records its run, then "installs" every lockfile package into cwd/node_modules.
  const bin = join(dir, 'bin')
  const marker = join(dir, 'sandbox-dev-ran')
  mkdirSync(bin)
  const install = [
    "const fs=require('fs');const p=JSON.parse(fs.readFileSync('package-lock.json','utf8')).packages;",
    'for(const k of Object.keys(p)){if(!k)continue;fs.mkdirSync(k,{recursive:true});',
    "fs.writeFileSync(k+'/package.json',JSON.stringify({name:k.slice(13)}))}",
  ].join('')
  const shim = join(bin, 'sandbox-dev')
  writeFileSync(
    shim,
    `#!/bin/sh\necho "$PWD $*" >> '${marker}'\n` +
      (opts.installExit
        ? `echo 'npm ERR! simulated' >&2\nexit ${opts.installExit}\n`
        : `exec node -e "${install}"\n`),
  )
  chmodSync(shim, 0o755)
  return { dir, repo, wt, main, tip, shared, bin, marker }
}

function runTree(f: ReturnType<typeof fixture>, pool: boolean) {
  const {
    NODE_TEST_CONTEXT: _c,
    KOVO_POOL_REMOTE: _r,
    KOVO_GATE_BASE_REF: _b,
    ...env
  } = process.env
  const r = spawnSync(process.execPath, [CHECK_CLI, 'tree', '--main', f.main, '--tip', f.tip], {
    cwd: f.wt,
    env: {
      ...env,
      PATH: `${f.bin}:${env.PATH ?? ''}`,
      KOVO_TMPDIR: join(f.dir, 'kt'),
      KOVO_GATE_STATE_DIR: join(f.dir, 'state'),
      ...(pool ? { KOVO_POOL_REMOTE: '1', KOVO_GATE_BASE_REF: f.main } : {}),
    },
    encoding: 'utf8',
    timeout: 30_000,
  })
  const line = `${r.stdout}`.split('\n').find(l => l.startsWith('PRE_ENQUEUE_RESULT '))
  return {
    out: `${r.stdout}${r.stderr}`,
    stderr: `${r.stderr}`,
    result: line ? JSON.parse(line.slice(19)) : null,
  }
}

const sharedNames = (shared: string) => readdirSync(shared).sort()

test('pool node: a branch-added dependency installs in isolation from the branch lockfile and the check continues', () => {
  const f = fixture()
  const r = runTree(f, true)
  assert.ok(r.result, r.out)
  assert.notEqual(r.result.reason, 'host-deps', r.out)
  assert.ok(!r.out.includes(PRE_ENQUEUE_HOST_DEPS_MISSING), r.out)
  assert.match(r.stderr, new RegExp(`${PRE_ENQUEUE_BRANCH_DEPS_INSTALLED} dir=worker`))
  // The install ran in the check's own worktree, never in the shared main tree.
  assert.ok(existsSync(f.marker), r.out)
  const own = join(f.wt, 'worker', 'node_modules')
  assert.ok(!lstatSync(own).isSymbolicLink(), 'the borrowed link was replaced by an isolated tree')
  assert.ok(existsSync(join(own, 'left-pad', 'package.json')))
  assert.deepEqual(
    sharedNames(f.shared),
    ['just-bash'],
    'the shared main node_modules is untouched',
  )
})

test('merge host: a branch-added dependency never installs there and fails typed UNPLACED', () => {
  const f = fixture()
  const r = runTree(f, false)
  assert.equal(r.result?.reason, 'host-deps', r.out)
  assert.match(r.result.firstError, new RegExp(`^${PRE_ENQUEUE_BRANCH_DEPS_UNPLACED} dir=worker`))
  assert.ok(!r.out.includes(PRE_ENQUEUE_HOST_DEPS_MISSING), r.out)
  assert.ok(!existsSync(f.marker), 'no install on the merge host')
  assert.ok(lstatSync(join(f.wt, 'worker', 'node_modules')).isSymbolicLink())
  assert.deepEqual(sharedNames(f.shared), ['just-bash'])
})

test('a dependency main already declares but the host lacks stays a host gap (no install)', () => {
  const f = fixture({ hostGap: true })
  const r = runTree(f, true)
  assert.equal(r.result?.reason, 'host-deps', r.out)
  assert.match(
    r.result.firstError,
    new RegExp(`^${PRE_ENQUEUE_HOST_DEPS_MISSING} dir=worker missing=1/2 \\(just-bash\\)`),
  )
  assert.deepEqual(r.result.failedFiles, ['worker/package.json'])
  assert.ok(!existsSync(f.marker), 'a host fault is never masked by an isolated install')
  assert.deepEqual(sharedNames(f.shared), [])
})

test('a failing isolated install fails typed INSTALL_FAILED with the installer tail', () => {
  const f = fixture({ installExit: 1 })
  const r = runTree(f, true)
  assert.equal(r.result?.reason, 'host-deps', r.out)
  assert.match(
    r.result.firstError,
    new RegExp(`^${PRE_ENQUEUE_BRANCH_DEPS_INSTALL_FAILED} dir=worker \\(exit 1\\): .*simulated`),
  )
  assert.ok(existsSync(f.marker))
  assert.deepEqual(sharedNames(f.shared), ['just-bash'])
})
