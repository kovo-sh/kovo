/**
 * c111-support-codemod: a merge landing a root dependency syncs pool nodes with a DETACHED `npm ci`, so a check a
 * few minutes later borrows a root node_modules that still lags main's lockfile. The real `pre-enqueue-check.mts
 * tree` CLI (a pool node, `KOVO_POOL_REMOTE=1`) runs the ONE root repair (pool-sync-deps.mts `repairRootDeps`, via a
 * PATH-shimmed `sandbox-dev`) once on the borrowed checkout and re-verifies:
 *
 * - healed: one install, a PRE_ENQUEUE_HOST_DEPS_AUTOHEAL healed line, no host-deps failure.
 * - fail closed: a failing / non-converging install stays PRE_ENQUEUE_HOST_DEPS_MISSING carrying the repair
 *   diagnostic, after exactly one install (no retry loop).
 * - a branch-added root dependency keeps the isolated branch-lockfile install: no auto-heal, shared tree untouched.
 * - the merge host (no `KOVO_POOL_REMOTE=1`) never runs the repair's `npm ci` on the shared tree (QA 53303ca53 P2).
 * Hermetic: temp git repos, a shell shim for sandbox-dev, zero network (<5s).
 */
import { after, test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  PRE_ENQUEUE_BRANCH_DEPS_INSTALLED,
  PRE_ENQUEUE_HOST_DEPS_AUTOHEAL,
  PRE_ENQUEUE_HOST_DEPS_MISSING,
} from '../scripts/lib/pre-enqueue-host-deps.mts'
import { ROOT_DEPS_STAMP } from '../scripts/lib/pool-sync-deps.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CHECK_CLI = join(REPO_ROOT, 'scripts', 'lib', 'pre-enqueue-check.mts')
const STALE_STAMP = `${'0'.repeat(64)}\n`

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
const writeRootDeps = (repo: string, deps: Record<string, string>) => {
  writeFileSync(join(repo, 'package.json'), JSON.stringify({ type: 'module', dependencies: deps }))
  const pkgs = Object.entries(deps).map(([n, v]) => [`node_modules/${n}`, { version: v }])
  const lock = {
    lockfileVersion: 3,
    packages: { '': { dependencies: deps }, ...Object.fromEntries(pkgs) },
  }
  writeFileSync(join(repo, 'package-lock.json'), JSON.stringify(lock))
}
const installPkg = (nm: string, name: string) => {
  mkdirSync(join(nm, name), { recursive: true })
  writeFileSync(join(nm, name, 'package.json'), JSON.stringify({ name }))
}

type Shim = 'install' | 'fail' | 'noop'

/**
 * main declares root deps `just-bash` + `left-pad`; the checkout's root node_modules has only `just-bash` and a stale
 * lockfile stamp (a sync's detached `npm ci` not yet run). `branchAdds` puts a root dependency on a branch tip instead
 * (main's tree then fully installed + stamped).
 */
function fixture(shim: Shim, opts: { branchAdds?: boolean } = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-host-autoheal-'))
  roots.push(dir)
  const repo = join(dir, 'repo')
  mkdirSync(repo, { recursive: true })
  writeFileSync(join(repo, '.gitignore'), 'node_modules/\n')
  writeRootDeps(
    repo,
    opts.branchAdds ? { 'just-bash': '3.6.1' } : { 'just-bash': '3.6.1', 'left-pad': '1.3.0' },
  )
  git(repo, ['init', '-q', '-b', 'main'])
  const main = commit(repo, 'main')
  const shared = join(repo, 'node_modules')
  installPkg(shared, 'just-bash')
  let tip = main
  if (opts.branchAdds) {
    const hash = spawnSync('sha256sum', ['package-lock.json'], { cwd: repo, encoding: 'utf8' })
    writeFileSync(join(repo, ROOT_DEPS_STAMP), `${hash.stdout.split(' ')[0]}\n`)
    git(repo, ['checkout', '-qb', 'agents/s'])
    writeRootDeps(repo, { 'just-bash': '3.6.1', 'left-pad': '1.3.0' })
    tip = commit(repo, 'branch adds left-pad')
    git(repo, ['checkout', '-q', 'main'])
  } else writeFileSync(join(repo, ROOT_DEPS_STAMP), STALE_STAMP)
  // The checked tree borrows the checkout's root node_modules (a symlink, as the gate links it).
  const wt = join(dir, 'wt')
  git(repo, ['worktree', 'add', '-q', '--detach', wt, tip])
  symlinkSync(shared, join(wt, 'node_modules'))
  // sandbox-dev shim: records each run, then installs every lockfile package into cwd/node_modules / fails / no-ops.
  const bin = join(dir, 'bin')
  const marker = join(dir, 'sandbox-dev-ran')
  mkdirSync(bin)
  const install = [
    "const fs=require('fs');const p=JSON.parse(fs.readFileSync('package-lock.json','utf8')).packages;",
    'for(const k of Object.keys(p)){if(!k)continue;fs.mkdirSync(k,{recursive:true});',
    "fs.writeFileSync(k+'/package.json',JSON.stringify({name:k.slice(13)}))}",
  ].join('')
  const body = {
    install: `exec node -e "${install}"\n`,
    fail: `echo 'npm ERR! simulated' >&2\nexit 1\n`,
    noop: 'exit 0\n',
  }[shim]
  const sh = join(bin, 'sandbox-dev')
  writeFileSync(sh, `#!/bin/sh\necho "$PWD $*" >> '${marker}'\n${body}`)
  chmodSync(sh, 0o755)
  return { dir, repo, wt, main, tip, shared, bin, marker }
}

function runTree(f: ReturnType<typeof fixture>, opts: { pool: boolean } = { pool: true }) {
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
      ...(opts.pool ? { KOVO_POOL_REMOTE: '1' } : {}),
      KOVO_GATE_BASE_REF: f.main,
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

const runs = (marker: string) =>
  existsSync(marker) ? readFileSync(marker, 'utf8').trim().split('\n').filter(Boolean) : []

test('a lagging root node_modules auto-heals once through repairRootDeps and the check continues', () => {
  const f = fixture('install')
  const r = runTree(f)
  assert.ok(r.result, r.out)
  assert.notEqual(r.result.reason, 'host-deps', r.out)
  assert.ok(!r.out.includes(PRE_ENQUEUE_HOST_DEPS_MISSING), r.out)
  assert.match(
    r.stderr,
    new RegExp(
      `${PRE_ENQUEUE_HOST_DEPS_AUTOHEAL} dir=\\. healed checkout=.* action=installed parity=pass`,
    ),
  )
  const ran = runs(f.marker)
  assert.equal(ran.length, 1, ran.join('\n'))
  assert.ok(ran[0]?.startsWith(`${f.repo} `), 'the repair ran in the borrowed checkout')
  assert.ok(existsSync(join(f.shared, 'left-pad', 'package.json')))
  assert.notEqual(
    readFileSync(join(f.repo, ROOT_DEPS_STAMP), 'utf8'),
    STALE_STAMP,
    'stamp refreshed',
  )
})

for (const shim of ['fail', 'noop'] as const)
  test(`a ${shim === 'fail' ? 'failing' : 'non-converging'} repair fails closed with its diagnostic after one try`, () => {
    const f = fixture(shim)
    const r = runTree(f)
    assert.equal(r.result?.reason, 'host-deps', r.out)
    const why =
      shim === 'fail'
        ? 'action=failed parity=stamp_stale error=npm_ci_exit_1'
        : 'error=unverified_after_install'
    assert.match(
      r.result.firstError,
      new RegExp(
        `^${PRE_ENQUEUE_HOST_DEPS_MISSING} dir=\\. missing=1/2 \\(left-pad\\).*\\(autoheal: .*${why}`,
      ),
    )
    assert.deepEqual(r.result.failedFiles, ['package.json'])
    assert.match(r.stderr, new RegExp(`${PRE_ENQUEUE_HOST_DEPS_AUTOHEAL} dir=\\. still-missing`))
    assert.equal(runs(f.marker).length, 1, 'exactly one repair attempt, never a retry loop')
  })

test('a branch-added root dependency keeps the isolated branch install: no auto-heal, shared tree untouched', () => {
  const f = fixture('install', { branchAdds: true })
  const stamp = readFileSync(join(f.repo, ROOT_DEPS_STAMP), 'utf8')
  const r = runTree(f)
  assert.ok(r.result, r.out)
  assert.notEqual(r.result.reason, 'host-deps', r.out)
  assert.ok(!r.out.includes(PRE_ENQUEUE_HOST_DEPS_AUTOHEAL), r.out)
  assert.match(r.stderr, new RegExp(`${PRE_ENQUEUE_BRANCH_DEPS_INSTALLED} dir=\\.`))
  const ran = runs(f.marker)
  assert.equal(ran.length, 1, ran.join('\n'))
  assert.ok(
    !ran[0]?.startsWith(`${f.repo} `),
    'the install ran in the check worktree, not the shared checkout',
  )
  assert.deepEqual(readdirSync(f.shared).sort(), ['.kovo-pool-join-lock.sha256', 'just-bash'])
  assert.equal(readFileSync(join(f.repo, ROOT_DEPS_STAMP), 'utf8'), stamp)
})

test('the merge host (no KOVO_POOL_REMOTE) never runs the root repair: shared tree untouched, gap fails typed', () => {
  const f = fixture('install')
  const r = runTree(f, { pool: false })
  assert.equal(r.result?.reason, 'host-deps', r.out)
  assert.match(
    r.result.firstError,
    new RegExp(
      `^${PRE_ENQUEUE_HOST_DEPS_MISSING} dir=\\. missing=1/2 \\(left-pad\\).*\\(autoheal: not attempted`,
    ),
  )
  assert.match(
    r.stderr,
    new RegExp(`${PRE_ENQUEUE_HOST_DEPS_AUTOHEAL} dir=\\. still-missing not attempted`),
  )
  assert.deepEqual(runs(f.marker), [], 'no npm ci ran on the merge host')
  assert.equal(existsSync(join(f.shared, 'left-pad')), false, 'shared node_modules untouched')
  assert.equal(readFileSync(join(f.repo, ROOT_DEPS_STAMP), 'utf8'), STALE_STAMP, 'stamp untouched')
})
