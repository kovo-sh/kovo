/**
 * Remote build/ stamp + transient bundle fetches + single-stream tsc seed transfer (scripts/lib/remote-bundle-fetch.mts,
 * scripts/sync-remote-main.mjs, scripts/pool-scheduler.mjs remote-gate, scripts/lib/remote-tsc-seed.mts).
 * Real CLIs against ssh/scp PATH shims that run the "remote" side locally, plus a recording `git` shim (execs the
 * real git) to observe argv. Zero SSH, all scratch under the kovo tmp root.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SYNC = join(REPO_ROOT, 'scripts', 'sync-remote-main.mjs')
const SCHEDULER = join(REPO_ROOT, 'scripts', 'pool-scheduler.mjs')
const lib = (f: string) => import(pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', f)).href)
const fetchLib = await lib('remote-bundle-fetch.mts')
const tscSeed = await lib('tsc-seed.mts')
const { resolveKovoTmpDir } = await lib('kovo-tmpdir.mjs')

const ROOT = mkdtempSync(join(resolveKovoTmpDir(), 'remote-build-stamp-'))
after(() => rmSync(ROOT, { recursive: true, force: true }))
let seq = 0
const fresh = (name: string) => {
  const d = join(ROOT, `${name}-${++seq}`)
  mkdirSync(d, { recursive: true })
  return d
}
const REAL_GIT = execFileSync('sh', ['-c', 'command -v git'], { encoding: 'utf8' }).trim()
const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@example.invalid',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@example.invalid',
}
const git = (cwd: string, ...args: string[]) =>
  execFileSync(REAL_GIT, ['-C', cwd, ...args], { env: GIT_ENV, encoding: 'utf8' }).trim()
function commit(repo: string, file: string, body: string): string {
  mkdirSync(dirname(join(repo, file)), { recursive: true })
  writeFileSync(join(repo, file), body)
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', `edit ${file}`)
  return git(repo, 'rev-parse', 'HEAD')
}
/** A complete build/ (server.js + client/) in `dir`, stamped `sha` (null = unstamped). */
function writeBuild(dir: string, sha: string | null, marker: string) {
  rmSync(dir, { recursive: true, force: true })
  mkdirSync(join(dir, 'server'), { recursive: true })
  mkdirSync(join(dir, 'client'))
  writeFileSync(join(dir, 'server', 'server.js'), `// ${marker}\n`)
  if (sha !== null) writeFileSync(join(dir, '.kovo-build-sha'), `${sha}\n`)
}

/** ssh / scp / git shims (each logs one line per call), the remote HOME, and a scratch root. */
function shims(dir: string) {
  const bin = join(dir, 'bin')
  const home = join(dir, 'home')
  mkdirSync(bin)
  mkdirSync(join(home, '.local', 'bin'), { recursive: true })
  const log = join(dir, 'calls.log')
  const q = JSON.stringify(log)
  const skip =
    'while [ $# -gt 0 ]; do case "$1" in -o) shift 2 ;; --) shift; break ;; -*) shift ;; *) break ;; esac; done'
  writeFileSync(
    join(bin, 'ssh'),
    `#!/bin/sh\n${skip}\necho "ssh $1" >> ${q}\nshift\nHOME=${JSON.stringify(home)} exec sh -c "$*"\n`,
  )
  writeFileSync(
    join(bin, 'scp'),
    `#!/bin/sh\n${skip}\necho "scp \${2#*:}" >> ${q}\nexec cp "\${1#*:}" "\${2#*:}"\n`,
  )
  writeFileSync(
    join(bin, 'git'),
    `#!/bin/sh\necho "git $*" >> ${q}\nexec ${JSON.stringify(REAL_GIT)} "$@"\n`,
  )
  // The remote npm leg (lockfile drift) never installs anything.
  writeFileSync(join(home, '.local', 'bin', 'npm'), '#!/bin/sh\nexit 0\n')
  for (const f of ['ssh', 'scp', 'git']) chmodSync(join(bin, f), 0o755)
  chmodSync(join(home, '.local', 'bin', 'npm'), 0o755)
  const tmp = join(dir, 'kovo-tmp')
  mkdirSync(tmp)
  return {
    bin,
    home,
    tmp,
    calls: () => (existsSync(log) ? readFileSync(log, 'utf8').trim().split('\n') : []),
    reset: () => rmSync(log, { force: true }),
  }
}

function syncFixture() {
  const dir = fresh('sync')
  const local = join(dir, 'local')
  mkdirSync(local)
  git(local, 'init', '-q', '-b', 'main')
  writeFileSync(join(local, '.gitignore'), '/build/\n/.kovo/\n')
  commit(local, 'package-lock.json', '{"v":1}\n')
  const remote = join(dir, 'remote')
  execFileSync(REAL_GIT, ['clone', '-q', '-b', 'main', local, remote], { env: GIT_ENV })
  const sh = shims(dir)
  const env: Record<string, string | undefined> = {
    ...GIT_ENV,
    PATH: `${sh.bin}:${process.env.PATH}`,
    HOME: sh.home,
    KOVO_TMPDIR: sh.tmp,
    KOVO_STATE_DIR: join(dir, 'state'),
    KOVO_SSH_BIN: join(sh.bin, 'ssh'),
    KOVO_SCP_BIN: join(sh.bin, 'scp'),
    KOVO_SYNC_REPO: local,
  }
  delete env.KOVO_COMPUTE_POOL
  const run = () => {
    const r = spawnSync(
      process.execPath,
      [SYNC, '--host', 'fakehost', '--remote-repo', remote, '--json'],
      {
        env,
        encoding: 'utf8',
        timeout: 20_000,
      },
    )
    assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
    return JSON.parse(r.stdout).results[0]
  }
  /** Land a UI-input commit locally and stamp the local build/ with it (as a green merge-stream gate does). */
  const landUi = (n: number) => {
    const sha = commit(local, `src/components/c${n}.tsx`, `export const c = ${n}\n`)
    writeBuild(join(local, 'build'), sha, `ui-${n}`)
    return sha
  }
  return { local, remote, sh, run, landUi }
}

describe('sync-remote-main stamps the remote build/ once per landing (real CLI)', () => {
  it('ships the valid local build/ into a versioned dir, re-points build atomically, then stays current', () => {
    const fx = syncFixture()
    const s1 = fx.landUi(1)
    const r1 = fx.run()
    assert.equal(r1.status, 'SYNCED')
    assert.equal(r1.build, 'shipped', JSON.stringify(r1))
    const link = join(fx.remote, 'build')
    assert.ok(lstatSync(link).isSymbolicLink(), 'remote build is a symlink to a versioned dir')
    assert.match(readFileSync(join(link, '.kovo-build-sha'), 'utf8'), new RegExp(`^${s1}\n$`))
    assert.equal(readFileSync(join(link, 'server', 'server.js'), 'utf8'), '// ui-1\n')
    assert.ok(realpathSync(link).startsWith(realpathSync(join(fx.remote, '.kovo', 'builds'))))
    assert.equal(
      git(fx.remote, 'status', '--porcelain'),
      '',
      'build dirs stay out of the tracked tree',
    )

    fx.sh.reset()
    const r2 = fx.run()
    assert.deepEqual([r2.status, r2.build], ['UP_TO_DATE', 'current'])
    assert.deepEqual(
      fx.sh.calls().filter(c => !c.startsWith('git ')),
      ['ssh fakehost'],
      'no re-ship when current',
    )
  })

  it('a stale local build/ ships nothing (fail-open: the remote stamp stays stale, gates rebuild)', () => {
    const fx = syncFixture()
    const s1 = fx.landUi(1)
    assert.equal(fx.run().build, 'shipped')
    commit(fx.local, 'src/routes/r.tsx', 'export {}\n') // build input changed past the local stamp
    const r = fx.run()
    assert.equal(r.status, 'SYNCED')
    assert.equal(r.build, 'skipped')
    assert.match(
      r.buildReason,
      /^local_build_stale: client\/SSR build input changed \(src\/routes\/r\.tsx\)/,
    )
    assert.equal(readFileSync(join(fx.remote, 'build', '.kovo-build-sha'), 'utf8'), `${s1}\n`)
  })

  it('a non-UI landing carries the stamp forward remotely (no ship); unlinked old dirs are pruned, linked kept', () => {
    const fx = syncFixture()
    fx.landUi(1)
    fx.run()
    const dirA = realpathSync(join(fx.remote, 'build'))
    const sDoc = commit(fx.local, 'docs/a.md', 'x\n')
    fx.sh.reset()
    const carried = fx.run()
    assert.deepEqual([carried.status, carried.build], ['SYNCED', 'current'])
    assert.equal(readFileSync(join(dirA, '.kovo-build-sha'), 'utf8'), `${sDoc}\n`)
    assert.ok(
      !fx.sh.calls().some(c => c.startsWith('scp ') && c.endsWith('.tgz')),
      'no build tarball shipped',
    )

    fx.landUi(2)
    assert.equal(fx.run().build, 'shipped')
    const dirB = realpathSync(join(fx.remote, 'build'))
    assert.ok(
      existsSync(dirA),
      'the just-replaced dir is always kept (a gate may have resolved it)',
    )
    // A live gate worktree under the node scratch root still links dirA.
    const gateWt = join(fx.sh.tmp, 'kovo-remote-live', 'wt')
    mkdirSync(gateWt, { recursive: true })
    symlinkSync(dirA, join(gateWt, 'build'))
    fx.landUi(3)
    const r3 = fx.run()
    assert.deepEqual([r3.build, r3.buildPruned], ['shipped', 0])
    assert.ok(existsSync(dirA) && existsSync(dirB), 'linked dirA + previous dirB kept')
    rmSync(join(fx.sh.tmp, 'kovo-remote-live'), { recursive: true })
    fx.landUi(4)
    const r4 = fx.run()
    assert.deepEqual([r4.build, r4.buildPruned], ['shipped', 2])
    assert.ok(!existsSync(dirA) && !existsSync(dirB), 'unlinked, non-previous dirs pruned')
    assert.equal(readdirSync(join(fx.remote, '.kovo', 'builds')).length, 2)
  })

  it('remote bundle fetch never auto-gcs; the checkout gc runs deferred from the apply script', () => {
    const fx = syncFixture()
    commit(fx.local, 'docs/b.md', 'y\n')
    fx.sh.reset()
    assert.equal(fx.run().status, 'SYNCED')
    const calls = fx.sh.calls()
    assert.ok(
      calls.some(c =>
        /^git -c gc\.auto=0 -c maintenance\.auto=false fetch --force -q \S+\.bundle /.test(c),
      ),
      calls.join('\n'),
    )
    assert.ok(
      calls.some(c => c === 'git -c gc.autoDetach=false gc --auto --quiet'),
      calls.join('\n'),
    )
  })
})

describe('pool-scheduler remote-gate: pinned shared build/, gc-free bundle fetch, one seed transfer (real CLI)', () => {
  it('links the resolved stamped build dir, fetches with gc disabled, and ships all seeds in ONE scp', () => {
    const dir = fresh('gate')
    const local = join(dir, 'local')
    mkdirSync(local)
    git(local, 'init', '-q', '-b', 'main')
    commit(local, 'README.md', 'gate\n')
    const sh = shims(dir)
    const remote = join(sh.home, 'guardian-lab', 'repo')
    mkdirSync(dirname(remote), { recursive: true })
    execFileSync(REAL_GIT, ['clone', '-q', local, remote], { env: GIT_ENV })
    const sha = commit(local, 'docs/new.md', 'n\n') // unknown remotely -> in.bundle is shipped + fetched
    const builds = join(remote, '.kovo', 'builds', 'b1')
    writeBuild(builds, sha, 'shared')
    symlinkSync('.kovo/builds/b1', join(remote, 'build'))
    const cache = join(dir, 'tsc-cache')
    mkdirSync(cache)
    const info = (m: string) => JSON.stringify({ version: '5.9.3', fileNames: [`../src/${m}.ts`] })
    const origin = {
      dir: '/host/wt/.kovo',
      rootReal: '/host/wt',
      nmReal: '/host/nm',
      wnmReal: null,
    }
    assert.ok(
      tscSeed.publishRaw(info('main'), join(cache, 'main.tsbuildinfo'), origin, 'c'.repeat(40)).ok,
    )
    assert.ok(
      tscSeed.publishRaw(info('strict'), join(cache, 'strict.tsbuildinfo'), origin, null).ok,
    )
    const gate = [
      `test "$(readlink build)" = ${JSON.stringify(realpathSync(builds))}`,
      'test -s "$KOVO_GATE_TSC_CACHE.origin.json" && test -s "$KOVO_GATE_TSC_CACHE.sha"',
      'grep -q strict "$KOVO_STRICT_CACHE_FILE"',
    ].join(' && ')
    const env = {
      ...GIT_ENV,
      PATH: `${sh.bin}:${process.env.PATH}`,
      HOME: join(dir, 'local-home'),
      KOVO_TMPDIR: sh.tmp,
      KOVO_STATE_DIR: join(dir, 'state'),
      KOVO_TSC_CACHE_DIR: cache,
      KOVO_COMPUTE_POOL: 'local,kovo-worker-1',
      KOVO_SSH_BIN: join(sh.bin, 'ssh'),
      KOVO_SCP_BIN: join(sh.bin, 'scp'),
    }
    const args = [
      'remote-gate',
      '--host',
      'kovo-worker-1',
      '--repo',
      local,
      '--remote-repo',
      '~/guardian-lab/repo',
    ]
    const r = spawnSync(process.execPath, [SCHEDULER, ...args, '--gate-cmd', gate], {
      env,
      encoding: 'utf8',
      timeout: 20_000,
    })
    assert.equal(r.status, 0, r.stderr)
    assert.match(
      r.stderr,
      /tsc seeds: shipped=\[seed-tsc\.tsbuildinfo,seed-strict\.tsbuildinfo\] skipped=\[\]/,
    )
    const calls = sh.calls()
    const scps = calls.filter(c => c.startsWith('scp '))
    assert.deepEqual(
      scps.map(c => c.replace(/^scp .*\//, '')),
      ['in.bundle', 'tsc-seeds.tar'],
      'one bundle + ONE seed transfer (was up to 5 seed scps)',
    )
    const fetches = calls.filter(c => / fetch /.test(c))
    assert.ok(fetches.length > 0, calls.join('\n'))
    for (const f of fetches)
      assert.match(f, /^git -C \S+ -c gc\.auto=0 -c maintenance\.auto=false fetch /)
  })

  it('the build link refuses a stamp for another commit (fail-open rebuild)', () => {
    const lines = fetchLib.remoteSharedBuildLinkLines().join('\n')
    const dir = fresh('link')
    const repo = join(dir, 'repo')
    mkdirSync(repo)
    git(repo, 'init', '-q', '-b', 'main')
    const sha = commit(repo, 'a.md', 'a\n')
    writeBuild(join(repo, '.kovo', 'builds', 'x'), 'f'.repeat(40), 'other')
    symlinkSync('.kovo/builds/x', join(repo, 'build'))
    const wt = join(dir, 'wt')
    mkdirSync(wt)
    const sh = `set -eu\nREMOTE_REPO=${JSON.stringify(repo)}; WT=${JSON.stringify(wt)}; SHA=${sha}; BASE_SHA=\n${lines}\n`
    execFileSync('sh', ['-c', sh])
    assert.equal(existsSync(join(wt, 'build')), false)
    writeFileSync(join(repo, 'build', '.kovo-build-sha'), `${sha}\n`)
    execFileSync('sh', ['-c', sh])
    assert.equal(
      readFileSafeLink(join(wt, 'build')),
      realpathSync(join(repo, '.kovo', 'builds', 'x')),
    )
  })

  it('local job pull-back fetch argv carries the gc-free config', () => {
    assert.deepEqual(fetchLib.transientBundleFetchArgv('/r', '/t/out.bundle', ['+a:b']), [
      '-C',
      '/r',
      '-c',
      'gc.auto=0',
      '-c',
      'maintenance.auto=false',
      'fetch',
      '--quiet',
      '--no-tags',
      '--force',
      '/t/out.bundle',
      '+a:b',
    ])
  })
})

function readFileSafeLink(p: string): string {
  return execFileSync('readlink', [p], { encoding: 'utf8' }).trim()
}
