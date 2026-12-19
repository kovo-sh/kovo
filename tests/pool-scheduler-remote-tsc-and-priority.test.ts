/**
 * Remote gate tsc seeding (scripts/lib/remote-tsc-seed.mts via pool-scheduler runRemoteGate) and merge-gate
 * admission priority (pool-scheduler selectNode tiers). The remote-gate cases spawn the real CLI against
 * ssh/scp PATH shims that run the "remote" side on a loopback temp HOME.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCHEDULER = join(REPO_ROOT, 'scripts', 'pool-scheduler.mjs')
const pool = await import(pathToFileURL(SCHEDULER).href)
const seed = await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'remote-tsc-seed.mts')).href
)
const tscSeed = await import(pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'tsc-seed.mts')).href)

const dirs: string[] = []
const scratch = () => {
  const d = mkdtempSync(join(tmpdir(), 'remote-tsc-prio-'))
  dirs.push(d)
  return d
}
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

const buildinfo = (marker: string) =>
  JSON.stringify({ version: '5.9.3', fileNames: [`../src/${marker}.ts`] })
const ORIGIN = { dir: '/host/wt/.kovo', rootReal: '/host/wt', nmReal: '/host/nm', wnmReal: null }
/** A host seed published the way a green local gate does (buildinfo + `.origin.json`). */
const publishSeed = (file: string, marker: string) =>
  assert.ok(tscSeed.publishRaw(buildinfo(marker), file, ORIGIN, null).ok)
const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-C', cwd, ...args], { encoding: 'utf8' }).trim()

describe('remote-tsc-seed: staging and promotion never throw', () => {
  it('stages only real buildinfo seeds and reports missing / corrupt ones', () => {
    const cache = scratch()
    const stage = scratch()
    const env = { KOVO_TSC_CACHE_DIR: cache }
    assert.deepEqual(seed.stageTscSeeds(stage, env), {
      staged: [],
      skipped: [
        { slot: 'main', file: join(cache, 'main.tsbuildinfo'), reason: 'missing' },
        { slot: 'strict', file: join(cache, 'strict.tsbuildinfo'), reason: 'missing' },
      ],
    })
    writeFileSync(join(cache, 'main.tsbuildinfo'), buildinfo('legacy'))
    assert.deepEqual(
      seed.stageTscSeeds(stage, env).skipped.map((s: { reason: string }) => s.reason),
      ['missing_origin', 'missing'],
      'a seed without its .origin.json sidecar is never shipped',
    )
    publishSeed(join(cache, 'main.tsbuildinfo'), 'main-seed')
    writeFileSync(join(cache, 'strict.tsbuildinfo'), '{"version":') // truncated write
    const r = seed.stageTscSeeds(stage, env)
    assert.deepEqual(
      r.staged.map((s: { slot: string }) => s.slot),
      ['main'],
    )
    assert.equal(readFileSync(join(stage, 'seed-tsc.tsbuildinfo'), 'utf8'), buildinfo('main-seed'))
    assert.equal(
      JSON.parse(readFileSync(join(stage, 'seed-tsc.tsbuildinfo.origin.json'), 'utf8')).nmReal,
      '/host/nm',
    )
    assert.deepEqual(
      r.skipped.map((s: { reason: string }) => s.reason),
      ['invalid_json'],
    )
    assert.equal(existsSync(join(stage, 'seed-strict.tsbuildinfo')), false)
    for (const [raw, why] of [
      ['null', 'not_an_object'],
      ['{"fileNames":["a.ts"]}', 'missing_version'],
      ['{"version":"5","fileNames":[]}', 'empty_file_names'],
    ])
      assert.equal(tscSeed.buildinfoDefect(raw), why)
  })

  it('promotes a pulled-back buildinfo with a .sha stamp only for a main base', () => {
    const cache = scratch()
    const pulled = join(scratch(), 'out.tsbuildinfo')
    const env = { KOVO_TSC_CACHE_DIR: cache }
    const main = join(cache, 'main.tsbuildinfo')
    writeFileSync(pulled, buildinfo('gated'))
    assert.equal(
      seed.promotePulledTscSeed(pulled, 'a'.repeat(40), 'main', env).reason,
      'pulled_unreadable:ENOENT',
    )
    writeFileSync(
      `${pulled}.paths`,
      'dir=/remote/wt/.kovo\nrootReal=/remote/wt\nnmReal=/remote/nm\nwnmReal=\n',
    )
    assert.equal(
      seed.promotePulledTscSeed(pulled, 'a'.repeat(40), 'release', env).reason,
      'non_main_base',
    )
    assert.equal(existsSync(main), false)
    assert.deepEqual(seed.promotePulledTscSeed(pulled, 'a'.repeat(40), 'main', env), {
      promoted: true,
      reason: '',
      file: main,
    })
    assert.equal(
      readFileSync(`${main}.sha`, 'utf8'),
      `${'a'.repeat(40)}\nlock=\n`,
      'no lock= line pulled back -> unknown node_modules (never ranked exact)',
    )
    const origin = JSON.parse(readFileSync(`${main}.origin.json`, 'utf8'))
    assert.deepEqual(
      [origin.dir, origin.nmReal, origin.wnmReal],
      ['/remote/wt/.kovo', '/remote/nm', null],
    )
    writeFileSync(pulled, '{"version":"5","fileNames":[]}')
    const bad = seed.promotePulledTscSeed(pulled, 'b'.repeat(40), 'main', env)
    assert.equal(bad.reason, 'degenerate_buildinfo:empty_file_names')
    assert.equal(
      readFileSync(main, 'utf8'),
      buildinfo('gated'),
      'a degenerate pull-back never replaces the seed',
    )
  })
})

function sshScpShims(remoteHome: string) {
  const bin = scratch()
  const skipOpts =
    'while [[ $# -gt 0 ]]; do case "$1" in -o) shift 2 ;; --) shift; break ;; -*) shift ;; *) break ;; esac; done'
  writeFileSync(
    join(bin, 'ssh'),
    `#!/usr/bin/env bash\n${skipOpts}\nshift\nHOME=${JSON.stringify(remoteHome)} exec /bin/sh -c "$*"\n`,
  )
  writeFileSync(join(bin, 'scp'), `#!/usr/bin/env bash\n${skipOpts}\ncp "\${1#*:}" "\${2#*:}"\n`)
  chmodSync(join(bin, 'ssh'), 0o755)
  chmodSync(join(bin, 'scp'), 0o755)
  return bin
}

/** What a remote gate left in its temp root besides the warm gate slot it keeps (remote-gate-warm-slot.mts). */
const scratchLeft = (dir: string) => readdirSync(dir).filter(n => !/^kovo-gate-slot-\d+$/.test(n))

function remoteGateFixture() {
  const local = scratch()
  git(local, 'init', '-q', '-b', 'main')
  writeFileSync(join(local, 'README.md'), 'gate\n')
  git(local, 'add', 'README.md')
  git(local, '-c', 'user.email=t@example.com', '-c', 'user.name=T', 'commit', '-q', '-m', 'init')
  const remoteHome = scratch()
  mkdirSync(join(remoteHome, 'guardian-lab'))
  execFileSync('git', ['clone', '--quiet', local, join(remoteHome, 'guardian-lab', 'repo')])
  const cache = scratch()
  const kovoTmp = scratch()
  const bin = sshScpShims(remoteHome)
  const env = {
    PATH: process.env.PATH ?? '/usr/bin:/bin',
    HOME: scratch(),
    KOVO_TMPDIR: kovoTmp,
    KOVO_STATE_DIR: scratch(),
    KOVO_TSC_CACHE_DIR: cache,
    KOVO_COMPUTE_POOL: 'local,kovo-worker-1',
    KOVO_SSH_BIN: join(bin, 'ssh'),
    KOVO_SCP_BIN: join(bin, 'scp'),
  }
  const run = (gateCmd: string) =>
    spawnSync(
      process.execPath,
      [
        SCHEDULER,
        'remote-gate',
        '--host',
        'kovo-worker-1',
        '--repo',
        local,
        '--remote-repo',
        '~/guardian-lab/repo',
        '--gate-cmd',
        gateCmd,
      ],
      { encoding: 'utf8', env, timeout: 10_000 },
    )
  return { sha: git(local, 'rev-parse', 'HEAD'), cache, kovoTmp, run }
}

describe('pool-scheduler remote-gate: host tsc seeds in, green buildinfo out (real process)', () => {
  it('ships both seeds, points the gate at them, and promotes the stamped green buildinfo', () => {
    const fx = remoteGateFixture()
    const stampSha = 'c'.repeat(40)
    const lockHex = createHash('sha256').update('{"lock":"remote"}').digest('hex')
    assert.ok(
      tscSeed.publishRaw(
        buildinfo('main-seed'),
        join(fx.cache, 'main.tsbuildinfo'),
        ORIGIN,
        stampSha,
      ).ok,
    )
    publishSeed(join(fx.cache, 'strict.tsbuildinfo'), 'strict-seed')
    const gate = [
      'grep -q main-seed "$KOVO_GATE_TSC_CACHE"',
      'grep -q /host/nm "$KOVO_GATE_TSC_CACHE.origin.json"',
      // The exactness stamp travels with the shipped seed (host node_modules unknown -> empty lock).
      `test "$(cat "$KOVO_GATE_TSC_CACHE.sha")" = "$(printf '${stampSha}\nlock=')"`,
      'grep -q strict-seed "$KOVO_STRICT_CACHE_FILE"',
      `mkdir -p .kovo node_modules && printf '%s' '{"lock":"remote"}' > node_modules/.package-lock.json`,
      `printf '%s' '${buildinfo('gated-tip')}' > .kovo/tsc.tsbuildinfo`,
      'git rev-parse HEAD > .kovo/tsc.tsbuildinfo.sha',
    ].join(' && ')
    const r = fx.run(gate)
    assert.equal(r.status, 0, r.stderr)
    assert.match(
      r.stderr,
      /tsc seeds: shipped=\[seed-tsc\.tsbuildinfo,seed-strict\.tsbuildinfo\] skipped=\[\]/,
    )
    assert.match(r.stderr, /tsc buildinfo: promoted=true/)
    assert.equal(readFileSync(join(fx.cache, 'main.tsbuildinfo'), 'utf8'), buildinfo('gated-tip'))
    assert.equal(
      readFileSync(join(fx.cache, 'main.tsbuildinfo.sha'), 'utf8'),
      `${fx.sha}\nlock=${lockHex}\n`,
      'the promoted stamp records the lock hash of the remote node_modules that typechecked it',
    )
    const origin = JSON.parse(readFileSync(join(fx.cache, 'main.tsbuildinfo.origin.json'), 'utf8'))
    assert.match(
      origin.dir,
      /\/\.kovo$/,
      'origin = the remote worktree realpaths from the .paths pull-back',
    )
    assert.equal(origin.dir, `${origin.rootReal}/.kovo`)
    assert.deepEqual(
      scratchLeft(fx.kovoTmp),
      [],
      'remote temp dir (kept for the pull-back) and local stage are removed',
    )
  })

  it('a corrupt seed is skipped and an unstamped green gate never overwrites the host seed', () => {
    const fx = remoteGateFixture()
    publishSeed(join(fx.cache, 'main.tsbuildinfo'), 'main-seed')
    writeFileSync(join(fx.cache, 'strict.tsbuildinfo'), 'not json')
    const gate =
      'test -n "$KOVO_GATE_TSC_CACHE" && test -z "${KOVO_STRICT_CACHE_FILE:-}" && mkdir -p .kovo && echo {} > .kovo/tsc.tsbuildinfo'
    const r = fx.run(gate)
    assert.equal(r.status, 0, r.stderr)
    assert.match(
      r.stderr,
      /shipped=\[seed-tsc\.tsbuildinfo\] skipped=\[strict:invalid_json,main:unstamped\]/,
    )
    assert.doesNotMatch(r.stderr, /tsc buildinfo: promoted/)
    assert.equal(readFileSync(join(fx.cache, 'main.tsbuildinfo'), 'utf8'), buildinfo('main-seed'))
    assert.deepEqual(scratchLeft(fx.kovoTmp), [])
  })
})

describe('pool-scheduler admission tiers: merge gates drain through the reserve band', () => {
  const GB = 1024 * 1024
  // Headless reserve keeps 15% of cores: load1 = usable * (1 - ratio) yields exactly `ratio` CPU headroom.
  const headlessAt = (ratio: number) => ({
    name: 'kovo-worker-1',
    host: 'kovo-worker-1',
    local: false,
    interactive: false,
    online: true,
    load1: 64 * 0.85 * (1 - ratio),
    load5: 0,
    nproc: 64,
    memTotalKb: 256 * GB,
    memAvailKb: 230 * GB,
    hasClaude: true,
    hasDocker: true,
    hasKvm: false,
  })

  it('admits a merge-gate at 12% while a coding worker waits until >= 22%', () => {
    const at12 = headlessAt(0.12)
    assert.ok(Math.abs(pool.computeHeadroom(at12).effectiveFreeRatio - 0.12) < 0.005)
    for (const gate of ['merge-gate', 'worker-gate'])
      assert.equal(pool.selectNode([at12], gate).action, 'place', gate)
    for (const ratio of [0.12, 0.2]) {
      const d = pool.selectNode([headlessAt(ratio)], 'coding-worker')
      assert.deepEqual([d.action, d.reason], ['wait', 'pool_saturated'], `coding-worker@${ratio}`)
    }
    assert.equal(pool.selectNode([headlessAt(0.23)], 'coding-worker').action, 'place')
    assert.equal(pool.selectNode([headlessAt(0.06)], 'merge-gate').reason, 'pool_saturated')
    assert.deepEqual([pool.admissionFloor('merge-gate'), pool.admissionFloor('tsc')], [0.08, 0.22])
  })
})
