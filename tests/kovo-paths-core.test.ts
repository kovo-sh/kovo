import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import {
  kovoCredentialsDir,
  resolveKovoDataDir,
  resolveKovoPaths,
  type KovoPathHost,
} from '../src/server/core/config/kovo-paths.ts'
import { buildSafetyConfig } from '../src/server/core/config/schema.ts'
import { labStateDir } from '../src/server/runtime/sandbox/container-supervisor.ts'
import {
  consumeServeBootstrap,
  prepareServeState,
  resolveServeStatePaths,
  writeServeBootstrapUrl,
} from '../scripts/lib/serve-paths.ts'
import { buildHermeticTestEnv, PRODUCTION_NODE_FLAGS } from '../scripts/runtime-profile.ts'
import { resolveKovoTmpDir } from '../scripts/lib/kovo-tmpdir.mjs'

const HOME = '/home/tester'
const CWD = '/work/checkout'

function fakeHost(existing: readonly string[] = []): KovoPathHost {
  const present = new Set(existing)
  return { home: () => HOME, cwd: () => CWD, exists: path => present.has(path) }
}

function scratch(t: { after: (fn: () => void) => void }, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

test('product profile defaults to XDG dirs; scratch and lab state derive from cache / state', () => {
  const paths = resolveKovoPaths({}, fakeHost())
  assert.equal(paths.profile, 'product')
  assert.equal(paths.dataDir, `${HOME}/.local/share/kovo`)
  assert.equal(paths.credentialsDir, `${HOME}/.local/share/kovo/credentials`)
  assert.equal(paths.stateDir, `${HOME}/.local/state/kovo`)
  assert.equal(paths.cacheDir, `${HOME}/.cache/kovo`)
  assert.equal(paths.tmpDir, `${HOME}/.cache/kovo/tmp`)
  assert.equal(paths.labStateDir, `${HOME}/.local/state/kovo/lab-state`)
  assert.equal(paths.legacyDataDirNotice, null)
  assert.ok(Object.isFrozen(paths))

  const xdg = resolveKovoPaths(
    { XDG_DATA_HOME: '/x/data', XDG_STATE_HOME: '/x/state', XDG_CACHE_HOME: 'relative/ignored' },
    fakeHost(),
  )
  assert.equal(xdg.dataDir, '/x/data/kovo')
  assert.equal(xdg.stateDir, '/x/state/kovo')
  assert.equal(
    xdg.cacheDir,
    `${HOME}/.cache/kovo`,
    'relative XDG values are ignored per the XDG spec',
  )
})

test('legacy ./.kovo is kept with a notice only when it already holds a store', () => {
  const scratchOnly = resolveKovoPaths({}, fakeHost([`${CWD}/.kovo`]))
  assert.equal(
    scratchOnly.dataDir,
    `${HOME}/.local/share/kovo`,
    'repo scratch .kovo is not a data dir',
  )

  const legacy = resolveKovoPaths({}, fakeHost([`${CWD}/.kovo/kovo.sqlite`]))
  assert.equal(legacy.dataDir, `${CWD}/.kovo`)
  assert.equal(legacy.credentialsDir, `${CWD}/.kovo/credentials`)
  assert.match(
    legacy.legacyDataDirNotice ?? '',
    /legacy data dir .*\.kovo; move it to .*\.local\/share\/kovo/,
  )
  assert.equal(resolveKovoDataDir({}, fakeHost([`${CWD}/.kovo/kovo.sqlite`])), `${CWD}/.kovo`)

  const operator = resolveKovoPaths(
    { KOVO_PATH_PROFILE: 'operator' },
    fakeHost([`${CWD}/.kovo/kovo.sqlite`]),
  )
  assert.equal(operator.legacyDataDirNotice, null, 'operator profile never adopts a cwd store')
})

test('operator profile uses the fleet layout; KOVO_DATA_DIR overrides both profiles', () => {
  const operator = resolveKovoPaths({ KOVO_PATH_PROFILE: 'operator' }, fakeHost())
  assert.equal(operator.dataDir, `${HOME}/guardian-data`)
  assert.equal(operator.credentialsDir, `${HOME}/guardian-data/credentials`)
  assert.equal(operator.stateDir, `${HOME}/.config/kovo`)
  assert.equal(operator.labStateDir, `${HOME}/.config/kovo/lab-state`)

  for (const profile of ['product', 'operator']) {
    const abs = resolveKovoPaths({ KOVO_PATH_PROFILE: profile, KOVO_DATA_DIR: '/data' }, fakeHost())
    assert.equal(abs.dataDir, '/data')
    assert.equal(abs.credentialsDir, kovoCredentialsDir('/data'))
  }
  assert.equal(resolveKovoDataDir({ KOVO_DATA_DIR: 'rel/d' }, fakeHost()), `${CWD}/rel/d`)
  assert.equal(resolveKovoDataDir({ KOVO_DATA_DIR: '  ' }, fakeHost()), `${HOME}/.local/share/kovo`)
})

test('explicit dir overrides win; invalid profile / relative overrides fail fast', () => {
  const paths = resolveKovoPaths(
    { KOVO_STATE_DIR: '/s', KOVO_CACHE_DIR: '/c', KOVO_TMPDIR: '/t', KOVO_LAB_STATE_DIR: '/l' },
    fakeHost(),
  )
  assert.deepEqual(
    [paths.stateDir, paths.cacheDir, paths.tmpDir, paths.labStateDir],
    ['/s', '/c', '/t', '/l'],
  )
  assert.equal(resolveKovoPaths({ KOVO_CACHE_DIR: '/c' }, fakeHost()).tmpDir, '/c/tmp')

  assert.throws(
    () => resolveKovoPaths({ KOVO_PATH_PROFILE: 'operater' }, fakeHost()),
    /KOVO_PATH_PROFILE/,
  )
  assert.throws(
    () => resolveKovoPaths({ KOVO_STATE_DIR: 'state' }, fakeHost()),
    /KOVO_STATE_DIR must be an absolute/,
  )
  assert.throws(
    () => resolveKovoPaths({ KOVO_LAB_STATE_DIR: 'lab' }, fakeHost()),
    /KOVO_LAB_STATE_DIR/,
  )
  // The safety-config hot path only reads data-dir keys, so a bad state override cannot break it.
  assert.equal(
    resolveKovoDataDir({ KOVO_STATE_DIR: 'state', KOVO_DATA_DIR: '/d' }, fakeHost()),
    '/d',
  )
})

test('safety config and lab supervisor read the canonical resolver', () => {
  assert.equal(buildSafetyConfig({ KOVO_DATA_DIR: '/srv/kovo' }).dataDir, '/srv/kovo')
  assert.equal(buildSafetyConfig({}).dataDir, resolveKovoDataDir({}))
  assert.equal(labStateDir({ KOVO_LAB_STATE_DIR: '/srv/lab' }), '/srv/lab')
  assert.equal(labStateDir({ KOVO_STATE_DIR: '/srv/state' }), '/srv/state/lab-state')
})

test('credential callers never hand-join the credentials dir (single kovoCredentialsDir derivation)', () => {
  const callers = [
    'src/server/store.ts',
    'src/server/core/ports/storage-upward.ts',
    'src/server/app/export/receipt-export-signing.ts',
    'src/server/boundary/custody/vault.ts',
    'src/server/remediation/github-auth-vault.ts',
    'src/server/runtime/llm/model-settings-credentials.ts',
    'src/server/runtime/llm/model-settings.ts',
    'src/server/run-snapshot.ts',
  ]
  for (const file of callers) {
    const src = readFileSync(file, 'utf8')
    assert.doesNotMatch(src, /join\([^)]*'credentials'/, `${file} must use kovoCredentialsDir()`)
    assert.match(src, /kovoCredentialsDir\(/, `${file} routes through kovoCredentialsDir()`)
  }
  const serve = readFileSync('scripts/serve.ts', 'utf8')
  assert.doesNotMatch(
    serve,
    /'kill-switch\.json'|'bootstrap-url'|KOVO_DATA_DIR \?\?/,
    'serve paths come from serve-paths.ts',
  )
})

test('serve state is keyed per data dir, migrates a legacy kill switch, and consumes bootstrap-url', t => {
  const root = scratch(t, 'kovo-paths-serve-')
  const env = { KOVO_STATE_DIR: join(root, 'state') }
  const dataA = join(root, 'a')
  const dataB = join(root, 'b')
  mkdirSync(dataA, { recursive: true, mode: 0o700 })
  const a = resolveServeStatePaths(env, dataA)
  const b = resolveServeStatePaths(env, dataB)
  assert.notEqual(a.instanceStateDir, b.instanceStateDir, 'two servers never share a kill switch')
  assert.ok(a.killSwitchFile.startsWith(join(root, 'state', 'serve') + '/'))

  writeFileSync(join(dataA, 'kill-switch.json'), '{"active":true}\n', { mode: 0o600 })
  writeFileSync(join(dataA, 'bootstrap-url'), 'stale\n', { mode: 0o600 })
  prepareServeState(a)
  assert.equal(statSync(a.instanceStateDir).mode & 0o777, 0o700)
  assert.equal(
    readFileSync(a.killSwitchFile, 'utf8'),
    '{"active":true}\n',
    'engaged switch survives the move',
  )
  assert.equal(existsSync(join(dataA, 'kill-switch.json')), false)
  assert.equal(existsSync(join(dataA, 'bootstrap-url')), false)

  writeFileSync(join(dataA, 'kill-switch.json'), '{"active":false}\n')
  prepareServeState(a)
  assert.equal(
    readFileSync(a.killSwitchFile, 'utf8'),
    '{"active":true}\n',
    'never clobbers the canonical file',
  )

  writeServeBootstrapUrl(a, 'http://127.0.0.1:1/?bootstrap=x')
  assert.equal(statSync(a.bootstrapUrlFile).mode & 0o777, 0o600)
  writeFileSync(join(dataA, 'bootstrap'), 'secret', { mode: 0o600 })
  consumeServeBootstrap(a)
  assert.equal(existsSync(a.bootstrapUrlFile), false)
  assert.equal(existsSync(join(dataA, 'bootstrap')), false)
})

test('hermetic test env isolates every kovo-paths dir', () => {
  const env = buildHermeticTestEnv('/h', {
    baseEnv: { KOVO_STATE_DIR: '/leak', KOVO_PATH_PROFILE: 'operator', PATH: '/bin', HOME },
  })
  assert.equal(env.KOVO_TMPDIR, `${HOME}/.cache/kovo/tmp`, 'scratch is the disk-backed root')
  assert.equal(
    buildHermeticTestEnv('/h', { baseEnv: { HOME, KOVO_TMPDIR: ' /disk/scratch ' } }).KOVO_TMPDIR,
    '/disk/scratch',
    'an explicit operator scratch root is honoured',
  )
  assert.equal(env.KOVO_STATE_DIR, '/h/s')
  assert.equal(env.KOVO_CACHE_DIR, '/h/c')
  assert.equal(env.KOVO_LAB_STATE_DIR, '/h/s/lab-state')
  assert.equal(env.XDG_STATE_HOME, '/h/xdg-s')
  assert.equal(
    env.KOVO_PATH_PROFILE,
    undefined,
    'ambient profile never leaks into hermetic children',
  )
})

test('CI runner shape (TMPDIR=/tmp, no KOVO_TMPDIR, no compute-pool.json): scratch never lands on /tmp', t => {
  // GitHub runners leave TMPDIR unset, so run-fast-tests puts every per-file sandbox under /tmp/kf-*;
  // the hermetic child must still resolve the disk-backed scratch root (real rolling-app-probe CLI).
  const home = mkdtempSync(join(resolveKovoTmpDir(), 'kovo-paths-ci-home-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const env = buildHermeticTestEnv('/tmp/kf-ci-pin', {
    baseEnv: { PATH: process.env.PATH, HOME: home, TMPDIR: '/tmp', CI: 'true' },
  })
  const scratchRoot = join(home, '.cache', 'kovo', 'tmp')
  assert.equal(env.KOVO_TMPDIR, scratchRoot)
  assert.equal(resolveKovoPaths(env).tmpDir, scratchRoot)
  const result = spawnSync(
    process.execPath,
    ['scripts/rolling-app-probe.mjs', '--app', 'pin-app', '--mode', 'live', '--dry-run', '--json'],
    { encoding: 'utf8', timeout: 20_000, env },
  )
  assert.equal(result.status, 0, result.stderr)
  const plan = JSON.parse(result.stdout) as { outDir: string }
  // The plan prints paths under the child's $HOME as `~/...`.
  assert.ok(plan.outDir.startsWith('~/.cache/kovo/tmp/rolling-probes/'), plan.outDir)
})

test('serve.ts --print-paths reports the resolved layout in a real process', t => {
  const root = scratch(t, 'kovo-paths-cli-')
  const result = spawnSync(
    process.execPath,
    [...PRODUCTION_NODE_FLAGS, 'scripts/serve.ts', '--print-paths'],
    {
      encoding: 'utf8',
      timeout: 20_000,
      env: {
        PATH: process.env.PATH,
        HOME: root,
        KOVO_PATH_PROFILE: 'operator',
        KOVO_STATE_DIR: join(root, 'state'),
        KOVO_CACHE_DIR: join(root, 'cache'),
      },
    },
  )
  assert.equal(result.status, 0, result.stderr)
  const out = JSON.parse(result.stdout.trim().split('\n').at(-1)!) as Record<string, unknown>
  assert.equal(out.profile, 'operator')
  assert.equal(out.dataDir, join(root, 'guardian-data'))
  assert.equal(out.credentialsDir, join(root, 'guardian-data', 'credentials'))
  assert.equal(out.tmpDir, join(root, 'cache', 'tmp'))
  assert.equal(out.labStateDir, join(root, 'state', 'lab-state'))
  assert.match(
    String(out.killSwitchFile),
    new RegExp(`^${root}/state/serve/[0-9a-f]{64}/kill-switch\\.json$`),
  )
  assert.equal(existsSync(join(root, 'guardian-data')), false, '--print-paths creates nothing')
})
