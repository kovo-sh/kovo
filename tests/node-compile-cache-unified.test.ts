/**
 * Which `NODE_COMPILE_CACHE` folder a spawn gets. A command in a checkout that a remote job or merge gate makes on a pool
 * machine has its own in `/dev/shm`, or beside the checkout where there is none (`checkoutCompileCacheShellLines`; the whole
 * generated scripts run in compile-cache-per-checkout.test.ts). Everything else, dispatch-worker (`ensureNodeCompileCacheEnv`), worker-gate.sh and
 * run-fast-tests.sh, shares `$HOME/.cache/kovo/node-compile-cache` (no `kovo-node-compile-cache` / `$XDG_CACHE_HOME`
 * split). The worker spawn path never walks or prunes a cache.
 */
import { describe, test } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  checkoutCompileCacheShellLines,
  ensureNodeCompileCacheEnv,
} from '../scripts/lib/node-compile-cache.mts'
import { buildHermeticTestEnv } from '../scripts/runtime-profile.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SHARED = '.cache/kovo/node-compile-cache'

/** The folder the remote scripts give the checkout `wt`, resolved by POSIX sh under a clean env with HOME=`home`. */
function checkoutCacheDir(wt: string, home: string, extra: Record<string, string> = {}): string {
  const lines = checkoutCompileCacheShellLines().join('\n')
  const script = `set -eu\nWT=$1\n${lines}\nprintf '%s' "\${NODE_COMPILE_CACHE:-}"`
  return execFileSync('sh', ['-c', script, 'sh', wt], {
    env: { PATH: process.env.PATH ?? '/usr/bin:/bin', HOME: home, ...extra },
    encoding: 'utf8',
  })
}

test('a pool command gets its own folder in memory, every other caller $HOME/.cache/kovo/node-compile-cache', t => {
  const home = mkdtempSync(join(tmpdir(), 'ncc-home-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const want = join(home, SHARED)

  const res = ensureNodeCompileCacheEnv({ HOME: home })
  assert.deepEqual(res.status, { kind: 'enabled', dir: want })
  assert.equal(res.env.NODE_COMPILE_CACHE, want)

  const xdg = { XDG_CACHE_HOME: join(home, 'xdg') }
  for (const dir of ['kovo-gate-slot-0', 'kovo-gate-slot-1', 'kovo-remote-abc123']) {
    const beside = join(home, 'tmp', dir, 'node-compile-cache')
    for (const extra of [{}, xdg]) {
      const own = checkoutCacheDir(join(home, 'tmp', dir, 'wt'), home, extra)
      // These lines alone have no EXIT trap to remove it.
      t.after(() => rmSync(own, { recursive: true, force: true }))
      if (process.platform === 'linux')
        assert.match(own, /^\/dev\/shm\/kovo-ncc-\d+-\d+-[A-Za-z0-9]{6}$/)
      else assert.equal(own, beside)
    }
  }
  assert.equal(existsSync(want) && readdirSync(want).length, 0, 'the shared folder stays empty')

  // The bash entry points spell the same path ($HOME, not $XDG_CACHE_HOME / kovo-node-compile-cache).
  const gate = readFileSync(join(ROOT, 'scripts/worker-gate.sh'), 'utf8')
  assert.match(gate, /NODE_COMPILE_CACHE:-\$HOME\/\.cache\/kovo\/node-compile-cache\}/)
  const fast = readFileSync(join(ROOT, 'scripts/run-fast-tests.sh'), 'utf8')
  assert.match(fast, /NODE_COMPILE_CACHE:-\$\{HOME:-\/tmp\}\/\.cache\/kovo\/node-compile-cache\}/)
  for (const src of [gate, fast]) assert.doesNotMatch(src, /XDG_CACHE_HOME[^\n]*node-compile-cache/)
})

test('the spawn path never walks or prunes the cache', t => {
  const home = mkdtempSync(join(tmpdir(), 'ncc-home-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const dir = join(home, SHARED, 'v26')
  mkdirSync(dir, { recursive: true })
  writeFileSync(join(dir, 'deadbeef'), Buffer.alloc(4096))
  const res = ensureNodeCompileCacheEnv({ HOME: home })
  assert.equal(res.status.kind, 'enabled')
  assert.ok(existsSync(join(dir, 'deadbeef')), 'cache entry survived the spawn-path call')
  const shell = checkoutCompileCacheShellLines().join('\n')
  assert.doesNotMatch(shell, /\bdu\b|rm -rf/, 'no size walk / prune in the remote spawn shell')
})

test('opt-out, explicit dir and an unwritable home keep their semantics', t => {
  assert.deepEqual(ensureNodeCompileCacheEnv({ KOVO_NODE_COMPILE_CACHE: '0' }).status, {
    kind: 'disabled',
  })
  assert.deepEqual(ensureNodeCompileCacheEnv({ NODE_COMPILE_CACHE: '/x/y' }).status, {
    kind: 'explicit',
    dir: '/x/y',
  })
  const home = mkdtempSync(join(tmpdir(), 'ncc-home-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  writeFileSync(join(home, '.cache'), 'not a dir')
  const res = ensureNodeCompileCacheEnv({ HOME: home })
  assert.equal(res.status.kind, 'unwritable')
  assert.equal(res.env.NODE_COMPILE_CACHE, undefined)
})

const RUN_FAST_TESTS = join(ROOT, 'scripts/run-fast-tests.sh')

/** A tests dir whose one test records the NODE_COMPILE_CACHE of a process IT starts: the env an engine child compiles under. */
function probeSuite(root: string) {
  const suites = join(root, 'tests')
  mkdirSync(suites, { recursive: true })
  const file = join(suites, 'probe.test.ts')
  const seen = join(root, 'seen')
  writeFileSync(
    file,
    `import { describe, test } from 'node:test'
import { execFileSync } from 'node:child_process'
import { writeFileSync } from 'node:fs'
test('probe', () => {
  const out = execFileSync(process.execPath, ['-p', 'process.env.NODE_COMPILE_CACHE ?? "unset"'], { encoding: 'utf8' })
  writeFileSync(${JSON.stringify(seen)}, out.trim())
})
`,
  )
  const quarantine = join(root, 'q.json')
  writeFileSync(quarantine, JSON.stringify({ version: 2, maxQuarantinedCases: 0, entries: [] }))
  return {
    seen,
    scoped: ['--files', file],
    full: ['--suites-only', '--jobs', '1', '--tests-dir', suites, '--quarantine', quarantine],
  }
}

// The two real end-to-end runs (one per mode) overlap.
describe(
  'run-fast-tests.sh owns the compile cache of its test children',
  { concurrency: true },
  () => {
    test('a full-lane run prunes a large backlog oldest-first in batched rm calls, never one fork per file', async t => {
      const root = mkdtempSync(join(tmpdir(), 'ncc-prune-'))
      t.after(() => rmSync(root, { recursive: true, force: true }))
      const cache = join(root, 'cache')
      const entries = join(cache, 'v26')
      const bin = join(root, 'bin')
      const rmLog = join(root, 'rm.log')
      for (const d of [entries, bin]) mkdirSync(d, { recursive: true })
      const suite = probeSuite(root)
      // 512 entries of 4 KiB = twice the 1 MiB cap; entry i was last read at second i, so low names are the LRU victims.
      const names = Array.from({ length: 512 }, (_, i) => i.toString(16).padStart(8, '0'))
      names.forEach((name, i) => {
        writeFileSync(join(entries, name), Buffer.alloc(4096, 1))
        utimesSync(join(entries, name), 1_000_000 + i, 1_000_000 + i)
      })
      // PATH shim: logs the cache entries each real `rm` process was handed (one line per fork).
      const realRm = execFileSync('sh', ['-c', 'command -v rm'], { encoding: 'utf8' }).trim()
      const shim = `#!/bin/sh\ncase "$*" in *"$RM_SHIM_DIR"*) echo "$#" >>"$RM_SHIM_LOG";; esac\nexec ${realRm} "$@"\n`
      writeFileSync(join(bin, 'rm'), shim, { mode: 0o755 })
      const res = await spawnAsync(t, 'bash', [RUN_FAST_TESTS, ...suite.full], {
        cwd: ROOT,
        env: {
          ...process.env,
          PATH: `${bin}:${process.env.PATH ?? ''}`,
          RM_SHIM_DIR: entries,
          RM_SHIM_LOG: rmLog,
          KOVO_CACHE_DIR: join(root, 'kovo-cache'),
          KOVO_FAST_TEST_TIMINGS: '0',
          KOVO_FAST_TEST_COMPILE_CACHE: cache,
          KOVO_FAST_TEST_COMPILE_CACHE_MAX_MB: '1',
        },
        signal: t.signal,
      })
      assert.equal(res.status, 0, `${res.stdout}\n${res.stderr}`)
      const kept = readdirSync(entries)
        .filter(n => names.includes(n))
        .sort()
      assert.ok(
        kept.length > 0 && kept.length <= 256,
        `pruned down to the cap: ${kept.length} kept`,
      )
      assert.deepEqual(
        kept,
        names.slice(-kept.length),
        'the least recently read entries went first',
      )
      const forks = readFileSync(rmLog, 'utf8').trim().split('\n')
      assert.equal(
        forks.length,
        1,
        `${names.length - kept.length} victims took ${forks.length} rm process(es)`,
      )
      assert.equal(
        readFileSync(suite.seen, 'utf8'),
        cache,
        'its test children compile into that cache',
      )
    })

    test('a scoped (--files) run hands an opted-out cache to its test children', async t => {
      const root = mkdtempSync(join(tmpdir(), 'ncc-modes-'))
      t.after(() => rmSync(root, { recursive: true, force: true }))
      const suite = probeSuite(root)
      const res = await spawnAsync(t, 'bash', [RUN_FAST_TESTS, ...suite.scoped], {
        cwd: ROOT,
        env: {
          ...runnerEnv(root),
          KOVO_NODE_COMPILE_CACHE: '0',
          NODE_COMPILE_CACHE: join(root, 'explicit'),
        },
        signal: t.signal,
      })
      assert.equal(res.status, 0, `${res.stdout}\n${res.stderr}`)
      assert.equal(readFileSync(suite.seen, 'utf8'), 'unset')
    })
  },
)

function runnerEnv(root: string): Record<string, string> {
  return {
    PATH: `${dirname(process.execPath)}:${process.env.PATH ?? ''}`,
    HOME: join(root, 'home'),
    TMPDIR: process.env.TMPDIR ?? tmpdir(),
    KOVO_CACHE_DIR: join(root, 'kovo-cache'),
    KOVO_FAST_TEST_TIMINGS: '0',
  }
}

test('a scoped (--files) run and a full-lane run hand test children the same compile-cache env', async t => {
  const root = mkdtempSync(join(tmpdir(), 'ncc-modes-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const suite = probeSuite(root)
  const bin = join(root, 'bin')
  mkdirSync(bin)
  // PATH shim: run-fast-tests.sh runs for real up to its runner, whose env it records. Both runners build every child
  // env with buildHermeticTestEnv (the two end-to-end runs above), applied here to what the runner was handed.
  const shim = `#!/bin/sh
case "$1" in
  scripts/lib/fast-test-hang-classifier.mts) mode=scoped ;;
  --input-type=module) mode=full ;;
  *) exit 0 ;;
esac
printf '%s %s' "$mode" "\${NODE_COMPILE_CACHE-unset}" >"$SEEN"
`
  writeFileSync(join(bin, 'node'), shim, { mode: 0o755 })
  const explicit = join(root, 'explicit')
  const cases: { name: string; env: Record<string, string>; want: string }[] = [
    { name: 'default', env: {}, want: join(root, 'home', SHARED) },
    { name: 'explicit dir', env: { NODE_COMPILE_CACHE: explicit }, want: explicit },
    {
      name: 'opt-out beats an inherited dir',
      env: { KOVO_NODE_COMPILE_CACHE: '0', NODE_COMPILE_CACHE: explicit },
      want: 'unset',
    },
  ]
  const runs = cases.flatMap(c => (['scoped', 'full'] as const).map(mode => ({ ...c, mode })))
  await Promise.all(
    runs.map(async ({ name, env, want, mode }, i) => {
      const seen = join(root, `seen-${i}`)
      const base = runnerEnv(root)
      const res = await spawnAsync(t, 'bash', [RUN_FAST_TESTS, ...suite[mode]], {
        cwd: ROOT,
        env: { ...base, PATH: `${bin}:${base.PATH}`, SEEN: seen, ...env },
        signal: t.signal,
      })
      assert.equal(res.status, 0, `${name} / ${mode}: ${res.stdout}\n${res.stderr}`)
      const [ran, ...dir] = readFileSync(seen, 'utf8').split(' ')
      assert.equal(ran, mode, `${name}: the runner of this mode started`)
      const cache = dir.join(' ')
      const baseEnv = {
        HOME: base.HOME,
        ...(cache === 'unset' ? {} : { NODE_COMPILE_CACHE: cache }),
      }
      const child = buildHermeticTestEnv(join(root, `sandbox-${i}`), { baseEnv })
      assert.equal(child.NODE_COMPILE_CACHE ?? 'unset', want, `${name} / ${mode}`)
    }),
  )
})
