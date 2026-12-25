/**
 * ONE `NODE_COMPILE_CACHE` dir for every spawn: dispatch-worker (`ensureNodeCompileCacheEnv`), the remote job shell
 * (`nodeCompileCacheShellLines`), the remote gate (`remoteGateCacheLines`, `REMOTE_COMPILE_CACHE`), worker-gate.sh and
 * run-fast-tests.sh all resolve `$HOME/.cache/kovo/node-compile-cache` (no `kovo-node-compile-cache` /
 * `$XDG_CACHE_HOME` split), and the worker spawn path never walks or prunes the cache.
 */
import { test } from 'node:test'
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
  ensureNodeCompileCacheEnv,
  nodeCompileCacheShellLines,
} from '../scripts/lib/node-compile-cache.mts'
import { remoteGateCacheLines } from '../scripts/lib/pool-remote-run.mts'
import { spawnAsync } from './helpers/spawn-async.ts'
const { REMOTE_COMPILE_CACHE } = (await import('../scripts/pool-scheduler.mjs' as string)) as {
  REMOTE_COMPILE_CACHE: string
}

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SHARED = '.cache/kovo/node-compile-cache'

/** Run POSIX sh `lines` under a clean env with HOME=`home`; print the resolved NODE_COMPILE_CACHE. */
function shellCacheDir(lines: string, home: string, extra: Record<string, string> = {}): string {
  const script = `slots=1\n${lines}\nprintf '%s' "\${NODE_COMPILE_CACHE:-}"`
  return execFileSync('sh', ['-c', script], {
    env: { PATH: process.env.PATH ?? '/usr/bin:/bin', HOME: home, ...extra },
    encoding: 'utf8',
  })
}

test('every caller resolves $HOME/.cache/kovo/node-compile-cache', t => {
  const home = mkdtempSync(join(tmpdir(), 'ncc-home-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const want = join(home, SHARED)

  const res = ensureNodeCompileCacheEnv({ HOME: home })
  assert.deepEqual(res.status, { kind: 'enabled', dir: want })
  assert.equal(res.env.NODE_COMPILE_CACHE, want)

  assert.equal(shellCacheDir(nodeCompileCacheShellLines().join('\n'), home), want)
  // $XDG_CACHE_HOME no longer splits the remote gate from the worker / fast-test cache.
  const xdg = { XDG_CACHE_HOME: join(home, 'xdg') }
  assert.equal(shellCacheDir(remoteGateCacheLines().join('\n'), home, xdg), want)
  assert.equal(shellCacheDir(REMOTE_COMPILE_CACHE, home, xdg), want)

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
  const shell = nodeCompileCacheShellLines().join('\n')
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

test('run-fast-tests.sh prunes a large backlog oldest-first in batched rm calls, never one fork per file', async t => {
  const root = mkdtempSync(join(tmpdir(), 'ncc-prune-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const cache = join(root, 'cache')
  const entries = join(cache, 'v26')
  const bin = join(root, 'bin')
  const suites = join(root, 'tests')
  const rmLog = join(root, 'rm.log')
  for (const d of [entries, bin, suites]) mkdirSync(d, { recursive: true })
  // 512 entries of 4 KiB = twice the 1 MiB cap; entry i was last read at second i, so low names are the LRU victims.
  const names = Array.from({ length: 512 }, (_, i) => i.toString(16).padStart(8, '0'))
  names.forEach((name, i) => {
    writeFileSync(join(entries, name), Buffer.alloc(4096, 1))
    utimesSync(join(entries, name), 1_000_000 + i, 1_000_000 + i)
  })
  writeFileSync(
    join(suites, 'one.test.ts'),
    "import { test } from 'node:test'\ntest('ok', () => {})\n",
  )
  const quarantine = join(root, 'q.json')
  writeFileSync(quarantine, JSON.stringify({ version: 2, maxQuarantinedCases: 0, entries: [] }))
  // PATH shim: logs the cache entries each real `rm` process was handed (one line per fork).
  const realRm = execFileSync('sh', ['-c', 'command -v rm'], { encoding: 'utf8' }).trim()
  const shim = `#!/bin/sh\ncase "$*" in *"$RM_SHIM_DIR"*) echo "$#" >>"$RM_SHIM_LOG";; esac\nexec ${realRm} "$@"\n`
  writeFileSync(join(bin, 'rm'), shim, { mode: 0o755 })
  const args = ['--suites-only', '--jobs', '1', '--tests-dir', suites, '--quarantine', quarantine]
  const res = await spawnAsync(t, 'bash', [join(ROOT, 'scripts/run-fast-tests.sh'), ...args], {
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
      KOVO_FAST_TEST_COMPILE_CACHE_FLOOR_MB: '0',
    },
    signal: t.signal,
  })
  assert.equal(res.status, 0, `${res.stdout}\n${res.stderr}`)
  const kept = readdirSync(entries)
    .filter(n => names.includes(n))
    .sort()
  assert.ok(kept.length > 0 && kept.length <= 256, `pruned down to the cap: ${kept.length} kept`)
  assert.deepEqual(kept, names.slice(-kept.length), 'the least recently read entries went first')
  const forks = readFileSync(rmLog, 'utf8').trim().split('\n')
  assert.equal(
    forks.length,
    1,
    `${names.length - kept.length} victims took ${forks.length} rm process(es)`,
  )
})

test('a scoped (--files) run and a full-lane run hand test children the same compile-cache env', async t => {
  const root = mkdtempSync(join(tmpdir(), 'ncc-modes-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const suites = join(root, 'tests')
  const home = join(root, 'home')
  for (const d of [suites, home]) mkdirSync(d, { recursive: true })
  const file = join(suites, 'probe.test.ts')
  const seen = join(root, 'seen')
  // The probe records what a process STARTED BY a test sees: the env an engine child compiles under.
  writeFileSync(
    file,
    `import { test } from 'node:test'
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
  const modes = {
    scoped: ['--files', file],
    full: ['--suites-only', '--jobs', '1', '--tests-dir', suites, '--quarantine', quarantine],
  }
  const explicit = join(root, 'explicit')
  const cases: { name: string; env: Record<string, string>; want: string }[] = [
    { name: 'default', env: {}, want: join(home, SHARED) },
    { name: 'explicit dir', env: { NODE_COMPILE_CACHE: explicit }, want: explicit },
    {
      name: 'opt-out beats an inherited dir',
      env: { KOVO_NODE_COMPILE_CACHE: '0', NODE_COMPILE_CACHE: explicit },
      want: 'unset',
    },
  ]
  for (const c of cases) {
    for (const [mode, args] of Object.entries(modes)) {
      rmSync(seen, { force: true })
      const res = await spawnAsync(t, 'bash', [join(ROOT, 'scripts/run-fast-tests.sh'), ...args], {
        cwd: ROOT,
        env: {
          PATH: `${dirname(process.execPath)}:${process.env.PATH ?? ''}`,
          HOME: home,
          TMPDIR: process.env.TMPDIR ?? tmpdir(),
          KOVO_CACHE_DIR: join(root, 'kovo-cache'),
          KOVO_FAST_TEST_TIMINGS: '0',
          ...c.env,
        },
        signal: t.signal,
      })
      assert.equal(res.status, 0, `${c.name} / ${mode}: ${res.stdout}\n${res.stderr}`)
      assert.equal(readFileSync(seen, 'utf8'), c.want, `${c.name} / ${mode}`)
    }
  }
})
