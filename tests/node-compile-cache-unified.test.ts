/**
 * ONE `NODE_COMPILE_CACHE` dir for every spawn: dispatch-worker (`ensureNodeCompileCacheEnv`), the remote job shell
 * (`nodeCompileCacheShellLines`), the remote gate (`remoteGateCacheLines`, `REMOTE_COMPILE_CACHE`), worker-gate.sh and
 * run-fast-tests.sh all resolve `$HOME/.cache/kovo/node-compile-cache` (no `kovo-node-compile-cache` /
 * `$XDG_CACHE_HOME` split), and the worker spawn path never walks or prunes the cache.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  ensureNodeCompileCacheEnv,
  nodeCompileCacheShellLines,
} from '../scripts/lib/node-compile-cache.mts'
import { remoteGateCacheLines } from '../scripts/lib/pool-remote-run.mts'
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
