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
  writeFileSync,
} from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  ensureNodeCompileCacheEnv,
  nodeCompileCacheNotice,
  nodeCompileCacheShellLines,
} from '../scripts/lib/node-compile-cache.mts'
import { remoteProcessGroupRunLines } from '../scripts/lib/pool-remote-run.mts'

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const DISPATCH = join(REPO_ROOT, 'scripts', 'dispatch-worker.mjs')
const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
function scratch(prefix: string): string {
  const d = mkdtempSync(join(tmpdir(), `kovo-ncc-${prefix}-`))
  roots.push(d)
  return d
}
const cacheIn = (home: string) => join(home, '.cache', 'kovo-node-compile-cache')

function countFiles(dir: string): number {
  let n = 0
  for (const e of readdirSync(dir, { withFileTypes: true }))
    n += e.isDirectory() ? countFiles(join(dir, e.name)) : 1
  return n
}

describe('ensureNodeCompileCacheEnv', () => {
  it('defaults to $HOME/.cache/kovo-node-compile-cache (on disk, never /tmp) and creates it', () => {
    const home = scratch('home')
    const { env, status } = ensureNodeCompileCacheEnv({ HOME: home, KEEP: '1' })
    assert.equal(env.NODE_COMPILE_CACHE, cacheIn(home))
    assert.equal(env.KEEP, '1')
    assert.deepEqual(status, { kind: 'enabled', dir: cacheIn(home), prunedBytes: 0 })
    assert.ok(existsSync(cacheIn(home)))
    assert.equal(nodeCompileCacheNotice(status), null)
  })

  it('falls back to os.homedir() without HOME, which is never under /tmp', () => {
    const { env } = ensureNodeCompileCacheEnv({})
    assert.equal(env.NODE_COMPILE_CACHE, cacheIn(homedir()))
    assert.ok(!String(env.NODE_COMPILE_CACHE).startsWith('/tmp/'))
  })

  it('KOVO_NODE_COMPILE_CACHE=0 disables cleanly without touching disk', () => {
    const home = scratch('off')
    const input = { HOME: home, KOVO_NODE_COMPILE_CACHE: '0' }
    const { env, status } = ensureNodeCompileCacheEnv(input)
    assert.ok(env === input)
    assert.equal(env.NODE_COMPILE_CACHE, undefined)
    assert.deepEqual(status, { kind: 'disabled' })
    assert.ok(!existsSync(join(home, '.cache')))
  })

  it('respects an explicitly set NODE_COMPILE_CACHE', () => {
    const { env, status } = ensureNodeCompileCacheEnv({
      HOME: scratch('x'),
      NODE_COMPILE_CACHE: '/srv/ncc',
    })
    assert.equal(env.NODE_COMPILE_CACHE, '/srv/ncc')
    assert.deepEqual(status, { kind: 'explicit', dir: '/srv/ncc' })
  })

  it('prunes the cache when it exceeds maxBytes and reports the prune', () => {
    const home = scratch('prune')
    mkdirSync(join(cacheIn(home), 'v8-hash'), { recursive: true })
    writeFileSync(join(cacheIn(home), 'v8-hash', 'entry'), Buffer.alloc(4096))
    const { env, status } = ensureNodeCompileCacheEnv({ HOME: home }, { maxBytes: 1024 })
    assert.equal(env.NODE_COMPILE_CACHE, cacheIn(home))
    assert.deepEqual(status, { kind: 'enabled', dir: cacheIn(home), prunedBytes: 4096 })
    assert.equal(countFiles(cacheIn(home)), 0)
    assert.match(String(nodeCompileCacheNotice(status)), /pruned 4096 bytes/)
  })

  it('fails open when the cache dir cannot be created', () => {
    const home = scratch('ro')
    writeFileSync(join(home, '.cache'), 'not a dir')
    const input = { HOME: home }
    const { env, status } = ensureNodeCompileCacheEnv(input)
    assert.ok(env === input)
    assert.equal(status.kind, 'unwritable')
    assert.match(
      String(nodeCompileCacheNotice(status)),
      /^node-compile-cache: disabled, .* unwritable/,
    )
  })
})

describe('real Node child with NODE_COMPILE_CACHE', () => {
  it('writes V8 cache entries to disk and exits 0', () => {
    const dir = scratch('child')
    const cache = join(dir, 'cache')
    const mod = join(dir, 'mod.mjs')
    writeFileSync(mod, 'export const f = (n) => n * 2\nconsole.log(f(21))\n')
    const r = spawnSync(process.execPath, [mod], {
      env: { PATH: process.env.PATH, NODE_COMPILE_CACHE: cache },
      encoding: 'utf8',
      timeout: 10_000,
    })
    assert.equal(r.status, 0, r.stderr)
    assert.equal(r.stdout.trim(), '42')
    assert.ok(countFiles(cache) > 0, 'cache entries written')
  })
})

function runShell(script: string, env: NodeJS.ProcessEnv) {
  return spawnSync('sh', ['-c', script], {
    env: { PATH: process.env.PATH, ...env },
    encoding: 'utf8',
    timeout: 10_000,
  })
}

describe('remote shell propagation (pool-remote-run)', () => {
  it('remoteProcessGroupRunLines exports NODE_COMPILE_CACHE under the remote $HOME to the command', () => {
    const home = scratch('rhome')
    const wt = scratch('rwt')
    const lines = remoteProcessGroupRunLines('printf "%s" "$NODE_COMPILE_CACHE" > ncc.txt', ':')
    const r = runShell([`WT=${wt}`, ...lines, 'exit "$cmd_rc"'].join('\n'), { HOME: home })
    assert.equal(r.status, 0, r.stderr)
    assert.equal(readFileSync(join(wt, 'ncc.txt'), 'utf8'), cacheIn(home))
    assert.ok(existsSync(cacheIn(home)))
  })

  it('honours KOVO_NODE_COMPILE_CACHE=0 and an explicit NODE_COMPILE_CACHE', () => {
    const print = [...nodeCompileCacheShellLines(), 'printf "[%s]" "${NODE_COMPILE_CACHE:-}"'].join(
      '\n',
    )
    const home = scratch('rx')
    assert.equal(runShell(print, { HOME: home, KOVO_NODE_COMPILE_CACHE: '0' }).stdout, '[]')
    assert.ok(!existsSync(join(home, '.cache')))
    assert.equal(
      runShell(print, { HOME: home, NODE_COMPILE_CACHE: '/srv/ncc' }).stdout,
      '[/srv/ncc]',
    )
  })

  it('prunes over the cap and fails open when unwritable', () => {
    const home = scratch('rp')
    mkdirSync(cacheIn(home), { recursive: true })
    writeFileSync(join(cacheIn(home), 'big'), Buffer.alloc(64 * 1024))
    const print = [
      ...nodeCompileCacheShellLines(4096),
      'printf "[%s]" "${NODE_COMPILE_CACHE:-}"',
    ].join('\n')
    const pruned = runShell(print, { HOME: home })
    assert.equal(pruned.stdout, `[${cacheIn(home)}]`)
    assert.match(pruned.stderr, /node-compile-cache: pruned \d+ KiB/)
    assert.equal(countFiles(cacheIn(home)), 0)

    const ro = scratch('rro')
    writeFileSync(join(ro, '.cache'), 'file')
    const failed = runShell(print, { HOME: ro })
    assert.equal(failed.status, 0)
    assert.equal(failed.stdout, '[]')
    assert.match(failed.stderr, /node-compile-cache: disabled/)
  })
})

describe('dispatch-worker real process', () => {
  it('worker children inherit the persistent NODE_COMPILE_CACHE', () => {
    const dir = scratch('dw')
    const home = join(dir, 'home')
    mkdirSync(home)
    const wt = join(dir, 'wt')
    mkdirSync(wt)
    const out = join(dir, 'child-env.txt')
    const claude = join(dir, 'mock-claude.mjs')
    writeFileSync(
      claude,
      `#!/usr/bin/env node
import { writeFileSync } from 'node:fs'
writeFileSync(${JSON.stringify(out)}, process.env.NODE_COMPILE_CACHE ?? '')
`,
    )
    chmodSync(claude, 0o755)
    const env: Record<string, string> = {}
    for (const [k, v] of Object.entries(process.env)) {
      if (v !== undefined && !k.startsWith('CLAUDE_CODE_') && k !== 'NODE_COMPILE_CACHE') env[k] = v
    }
    Object.assign(env, {
      HOME: home,
      KOVO_DISPATCH_CLAUDE_BIN: claude,
      KOVO_DISPATCH_LOG_DIR: join(dir, 'logs'),
      KOVO_DISPATCH_TRANSIENT_RETRY_MS: '0',
    })
    delete env.KOVO_NODE_COMPILE_CACHE
    const r = spawnSync(process.execPath, [DISPATCH, '--worktree', wt, '--prompt', 'x'], {
      env,
      encoding: 'utf8',
      timeout: 10_000,
    })
    assert.ok(existsSync(out), `mock claude ran: ${r.stdout}\n${r.stderr}`)
    assert.equal(readFileSync(out, 'utf8'), cacheIn(home))
  })
})
