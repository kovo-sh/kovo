/**
 * Poisoned nested `node_modules/node_modules` symlinks (self-loops and links dangling into dead
 * `/tmp/kovo-remote-*` worktrees) self-heal on BOTH dependency-link paths: the local
 * scripts/lib/link-worktree-deps.mts primitive and the remote pool-exec worktree prelude.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readlinkSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { linkWorktreeDeps } from '../scripts/lib/link-worktree-deps.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const LINK_CLI = join(REPO_ROOT, 'scripts/lib/link-worktree-deps.mts')
const { buildRemoteExecScript } = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/pool-exec.mjs')).href
)) as { buildRemoteExecScript: (opts: Record<string, unknown>) => string }
const roots: string[] = []
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})

const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-C', cwd, ...args], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] })
const isLink = (p: string) => lstatSync(p, { throwIfNoEntry: false })?.isSymbolicLink() === true
const exists = (p: string) => lstatSync(p, { throwIfNoEntry: false }) !== undefined

/** Source checkout with both nested poison links + a real nested subdir, and a sibling git worktree. */
function poisonedFixture() {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-link-self-loop-')))
  roots.push(root)
  const src = join(root, 'src')
  mkdirSync(join(src, 'worker'), { recursive: true })
  writeFileSync(join(src, 'worker', 'keep.txt'), 'x\n')
  git(root, 'init', '-q', src)
  git(src, '-c', 'user.email=t@t', '-c', 'user.name=t', 'add', '-A')
  git(src, '-c', 'user.email=t@t', '-c', 'user.name=t', 'commit', '-qm', 'init')
  mkdirSync(join(src, 'node_modules', 'real-pkg', 'node_modules'), { recursive: true })
  mkdirSync(join(src, 'worker', 'node_modules'), { recursive: true })
  symlinkSync(
    join(src, 'worker', 'node_modules'),
    join(src, 'worker', 'node_modules', 'node_modules'),
  )
  symlinkSync('/tmp/kovo-remote-dead/wt/node_modules', join(src, 'node_modules', 'node_modules'))
  const wt = join(root, 'wt')
  git(src, 'worktree', 'add', '-q', '--detach', wt)
  return { src, wt }
}

describe('link-worktree-deps prunes poisoned nested node_modules symlinks', () => {
  it('heals both nested links, links the worktree cleanly, and leaves real subdirs alone', () => {
    const { src, wt } = poisonedFixture()
    const states = linkWorktreeDeps(src, wt)
    assert.deepEqual(states, { node_modules: 'linked', 'worker/node_modules': 'linked' })
    assert.equal(exists(join(src, 'node_modules', 'node_modules')), false)
    assert.equal(exists(join(src, 'worker', 'node_modules', 'node_modules')), false)
    assert.equal(readlinkSync(join(wt, 'node_modules')), join(src, 'node_modules'))
    assert.equal(
      readlinkSync(join(wt, 'worker', 'node_modules')),
      join(src, 'worker', 'node_modules'),
    )
    assert.ok(lstatSync(join(src, 'node_modules', 'real-pkg', 'node_modules')).isDirectory())
    assert.equal(isLink(join(src, 'node_modules')), false)
    // Idempotent: a second pass neither re-links nor plants a nested link through the existing one.
    assert.deepEqual(linkWorktreeDeps(src, wt), states)
    assert.equal(exists(join(src, 'node_modules', 'node_modules')), false)
  })

  it('never links a checkout into itself (same source and worktree)', () => {
    const { src } = poisonedFixture()
    assert.deepEqual(linkWorktreeDeps(src, src), {
      node_modules: 'present',
      'worker/node_modules': 'present',
    })
    for (const rel of ['node_modules', 'worker/node_modules']) {
      assert.equal(isLink(join(src, rel)), false)
      assert.equal(exists(join(src, rel, 'node_modules')), false)
    }
  })

  it('CLI prunes with a one-line stderr warning per poisoned link', () => {
    const { src, wt } = poisonedFixture()
    const r = spawnSync(process.execPath, [LINK_CLI, '--source', src, '--wt', wt], {
      encoding: 'utf8',
    })
    assert.equal(r.status, 0, r.stderr)
    assert.equal(r.stdout.trim(), 'node_modules=linked worker/node_modules=linked')
    const warnings = r.stderr.trim().split('\n')
    assert.deepEqual(warnings.sort(), [
      `link-worktree-deps: pruned poisoned nested symlink ${join(src, 'node_modules', 'node_modules')} -> /tmp/kovo-remote-dead/wt/node_modules`,
      `link-worktree-deps: pruned poisoned nested symlink ${join(src, 'worker', 'node_modules', 'node_modules')} -> ${join(src, 'worker', 'node_modules')}`,
    ])
  })
})

describe('pool-exec remote worktree prelude self-heals dependency links', () => {
  it('prunes nested poison links and links with -sfnT under bash', () => {
    const { src, wt } = poisonedFixture()
    const script = buildRemoteExecScript({
      remoteTmp: '/tmp/kovo-remote-x',
      runId: 'r',
      sha: 'a'.repeat(40),
      commandShell: 'true',
    })
    const depLines = script
      .split('\n')
      .filter(
        l => l.includes('node_modules') && (l.includes('ln -sfnT') || l.includes('rm -f "$d')),
      )
    assert.equal(depLines.length, 3, script)
    assert.ok(!/ln -s "/.test(script), 'no bare `ln -s` remains on dependency links')
    const run = () => {
      const r = spawnSync('bash', ['-eu', '-c', depLines.join('\n')], {
        encoding: 'utf8',
        env: { ...process.env, REMOTE_REPO: src, WT: wt },
      })
      assert.equal(r.status, 0, r.stderr)
    }
    run()
    run() // second pass: guards keep the existing links, nothing nested is planted
    assert.equal(exists(join(src, 'node_modules', 'node_modules')), false)
    assert.equal(exists(join(src, 'worker', 'node_modules', 'node_modules')), false)
    assert.equal(readlinkSync(join(wt, 'node_modules')), join(src, 'node_modules'))
    assert.equal(
      readlinkSync(join(wt, 'worker', 'node_modules')),
      join(src, 'worker', 'node_modules'),
    )
    assert.ok(lstatSync(join(src, 'node_modules', 'real-pkg', 'node_modules')).isDirectory())
  })
})
