/**
 * git-bundle-cache (OFFLOAD-DEVBOX-CPU a): one `git bundle create` per immutable commit key across concurrent
 * callers (in-process and real separate processes), distinct bundles per sha, mtime-ordered retention pruning,
 * dead-holder lock reclaim, per-creator temp refs, and a bundle whose ref fetches into a per-run transfer ref.
 * Real git repos in a temp dir; no network.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readdirSync, rmSync, utimesSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

import { ensureCachedGitBundle, type BundleExec } from '../scripts/lib/git-bundle-cache.mts'
import { execFilePromise } from '../scripts/lib/pool-remote-run.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const MODULE_URL = pathToFileURL(join(REPO_ROOT, 'scripts/lib/git-bundle-cache.mts')).href

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
const tmp = (): string => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-bundle-cache-'))
  roots.push(d)
  return d
}

const ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@t',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@t',
}
const git = (cwd: string, ...args: string[]): string =>
  execFileSync('git', ['-C', cwd, ...args], { env: ENV, encoding: 'utf8' }).trim()

function repoWithCommits(n: number): { repo: string; shas: string[] } {
  const repo = tmp()
  git(repo, 'init', '-q', '-b', 'main')
  const shas: string[] = []
  for (let i = 0; i < n; i++) {
    writeFileSync(join(repo, 'f.txt'), `v${i}\n`)
    git(repo, 'add', 'f.txt')
    git(repo, 'commit', '-q', '-m', `c${i}`)
    shas.push(git(repo, 'rev-parse', 'HEAD'))
  }
  return { repo, shas }
}

/** Real git exec that counts `git bundle create` invocations. */
function countingExec(): { exec: BundleExec; creates: () => number } {
  let n = 0
  const exec: BundleExec = (cmd, args, opts) => {
    if (args.includes('bundle') && args.includes('create')) n++
    return execFilePromise(cmd, args, opts)
  }
  return { exec, creates: () => n }
}

describe('ensureCachedGitBundle', () => {
  it('runs git bundle create exactly once for concurrent same-sha callers; all get a valid bundle', async () => {
    const { repo, shas } = repoWithCommits(2)
    const cacheDir = tmp()
    const { exec, creates } = countingExec()
    const results = await Promise.all(
      Array.from({ length: 5 }, () =>
        ensureCachedGitBundle(repo, shas[1], { cacheDir, exec, env: ENV }),
      ),
    )
    assert.equal(creates(), 1)
    const oks = results.map(r => (r.kind === 'ok' ? r : assert.fail(JSON.stringify(r))))
    assert.equal(oks.filter(r => r.created).length, 1)
    assert.deepEqual(new Set(oks.map(r => r.path)), new Set([join(cacheDir, `${shas[1]}.bundle`)]))
    assert.equal(
      git(repo, 'for-each-ref', 'refs/kovo-bundle/'),
      '',
      'temporary bundle ref is removed',
    )

    // The deterministic ref fetches into a per-run transfer ref in a fresh repo.
    const remote = tmp()
    git(remote, 'init', '-q')
    git(remote, 'fetch', '-q', oks[0].path, `+${oks[0].ref}:refs/kovo-transfer/run-1`)
    assert.equal(git(remote, 'rev-parse', 'refs/kovo-transfer/run-1'), shas[1])
    assert.deepEqual(
      readdirSync(cacheDir).filter(n => !n.endsWith('.bundle')),
      [],
      'no lock or temp files left behind',
    )
  })

  it('single-flights across real separate processes', async () => {
    const { repo, shas } = repoWithCommits(1)
    const cacheDir = tmp()
    const script =
      `const m = await import(${JSON.stringify(MODULE_URL)});` +
      `const r = await m.ensureCachedGitBundle(process.argv[1], process.argv[2], { cacheDir: process.argv[3] });` +
      `process.stdout.write(JSON.stringify(r))`
    const run = async (): Promise<{ kind: string; created: boolean }> => {
      const r = await execFilePromise(
        process.execPath,
        ['--input-type=module', '-e', script, repo, shas[0], cacheDir],
        {
          env: ENV,
        },
      )
      assert.equal(r.code, 0, r.stderr)
      return JSON.parse(r.stdout)
    }
    const results = await Promise.all([run(), run(), run()])
    assert.ok(
      results.every(r => r.kind === 'ok'),
      JSON.stringify(results),
    )
    assert.equal(results.filter(r => r.created).length, 1, JSON.stringify(results))
  })

  it('creates distinct bundles for different shas and keys incremental bundles by prereq', async () => {
    const { repo, shas } = repoWithCommits(3)
    const cacheDir = tmp()
    const { exec, creates } = countingExec()
    const a = await ensureCachedGitBundle(repo, shas[1], { cacheDir, exec, env: ENV })
    const b = await ensureCachedGitBundle(repo, shas[2], { cacheDir, exec, env: ENV })
    const c = await ensureCachedGitBundle(repo, shas[2], {
      cacheDir,
      exec,
      env: ENV,
      prereq: shas[0],
    })
    assert.equal(creates(), 3)
    const paths = [a, b, c].map(r => (r.kind === 'ok' ? r.path : assert.fail(JSON.stringify(r))))
    assert.equal(new Set(paths).size, 3)
    assert.equal(paths[2], join(cacheDir, `${shas[2]}.${shas[0]}.bundle`))
    const again = await ensureCachedGitBundle(repo, shas[1], { cacheDir, exec, env: ENV })
    assert.deepEqual([again.kind === 'ok' && again.created, creates()], [false, 3])
  })

  it('concurrent same-sha creators with different prereqs keep their own temp refs', async () => {
    const { repo, shas } = repoWithCommits(3)
    const cacheDir = tmp()
    // Both creators reach `git bundle create`; the prereq=shas[0] one bundles and deletes its ref first, and only
    // then does the other bundle — a shared temp ref would already be gone.
    let arrived = 0
    let bothArrived!: () => void
    const both = new Promise<void>(r => (bothArrived = r))
    let firstDeleted!: () => void
    const deleted = new Promise<void>(r => (firstDeleted = r))
    const refPresent: boolean[] = []
    const exec: BundleExec = async (cmd, args, opts) => {
      if (args.includes('bundle') && args.includes('create')) {
        if (++arrived === 2) bothArrived()
        await both
        if (!args.includes(`^${shas[0]}`)) await deleted
        const ref = args[args.length - 1]
        const show = await execFilePromise('git', ['-C', repo, 'show-ref', '--verify', '-q', ref], {
          env: ENV,
        })
        refPresent.push(show.code === 0)
        return execFilePromise(cmd, args, opts)
      }
      const res = await execFilePromise(cmd, args, opts)
      if (args.includes('update-ref') && args.includes('-d')) firstDeleted()
      return res
    }
    const results = await Promise.all(
      [shas[0], shas[1]].map(prereq =>
        ensureCachedGitBundle(repo, shas[2], { cacheDir, exec, env: ENV, prereq }),
      ),
    )
    const oks = results.map(r => (r.kind === 'ok' ? r : assert.fail(JSON.stringify(r))))
    assert.deepEqual(refPresent, [true, true], 'no creator saw its ref deleted mid-bundle')
    assert.notEqual(oks[0].ref, oks[1].ref)
    for (const r of oks) {
      assert.equal(r.created, true)
      git(repo, 'bundle', 'verify', '-q', r.path)
      assert.match(git(repo, 'bundle', 'list-heads', r.path), new RegExp(`^${shas[2]} ${r.ref}$`))
    }
    assert.equal(
      git(repo, 'for-each-ref', 'refs/kovo-bundle/'),
      '',
      'each creator removed its own ref',
    )
    // A cache hit reads the creator's ref back from the bundle header.
    const again = await ensureCachedGitBundle(repo, shas[2], {
      cacheDir,
      env: ENV,
      prereq: shas[1],
    })
    assert.deepEqual(again.kind === 'ok' && [again.created, again.ref], [false, oks[1].ref])
  })

  it('prunes bundles beyond the retention count, oldest mtime first', async () => {
    const { repo, shas } = repoWithCommits(4)
    const cacheDir = tmp()
    for (const [i, sha] of shas.slice(0, 3).entries()) {
      const r = await ensureCachedGitBundle(repo, sha, { cacheDir, env: ENV })
      assert.equal(r.kind, 'ok')
      const t = new Date(Date.UTC(2026, 0, 1 + i)) // deterministic age order: shas[0] oldest
      utimesSync(join(cacheDir, `${sha}.bundle`), t, t)
    }
    const last = await ensureCachedGitBundle(repo, shas[3], { cacheDir, env: ENV, keep: 2 })
    assert.ok(last.kind === 'ok')
    const bundles = readdirSync(cacheDir).filter(n => n.endsWith('.bundle'))
    assert.deepEqual(bundles.sort(), [`${shas[2]}.bundle`, `${shas[3]}.bundle`].sort())
    assert.deepEqual(
      last.pruned.map(p => p.slice(cacheDir.length + 1)).sort(),
      [`${shas[0]}.bundle`, `${shas[1]}.bundle`].sort(),
    )
  })

  it('reclaims a lock left by a dead holder and fails closed on non-sha input', async () => {
    const { repo, shas } = repoWithCommits(1)
    const cacheDir = tmp()
    const dead = spawnSync(process.execPath, ['-e', 'process.stdout.write(String(process.pid))'], {
      encoding: 'utf8',
    })
    writeFileSync(join(cacheDir, `${shas[0]}.lock`), `${dead.stdout}:abc`)
    const r = await ensureCachedGitBundle(repo, shas[0], { cacheDir, env: ENV })
    assert.equal(r.kind === 'ok' && r.created, true, JSON.stringify(r))
    assert.equal(existsSync(join(cacheDir, `${shas[0]}.lock`)), false)
    const bad = await ensureCachedGitBundle(repo, 'main', { cacheDir, env: ENV })
    assert.equal(bad.kind, 'failed')
  })
})
