/**
 * pool-scheduler buildRemoteJobScript: a job whose HEAD moved has finished commits that exist ONLY in the remote job
 * branch / out ref / worktree until out.bundle is written. A failed update-ref or `git bundle create` (e.g. a full
 * REMOTE_TMP) under `set -e` must keep all of them (and REMOTE_TMP) and say where, never let the EXIT trap delete the
 * only copies. Clean twin: a written bundle drops the refs + worktree and keeps REMOTE_TMP/out.bundle for the pull-back.
 * Real process: the generated script runs under /bin/sh against a real local git repo (no ssh).
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, rmSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const sched = (await import(pathToFileURL(join(REPO_ROOT, 'scripts/pool-scheduler.mjs')).href)) as {
  buildRemoteJobScript: (o: object) => string
}

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})

const IDENTITY = {
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@t',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@t',
}

function runJob(cmd: string) {
  const dir = mkdtempSync(join(tmpdir(), 'pool-job-keep-'))
  roots.push(dir)
  const repo = join(dir, 'repo')
  const git = (...args: string[]) =>
    execFileSync('git', ['-C', repo, ...args], { encoding: 'utf8' }).trim()
  execFileSync('git', ['init', '-q', '-b', 'main', repo])
  git('-c', 'user.email=t@t', '-c', 'user.name=t', 'commit', '-q', '--allow-empty', '-m', 'base')
  const baseSha = git('rev-parse', 'HEAD')
  const remoteTmp = join(dir, 'kovo-remote-r1')
  mkdirSync(remoteTmp)
  const script = sched.buildRemoteJobScript({
    remoteRepoDir: repo,
    remoteTmp,
    runId: 'r1',
    baseSha,
    cmd,
    hasBundle: false,
    poolEnv: { KOVO_POOL_NODE: 'kovo-worker-1', KOVO_POOL_JOB_KIND: 'generic' },
  })
  const r = spawnSync('/bin/sh', ['-c', script], {
    env: { ...process.env, ...IDENTITY, HOME: dir, KOVO_TMPDIR: join(dir, 'tmp') },
    encoding: 'utf8',
    timeout: 4_000,
  })
  const ref = (name: string) =>
    spawnSync('git', ['-C', repo, 'rev-parse', '--verify', '-q', name]).status === 0
  return { r, git, ref, remoteTmp, baseSha }
}

describe('remote job script keeps unbundled finished commits', () => {
  it('a failed out.bundle step keeps the job branch, out ref, worktree and REMOTE_TMP and reports them', () => {
    // The job commits, then makes out.bundle unwritable (a directory in its place: same as a full REMOTE_TMP).
    const { r, git, ref, remoteTmp, baseSha } = runJob(
      'git commit -q --allow-empty -m done && mkdir ../out.bundle',
    )
    assert.notEqual(r.status, 0, 'a failed bundle step is never a green job')
    assert.match(r.stderr, new RegExp(`__KOVO_REMOTE_OUT_KEPT__=${remoteTmp}`))
    assert.doesNotMatch(r.stderr, /__KOVO_REMOTE_OUT_SHA__=/)
    assert.equal(ref('refs/heads/kovo-job-r1'), true, 'job branch kept')
    assert.equal(ref('refs/kovo-out/r1'), true, 'out ref kept')
    const done = git('rev-parse', 'refs/heads/kovo-job-r1')
    assert.notEqual(done, baseSha)
    assert.equal(git('log', '-1', '--format=%s', done), 'done')
    assert.ok(existsSync(join(remoteTmp, 'wt')), 'worktree kept')
    assert.ok(statSync(join(remoteTmp, 'out.bundle')).isDirectory())
  })

  it('clean twin: a written out.bundle drops the refs and worktree, keeps the bundle for the pull-back', () => {
    const { r, ref, remoteTmp } = runJob('git commit -q --allow-empty -m done')
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stderr, /__KOVO_REMOTE_OUT_SHA__=[0-9a-f]{40}/)
    assert.doesNotMatch(r.stderr, /__KOVO_REMOTE_OUT_KEPT__=/)
    assert.equal(ref('refs/heads/kovo-job-r1'), false)
    assert.equal(ref('refs/kovo-out/r1'), false)
    assert.equal(existsSync(join(remoteTmp, 'wt')), false)
    assert.ok(statSync(join(remoteTmp, 'out.bundle')).isFile())
  })

  it('a job that committed nothing leaves nothing behind', () => {
    const { r, ref, remoteTmp } = runJob('true')
    assert.equal(r.status, 0, r.stderr)
    assert.equal(ref('refs/heads/kovo-job-r1'), false)
    assert.equal(existsSync(remoteTmp), false)
  })
})
