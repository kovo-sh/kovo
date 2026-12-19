/**
 * Stale `kovo-job-*` ref sweep (scripts/lib/pool-stale-job-refs.mts) wired into pool-scheduler buildRemoteJobScript's
 * cleanup trap. Real process: the generated job script runs under /bin/sh against a real local git repo (no ssh).
 * Pruned: unattached kovo-job branches / remote-tracking refs whose runId stamp is older than the TTL. Never touched:
 * a checked-out (worktree) kovo-job branch, a fresh one, `main`, `agents/*`, and any non-runId kovo-job name.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const sched = (await import(pathToFileURL(join(REPO_ROOT, 'scripts/pool-scheduler.mjs')).href)) as {
  buildRemoteJobScript: (o: object) => string
}
const prune = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/lib/pool-stale-job-refs.mts')).href
)) as { STALE_JOB_REF_TTL_MS: number }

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

const jobName = (ageMs: number, hex: string) => `kovo-job-${Date.now() - ageMs}-4242-${hex}`

function setup() {
  const dir = mkdtempSync(join(tmpdir(), 'pool-prune-refs-'))
  roots.push(dir)
  const repo = join(dir, 'repo')
  const git = (...args: string[]) =>
    execFileSync('git', ['-C', repo, ...args], {
      encoding: 'utf8',
      env: { ...process.env, ...IDENTITY },
    }).trim()
  execFileSync('git', ['init', '-q', '-b', 'main', repo])
  git('commit', '-q', '--allow-empty', '-m', 'base')
  const baseSha = git('rev-parse', 'HEAD')
  const ttl = prune.STALE_JOB_REF_TTL_MS
  const names = {
    staleA: jobName(ttl + 60 * 60_000, 'aaaa0001'),
    staleB: jobName(ttl + 5 * 60_000, 'bbbb0002'),
    fresh: jobName(10 * 60_000, 'cccc0003'),
    attached: jobName(ttl + 60 * 60_000, 'dddd0004'),
    staleRemote: jobName(ttl + 60 * 60_000, 'eeee0005'),
    freshRemote: jobName(60_000, 'ffff0006'),
  }
  for (const b of [names.staleA, names.staleB, names.fresh, names.attached]) git('branch', b)
  const oldStamp = Date.now() - ttl - 60 * 60_000
  const keep = [
    'agents/some-stream',
    `agents/kovo-job-${oldStamp}-1-ab`,
    'kovo-job-notarunid',
    `kovo-job-${oldStamp}`,
  ]
  for (const b of keep) git('branch', b)
  git('update-ref', `refs/remotes/origin/${names.staleRemote}`, baseSha)
  git('update-ref', `refs/remotes/origin/${names.freshRemote}`, baseSha)
  git('worktree', 'add', '-q', join(dir, 'live-wt'), names.attached)
  return { dir, repo, git, baseSha, names, keep }
}

function runJob(s: ReturnType<typeof setup>, cmd = 'true') {
  const remoteTmp = join(s.dir, 'kovo-remote-r1')
  mkdirSync(remoteTmp)
  const script = sched.buildRemoteJobScript({
    remoteRepoDir: s.repo,
    remoteTmp,
    runId: 'r1',
    baseSha: s.baseSha,
    cmd,
    hasBundle: false,
    poolEnv: { KOVO_POOL_NODE: 'kovo-worker-1', KOVO_POOL_JOB_KIND: 'generic' },
  })
  return spawnSync('/bin/sh', ['-c', script], {
    env: { ...process.env, ...IDENTITY, HOME: s.dir, KOVO_TMPDIR: join(s.dir, 'tmp') },
    encoding: 'utf8',
    timeout: 4_000,
  })
}

const refs = (s: ReturnType<typeof setup>) =>
  new Set(s.git('for-each-ref', '--format=%(refname)').split('\n'))

describe('remote job cleanup prunes stale kovo-job refs', () => {
  it('prunes stale unattached kovo-job branches and remote-tracking refs; keeps fresh, attached, main, agents/*', () => {
    const s = setup()
    const r = runJob(s)
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stderr, /KOVO_STALE_JOB_REFS_PRUNED 3\n/)
    const after = refs(s)
    for (const b of [s.names.staleA, s.names.staleB])
      assert.equal(after.has(`refs/heads/${b}`), false, `${b} pruned`)
    assert.equal(
      after.has(`refs/remotes/origin/${s.names.staleRemote}`),
      false,
      'stale remote-tracking ref pruned',
    )
    assert.ok(after.has(`refs/heads/${s.names.fresh}`), 'fresh job branch kept')
    assert.ok(
      after.has(`refs/heads/${s.names.attached}`),
      'branch checked out in a live worktree kept',
    )
    assert.ok(
      after.has(`refs/remotes/origin/${s.names.freshRemote}`),
      'fresh remote-tracking ref kept',
    )
    assert.ok(after.has('refs/heads/main'), 'main kept')
    for (const b of s.keep) assert.ok(after.has(`refs/heads/${b}`), `${b} kept`)
    assert.equal(after.has('refs/heads/kovo-job-r1'), false, 'the job deletes its own branch')
  })

  it('never changes the job exit code and is silent when nothing is stale', () => {
    const s = setup()
    const first = runJob(s, 'exit 7')
    assert.equal(first.status, 7, 'a failing job keeps its own exit code')
    assert.match(first.stderr, /KOVO_STALE_JOB_REFS_PRUNED 3\n/)
    rmSync(join(s.dir, 'kovo-remote-r1'), { recursive: true, force: true })
    const second = runJob(s)
    assert.equal(second.status, 0, second.stderr)
    assert.doesNotMatch(second.stderr, /KOVO_STALE_JOB_REFS_PRUNE/)
    assert.ok(refs(s).has(`refs/heads/${s.names.fresh}`))
  })

  it('fails closed: an unreadable worktree list prunes nothing and reports why', () => {
    const s = setup()
    // Run the generated sweep function alone against a non-repo dir, where `git worktree list` errors.
    const script = sched.buildRemoteJobScript({
      remoteRepoDir: s.repo,
      remoteTmp: join(s.dir, 'kovo-remote-r1'),
      runId: 'r1',
      baseSha: s.baseSha,
      cmd: 'true',
      hasBundle: false,
    })
    const fnStart = script.indexOf('prune_stale_job_refs() (')
    const fnEnd = script.indexOf('\n)', fnStart) + 2
    const fn = script.slice(fnStart, fnEnd)
    const r = spawnSync(
      '/bin/sh',
      ['-c', `${fn}\nprune_stale_job_refs ${JSON.stringify(join(s.dir, 'nope'))}; echo rc=$?`],
      {
        encoding: 'utf8',
        timeout: 4_000,
      },
    )
    assert.match(r.stdout, /rc=0/)
    assert.match(r.stderr, /KOVO_STALE_JOB_REFS_PRUNE_FAILED worktree_list/)
    assert.ok(refs(s).has(`refs/heads/${s.names.staleA}`), 'nothing pruned in the real repo')
  })
})
