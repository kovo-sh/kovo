/**
 * waitForQueuePreconditions missing-branch grace (qa bughunt P2): any sighting of an after-branch (in flight,
 * claim-held, ref present) ends its missing stretch, so a later miss restarts the grace instead of reusing a stale
 * first-missing instant and fast-failing DEADLOCK_MISSING_AFTER_BRANCH on a quick re-dispatch.
 * Hermetic: real git repos under tmpdir, an injected clock, zero network (<5s).
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import { waitForQueuePreconditions } from '../scripts/lib/kovo-dispatch-lease-queue.mts'

const roots: string[] = []
after(() => roots.forEach(d => rmSync(d, { recursive: true, force: true })))
const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@t',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@t',
  GIT_CONFIG_NOSYSTEM: '1',
}
const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', args, { cwd, env: GIT_ENV, encoding: 'utf8' }).trim()

function fixture() {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-missing-since-')))
  roots.push(root)
  const origin = join(root, 'origin.git')
  const seed = join(root, 'seed')
  git(root, 'init', '-q', '--bare', '-b', 'main', origin)
  git(root, 'init', '-q', '-b', 'main', seed)
  writeFileSync(join(seed, 'a.txt'), 'a\n')
  git(seed, 'add', '.')
  git(seed, 'commit', '-q', '-m', 'init')
  git(seed, 'remote', 'add', 'origin', origin)
  git(seed, 'push', '-q', 'origin', 'main')
  const repo = join(root, 'repo')
  git(root, 'clone', '-q', origin, repo)
  const stateDir = join(root, 'state')
  mkdirSync(stateDir)
  return { repo, stateDir }
}

const BRANCH = 'agents/producer'
const GRACE_MS = 10_000

describe('waitForQueuePreconditions: a present sighting restarts the missing grace', () => {
  it('missing -> in flight -> missing again within the grace keeps waiting (no stale-t0 deadlock)', async () => {
    const f = fixture()
    let t = 0
    let poll = 0
    const ctl = new AbortController()
    const lines: string[] = []
    const dagRuns = join(f.stateDir, 'dag-runs')
    const liveRun = join(dagRuns, 'run-producer')
    const node = {
      id: 'producer',
      stream: 'producer',
      status: 'active',
      lease: null,
      dependsOn: [],
    }
    const meta = {
      version: 1,
      runId: 'run-producer',
      pid: process.pid,
      repo: f.repo,
      ownerRoom: null,
      closed: false,
      appendDeadlineTs: null,
      nodes: [node],
    }
    const run = (args: readonly string[]) => {
      if (args[0] === 'fetch') {
        poll++
        // the live-run scan precedes each poll's fetch: a run written here is first seen by the NEXT poll
        if (poll === 1) {
          // the producer is re-dispatched: in flight in a live DAG run, no ref yet
          mkdirSync(liveRun, { recursive: true })
          writeFileSync(join(liveRun, 'meta.json'), JSON.stringify(meta))
        }
        if (poll === 2) {
          // long after the first miss: the in-flight sighting must end the missing stretch
          t = GRACE_MS + 1_000
          rmSync(liveRun, { recursive: true, force: true })
        }
        if (poll === 3) {
          // that run ended without a ref (a quick re-dispatch follows): the grace restarts from this miss
          t += 1
          ctl.abort()
        }
      }
      const r = spawnSync('git', args, { cwd: f.repo, env: GIT_ENV, encoding: 'utf8' })
      return { status: r.status, stdout: r.stdout, stderr: r.stderr }
    }
    const r = await waitForQueuePreconditions({
      afterBranches: [BRANCH],
      waitLeases: false,
      requestedFiles: [],
      exclusive: false,
      stateDir: dagRuns,
      repoDir: f.repo,
      pollMs: 1,
      maxWaitSec: 3600,
      log: l => lines.push(l),
      registeredAt: new Date(Date.now() - 60_000).toISOString(),
      missingGraceMs: GRACE_MS,
      env: { KOVO_STATE_DIR: f.stateDir },
      nodeId: 'downstream',
      claim: { kind: 'none' },
      landingRecords: async () => [],
      git: run,
      now: () => t,
      signal: ctl.signal,
    })
    assert.equal(poll, 3, lines.join('\n'))
    assert.equal(!r.ok && r.reason, 'aborted', lines.join('\n'))
    assert.ok(!lines.some(l => l.includes('DEADLOCK_MISSING_AFTER_BRANCH')), lines.join('\n'))
  })
})
