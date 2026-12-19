/**
 * QA bug hunt 7ffdbe5aa (bug 1): the dispatch queue's after-branch busy scan (kovo-dispatch-lease-queue.mts) counted
 * the waiter's OWN pending/active DAG node as in flight. A re-dispatch node of stream `up` waiting
 * `afterBranches: ['up']` therefore saw itself as its own predecessor and parked until QUEUE_WAIT_TIMEOUT. The busy
 * scan now shares the lease scan's self-exclusion (`isOwnRun`) but skips only the waiting node, so an in-DAG
 * `afterBranches` sibling of the same run and a foreign run's node still count as in flight. Real git repo + temp
 * KOVO_STATE_DIR; `up` landed before the wait registered (stale_tip) and its last claim holder is dead.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { waitForQueuePreconditions } from '../scripts/lib/kovo-dispatch-lease-queue.mts'
import { repairClaimPath } from '../scripts/lib/kovo-dispatch-repair-claim.mts'
import { dagRunsDir } from '../scripts/lib/kovo-dispatch-dag-inbox.mts'

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
const deadPid = () => spawnSync(process.execPath, ['-e', '0']).pid!

/** main + `agents/up` merged into main; the stream's last recorded claim holder is dead. */
function fixture() {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-self-in-flight-')))
  roots.push(root)
  const repo = join(root, 'repo')
  mkdirSync(repo)
  const git = (...a: string[]) =>
    execFileSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@t', ...a], {
      encoding: 'utf8',
    })
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'README.md'), 'x\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'init')
  git('switch', '-q', '-c', 'agents/up')
  writeFileSync(join(repo, 'up.txt'), 'up\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'work up')
  git('switch', '-q', 'main')
  git('merge', '-q', '--no-ff', '-m', 'Merge agents/up (merge batch)', 'agents/up')
  const state = join(root, 'state')
  const env: Record<string, string> = {
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    HOME: root,
  }
  const lock = repairClaimPath('up', env)
  mkdirSync(dirname(lock), { recursive: true })
  writeFileSync(`${lock}.holder`, `pid=${deadPid()}\n`)
  return { repo, env, runs: dagRunsDir(env) }
}
type Fx = ReturnType<typeof fixture>

/** A live, unclosed `--dag` run descriptor owned by `pid`. */
function liveRun(
  fx: Fx,
  runId: string,
  pid: number,
  nodes: { id: string; stream: string; status: string }[],
) {
  const dir = join(fx.runs, runId)
  mkdirSync(dir, { recursive: true })
  const meta = {
    version: 1,
    runId,
    pid,
    startTs: Date.now(),
    repo: fx.repo,
    ownerRoom: null,
    baseRef: 'HEAD',
    waveTitle: '',
    appendDeadlineTs: null,
    closed: false,
    closedTs: null,
    nodes: nodes.map(n => ({
      ...n,
      lease: null,
      exclusive: false,
      mode: null,
      dependsOn: [],
      leaseWait: [],
    })),
  }
  writeFileSync(join(dir, 'meta.json'), JSON.stringify(meta))
}

/** A per-node wait of node `re-up` registered AFTER the landing (`up` is stale_tip for it). */
const wait = (fx: Fx, lines: string[], afterBranches: string[]) =>
  waitForQueuePreconditions({
    registeredAt: new Date(Date.now() + 3_600_000).toISOString(),
    afterBranches,
    waitLeases: false,
    requestedFiles: [],
    stateDir: fx.runs,
    repoDir: fx.repo,
    pollMs: 20,
    maxWaitSec: 0,
    log: l => lines.push(l),
    exclusive: false,
    claim: { kind: 'none' },
    landingRecords: async () => [],
    env: fx.env,
    nodeId: 're-up',
  })

describe('after-branch busy scan vs the waiter itself', () => {
  it("the waiting node is never its own in-flight predecessor: the dead-holder stale_tip reap admits 'up'", async () => {
    const fx = fixture()
    liveRun(fx, 'r-self', process.pid, [{ id: 're-up', stream: 'up', status: 'active' }])
    const lines: string[] = []
    const r = await wait(fx, lines, ['up'])
    assert.equal(r.ok, true, lines.join('\n'))
    assert.doesNotMatch(lines.join('\n'), /in-flight:r-self/)
    assert.match(
      lines.join('\n'),
      /QUEUE_LOCK_REAPED id=re-up reason=stale_tip branch=up .*basis=dead-holder/,
    )
  })

  it('an in-DAG afterBranches sibling of the waiter run still counts as in flight', async () => {
    const fx = fixture()
    liveRun(fx, 'r-self', process.pid, [
      { id: 're-up', stream: 'side', status: 'active' },
      { id: 'up-first', stream: 'up', status: 'pending' },
    ])
    const lines: string[] = []
    const r = await wait(fx, lines, ['up'])
    assert.equal(r.ok, false, lines.join('\n'))
    assert.match(lines.join('\n'), /QUEUE_WAIT_TIMEOUT id=re-up .*branch:up\(in-flight:r-self\)/)
  })

  it("a foreign run's node of the stream counts even when it shares the waiter's node id", async () => {
    const fx = fixture()
    liveRun(fx, 'r-self', process.pid, [{ id: 're-up', stream: 'up', status: 'active' }])
    liveRun(fx, 'r-other', process.ppid, [{ id: 're-up', stream: 'up', status: 'active' }])
    const lines: string[] = []
    const r = await wait(fx, lines, ['up'])
    assert.equal(r.ok, false, lines.join('\n'))
    assert.match(lines.join('\n'), /branch:up\(in-flight:r-other\)/)
  })
})
