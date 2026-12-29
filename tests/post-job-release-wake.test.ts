/**
 * Post-job placement wakes on a pool lease release (scripts/lib/post-job-release-wake.mts), never a fixed sleep:
 *  - fake clock: a saturated pool whose lease is released 1 s into the wait is placed after ONE wake, with no
 *    POST_JOB_WAIT_PROBE_MS sleep, and `place_wait`'s `waited_ms` still measures the full wait;
 *  - a session only some nodes can run (a Neon review) waits for them the same way: any of them, no lease held meanwhile,
 *    the node list read again on every pick, and a typed reason once it cannot run;
 *  - real journal: the waiting process itself wakes on a `release` journaled by another process after the mark, and a
 *    release already journaled before the wait began (during the probe) wakes it at once.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { appendFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  POST_JOB_KIND,
  POST_JOB_WAIT_PROBE_MS,
  runSessionOnNodes,
  type SpawnFn,
  type WaitClock,
  wallClock,
  withPostJobPlacement,
} from '../scripts/lib/post-job-placement.mts'

const REPO_ROOT = join(import.meta.dirname, '..')
const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})
const scratch = (): string => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-release-wake-'))
  dirs.push(d)
  return d
}
const RELEASE = `${JSON.stringify({ v: 1, ts: 1, type: 'release', node: 'kovo-worker-1' })}\n`
const PROBE = `${JSON.stringify({ v: 1, ts: 1, type: 'probe', node: 'kovo-worker-1' })}\n`

type Decision = { action: 'wait' | 'place'; reason?: string; node?: string; local?: boolean }
const FULL: Decision = { action: 'wait', reason: 'pool_saturated' }
const placeOn = (node: string): Decision => ({ action: 'place', node, local: node === 'local' })

/** One Neon-like session on `nodes()`; `answer` decides each pick (its number, the nodes it named). */
function neonSession(
  nodes: (now: number) => readonly string[],
  answer: (pick: number, named: readonly string[]) => Decision,
  o: {
    localDisabled?: boolean
    unreachable?: string
    postJobPool?: string
    env?: Record<string, string>
  } = {},
) {
  const state = join(scratch(), 'state')
  mkdirSync(state, { recursive: true })
  const { localDisabled = true } = o
  const pool = { nodes: [{ name: 'local', disabled: localDisabled }, 'w1', 'w2'] }
  writeFileSync(join(state, 'compute-pool.json'), JSON.stringify(pool))
  const env = { HOME: process.env.HOME, PATH: process.env.PATH, KOVO_STATE_DIR: state, ...o.env }
  let now = 0
  const events: string[] = []
  const picks: (readonly string[])[] = []
  const clock: WaitClock = {
    now: () => now,
    sleep: () => assert.fail('never a fixed sleep'),
    mark: () => ({ path: null, offset: 0 }),
    wake: (_since, ms) => {
      events.push('wait')
      now += ms
      return 'timeout'
    },
  }
  const spawnSync: SpawnFn = (cmd, args) => {
    const out = (v: object, status = 0) => ({ status, stdout: JSON.stringify(v), stderr: '' })
    if (cmd === 'git') return { status: 0, stdout: 'a'.repeat(40), stderr: '' }
    const named = args.filter((_, i) => args[i - 1] === '--node-name')
    if (args[1] === 'pick') {
      picks.push(named)
      const d = answer(picks.length, named)
      if (d.action === 'place') events.push(`lease ${d.node}`)
      return out(d.action === 'place' ? { ...d, leaseId: `L-${d.node}` } : d)
    }
    if (args[1] === 'release') events.push(`release ${args[args.indexOf('--lease-id') + 1]}`)
    if (args[1] !== 'remote-exec') return out({})
    if (named[0] === o.unreachable) return out({ fallbackLocal: true, reason: 'ssh' }, 1)
    events.push(`ran ${named[0]}`)
    const frame = `KOVO_POST_JOB_STDOUT_B64 ${Buffer.from('verdict').toString('base64')}\n`
    return { status: 0, stdout: '{}', stderr: frame }
  }
  const lines: string[] = []
  const { postJobPool } = o
  const job = { stream: 's', branch: 'agents/s', localWorktree: REPO_ROOT, postJobPool }
  const runLocal = () => (events.push('ran local'), { status: 0, stdout: 'verdict', stderr: '' })
  const got = runSessionOnNodes(
    job,
    { prompt: 'p', argv: () => ['x'], runLocal },
    { repoRoot: REPO_ROOT, env, say: l => lines.push(l), spawnSync, clock },
    () => nodes(now),
  )
  const outcome = got.kind === 'ran' ? got.result.stdout : got.cause
  return { outcome, picks, events, now, log: lines.join('\n') }
}

describe('a session only some nodes can run', () => {
  const both = () => ['w2', 'w1']

  it('waits on a full pool for whichever of its nodes has room first, holding no lease meanwhile', () => {
    const s = neonSession(both, n => (n < 3 ? FULL : placeOn('w1')))
    assert.equal(s.outcome, 'verdict')
    assert.deepEqual(
      s.picks,
      [both(), both(), both()],
      'every pick names all its nodes, best first',
    )
    assert.deepEqual(s.events, ['wait', 'wait', 'lease w1', 'ran w1', 'release L-w1'])
    assert.match(s.log, /POST_JOB_PLACEMENT_WAIT .*qualified_node_wait \(pick: pool_saturated\)/)
    assert.match(s.log, /POST_JOB_PLACEMENT job=s kind=kernel-review host=w1 .*waited_ms=40000/)
  })

  it('gives up only at the bound of every post-job wait, with that as its reason', () => {
    const waits = [FULL, { ...FULL, reason: 'nodes_unavailable' }, { ...FULL, reason: 'x_fault' }]
    for (const d of waits) {
      const s = neonSession(both, () => d)
      assert.equal(s.outcome, 'wait_spent')
      assert.equal(s.now, 600_000)
    }
    const s = neonSession(both, () => FULL, { env: { KOVO_POST_JOB_REMOTE_WAIT_MAX_MS: '30000' } })
    assert.deepEqual([s.outcome, s.now], ['wait_spent', 30_000])
  })

  it('reads its nodes again on every pick: one that qualifies joins, and none left ends the wait', () => {
    const joins = neonSession(
      now => (now === 0 ? ['w1'] : both()),
      (_n, named) => (named.includes('w2') ? placeOn('w2') : FULL),
    )
    assert.deepEqual([joins.outcome, joins.picks], ['verdict', [['w1'], both()]])
    const leaves = neonSession(
      now => (now === 0 ? ['w1'] : []),
      () => FULL,
    )
    assert.deepEqual([leaves.outcome, leaves.picks], ['no_qualified_node', [['w1']]])
    const never = neonSession(both, () => ({ action: 'wait', reason: 'no_eligible_node' }))
    assert.deepEqual([never.outcome, never.now], ['no_qualified_node', 0])
  })

  it('a node unreachable before the session ran is released and not asked again', () => {
    const s = neonSession(both, (_n, [first]) => placeOn(first!), { unreachable: 'w2' })
    assert.deepEqual([s.outcome, s.picks], ['verdict', [both(), ['w1']]])
    assert.deepEqual(s.events, ['lease w2', 'release L-w2', 'lease w1', 'ran w1', 'release L-w1'])
  })

  it('never uses a dispatcher host that is disabled for work, and one that is not only when picked', () => {
    const withLocal = () => ['w1', 'local']
    const off = neonSession(withLocal, () => FULL)
    assert.ok(off.picks.every(p => !p.includes('local')))
    const bypass = neonSession(withLocal, () => FULL, { postJobPool: 'local' })
    assert.deepEqual([bypass.outcome, bypass.events], ['no_qualified_node', []])
    const on = neonSession(withLocal, () => placeOn('local'), { localDisabled: false })
    assert.deepEqual([on.outcome, on.picks], ['verdict', [withLocal()]])
    assert.deepEqual(on.events, ['lease local', 'ran local'])
  })
})

describe('post-job placement wakes on lease release', () => {
  it('places within one wake when a lease is released 1 s into a saturated wait', () => {
    const state = join(scratch(), 'state')
    mkdirSync(state, { recursive: true })
    const pool = { nodes: [{ name: 'local', disabled: true }, 'kovo-worker-1'] }
    writeFileSync(join(state, 'compute-pool.json'), JSON.stringify(pool))
    const env = { HOME: process.env.HOME, PATH: process.env.PATH, KOVO_STATE_DIR: state }
    let t = 0
    let picks = 0
    const sleeps: number[] = []
    const wakes: number[] = []
    const clock: WaitClock = {
      now: () => t,
      sleep: ms => void (sleeps.push(ms), (t += ms)),
      mark: () => ({ path: null, offset: picks }),
      wake: (since, ms) => {
        assert.equal(
          since.offset,
          picks - 1,
          'the wake cursor is the one taken before the last probe',
        )
        wakes.push(ms)
        t += 1_000
        return 'release'
      },
    }
    const spawnSync: SpawnFn = (_cmd, args) => {
      const sub = args[1]
      if (sub === 'release') return { status: 0, stdout: '{}\n', stderr: '' } as never
      assert.equal(sub, 'pick')
      picks++
      const d =
        picks === 1
          ? { action: 'wait', reason: 'pool_saturated' }
          : { action: 'place', node: 'kovo-worker-1', host: 'kovo-worker-1', leaseId: 'L1' }
      return { status: 0, stdout: `${JSON.stringify(d)}\n`, stderr: '' } as never
    }
    const lines: string[] = []
    const job = { stream: 's', branch: 'agents/s', localWorktree: REPO_ROOT }
    const deps = { repoRoot: REPO_ROOT, env, say: (l: string) => lines.push(l), spawnSync, clock }
    const where = withPostJobPlacement(job, POST_JOB_KIND.preEnqueue, deps, p => p.where)
    assert.equal(where, 'remote')
    assert.equal(picks, 2)
    assert.deepEqual(
      wakes,
      [POST_JOB_WAIT_PROBE_MS],
      'one wake, bounded only by the safety re-probe',
    )
    assert.deepEqual(sleeps, [], 'never a fixed sleep')
    assert.ok(
      lines.some(l => l.includes('PLACE_WAKE job=s reason=release slept_ms=1000')),
      lines.join('\n'),
    )
    assert.ok(
      lines.some(l => /POST_JOB_PLACEMENT .*host=kovo-worker-1 .*waited_ms=1000/.test(l)),
      lines.join('\n'),
    )
  })

  it('a real wait wakes on a release another process journals after the mark', () => {
    const path = join(scratch(), 'pool-events.jsonl')
    writeFileSync(path, PROBE)
    const env = { KOVO_POOL_EVENTS_PATH: path }
    const mark = wallClock.mark(env)
    assert.deepEqual(mark, { path, offset: PROBE.length })
    // A backgrounded job of a shell that exits at once: another process journals the release 1 s later.
    const writer = '(sleep 1; printf %s "$1" >> "$2") </dev/null >/dev/null 2>&1 &'
    spawnSync('sh', ['-c', writer, 'sh', `${PROBE}${RELEASE}`, path], { stdio: 'ignore' })
    assert.equal(wallClock.wake(mark, POST_JOB_WAIT_PROBE_MS), 'release')
  })

  it('a release journaled before the wait began (during the probe) wakes it at once', () => {
    const path = join(scratch(), 'pool-events.jsonl')
    writeFileSync(path, PROBE)
    const mark = wallClock.mark({ KOVO_POOL_EVENTS_PATH: path })
    appendFileSync(path, RELEASE)
    assert.equal(wallClock.wake(mark, POST_JOB_WAIT_PROBE_MS), 'release')
  })

  it('a release from before the mark never wakes it: the safety re-probe fires as `timeout`', () => {
    const path = join(scratch(), 'pool-events.jsonl')
    writeFileSync(path, RELEASE)
    const mark = wallClock.mark({ KOVO_POOL_EVENTS_PATH: path })
    assert.equal(wallClock.wake(mark, 300), 'timeout')
  })

  it('an exhausted bound (ms <= 0) returns at once instead of blocking unbounded', () => {
    const path = join(scratch(), 'pool-events.jsonl')
    writeFileSync(path, PROBE)
    const mark = wallClock.mark({ KOVO_POOL_EVENTS_PATH: path })
    for (const ms of [0, -1, -250]) assert.equal(wallClock.wake(mark, ms), 'timeout', `ms=${ms}`)
    const absent = { path: join(scratch(), 'missing', 'pool-events.jsonl'), offset: 0 }
    assert.equal(wallClock.wake(absent, 0), 'timeout', 'an absent journal holds no release')
    appendFileSync(path, RELEASE)
    assert.equal(
      wallClock.wake(mark, 0),
      'release',
      'a release already journaled past the mark still wins',
    )
  })
})
