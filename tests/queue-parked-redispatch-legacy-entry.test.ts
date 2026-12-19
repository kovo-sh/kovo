/**
 * QA bug hunt 7ffdbe5aa (bug 2): queue-parked-redispatch.mts validated EVERY `.queue-parked/<pid>.json` entry before the
 * dead-pid prune and the stream filter, so one legacy `{ pid, streams }` entry (pre-804c16c7d: no waitsOn / parkedAt)
 * threw and wedged every stale_tip wait of every stream. Now a dead pid (from the file name) is pruned unread and an
 * entry of another stream is ignored. Post-merge review pmr-674c1670ea35: a LIVE entry naming the stream (or whose
 * streams cannot be read) that cannot be decoded must still hold the park (fail closed, reported once as
 * QUEUE_PARKED_ENTRY_UNDECODABLE), never be skipped into a stale_tip reap. Real git repo + temp KOVO_STATE_DIR.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { waitForQueuePreconditions } from '../scripts/lib/kovo-dispatch-lease-queue.mts'
import { repairClaimPath } from '../scripts/lib/kovo-dispatch-repair-claim.mts'
import { dagRunsDir } from '../scripts/lib/kovo-dispatch-dag-inbox.mts'
import {
  parkedRedispatchPid,
  registerParkedRedispatch,
} from '../scripts/lib/queue-parked-redispatch.mts'
import { spawnDisposable } from './helpers/disposable.ts'

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
const deadPid = () => spawnSync(process.execPath, ['-e', '0']).pid!
const count = (lines: string[], re: RegExp) => lines.filter(l => re.test(l)).length

/** main + `agents/up` merged into main; the stream's last recorded claim holder is dead. */
function fixture() {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-parked-legacy-')))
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
  const runs = dagRunsDir(env)
  const parked = join(runs, '.queue-parked')
  mkdirSync(parked, { recursive: true })
  const put = (name: string, body: string) => {
    writeFileSync(join(parked, name), body)
    return join(parked, name)
  }
  return { repo, env, runs, put }
}
type Fx = ReturnType<typeof fixture>

const wait = (fx: Fx, lines: string[], maxWaitSec = 0) =>
  waitForQueuePreconditions({
    registeredAt: new Date(Date.now() + 3_600_000).toISOString(),
    afterBranches: ['up'],
    waitLeases: false,
    requestedFiles: [],
    stateDir: fx.runs,
    repoDir: fx.repo,
    pollMs: 20,
    maxWaitSec,
    log: l => lines.push(l),
    exclusive: false,
    claim: { kind: 'none' },
    landingRecords: async () => [],
    env: fx.env,
  })

describe('legacy / malformed parked re-dispatch entries fail closed without wedging other streams', () => {
  it('a live legacy entry naming the stream holds the stale_tip park (pmr-674c1670ea35)', async () => {
    const fx = fixture()
    const legacy = fx.put(
      `${process.ppid}.json`,
      JSON.stringify({ pid: process.ppid, streams: ['agents/up'] }),
    )
    const dead = deadPid()
    const deadLegacy = fx.put(`${dead}.json`, JSON.stringify({ pid: dead, streams: ['agents/up'] }))
    const lines: string[] = []
    const r = await wait(fx, lines)
    assert.equal(r.ok, false, lines.join('\n'))
    assert.match(
      lines.join('\n'),
      new RegExp(`branch:up\\(stale_tip:queued-redispatch:pid=${process.ppid}\\)`),
    )
    assert.equal(count(lines, /QUEUE_LOCK_REAPED/), 0, lines.join('\n'))
    assert.equal(
      count(lines, new RegExp(`QUEUE_PARKED_ENTRY_UNDECODABLE file=${legacy} `)),
      1,
      lines.join('\n'),
    )
    assert.equal(existsSync(deadLegacy), false, 'a dead pid entry is pruned before it is parsed')
    assert.equal(count(lines, new RegExp(`file=${deadLegacy}`)), 0)
  })

  it('every undecodable live entry holds; a non-<pid>.json name is reported only', () => {
    const cases: [string, string][] = [
      ['unparseable', '{not json'],
      ['no streams list', JSON.stringify({ pid: 0 })],
      [
        'pid mismatch',
        JSON.stringify({ pid: 1, streams: ['agents/up'], waitsOn: [], parkedAt: 1 }),
      ],
      ['legacy', JSON.stringify({ streams: ['agents/up'] })],
    ]
    for (const [label, body] of cases) {
      const fx = fixture()
      const pid = 4242
      fx.put(
        `${pid}.json`,
        body.replace('"pid":0', `"pid":${pid}`).replace('{"streams"', `{"pid":${pid},"streams"`),
      )
      fx.put('not-a-pid.json', '{}')
      const reported: string[] = []
      const opts = {
        selfPid: 1,
        isPidAlive: () => true,
        onUndecodable: (f: string) => reported.push(f),
      }
      assert.equal(parkedRedispatchPid(fx.runs, 'up', opts), pid, label)
      assert.equal(reported.length, 2, `${label}: ${reported.join(',')}`)
      // A mutual-park waiter cannot out-rank an undecodable entry: it still holds.
      registerParkedRedispatch(fx.runs, {
        pid: 1,
        streams: ['agents/up'],
        waitsOn: ['up'],
        parkedAt: 0,
      })
      assert.equal(parkedRedispatchPid(fx.runs, 'up', opts), pid, `${label} vs mutual waiter`)
      // Only the not-a-pid file remains once the holder's pid is dead.
      const none = { ...opts, isPidAlive: (p: number) => p !== pid }
      assert.equal(parkedRedispatchPid(fx.runs, 'up', none), null, `${label} after exit`)
    }
  })

  it('a legacy entry of another stream is ignored silently; a valid live entry of the stream still holds', async t => {
    const fx = fixture()
    const { child } = spawnDisposable(t, process.execPath, ['-e', 'setInterval(() => {}, 1000)'], {
      stdio: 'ignore',
    })
    const live = child.pid!
    fx.put(`${process.ppid}.json`, JSON.stringify({ pid: process.ppid, streams: ['agents/other'] }))
    const held = registerParkedRedispatch(fx.runs, {
      pid: live,
      streams: ['agents/up'],
      waitsOn: [],
      parkedAt: 1,
    })
    const lines: string[] = []
    const r = await wait(fx, lines)
    assert.equal(r.ok, false, lines.join('\n'))
    assert.match(
      lines.join('\n'),
      new RegExp(`branch:up\\(stale_tip:queued-redispatch:pid=${live}\\)`),
    )
    assert.equal(count(lines, /QUEUE_PARKED_ENTRY_UNDECODABLE/), 0, lines.join('\n'))
    const reported: string[] = []
    const opts = {
      selfPid: process.pid,
      isPidAlive: () => true,
      onUndecodable: (f: string) => reported.push(f),
    }
    assert.equal(parkedRedispatchPid(fx.runs, 'other', opts), process.ppid)
    assert.equal(reported.length, 1, 'the legacy row is reported for the stream it names')
    held.release()
  })
})
