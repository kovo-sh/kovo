/**
 * Merge-train liveness watchdog (real process): the merge-lock holder is judged by the boot-safe `ownerAlive` probe.
 * A holder whose `owner.json` PID is alive but now names another process (a recycled PID: another start time, or
 * another boot) is no holder, so live tickets read `no_holder`; the same PID with its true identity reads
 * `progressing`. Live tickets whose lock owner is dead read `no_holder` for one tick (a batch boundary), then
 * `orphaned_queue`: unhealthy, so the ledger row, streak and backlog escalation fire. Every case spawns
 * `scripts/merge-train-liveness.mts` end to end against a sandboxed git repo + state dir.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { bootIdentity, type BootIdentity } from '../scripts/lib/boot-safe-lock.mts'
import { livenessStatusLine, readLivenessStatus } from '../scripts/merge-train-liveness.mts'

const ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const SCRIPT = join(ROOT, 'scripts/merge-train-liveness.mts')
const LINUX_PROC = existsSync('/proc/self/stat') && existsSync('/proc/sys/kernel/random/boot_id')

interface Sandbox {
  readonly repo: string
  readonly state: string
  readonly env: NodeJS.ProcessEnv
}

function sandbox(t: { after: (fn: () => void) => void }, owner: object): Sandbox {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-liveness-holder-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  const state = join(dir, 'state')
  mkdirSync(repo)
  mkdirSync(state)
  const init = spawnSync('git', ['init', '-q', repo], { encoding: 'utf8' })
  assert.equal(init.status, 0, init.stderr)
  const lock = join(repo, '.git', 'kovo-dispatch-merge.lock')
  mkdirSync(lock)
  writeFileSync(join(lock, 'owner.json'), JSON.stringify(owner))
  const ticket = {
    branch: 'agents/a',
    sha: 'f'.repeat(40),
    state: 'queued',
    enqueuedAt: new Date().toISOString(),
  }
  writeFileSync(
    join(state, 'merge-train-queue.json'),
    JSON.stringify({ schema: 'kovo.merge-train-queue/v1', entries: [ticket] }),
  )
  const env = {
    ...process.env,
    HOME: dir,
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_TMPDIR: join(dir, 'tmp'),
  }
  return { repo, state, env }
}

const ownerJson = (pid: number, id: BootIdentity) => ({
  pid,
  host: id.host,
  at: new Date().toISOString(),
  bootId: id.bootId,
  pidStart: id.pidStart,
})

function tick(s: Sandbox) {
  const r = spawnSync(process.execPath, [SCRIPT, '--repo', s.repo, '--json'], {
    env: s.env,
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, r.stdout + r.stderr)
  const out = JSON.parse(r.stdout) as {
    state: { kind: string; holderPid?: number }
    record: { state: string; holderPid: number | null; streak: number; backlog: string | null }
  }
  // The persisted tick is what `merge-queue-daemon.mjs --status` reads back.
  const status = readLivenessStatus(s.state)
  assert.ok(status.kind === 'ok', livenessStatusLine(status))
  assert.deepEqual(status.record, out.record)
  assert.match(livenessStatusLine(status), new RegExp(`state=${out.state.kind} `))
  return out
}

test(
  'real process: a recycled-PID merge-lock holder (other start time) is no holder',
  { skip: !LINUX_PROC },
  t => {
    const id = bootIdentity(process.pid)
    assert.ok(id.pidStart !== null)
    const recycled = { ...id, pidStart: String(Number(id.pidStart) + 1) }
    const out = tick(sandbox(t, ownerJson(process.pid, recycled)))
    assert.equal(out.state.kind, 'no_holder')
    assert.equal(out.record.holderPid, null)
  },
)

test(
  'real process: a merge-lock holder from another boot of this host is no holder',
  { skip: !LINUX_PROC },
  t => {
    const id = bootIdentity(process.pid)
    const otherBoot = { ...id, bootId: '00000000-0000-0000-0000-000000000000' }
    const out = tick(sandbox(t, ownerJson(process.pid, otherBoot)))
    assert.equal(out.state.kind, 'no_holder')
    assert.equal(out.record.holderPid, null)
  },
)

test(
  'real process: the same live PID with its true boot identity is a progressing holder',
  { skip: !LINUX_PROC },
  t => {
    const out = tick(sandbox(t, ownerJson(process.pid, bootIdentity(process.pid))))
    assert.equal(out.state.kind, 'progressing')
    assert.equal(out.record.holderPid, process.pid)
  },
)

test(
  'real process: live tickets whose merge-lock owner pid is dead escalate (ledger row, streak, backlog), never stay no_holder',
  { skip: !LINUX_PROC },
  t => {
    const dead = spawnSync(process.execPath, ['-e', 'process.stdout.write(String(process.pid))'], {
      encoding: 'utf8',
    })
    const deadPid = Number(dead.stdout)
    assert.ok(deadPid > 0, dead.stderr)
    const s = sandbox(t, ownerJson(deadPid, bootIdentity(process.pid)))
    const ticks = [tick(s), tick(s), tick(s), tick(s)]
    assert.deepEqual(
      ticks.map(o => [o.state.kind, o.record.streak]),
      [
        ['no_holder', 0], // one tick with no holder is a batch boundary
        ['orphaned_queue', 1],
        ['orphaned_queue', 2],
        ['orphaned_queue', 3],
      ],
    )
    const ledger = readFileSync(join(s.state, 'dispatch-rejections.jsonl'), 'utf8')
      .split('\n')
      .filter(Boolean)
      .map(l => JSON.parse(l) as { reason: string; ownerPid: number })
    assert.deepEqual(
      ledger.map(r => [r.reason, r.ownerPid]),
      [['train_orphaned', deadPid]], // one row per episode
    )
    const backlog = ticks[3]!.record.backlog
    assert.ok(backlog, 'the third consecutive unhealthy tick files the backlog row')
    assert.match(readFileSync(join(s.state, 'coord-backlog.jsonl'), 'utf8'), /orphaned_queue/)
  },
)
