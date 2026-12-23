/**
 * The one owner-judging reader of JSON state records (scripts/lib/state-record-read.mts; QA bug-hunt 36a0da537) and
 * every reader routed through it: a torn or zero-length record reads as `unreadable` (never a throw), its writer is
 * judged boot-safe (dead: pruned / rewritten, live: holds, none: fail closed). The queue claims and the subsystem lock
 * prune a dead writer's torn record and keep a live one's, housekeeping keeps only a torn dispatch-job record's own
 * branch, the liveness tick rewrites a torn record, and a torn fast-lane wait marker parks no train. Housekeeping and
 * the liveness tick run as real processes. (The bug-hunt proof suites for items 1 and 2 live here: the pure-tooling
 * fast-test population is at its cap, static-invariants/fast-tests-product-boundary.mts.)
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import fs from 'node:fs'
import { createHash } from 'node:crypto'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { renameDurable, writeFileAtomic, writeFileDurable } from '../scripts/lib/atomic-write.mts'
import { bootIdentity, ownerAlive } from '../scripts/lib/boot-safe-lock.mts'
import {
  type QueueReservation,
  queueClaimBlocker,
  tryQueueClaim,
} from '../scripts/lib/kovo-dispatch-queue-claim.mts'
import { readFastLaneWait } from '../scripts/lib/merge-train-fast-lane-wait.mts'
import { judgeUnreadableOwner, readStateRecord } from '../scripts/lib/state-record-read.mts'
import { acquireSubsystemLock, transferSubsystemLock } from '../scripts/lib/subsystem-bot-lock.mts'
import { readLivenessStatus } from '../scripts/merge-train-liveness.mts'

const ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const LINUX = existsSync('/proc/sys/kernel/random/boot_id')
const onLinux = { skip: LINUX ? false : 'needs /proc boot_id + pid start times' }

function scratch(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-state-record-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

let gone: number | undefined
const deadPid = (): number =>
  (gone ??= Number(
    spawnSync(process.execPath, ['-e', 'console.log(process.pid)'], { encoding: 'utf8' }).stdout,
  ))
const livePid = () => process.ppid // the `node --test` runner: alive throughout

const decodePid = (v: unknown) =>
  typeof (v as { pid?: unknown })?.pid === 'number' ? (v as { pid: number }) : null

test('readStateRecord: absent, empty, torn, malformed and parsed records are typed, never thrown', t => {
  const dir = scratch(t)
  const at = (name: string, text: string | null) => {
    const file = join(dir, name)
    if (text !== null) writeFileSync(file, text)
    return readStateRecord(file, decodePid)
  }
  assert.deepEqual(at('missing.json', null), { kind: 'absent' })
  assert.deepEqual(at('empty.json', ''), { kind: 'unreadable', why: 'empty', text: '' })
  const torn = at('torn.json', '{"pid":4')
  assert.equal(torn.kind, 'unreadable')
  assert.match(torn.kind === 'unreadable' ? torn.why : '', /^torn: /)
  assert.deepEqual(at('off.json', '{"x":1}'), {
    kind: 'unreadable',
    why: 'malformed',
    text: '{"x":1}',
  })
  assert.deepEqual(at('ok.json', '{"pid":7}'), {
    kind: 'parsed',
    value: { pid: 7 },
    text: '{"pid":7}',
  })
  mkdirSync(join(dir, 'a-dir.json'))
  assert.deepEqual(at('a-dir.json', null), { kind: 'unreadable', why: 'not a file', text: null })
})

test(
  'judgeUnreadableOwner: the record text first, then the hint; no writer is unjudgeable',
  onLinux,
  () => {
    const none = { kind: 'none' } as const
    const salvage = (pid: number, owner: object | null) => JSON.stringify({ pid, owner })
    const live = livePid()
    const judge = (text: string | null, hint: Parameters<typeof judgeUnreadableOwner>[1]) =>
      judgeUnreadableOwner(text, hint, ownerAlive)
    assert.deepEqual(judge(salvage(live, bootIdentity(live)), none), {
      kind: 'live',
      source: 'record',
    })
    const rebooted = { ...bootIdentity(live), bootId: 'old-boot' }
    assert.deepEqual(judge(salvage(live, rebooted), none), { kind: 'dead', source: 'record' })
    assert.deepEqual(judge('', { kind: 'file-name', pid: deadPid() }), {
      kind: 'dead',
      source: 'file-name',
    })
    assert.deepEqual(judge('{', { kind: 'file-name', pid: live }), {
      kind: 'live',
      source: 'file-name',
    })
    const caller = { kind: 'caller', pid: live, owner: bootIdentity(live) } as const
    assert.deepEqual(judge('', caller), { kind: 'live', source: 'caller' })
    assert.deepEqual(judge('', { ...caller, owner: rebooted }), { kind: 'dead', source: 'caller' })
    assert.deepEqual(judge('', none), { kind: 'unjudgeable' })
    assert.deepEqual(judge(null, none), { kind: 'unjudgeable' })
  },
)

// ------------------------------------------------------------------------------------- queue claims (P1, item 1)
// A torn or zero-length `.queue-claims/<pid>.<key>.json` used to throw out of `firstCollision` before the dead-pid
// prune, so every later claim check threw for good: a dead writer (the pid its file name embeds) is now pruned, a live
// one still blocks, and a record naming no writer blocks (fail closed).

const mine: QueueReservation = {
  streams: ['s-mine'],
  files: ['a.ts'],
  exclusive: true,
  key: 'dispatch',
}
const deps = {
  pid: process.pid,
  isPidAlive: ownerAlive,
  overlap: (a: string, b: string) => a === b,
}

function claims(t: TestContext): { state: string; dir: string } {
  const state = scratch(t)
  const dir = join(state, '.queue-claims')
  mkdirSync(dir)
  return { state, dir }
}

for (const [label, text] of [
  ['zero-length', ''],
  ['torn', '{"pid":'],
] as const)
  test(`a ${label} reservation of a dead writer is pruned and the claim goes through`, t => {
    const { state, dir } = claims(t)
    const file = join(dir, `${deadPid()}.dispatch.json`)
    writeFileSync(file, text)
    assert.equal(queueClaimBlocker(state, mine, deps), null)
    assert.equal(existsSync(file), false, 'the abandoned record is pruned')
    writeFileSync(file, text)
    const claim = tryQueueClaim(state, mine, deps)
    assert.equal(claim.kind, 'claimed')
    if (claim.kind === 'claimed') claim.release()
  })

test('a torn reservation of a live writer still blocks, and is kept', t => {
  const { state, dir } = claims(t)
  const file = join(dir, `${process.ppid}.dispatch.json`) // the live `node --test` runner
  writeFileSync(file, '')
  const why = queueClaimBlocker(state, mine, deps)
  assert.match(why ?? '', /^claim:\d+\.dispatch\.json\(unreadable:empty\)$/)
  const claim = tryQueueClaim(state, mine, deps)
  assert.equal(claim.kind, 'blocked')
  assert.ok(existsSync(file))
})

test('a torn reservation naming no writer blocks (fail closed), never throws', t => {
  const { state, dir } = claims(t)
  writeFileSync(join(dir, 'stray.json'), '{')
  assert.match(queueClaimBlocker(state, mine, deps) ?? '', /^claim:stray\.json\(unjudgeable:torn/)
})

test("a torn record under this process's own pid is never its live claim: pruned", t => {
  const { state, dir } = claims(t)
  const file = join(dir, `${process.pid}.n1.json`)
  writeFileSync(file, '')
  assert.equal(queueClaimBlocker(state, mine, deps), null)
  assert.equal(existsSync(file), false)
})

// ------------------------------------------------------------------------------------- subsystem lock (P1, item 2)
// `liveHolder` parsed every ticket before judging the holder's owner, so a torn `t-*.json` under a DEAD holder threw
// on every read and the key was never reclaimed (post-merge-p0-subsystem-lock.mts: a permanent lock_unreadable hold).

const LOCK_FILES = ['scripts/lib/widget-core.mts']

const lockDir = scratch

const take = (dir: string, owner: string, pid: number) =>
  acquireSubsystemLock({
    owner,
    botKind: 'test',
    files: LOCK_FILES,
    ticketId: owner,
    pid,
    ttlMs: null,
    lockDir: dir,
  })

/** Overwrite every `<name>` file (glob `t-*.json` or `holder.json`) of every key dir with `text`. */
function garble(dir: string, match: (name: string) => boolean, text: string): number {
  let n = 0
  for (const key of readdirSync(dir).filter(k => k.startsWith('k-')))
    for (const name of readdirSync(join(dir, key)).filter(match)) {
      writeFileSync(join(dir, key, name), text)
      n++
    }
  return n
}
const isTicket = (name: string) => name.startsWith('t-')

for (const [label, text] of [
  ['zero-length', ''],
  ['torn', '{"ticketId":"x",'],
] as const)
  test(`a ${label} ticket under a dead holder is reclaimed: the next owner acquires`, t => {
    const dir = lockDir(t)
    assert.equal(take(dir, 'bot-dead', deadPid()).ok, true)
    assert.ok(garble(dir, isTicket, text) > 0)
    const next = take(dir, 'bot-next', process.pid)
    assert.equal(next.ok, true, JSON.stringify(next))
  })

test('a torn ticket under a live holder still holds the key', t => {
  const dir = lockDir(t)
  assert.equal(take(dir, 'bot-live', process.ppid).ok, true) // the live `node --test` runner
  assert.ok(garble(dir, isTicket, '') > 0)
  const next = take(dir, 'bot-next', process.pid)
  assert.equal(next.ok, false)
  if (!next.ok) assert.equal(next.holder.owner, 'bot-live')
})

test('a torn holder naming no owner fails closed (throws), never reads as free', t => {
  const dir = lockDir(t)
  assert.equal(take(dir, 'bot-dead', deadPid()).ok, true)
  assert.ok(garble(dir, name => name === 'holder.json', '') > 0)
  for (const key of readdirSync(dir).filter(k => k.startsWith('k-')))
    for (const name of readdirSync(join(dir, key)).filter(n => n.startsWith('o-')))
      rmSync(join(dir, key, name)) // no owner marker either (a key dir from before markers)
  assert.throws(
    () => take(dir, 'bot-next', process.pid),
    /unreadable subsystem lock holder \(empty; owner unjudgeable\)/,
  )
})

// A torn holder.json is judged by the owner marker published beside it (`o-<base64url {pid, boot}>`): a file name a
// crash cannot tear. Dead marker owner = reclaimed, live = holds, no / undecodable marker = fails closed.

const keyDirs = (dir: string) =>
  readdirSync(dir)
    .filter(name => name.startsWith('k-'))
    .map(name => join(dir, name))
const markers = (key: string) => readdirSync(key).filter(name => name.startsWith('o-'))
const markerPid = (name: string): number =>
  (JSON.parse(Buffer.from(name.slice(2), 'base64url').toString('utf8')) as { pid: number }).pid
const tearHolders = (dir: string) =>
  assert.ok(garble(dir, name => name === 'holder.json', '{"key":"file:scr') > 0)

test('every published key dir carries one owner marker naming the holder pid', t => {
  const dir = lockDir(t)
  assert.equal(take(dir, 'bot-a', livePid()).ok, true)
  for (const key of keyDirs(dir)) assert.deepEqual(markers(key).map(markerPid), [livePid()])
})

test('a torn holder whose marker owner is dead is reclaimed: the next owner acquires', t => {
  const dir = lockDir(t)
  assert.equal(take(dir, 'bot-dead', deadPid()).ok, true)
  tearHolders(dir)
  const next = take(dir, 'bot-next', process.pid)
  assert.equal(next.ok, true, JSON.stringify(next))
  if (next.ok) next.release()
})

test('a hand-torn holder.json beside a dead-owner marker is reclaimed (no lock writer involved)', t => {
  const dir = lockDir(t)
  const key = join(
    dir,
    `k-${createHash('sha256').update(`file:${LOCK_FILES[0]}`).digest('hex').slice(0, 32)}`,
  )
  mkdirSync(key, { recursive: true })
  writeFileSync(join(key, 'holder.json'), '{"key":"file:scr')
  const owner = Buffer.from(JSON.stringify({ pid: deadPid(), boot: null })).toString('base64url')
  writeFileSync(join(key, `o-${owner}`), '')
  const next = take(dir, 'bot-next', process.pid)
  assert.equal(next.ok, true, JSON.stringify(next))
})

test('a torn holder whose marker owner is live holds: throws, never reclaimed', t => {
  const dir = lockDir(t)
  assert.equal(take(dir, 'bot-live', livePid()).ok, true)
  tearHolders(dir)
  assert.throws(
    () => take(dir, 'bot-next', process.pid),
    /unreadable subsystem lock holder \(torn: .*; owner live\)/,
  )
  for (const key of keyDirs(dir)) assert.ok(existsSync(join(key, 'holder.json')))
})

test('a torn holder with an undecodable marker beside a dead one fails closed', t => {
  const dir = lockDir(t)
  assert.equal(take(dir, 'bot-dead', deadPid()).ok, true)
  tearHolders(dir)
  for (const key of keyDirs(dir)) writeFileSync(join(key, 'o-not-an-owner'), '')
  assert.throws(() => take(dir, 'bot-next', process.pid), /owner unjudgeable/)
})

test('transfer moves the marker: a torn holder is judged by the pid it was handed to', t => {
  const toDead = lockDir(t)
  const held = take(toDead, 'bot-a', process.pid)
  assert.ok(held.ok)
  const handed = { lockDir: toDead, keys: held.keys, owner: 'bot-a', from: process.pid }
  assert.equal(transferSubsystemLock({ ...handed, to: deadPid() }), true)
  for (const key of keyDirs(toDead)) assert.deepEqual(markers(key).map(markerPid), [deadPid()])
  tearHolders(toDead)
  assert.equal(take(toDead, 'bot-next', process.pid).ok, true, 'handed to a dead worker: reclaimed')

  const toLive = lockDir(t)
  const live = take(toLive, 'bot-a', deadPid())
  assert.ok(live.ok)
  const back = { lockDir: toLive, keys: live.keys, owner: 'bot-a', from: deadPid() }
  assert.equal(transferSubsystemLock({ ...back, to: livePid() }), true)
  tearHolders(toLive)
  assert.throws(() => take(toLive, 'bot-next', process.pid), /owner live/)
})

// QA 53303ca53: transfer is check-then-act. Fault injection at the fs edge: right after transfer's re-read of
// holder.json proves the generation ours, a reclaim retires the key dir and another owner publishes a fresh one at the
// same path. Nothing transfer writes may land in that foreign directory (no holder overwrite, no live `to` marker).
test('a key dir replaced right after the transfer re-read stays untouched: transfer fails closed', t => {
  const dir = lockDir(t)
  const held = take(dir, 'bot-a', process.pid)
  assert.ok(held.ok)
  const [key] = keyDirs(dir)
  const holderPath = join(key!, 'holder.json')
  const foreignText = '{"foreign":true}\n'
  const foreignMarker = `o-${Buffer.from(JSON.stringify({ pid: livePid(), boot: null })).toString('base64url')}`
  const real = fs.readFileSync
  let reads = 0
  const swapAfterReRead = ((...args: Parameters<typeof real>) => {
    const out = real(...args)
    if (args[0] === holderPath && ++reads === 2) {
      fs.renameSync(key!, join(dir, '.tomb-test')) // a concurrent reclaim retired our generation
      mkdirSync(key!) // ... and acquireKey published a fresh one at the same path
      writeFileSync(holderPath, foreignText)
      writeFileSync(join(key!, foreignMarker), '')
    }
    return out
  }) as typeof real
  fs.readFileSync = swapAfterReRead
  syncBuiltinESMExports()
  let moved: boolean
  try {
    // Handed to a live pid: a stray `to` marker in the foreign dir would make its torn holder hold.
    moved = transferSubsystemLock({
      lockDir: dir,
      keys: held.keys,
      owner: 'bot-a',
      from: process.pid,
      to: livePid(),
    })
  } finally {
    fs.readFileSync = real
    syncBuiltinESMExports()
  }
  assert.equal(reads >= 2, true, 'the injected swap ran')
  assert.equal(moved, false)
  assert.equal(readFileSync(holderPath, 'utf8'), foreignText)
  assert.deepEqual(readdirSync(key!).sort(), ['holder.json', foreignMarker].sort())
})

// ------------------------------------------------------------------------------------- atomic-write (durable publish)

test('writeFileAtomic replaces the file with the exact mode and leaves no temp file', t => {
  const dir = scratch(t)
  const file = join(dir, 'nested', 'state.json')
  writeFileAtomic(file, 'one\n')
  writeFileAtomic(file, 'two\n', 0o640)
  assert.equal(readFileSync(file, 'utf8'), 'two\n')
  assert.equal(statSync(file).mode & 0o777, 0o640)
  assert.deepEqual(readdirSync(join(dir, 'nested')), ['state.json'])
})

test('writeFileDurable is exclusive; renameDurable publishes a staged dir whole and never replaces a populated one', t => {
  const dir = scratch(t)
  const stage = join(dir, '.new')
  mkdirSync(stage)
  writeFileDurable(join(stage, 'holder.json'), '{}\n')
  assert.throws(() => writeFileDurable(join(stage, 'holder.json'), 'x'), { code: 'EEXIST' })
  renameDurable(stage, join(dir, 'k-1'))
  assert.deepEqual(readdirSync(join(dir, 'k-1')), ['holder.json'])
  const again = join(dir, '.again')
  mkdirSync(again)
  writeFileDurable(join(again, 'holder.json'), '{"other":1}\n')
  assert.throws(
    () => renameDurable(again, join(dir, 'k-1')),
    (err: NodeJS.ErrnoException) => ['ENOTEMPTY', 'EEXIST'].includes(err.code ?? ''),
  )
  assert.equal(readFileSync(join(dir, 'k-1', 'holder.json'), 'utf8'), '{}\n')
})

// ------------------------------------------------------------------------------------- housekeeping (real process)

function git(cwd: string, args: string[]): void {
  const env = { ...process.env, GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null' }
  const when = `@${Math.floor(Date.now() / 1000) - 3 * 86_400} +0000`
  Object.assign(env, { GIT_AUTHOR_DATE: when, GIT_COMMITTER_DATE: when })
  const r = spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
    cwd,
    env,
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
}

/** A repo whose `agents/<stream>` branches are all merged and idle, plus one dispatch-job record per stream. */
function housekeepingFixture(t: TestContext, jobs: Record<string, string>) {
  const root = scratch(t)
  const repo = join(root, 'repo')
  const state = join(root, 'state')
  mkdirSync(repo)
  mkdirSync(join(state, 'dispatch-jobs'), { recursive: true })
  git(repo, ['init', '-q', '-b', 'main'])
  git(repo, ['commit', '-q', '--allow-empty', '-m', 'base'])
  git(repo, ['update-ref', 'refs/remotes/origin/main', 'HEAD'])
  git(repo, ['branch', 'agents/bystander'])
  for (const [stream, text] of Object.entries(jobs)) {
    git(repo, ['branch', `agents/${stream}`])
    writeFileSync(join(state, 'dispatch-jobs', `${stream}.json`), text)
  }
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
  }
  delete env.KOVO_DISPATCH_LOG_DIR
  delete env.KOVO_WORKTREES_DIR
  const r = spawnSync(
    process.execPath,
    [join(ROOT, 'scripts/kovo-housekeeping.mts'), '--json', '--repo', repo, '--dry-run'],
    {
      env,
      encoding: 'utf8',
    },
  )
  const report = JSON.parse(r.stdout) as {
    errors: string[]
    branches: { plan: { branch: string; action: string; reasons: string[] }[] }
  }
  const of = (stream: string) => report.branches.plan.find(e => e.branch === `agents/${stream}`)
  return { code: r.status, report, of }
}

test(
  'housekeeping: a torn dispatch-job record holds only its own branch; a dead writer holds nothing',
  onLinux,
  t => {
    const malformed = (pid: number) =>
      JSON.stringify({ pid, owner: bootIdentity(pid), state: { kind: 'running' } }) // no branch / worktreePath
    const r = housekeepingFixture(t, {
      'torn-unjudgeable': '',
      'torn-dead': malformed(deadPid()),
      'torn-live': malformed(livePid()),
    })
    assert.equal(r.code, 0, JSON.stringify(r.report.errors))
    assert.deepEqual(r.report.errors, [])
    assert.equal(r.of('bystander')?.action, 'prune', 'one torn record no longer keeps every branch')
    assert.equal(
      r.of('torn-dead')?.action,
      'prune',
      'its dispatcher is dead: the record holds nothing',
    )
    assert.deepEqual(
      r.of('torn-live')?.reasons,
      ['live-holder'],
      'a live dispatcher still holds its branch',
    )
    assert.deepEqual(
      r.of('torn-unjudgeable')?.reasons,
      ['live-holder'],
      'no owner to judge: fail closed for it',
    )
  },
)

// ------------------------------------------------------------------------------------- liveness tick (real process)

test('liveness: a torn tick record is read as absent and rewritten by the next tick', t => {
  const root = scratch(t)
  const repo = join(root, 'repo')
  const state = join(root, 'state')
  mkdirSync(state)
  assert.equal(spawnSync('git', ['init', '-q', repo]).status, 0)
  const record = join(state, 'merge-train-liveness.json')
  writeFileSync(record, '{"v":1,"at":')
  assert.equal(readLivenessStatus(state).kind, 'unreadable', '--status surfaces the torn record')
  const env = {
    ...process.env,
    HOME: root,
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_TMPDIR: join(root, 'tmp'),
  }
  const r = spawnSync(
    process.execPath,
    [join(ROOT, 'scripts/merge-train-liveness.mts'), '--repo', repo, '--json'],
    {
      env,
      encoding: 'utf8',
    },
  )
  assert.equal(r.status, 0, r.stdout + r.stderr)
  assert.match(r.stdout + r.stderr, /MERGE_TRAIN_LIVENESS_RECORD_UNREADABLE/)
  const status = readLivenessStatus(state)
  assert.equal(status.kind, 'ok', readFileSync(record, 'utf8'))
  if (status.kind === 'ok') assert.equal(status.record.state, 'idle_queue')
})

// ------------------------------------------------------------------------------------- fast-lane wait marker

test('fast-lane wait: a torn marker is no live wait (the train is never parked by it)', t => {
  const dir = scratch(t)
  writeFileSync(join(dir, 'fast-lane-wait.json'), '')
  assert.equal(readFastLaneWait(dir), null)
  writeFileSync(
    join(dir, 'fast-lane-wait.json'),
    '{"schema":"kovo.merge-train.fast-lane-wait/v1","pid":',
  )
  assert.equal(readFastLaneWait(dir), null)
})
