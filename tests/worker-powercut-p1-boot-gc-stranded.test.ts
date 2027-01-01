/**
 * Power-cut recovery P1, in process: G1 (a post-start ssh 255 from a node that rebooted under the job, or whose job
 * owner died without an exit record, is `node_lost` exit 75), G5 (an offline node is a transient `offline` wait, never
 * a permanent `requires_<cap>`), G7 (the stranded-bundle ledger + recovery decisions), and G9 for the four pid holders
 * that used to probe a bare `kill(pid, 0)` (QA fdafcba4b: a reused pid counts as dead, a matching boot-safe owner
 * identity as live, a pre-identity bare-pid record keeps the pid probe; QA c5f18ef02: a claim naming our own pid
 * with a dead holder's identity is restamped with ours on acquire, never kept on the pid match alone). The real remote scripts,
 * the detached GC (G6) and `remote-exec` end to end run in tests/worker-powercut-p1-real-process.test.ts.
 */
import assert from 'node:assert/strict'
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import {
  classifyPostStartIdentity,
  parseBootId,
  parseNodeIdentity,
} from '../scripts/lib/node-boot-identity.mts'
import { type BootIdentity, bootIdentity, ownerAlive } from '../scripts/lib/boot-safe-lock.mts'
import { currentBootId } from '../scripts/lib/file-lock.mts'
import { tryQueueClaim } from '../scripts/lib/kovo-dispatch-queue-claim.mts'
import { type ParkRow, reconcile, replay } from '../scripts/lib/merge-train-pressure-ledger.mts'
import { acquirePidLock, readLivePidLockHolder } from '../scripts/lib/pid-claim.mts'
import type { ExecResult } from '../scripts/lib/pool-remote-run.mts'
import { acquireSweepLock, releaseSweepLock } from '../scripts/lib/post-merge-full-sweep-lock.mts'
import { attributePostStartExit } from '../scripts/lib/remote-job-launch.mts'
import {
  pendingStrandedBundles,
  recoverStrandedBundles,
  strandedLedgerPath,
} from '../scripts/lib/remote-stranded-bundles.mts'

type Row = Record<string, unknown>
type Decision = { action: string; reason?: string; rejected?: { node: string; reason: string }[] }
const { selectNode } = (await import('../scripts/pool-scheduler.mjs' as string)) as {
  selectNode: (nodes: Row[], job: string, inflight: Row, opts: Row) => Decision
}

const NODE = 'kovo-test-a'
const BOOT = currentBootId() ?? assert.fail('this host has no readable boot id')
const OTHER_BOOT = '00000000-1111-2222-3333-444444444444'
const SHA = 'a'.repeat(40)
const stream = (code: number | null) => ({ code, error: undefined, stdinError: undefined }) as never
const identity = (boot: string, owner: string, exit: string) =>
  `__KOVO_NODE_IDENTITY__=${boot} ${owner} ${exit}\n`

// --- G1 --------------------------------------------------------------------------------------------------------

test('G1: a node that answers with a NEW boot id after a post-start ssh 255 is node_lost (exit 75)', async () => {
  let probes = 0
  const rebooted = async () => (probes++, { code: 0, stdout: identity(OTHER_BOOT, 'gone', 'gone') })
  const lost = await attributePostStartExit(stream(255), true, NODE, rebooted, BOOT)
  assert.equal(lost.kind, 'node_lost')
  assert.equal(lost.kind === 'node_lost' && lost.exitCode, 75)
  assert.match(lost.kind === 'node_lost' ? lost.detail : '', /kovo-test-a rebooted \(boot_id /)
  // The same answer on the same boot (the trap removed REMOTE_TMP) leaves the job's own 255 standing.
  const same = async () => ({ code: 0, stdout: identity(BOOT, 'gone', 'gone') })
  assert.deepEqual(await attributePostStartExit(stream(255), true, NODE, same, BOOT), {
    kind: 'job_exit',
  })
  // Unreachable stays node_lost; a non-255 exit and a not-started run are never probed.
  const down = async () => ({ code: null, stdout: '', error: 'timeout' })
  const unreachable = await attributePostStartExit(stream(255), true, NODE, down, BOOT)
  assert.match(
    unreachable.kind === 'node_lost' ? unreachable.detail : '',
    /unreachable on re-probe \(timeout\)/,
  )
  assert.deepEqual(await attributePostStartExit(stream(1), true, NODE, rebooted, BOOT), {
    kind: 'job_exit',
  })
  assert.deepEqual(await attributePostStartExit(stream(255), false, NODE, rebooted, BOOT), {
    kind: 'job_exit',
  })
  assert.equal(probes, 1)
})

test('G1: a dead owner without an exit record is node_lost; an exit record or a live owner leaves the job exit', () => {
  const id = (owner: string, exit: string, boot = BOOT) =>
    parseNodeIdentity(identity(boot, owner, exit))
  assert.deepEqual(classifyPostStartIdentity(BOOT, id('dead', 'none')), {
    kind: 'node_lost',
    why: 'job owner pid dead with no exit record',
  })
  assert.equal(classifyPostStartIdentity(BOOT, id('dead', 'rc:255')).kind, 'job_exit')
  assert.equal(classifyPostStartIdentity(BOOT, id('alive', 'none')).kind, 'job_exit')
  assert.equal(classifyPostStartIdentity(BOOT, id('none', 'none')).kind, 'job_exit')
  // No preflight boot id (unreadable at preflight): no reboot claim is possible.
  assert.equal(classifyPostStartIdentity(null, id('gone', 'gone', OTHER_BOOT)).kind, 'job_exit')
  // Unreadable evidence never invents a node loss.
  assert.equal(classifyPostStartIdentity(BOOT, parseNodeIdentity('garbage')).kind, 'job_exit')
  assert.equal(parseNodeIdentity(identity(BOOT, 'zombie', 'none')), null)
  assert.equal(parseNodeIdentity(identity(BOOT, 'dead', 'rc:x')), null)
  assert.equal(parseBootId('none'), null)
  assert.equal(parseBootId(`${BOOT}\n`), BOOT)
})

// --- G5 --------------------------------------------------------------------------------------------------------

const GB = 1024 * 1024
const poolNode = (name: string, over: Row = {}): Row => ({
  name,
  host: name,
  local: false,
  interactive: false,
  online: true,
  load1: 2,
  load5: 2,
  nproc: 32,
  memTotalKb: 128 * GB,
  memAvailKb: 110 * GB,
  hasClaude: true,
  hasDocker: true,
  hasKvm: true,
  heavyProcs: { total: 0 },
  diskAvailGb: 500,
  activeContainers: 0,
  activeEphemeralContainers: 0,
  ...over,
})

test('G5: an offline node is a transient `offline` wait, never a permanent requires_<cap> refusal', () => {
  // A failed probe advertises no capability flags at all.
  const offline = {
    name: 'kvm-node',
    host: 'kvm-node',
    local: false,
    online: false,
    offlineReason: 'timeout',
  }
  const d = selectNode([offline], 'coding-worker', {}, { requiredCap: 'kvm' })
  assert.equal(d.action, 'wait', JSON.stringify(d))
  assert.equal(d.reason, 'nodes_unavailable')
  assert.deepEqual(
    d.rejected?.map(r => r.reason),
    ['offline'],
  )
  // An online node that truly lacks the capability still refuses permanently.
  const noKvm = poolNode('plain', { hasKvm: false })
  const both = selectNode([offline, noKvm], 'coding-worker', {}, { requiredCap: 'kvm' })
  const reasons = Object.fromEntries((both.rejected ?? []).map(r => [r.node, r.reason]))
  assert.deepEqual(reasons, { plain: 'requires_kvm', 'kvm-node': 'offline' })
  assert.equal(both.reason, 'nodes_unavailable')
  // The capable node places as before once it is back online.
  assert.equal(
    selectNode([poolNode('kvm-node'), noKvm], 'coding-worker', {}, { requiredCap: 'kvm' }).action,
    'place',
  )
})

// --- G7 --------------------------------------------------------------------------------------------------------

function ledgerEnv(t: TestContext): NodeJS.ProcessEnv {
  const dir = mkdtempSync(join(tmpdir(), 'powercut-p1-ledger-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return { KOVO_STATE_DIR: join(dir, 'state') }
}

const kept = (runId: string, host = NODE, branch = 'agents/p1') => ({
  runId,
  host,
  remoteTmp: `/srv/tmp/kovo-remote-${runId.slice(-6).padStart(6, 'X')}`,
  branch,
  repoDir: '/repo',
  sha: SHA,
})

/** The row a dispatcher from before `out.json` appends after two failed downloads. */
function recordStrandedBundle(env: NodeJS.ProcessEnv, row: ReturnType<typeof kept>): void {
  mkdirSync(dirname(strandedLedgerPath(env)), { recursive: true })
  const text = JSON.stringify({ kind: 'kept', ...row, at: new Date().toISOString() })
  appendFileSync(strandedLedgerPath(env), `${text}\n`)
}

/** In-process ExecCmd: answers by argv shape, records every call. */
function fakeExec(answer: (cmd: string, args: readonly string[]) => Partial<ExecResult>) {
  const calls: { cmd: string; args: readonly string[] }[] = []
  const exec = async (cmd: string, args: readonly string[]): Promise<ExecResult> => {
    calls.push({ cmd, args })
    return { code: 0, stdout: '', stderr: '', ...answer(cmd, args) }
  }
  return { exec, calls }
}

test('G7: the ledger keeps unresolved rows, skips a torn append, and only resolves the reachable host', async t => {
  const env = ledgerEnv(t)
  recordStrandedBundle(env, kept('run-ff0001'))
  recordStrandedBundle(env, kept('run-park01', NODE, 'agents/moved'))
  recordStrandedBundle(env, kept('run-gone01'))
  recordStrandedBundle(env, kept('run-other1', 'kovo-test-b'))
  appendFileSync(strandedLedgerPath(env), '{"kind":"kept","runId":"torn') // power cut mid-append
  assert.deepEqual(pendingStrandedBundles(env).unreadable, 1)
  assert.equal(pendingStrandedBundles(env).pending.length, 4)

  const { exec, calls } = fakeExec((cmd, args) => {
    const last = String(args.at(-1))
    if (cmd === 'ssh' && last.startsWith('test -f') && last.includes('gone01')) return { code: 1 }
    // The fast-forward fetch of the moved branch is rejected; the park fetch succeeds.
    if (cmd === 'git' && last === 'refs/kovo-out/run-park01:refs/heads/agents/moved')
      return { code: 1, stderr: '! [rejected] (non-fast-forward)' }
    return {}
  })
  const said: string[] = []
  const io = {
    host: NODE,
    repoDir: '/repo',
    localTmp: '/l',
    sshTimeoutMs: 3000,
    sshBin: 'ssh',
    scpBin: 'scp',
  }
  assert.equal(
    await recoverStrandedBundles({ ...io, execCmd: exec, env, say: l => said.push(l) }),
    3,
  )
  const text = said.join('\n')
  assert.match(text, /unreadable row\(s\) skipped/)
  assert.match(
    text,
    /REMOTE_BUNDLE_RECOVERED host=kovo-test-a run=run-ff0001 .* outcome=fetched ref=refs\/heads\/agents\/p1/,
  )
  assert.match(
    text,
    /REMOTE_BUNDLE_RECOVERED host=kovo-test-a run=run-park01 .* outcome=parked ref=refs\/kovo-stranded\/run-park01/,
  )
  assert.match(text, /REMOTE_BUNDLE_GONE host=kovo-test-a run=run-gone01/)
  // The fast-forward fetch never forces; only the park ref (its own namespace) is forced.
  const fetches = calls.filter(c => c.cmd === 'git').map(c => c.args)
  const ff = fetches.find(a => a.at(-1) === 'refs/kovo-out/run-ff0001:refs/heads/agents/p1') ?? []
  assert.ok(!ff.includes('--force'))
  const park = fetches.find(a => String(a.at(-1)).startsWith('+refs/kovo-out/run-park01:')) ?? []
  assert.equal(park.at(-1), '+refs/kovo-out/run-park01:refs/kovo-stranded/run-park01')
  assert.ok(
    !calls.some(c => c.args.some(a => a.includes('other1'))),
    'another host is never touched',
  )
  assert.deepEqual(
    pendingStrandedBundles(env).pending.map(p => p.runId),
    ['run-other1'],
  )
})

test('G7: a node that stops answering mid-recovery leaves every remaining row pending', async t => {
  const env = ledgerEnv(t)
  recordStrandedBundle(env, kept('run-a00001'))
  recordStrandedBundle(env, kept('run-b00001'))
  const { exec, calls } = fakeExec(cmd =>
    cmd === 'ssh' ? { code: 255, stderr: 'Connection timed out' } : {},
  )
  const io = {
    host: NODE,
    repoDir: '/repo',
    localTmp: '/l',
    sshTimeoutMs: 3000,
    sshBin: 'ssh',
    scpBin: 'scp',
  }
  assert.equal(await recoverStrandedBundles({ ...io, execCmd: exec, env, say: () => {} }), 0)
  assert.equal(calls.length, 1, 'the first transport failure stops the pass')
  assert.equal(pendingStrandedBundles(env).pending.length, 2)
})

// --- G9: boot-safe pid holders ---------------------------------------------------------------------------------

/** A real live process other than this one (the test runner) stands in for a recorded holder. */
const HOLDER = process.ppid

function holderScratch(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'boot-safe-pid-holders-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** HOLDER's identity with another start time: the same pid number reused by another process. */
const reusedOwner = (): BootIdentity => {
  const id = bootIdentity(HOLDER)
  return { ...id, pidStart: `${Number(id.pidStart) + 1}` }
}

const parkOf = (owner: BootIdentity | null, at: string): ParkRow => ({
  v: 1,
  at,
  kind: 'park',
  stream: 'stream-a',
  priority: 'normal',
  mode: 'implement',
  ownerPid: HOLDER,
  owner,
  position: 1,
  prediction: { kind: 'waiting', queued: 3, oldestWaitMin: 40, inFlight: 1 },
})

for (const c of [
  { name: 'a reused pid (start time differs) counts as dead', owner: reusedOwner, dead: true },
  { name: 'a matching identity counts as live', owner: () => bootIdentity(HOLDER), dead: false },
] as const) {
  test(`G9 post-merge-full-sweep-lock: ${c.name}`, t => {
    assert.ok(ownerAlive(HOLDER, null))
    const lock = join(holderScratch(t), 'post-merge-full-sweep.lock')
    writeFileSync(lock, JSON.stringify({ pid: HOLDER, owner: c.owner() }))
    assert.equal(acquireSweepLock(lock), c.dead)
    const rec = JSON.parse(readFileSync(lock, 'utf8')) as { pid: number; owner: BootIdentity }
    assert.equal(rec.pid, c.dead ? process.pid : HOLDER)
    if (c.dead) {
      assert.deepEqual(rec.owner, bootIdentity(process.pid), 'the taker records its own identity')
      releaseSweepLock(lock)
      assert.equal(existsSync(lock), false)
    }
  })

  test(`G9 pid-claim acquirePidLock: ${c.name}`, t => {
    const stateDir = holderScratch(t)
    const pidFile = join(stateDir, 'claim.pid')
    writeFileSync(pidFile, `${JSON.stringify({ pid: HOLDER, owner: c.owner() })}\n`)
    assert.equal(acquirePidLock({ stateDir, pidFile }), c.dead)
    assert.equal(
      (JSON.parse(readFileSync(pidFile, 'utf8')) as { pid: number }).pid,
      c.dead ? process.pid : HOLDER,
    )
  })

  test(`G9 kovo-dispatch-queue-claim: ${c.name}`, t => {
    const stateDir = holderScratch(t)
    const dir = join(stateDir, '.queue-claims')
    mkdirSync(dir, { recursive: true })
    const theirs = join(dir, `${HOLDER}.dispatch.json`)
    const reservation = { streams: ['stream-a'], files: [], exclusive: false, key: 'dispatch' }
    writeFileSync(theirs, JSON.stringify({ pid: HOLDER, owner: c.owner(), ...reservation }))
    const claim = tryQueueClaim(stateDir, reservation, {
      pid: process.pid,
      isPidAlive: ownerAlive,
      overlap: () => false,
      ticketOf: () => 'Settled',
    })
    if (c.dead) {
      assert.equal(claim.kind, 'claimed')
      assert.equal(existsSync(theirs), false, 'the reused-pid reservation is pruned')
      if (claim.kind === 'claimed') claim.release()
    } else {
      assert.deepEqual(claim, { kind: 'blocked', why: `claim:${HOLDER}(stream:stream-a)` })
      assert.equal(existsSync(theirs), true)
    }
  })

  test(`G9 merge-train-pressure-ledger reconcile: ${c.name}`, () => {
    const at = new Date().toISOString()
    const drop = {
      v: 1,
      at,
      kind: 'drop',
      stream: 'stream-a',
      reason: 'owner_gone',
      ownerPid: HOLDER,
    }
    assert.deepEqual(
      reconcile(replay([parkOf(c.owner(), at)]), [], false, at),
      c.dead ? [drop] : [],
    )
  })
}

test('G9: records written before the owner identity keep the pid probe', t => {
  const dir = holderScratch(t)
  const lock = join(dir, 'post-merge-full-sweep.lock')
  writeFileSync(lock, String(HOLDER))
  assert.equal(acquireSweepLock(lock), false, 'a bare-pid sweep lock of a live pid stays held')
  const pidFile = join(dir, 'claim.pid')
  writeFileSync(pidFile, `${HOLDER}\n`)
  assert.equal(acquirePidLock({ stateDir: dir, pidFile }), false, 'a bare-pid claim stays held')
  const at = new Date().toISOString()
  const { owner: _absent, ...legacy } = parkOf(null, at) // a stored row of the pre-identity schema (no `owner`)
  assert.deepEqual(reconcile(replay([legacy as ParkRow]), [], false, at), [])
})

/** Our own pid recorded with a dead holder's identity (a reboot / pid wrap): another boot and another start time. */
const staleSelfOwner = (): BootIdentity => {
  const id = bootIdentity(process.pid)
  return {
    ...id,
    bootId: `${id.bootId ?? 'boot'}-previous`,
    pidStart: `${Number(id.pidStart) + 1}`,
  }
}

const claimOf = (pidFile: string) =>
  JSON.parse(readFileSync(pidFile, 'utf8')) as { pid: number; owner: BootIdentity | null }

test('G9 pid-claim: our pid with a foreign boot identity is restamped with ours; others then see it live', t => {
  const stateDir = holderScratch(t)
  const pidFile = join(stateDir, 'claim.pid')
  writeFileSync(pidFile, `${JSON.stringify({ pid: process.pid, owner: staleSelfOwner() })}\n`)
  assert.equal(
    readLivePidLockHolder(pidFile),
    null,
    'precondition: others read the stale claim as dead',
  )
  assert.equal(acquirePidLock({ stateDir, pidFile }), true)
  assert.deepEqual(claimOf(pidFile), { pid: process.pid, owner: bootIdentity(process.pid) })
  assert.equal(readLivePidLockHolder(pidFile), process.pid, 'another claimant sees it live')
  assert.equal(
    acquirePidLock({ stateDir, pidFile }, { pid: HOLDER }),
    false,
    'and cannot reclaim it',
  )
  assert.equal(claimOf(pidFile).pid, process.pid)
})

test('G9 pid-claim: our pid with our own identity, or a bare-pid legacy claim, is kept byte for byte', t => {
  const stateDir = holderScratch(t)
  const pidFile = join(stateDir, 'claim.pid')
  for (const text of [
    `${JSON.stringify({ pid: process.pid, owner: bootIdentity(process.pid) })}\n`,
    `${process.pid}\n`,
  ]) {
    writeFileSync(pidFile, text)
    assert.equal(acquirePidLock({ stateDir, pidFile }), true)
    assert.equal(readFileSync(pidFile, 'utf8'), text)
  }
})
