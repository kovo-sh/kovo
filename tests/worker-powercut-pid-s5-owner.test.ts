/**
 * Structural PID-liveness S5: dispatch steering, housekeeping and the parked re-dispatch registry judge a persisted
 * dispatcher PID through its boot-safe owner (`ownerAlive` / `sameOwner`, scripts/lib/boot-safe-lock.mts), so a PID
 * recycled after a reboot (another boot id, another start time) never reads as a live dispatcher. Real `/proc` facts,
 * a real live peer process (the `node --test` runner), the real kovo-housekeeping CLI against a temp repo + state dir.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { bootIdentity, ownerAlive } from '../scripts/lib/boot-safe-lock.mts'
import { resolveSteerTarget } from '../scripts/kovo-steer.mts'
import {
  activeRecordPath,
  publishDispatchedStream,
  readDispatchedRecord,
} from '../scripts/lib/worker-inbox.mts'
import {
  parkedRedispatchPid,
  registerParkedRedispatch,
} from '../scripts/lib/queue-parked-redispatch.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const LINUX = existsSync('/proc/sys/kernel/random/boot_id')
const onLinux = { skip: LINUX ? false : 'needs /proc boot_id + pid start times' }

function tmp(t: TestContext, tag: string): string {
  const dir = mkdtempSync(join(tmpdir(), `kovo-pid-s5-${tag}-`))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** A live process other than this one: the `node --test` runner that spawned this file. */
const livePeer = (): number => {
  assert.ok(process.ppid > 1)
  return process.ppid
}

test('S5: a steer target whose dispatcher PID was recorded on another boot is exited', onLinux, t => {
  const env = { ...process.env, KOVO_STATE_DIR: tmp(t, 'steer') }
  const logDir = join(env.KOVO_STATE_DIR, 'logs')
  mkdirSync(logDir)
  publishDispatchedStream({ stream: 's1', backend: 'codex', jobLogDir: logDir, worktreeDir: null }, env)
  const read = readDispatchedRecord('s1', env)
  assert.equal(read.kind, 'ok')
  if (read.kind !== 'ok') return
  assert.deepEqual(read.record.owner, bootIdentity(process.pid), 'the writer stamps its owner')
  const ports = { env, isAlive: ownerAlive, spawnSync }
  assert.equal(resolveSteerTarget('s1', ports).kind, 'starting', 'a live dispatcher')
  const file = activeRecordPath('s1', env)
  const rec = JSON.parse(readFileSync(file, 'utf8'))
  writeFileSync(file, JSON.stringify({ ...rec, owner: { ...rec.owner, bootId: 'old-boot' } }))
  assert.equal(resolveSteerTarget('s1', ports).kind, 'exited', 'the live PID is a pre-reboot owner')
  writeFileSync(file, JSON.stringify({ ...rec, owner: undefined }))
  assert.equal(resolveSteerTarget('s1', ports).kind, 'starting', 'a pre-boot-id record: PID probe')
})

test('S5: a parked re-dispatch entry whose live PID was reused is pruned, a live owner holds', onLinux, t => {
  const stateDir = tmp(t, 'parked')
  const peer = livePeer()
  registerParkedRedispatch(stateDir, { pid: peer, streams: ['s1'], waitsOn: [], parkedAt: 1 })
  const file = join(stateDir, '.queue-parked', `${peer}.json`)
  const entry = JSON.parse(readFileSync(file, 'utf8'))
  assert.deepEqual(entry.owner, bootIdentity(peer), 'registration stamps the owner')
  const undecodable: string[] = []
  const deps = {
    selfPid: process.pid,
    isPidAlive: (pid: number) => ownerAlive(pid, null),
    onUndecodable: (f: string, why: string) => undecodable.push(`${f}: ${why}`),
  }
  assert.equal(parkedRedispatchPid(stateDir, 's1', deps), peer, 'a live parked dispatcher holds')
  writeFileSync(file, JSON.stringify({ ...entry, owner: { ...entry.owner, pidStart: '1' } }))
  assert.equal(parkedRedispatchPid(stateDir, 's1', deps), null, 'a reused PID holds nothing')
  assert.ok(!existsSync(file), 'and its entry is pruned')
  assert.deepEqual(undecodable, [])
})

function git(cwd: string, args: string[]): string {
  const at = `@${Math.floor(Date.now() / 1000) - 3 * 86_400} +0000` // idle past the housekeeping floor
  const env = {
    ...process.env,
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_AUTHOR_DATE: at,
    GIT_COMMITTER_DATE: at,
  }
  const r = spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
    cwd,
    env,
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout.trim()
}

test('S5: kovo-housekeeping keeps a live dispatcher job, never a reused-PID one', onLinux, t => {
  const root = tmp(t, 'housekeeping')
  const repo = join(root, 'repo')
  const state = join(root, 'state')
  mkdirSync(repo)
  mkdirSync(join(state, 'dispatch-jobs'), { recursive: true })
  git(repo, ['init', '-q', '-b', 'main'])
  git(repo, ['commit', '-q', '--allow-empty', '-m', 'base'])
  git(repo, ['update-ref', 'refs/remotes/origin/main', 'HEAD'])
  const peer = livePeer()
  const id = bootIdentity(peer)
  const job = (stream: string, owner: object) => {
    git(repo, ['branch', `agents/${stream}`])
    writeFileSync(
      join(state, 'dispatch-jobs', `${stream}.json`),
      JSON.stringify({
        ...{ schema: 'kovo.dispatch-job/v1', stream, branch: `agents/${stream}`, pid: peer, owner },
        ...{ worktreePath: join(root, 'worktrees', stream), session: null, node: null },
        state: { kind: 'landed' },
        ...{ startedAt: new Date().toISOString(), updatedAt: new Date().toISOString() },
      }),
    )
  }
  job('live-owner', id)
  job('rebooted-owner', { ...id, bootId: 'old-boot' })
  const env: NodeJS.ProcessEnv = { ...process.env, KOVO_STATE_DIR: state, KOVO_GATE_STATE_DIR: state }
  delete env.KOVO_DISPATCH_LOG_DIR
  delete env.KOVO_WORKTREES_DIR
  const script = join(ROOT, 'scripts', 'kovo-housekeeping.mts')
  const r = spawnSync(process.execPath, [script, '--json', '--dry-run', '--repo', repo], {
    env,
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, r.stderr + r.stdout)
  const plan = JSON.parse(r.stdout).branches.plan as { branch: string; action: string; reasons: string[] }[]
  const of = (b: string) => plan.find(e => e.branch === b)
  assert.deepEqual(of('agents/live-owner')?.reasons, ['live-holder'])
  assert.equal(of('agents/rebooted-owner')?.action, 'prune', 'a pre-reboot dispatcher holds nothing')
})
