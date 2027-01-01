/**
 * merge-train-pressure is host-local, one path: the CLI verbs (`admit`, `release`, `status`) and the in-process
 * dispatcher (`admit`, as kovo-dispatch-pressure.mts calls it) share `<state>/dispatch-backpressure.jsonl` on the
 * dispatcher's host and are never forwarded to the merge-train host, even when `merge-train-host.json` names a remote
 * train host. Real-process cases spawn the actual CLI in a hermetic host with a PATH `ssh` shim that records any
 * forward (none may happen). Pins post-merge findings pmr-5112bb3fd029 (a forwarded admit stored a remote shell pid as
 * `ownerPid` and was dropped `owner_gone` on re-poll), pmr-f497e0f5ba9c (CLI release / status read a ledger the
 * in-process dispatcher never wrote) and pmr-b03700b8f882 (an exempt emergency admit was refused when the train host
 * was unreachable or unrecorded).
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  appendFileSync,
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { admit, type AdmitRequest } from '../scripts/lib/merge-train-pressure.mts'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CLI = join(REPO_ROOT, 'scripts/lib/merge-train-pressure.mts')
const MIN = 60_000

/** `ssh` shim: records any forward and fails like an unreachable host (a forward is itself the bug). */
const SSH_SHIM = `#!/bin/sh
printf '%s' "$1" > "$SSH_SHIM_LOG/dest"
echo "ssh: connect to host $1: Connection refused" >&2
exit 255
`

type Row = Record<string, any>

interface Host {
  readonly env: Record<string, string>
  /** This (non-train) host's state dir: queue dir and ledger dir. */
  readonly state: string
  readonly log: string
  run(args: readonly string[]): { code: number | null; stdout: string; stderr: string }
}

function host(t: TestContext): Host {
  const root = mkdtempSync(join(tmpdir(), 'mtp-host-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const bin = join(root, 'bin')
  const log = join(root, 'ssh-log')
  for (const dir of [bin, log, join(root, 'gate')]) mkdirSync(dir, { recursive: true })
  writeFileSync(join(bin, 'ssh'), SSH_SHIM)
  chmodSync(join(bin, 'ssh'), 0o755)
  const base = hermeticHostEnv(root, { KOVO_GATE_STATE_DIR: join(root, 'gate') })
  const env = { ...base, PATH: `${bin}:${base.PATH ?? ''}`, SSH_SHIM_LOG: log }
  return {
    env,
    state: base.KOVO_STATE_DIR!,
    log,
    run(args) {
      const r = spawnSync(process.execPath, [CLI, ...args], {
        cwd: REPO_ROOT,
        env,
        encoding: 'utf8',
        timeout: 30_000,
      })
      return { code: r.status, stdout: r.stdout, stderr: r.stderr }
    },
  }
}

function remoteRecord(dir: string): void {
  writeFileSync(
    join(dir, 'merge-train-host.json'),
    `${JSON.stringify({ host: 'train-box-test', ssh: 'train-box.ssh.test', repo: REPO_ROOT })}\n`,
  )
}

/** Over target: 5 queued tickets waiting 50 min (over the 20 min target), so a normal implement run parks. */
function overTarget(dir: string): void {
  const enqueuedAt = new Date(Date.now() - 50 * MIN).toISOString()
  const entries = Array.from({ length: 5 }, (_, i) => ({
    branch: `agents/q${i}`,
    state: 'queued',
    enqueuedAt,
  }))
  writeFileSync(
    join(dir, 'merge-train-queue.json'),
    JSON.stringify({ schema: 'kovo.merge-train-queue/v1', updatedAt: null, entries }),
  )
  const event = {
    schemaVersion: 1,
    sha: '1'.padStart(40, '0'),
    branch: 'agents/landed-0',
    stream: 'landed-0',
    priority: 'normal',
    changedFiles: ['a.txt'],
    touchesKernel: false,
    mergedAt: new Date(Date.now() - 3 * 24 * 60 * MIN).toISOString(),
  }
  appendFileSync(join(dir, 'main-landings.jsonl'), `${JSON.stringify(event)}\n`)
}

function ledger(dir: string): Row[] {
  const file = join(dir, 'dispatch-backpressure.jsonl')
  if (!existsSync(file)) return []
  return readFileSync(file, 'utf8')
    .split('\n')
    .filter(Boolean)
    .map(l => JSON.parse(l) as Row)
}

const sshCalled = (h: Host): boolean => existsSync(join(h.log, 'dest'))
const admitArgs = (stream: string) =>
  ['admit', '--stream', stream, '--priority', 'normal', '--mode', 'implement', '--json'] as const
const req = (stream: string): AdmitRequest => ({
  stream,
  priority: 'normal',
  mode: 'implement',
  criticalReason: null,
  lease: [],
  repair: null,
  held: false,
})

describe('merge-train-pressure CLI is host-local (never forwarded to the train host)', () => {
  test('CLI release / status act on the run the in-process dispatcher parked (pmr-f497e0f5ba9c)', async t => {
    const h = host(t)
    remoteRecord(h.state)
    overTarget(h.state)
    const parked = await admit(req('s-inproc'), h.env, process.pid)
    assert.equal(parked.kind, 'park')

    const s = h.run(['status', '--json'])
    assert.equal(s.code, 0, s.stderr)
    assert.deepEqual(
      (JSON.parse(s.stdout) as Row).parked.map((x: Row) => x.stream),
      ['s-inproc'],
    )

    const r = h.run(['release', '--stream', 's-inproc', '--json'])
    assert.equal(r.code, 0, r.stderr)
    assert.equal((JSON.parse(r.stdout) as Row).kind, 'released')

    const again = await admit(req('s-inproc'), h.env, process.pid)
    assert.equal(again.kind, 'admit')
    assert.equal(again.kind === 'admit' && again.why.kind, 'released')
    assert.equal(sshCalled(h), false)
    assert.doesNotMatch(s.stderr + r.stderr, /MERGE_TRAIN_FORWARDED/)
  })

  test('a CLI park survives a re-poll and its release is consumed (pmr-5112bb3fd029)', t => {
    const h = host(t)
    remoteRecord(h.state)
    overTarget(h.state)
    const first = h.run(admitArgs('s-cli'))
    assert.equal(first.code, 0, first.stderr)
    assert.equal((JSON.parse(first.stdout) as Row).kind, 'park')
    const [park] = ledger(h.state)
    assert.equal(park.ownerPid, process.pid, 'the owner is the caller on this host')

    const repoll = h.run(admitArgs('s-cli'))
    assert.equal((JSON.parse(repoll.stdout) as Row).kind, 'park')
    assert.equal(
      ledger(h.state).some(row => row.kind === 'drop'),
      false,
      'a live caller is never dropped owner_gone',
    )

    assert.equal(h.run(['release', '--stream', 's-cli']).code, 0)
    const after = JSON.parse(h.run(admitArgs('s-cli')).stdout) as Row
    assert.equal(after.kind, 'admit')
    assert.equal(after.why.kind, 'released')
    assert.equal(sshCalled(h), false)
  })

  test('an emergency admit is exempt with an unreachable train host (pmr-b03700b8f882)', t => {
    const h = host(t)
    remoteRecord(h.state)
    overTarget(h.state)
    const r = h.run([...admitArgs('s-infra'), '--critical-reason', 'merge-infra'])
    assert.equal(r.code, 0, r.stderr)
    const d = JSON.parse(r.stdout) as Row
    assert.deepEqual([d.kind, d.why.kind, d.why.reason], ['admit', 'exempt', 'operator_critical'])
    assert.equal(sshCalled(h), false)
  })

  test('an emergency admit is exempt with no train-host record (pmr-b03700b8f882)', t => {
    const h = host(t)
    overTarget(h.state)
    const r = h.run([...admitArgs('s-p0'), '--priority', 'critical'])
    assert.equal(r.code, 0, r.stderr)
    const d = JSON.parse(r.stdout) as Row
    assert.deepEqual([d.kind, d.why.kind, d.why.reason], ['admit', 'exempt', 'critical_priority'])
    assert.deepEqual(
      ledger(h.state).map(row => [row.kind, row.stream]),
      [['admit', 's-p0']],
    )
  })

  test('a usage error is rejected with exit 2', t => {
    const h = host(t)
    const r = h.run(['admit', '--bogus'])
    assert.equal(r.code, 2)
    assert.equal(sshCalled(h), false)
  })
})
