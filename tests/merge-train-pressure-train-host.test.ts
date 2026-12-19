/**
 * merge-train-pressure CLI train-host routing: every verb (`admit`, `release`, `status`) runs only where the queue
 * dir's `merge-train-host.json` names this host. Real-process cases spawn the actual CLI in a hermetic host with a
 * PATH `ssh` shim standing in for the train host: the shim records its destination / remote command and runs that
 * command locally against a separate "train" state dir (the authoritative queue + landing bus), so a stale local queue
 * never decides an admission, the remote stdout / exit code are relayed, and a missing record, a second hop or an
 * unreachable train host fail closed without writing an admission.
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
import { hostname, tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CLI = join(REPO_ROOT, 'scripts/lib/merge-train-pressure.mts')
const MIN = 60_000
const TRAIN_HOST = 'train-box-test'
const SSH_DEST = 'train-box.ssh.test'

/** `ssh <dest> <command>` shim: records both, then runs the command as the train host (exit `SSH_SHIM_EXIT` if set). */
const SSH_SHIM = `#!/bin/sh
printf '%s' "$1" > "$SSH_SHIM_LOG/dest"
printf '%s' "$2" > "$SSH_SHIM_LOG/command"
if [ -n "$SSH_SHIM_EXIT" ]; then echo "ssh: connect to host $1: Connection refused" >&2; exit "$SSH_SHIM_EXIT"; fi
if [ -n "$SSH_SHIM_TRAIN_STATE" ]; then
  export KOVO_STATE_DIR="$SSH_SHIM_TRAIN_STATE" KOVO_GATE_STATE_DIR="$SSH_SHIM_TRAIN_STATE/gate"
fi
exec /bin/sh -c "$2"
`

type Row = Record<string, any>

interface Host {
  readonly env: Record<string, string>
  /** The local (non-train) queue dir: a stale queue file lives here. */
  readonly local: string
  /** The train host's queue dir (the ssh shim's KOVO_STATE_DIR). */
  readonly train: string
  readonly log: string
  run(
    args: readonly string[],
    extra?: Record<string, string>,
  ): { code: number | null; stdout: string; stderr: string }
}

function host(t: TestContext): Host {
  const root = mkdtempSync(join(tmpdir(), 'mtp-host-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const bin = join(root, 'bin')
  const log = join(root, 'ssh-log')
  const train = join(root, 'train-state')
  for (const dir of [bin, log, join(train, 'gate')]) mkdirSync(dir, { recursive: true })
  writeFileSync(join(bin, 'ssh'), SSH_SHIM)
  chmodSync(join(bin, 'ssh'), 0o755)
  seedThisHostTrainRecord(train) // on the "train host" the record names itself: runs locally, no second hop
  const base = hermeticHostEnv(root, { KOVO_GATE_STATE_DIR: join(root, 'gate') })
  mkdirSync(join(root, 'gate'), { recursive: true })
  const env = {
    ...base,
    PATH: `${bin}:${base.PATH ?? ''}`,
    SSH_SHIM_LOG: log,
    SSH_SHIM_TRAIN_STATE: train,
  }
  return {
    env,
    local: base.KOVO_STATE_DIR!,
    train,
    log,
    run(args, extra = {}) {
      const r = spawnSync(process.execPath, [CLI, ...args], {
        cwd: REPO_ROOT,
        env: { ...env, ...extra },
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
    `${JSON.stringify({ host: TRAIN_HOST, ssh: SSH_DEST, repo: REPO_ROOT })}\n`,
  )
}

function queue(dir: string, n: number): void {
  const entries = Array.from({ length: n }, (_, i) => ({ branch: `agents/q${i}`, state: 'queued' }))
  writeFileSync(
    join(dir, 'merge-train-queue.json'),
    JSON.stringify({ schema: 'kovo.merge-train-queue/v1', updatedAt: null, entries }),
  )
}

function landings(dir: string, mergedAtMs: readonly number[]): void {
  mergedAtMs.forEach((at, i) => {
    const event = {
      schemaVersion: 1,
      sha: (i + 1).toString(16).padStart(40, '0'),
      branch: `agents/landed-${i}`,
      stream: `landed-${i}`,
      priority: 'normal',
      changedFiles: ['a.txt'],
      touchesKernel: false,
      mergedAt: new Date(at).toISOString(),
    }
    appendFileSync(join(dir, 'main-landings.jsonl'), `${JSON.stringify(event)}\n`)
  })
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

/** The stale-local-queue trap: 5 queued tickets and no landing for days (local reading = stalled, every run parks). */
function staleLocal(h: Host): void {
  remoteRecord(h.local)
  queue(h.local, 5)
  landings(h.local, [Date.now() - 3 * 24 * 60 * MIN])
}

describe('merge-train-pressure CLI routes to the merge-train host', () => {
  test('status on a non-train host reports the train host queue + landings, not the stale local queue', t => {
    const h = host(t)
    staleLocal(h)
    queue(h.train, 2)
    landings(h.train, [Date.now() - 10 * MIN, Date.now() - 20 * MIN, Date.now() - 30 * MIN])
    const r = h.run(['status', '--json'])
    assert.equal(r.code, 0, r.stderr)
    const s = JSON.parse(r.stdout) as Row
    // Train host: 2 queued, last landing 10 min ago (moving); the stale local queue would read stalled with 5.
    assert.deepEqual([s.prediction.kind, s.prediction.backlog], ['sparse', 2])
    assert.equal(s.sources.queue, join(h.train, 'merge-train-queue.json'))
    assert.match(r.stderr, new RegExp(`MERGE_TRAIN_FORWARDED host=${TRAIN_HOST}`))
    assert.equal(readFileSync(join(h.log, 'dest'), 'utf8'), SSH_DEST)
    const command = readFileSync(join(h.log, 'command'), 'utf8')
    assert.ok(
      command.startsWith(`cd '${REPO_ROOT}' && KOVO_MERGE_TRAIN_FORWARDED='${hostname()}' `),
    )
    assert.ok(command.endsWith(`node scripts/lib/merge-train-pressure.mts 'status' '--json'`))
  })

  test('admit is judged on the train host: an idle train admits though the local queue is stale', t => {
    const h = host(t)
    staleLocal(h)
    const r = h.run(admitArgs('s-idle'))
    assert.equal(r.code, 0, r.stderr)
    const d = JSON.parse(r.stdout) as Row
    assert.equal(d.kind, 'admit')
    assert.equal(d.why.kind, 'under_target')
    assert.deepEqual(
      ledger(h.train).map(row => [row.kind, row.stream]),
      [['admit', 's-idle']],
    )
    assert.deepEqual(ledger(h.local), [], 'the non-train host never writes an admission')
  })

  test('admit still parks when the train host itself is over target (admission is never skipped)', t => {
    const h = host(t)
    remoteRecord(h.local)
    queue(h.train, 4)
    landings(h.train, [Date.now() - 50 * MIN])
    const r = h.run(admitArgs('s-busy'))
    assert.equal(r.code, 0, r.stderr)
    const d = JSON.parse(r.stdout) as Row
    assert.equal(d.kind, 'park')
    assert.deepEqual([d.prediction.kind, d.prediction.backlog], ['stalled', 4])
    assert.deepEqual(
      ledger(h.train).map(row => [row.kind, row.stream]),
      [['park', 's-busy']],
    )
  })

  test('release relays the train host stdout and non-zero exit code', t => {
    const h = host(t)
    remoteRecord(h.local)
    const r = h.run(['release', '--stream', 'nobody-parked'])
    assert.equal(r.code, 1, r.stderr)
    assert.equal(r.stdout.trim(), 'NOT_PARKED stream=nobody-parked')
    assert.ok(sshCalled(h))
  })

  test('on the train host every verb runs locally (no ssh)', t => {
    const h = host(t)
    seedThisHostTrainRecord(h.local)
    queue(h.local, 1)
    const r = h.run(admitArgs('s-local'))
    assert.equal(r.code, 0, r.stderr)
    assert.equal((JSON.parse(r.stdout) as Row).kind, 'park') // 1 queued, no landing in the hour: stalled
    assert.deepEqual(
      ledger(h.local).map(row => row.stream),
      ['s-local'],
    )
    const s = h.run(['status', '--json'])
    assert.equal(s.code, 0, s.stderr)
    assert.equal((JSON.parse(s.stdout) as Row).prediction.backlog, 1)
    assert.equal(sshCalled(h), false)
    assert.doesNotMatch(r.stderr + s.stderr, /MERGE_TRAIN_FORWARDED/)
  })

  test('a forward that lands on a host whose record is remote again refuses a second hop', t => {
    const h = host(t)
    staleLocal(h)
    // The "remote" sees the same remote record (no train state override): it must refuse, not forward again.
    const r = h.run(admitArgs('s-loop'), { SSH_SHIM_TRAIN_STATE: '' })
    assert.equal(r.code, 1)
    assert.match(r.stderr, /refusing a second hop/)
    assert.equal(r.stdout, '')
    assert.deepEqual(ledger(h.local), [])
  })

  test('a missing train-host record fails closed: refused, nothing admitted', t => {
    const h = host(t)
    queue(h.local, 5)
    const r = h.run(admitArgs('s-norecord'))
    assert.equal(r.code, 1)
    assert.match(r.stderr, /no train-host record at .*merge-train-host\.json/)
    assert.equal(r.stdout, '')
    assert.deepEqual(ledger(h.local), [])
    assert.equal(sshCalled(h), false)
  })

  test('an unreachable train host returns the ssh failure exit code, never a local admission', t => {
    const h = host(t)
    staleLocal(h)
    const r = h.run(admitArgs('s-down'), { SSH_SHIM_EXIT: '255' })
    assert.equal(r.code, 255)
    assert.equal(r.stdout, '')
    assert.match(r.stderr, /Connection refused/)
    assert.deepEqual(ledger(h.local), [])
    assert.deepEqual(ledger(h.train), [])
  })

  test('a usage error is rejected locally without contacting the train host', t => {
    const h = host(t)
    remoteRecord(h.local)
    const r = h.run(['admit', '--bogus'])
    assert.equal(r.code, 2)
    assert.equal(sshCalled(h), false)
  })
})
