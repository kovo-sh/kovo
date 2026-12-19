/**
 * The P0 start watchdog is liveness-based: a dispatcher still logging past the no-progress window is never killed
 * (2026-12-15: two P0 dispatchers were SIGTERMed at the old 120 s wall clock after their workers had committed),
 * while a silent one is SIGTERMed. P0 dispatches also run with full (non-compact) output, so the start marker
 * reaches the log when it is printed, not when the dispatcher exits.
 * Real processes: fake dispatchers are `node -e` children on a file-backed stdio; the end-to-end case runs the real
 * post-merge-p0-widen.mts supervisor with the dispatcher argv swapped for a fake one.
 */
import './helpers/subsystem-lock-dir.ts' // before any env spread: a private lock dir
import assert from 'node:assert/strict'
import { type ChildProcess, type SpawnOptions, type spawn, spawnSync } from 'node:child_process'
import {
  closeSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { spawnDisposable } from './helpers/disposable.ts'
import { VERBOSE_ENV } from '../scripts/lib/kovo-dispatch-compact-output.mts'
import * as p0 from '../scripts/lib/post-merge-p0-dispatch.mts'
import * as ledger from '../scripts/lib/post-merge-review-ledger.mts'

const IDLE_MS = 400
/** The e2e window also covers the real supervisor's silent `.mts` boot (~0.5 s on a loaded host). */
const E2E_IDLE_MS = 3_000
const POLL_MS = 20

/** A fake dispatcher: one progress line every `everyMs` for `chatMs`, then the start marker iff `start`, then idles. */
function fakeDispatcher(o: { chatMs: number; everyMs: number; start: boolean }): string {
  return `
    const t0 = Date.now()
    const tick = setInterval(() => {
      if (Date.now() - t0 < ${o.chatMs}) {
        process.stderr.write('[kovo-dispatch] DAG_RUN_PRUNED reason=dead-pid verbose=' + process.env.${VERBOSE_ENV} + '\\n')
        return
      }
      clearInterval(tick)
      if (${o.start}) {
        process.stderr.write(${JSON.stringify(p0.START_MARKER)} + 'jobs=1 pool=auto\\n')
        process.exit(0)
      }
    }, ${o.everyMs})
    setTimeout(() => {}, 60_000)
  `
}

function logDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-p0-liveness-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function spawnFake(
  t: TestContext,
  script: string,
): { child: ChildProcess; attempt: p0.AttemptLog } {
  const file = join(logDir(t), 'dispatch.log')
  const fd = openSync(file, 'a', 0o600)
  const { child } = spawnDisposable(t, process.execPath, ['-e', script], {
    stdio: ['ignore', fd, fd],
  })
  closeSync(fd)
  return { child, attempt: { file, offset: 0 } }
}

const exited = (child: ChildProcess) =>
  child.exitCode !== null || child.signalCode !== null
    ? Promise.resolve(child.signalCode)
    : new Promise<NodeJS.Signals | null>(r => child.once('exit', (_c, sig) => r(sig)))

test('a dispatcher logging progress for longer than the no-progress window survives to its start marker', async t => {
  const { child, attempt } = spawnFake(
    t,
    fakeDispatcher({ chatMs: 3 * IDLE_MS, everyMs: 50, start: true }),
  )
  const t0 = Date.now()
  const r = await p0.awaitStart(child, attempt, { timeoutMs: IDLE_MS, pollMs: POLL_MS })
  assert.deepEqual(r, { ok: true })
  assert.ok(
    Date.now() - t0 >= 2 * IDLE_MS,
    'started well past one window: the window slid with the output',
  )
})

test('a silent dispatcher is SIGTERMed after the no-progress window', async t => {
  const { child, attempt } = spawnFake(t, 'setTimeout(() => {}, 60_000)')
  const r = await p0.awaitStart(child, attempt, { timeoutMs: IDLE_MS, pollMs: POLL_MS })
  assert.equal(r.ok, false)
  assert.match(
    (r as { reason: string }).reason,
    new RegExp(`no start marker: dispatcher silent for ${IDLE_MS}ms`),
  )
  assert.equal(await exited(child), 'SIGTERM')
})

test('a dispatcher blocked on a lease (one QUEUE_WAIT line, then silent) is a live owner, never SIGTERMed', async t => {
  const line = `${p0.QUEUE_WAIT_MARKER}id=fix-p0-x reason="claim:1(tests/a.test.ts)" max_wait_s=7200\n`
  const { child, attempt } = spawnFake(
    t,
    `process.stderr.write(${JSON.stringify(line)}); setTimeout(() => {}, 60_000)`,
  )
  const r = await p0.awaitStart(child, attempt, { timeoutMs: IDLE_MS, pollMs: POLL_MS })
  assert.deepEqual(r, { ok: true })
  assert.equal(child.exitCode, null, 'still alive: waiting on the lease')
  assert.equal(child.signalCode, null)
})

test('QUEUE_WAIT_TIMEOUT is not the waiting marker', () => {
  assert.equal('[kovo-dispatch] QUEUE_WAIT_TIMEOUT id=x'.includes(p0.QUEUE_WAIT_MARKER), false)
})

test('a dispatcher that goes silent after progress lines is killed once the window elapses', async t => {
  const { child, attempt } = spawnFake(
    t,
    fakeDispatcher({ chatMs: IDLE_MS, everyMs: 50, start: false }),
  )
  const t0 = Date.now()
  const r = await p0.awaitStart(child, attempt, { timeoutMs: IDLE_MS, pollMs: POLL_MS })
  assert.equal(r.ok, false)
  const reason = (r as { reason: string }).reason
  assert.match(reason, /dispatcher silent for/)
  assert.match(reason, /DAG_RUN_PRUNED/, 'the log tail names the last progress')
  assert.ok(
    Date.now() - t0 >= IDLE_MS + IDLE_MS / 2,
    'the window restarted at the last progress line',
  )
  assert.equal(await exited(child), 'SIGTERM')
})

const ID = 'pmr-0123456789ab'
const FINDING: ledger.FindingRecord = {
  kind: 'finding',
  id: ID,
  reviewId: 'r1',
  severity: 'P0',
  ruleId: 'R6',
  file: 'src/feature.ts',
  line: 1,
  edge: null,
  proof: 'p',
  branch: null,
  blame: '',
  landed: [],
  base: 'a'.repeat(40),
  head: 'b'.repeat(40),
  status: 'open',
  ts: new Date().toISOString(),
}

/** A one-commit git repo + state dir with the open P0 FINDING ledgered. */
function p0Repo(t: TestContext): { root: string; repo: string; stateDir: string } {
  const root = logDir(t)
  const repo = join(root, 'repo')
  const stateDir = join(root, 'state')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  mkdirSync(stateDir)
  writeFileSync(join(repo, 'scripts', 'kernel-manifest.json'), JSON.stringify({ files: [] }))
  const gitEnv = {
    ...process.env,
    GIT_AUTHOR_NAME: 'p0-test',
    GIT_AUTHOR_EMAIL: 'p0@test.local',
    GIT_COMMITTER_NAME: 'p0-test',
    GIT_COMMITTER_EMAIL: 'p0@test.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
  }
  for (const args of [
    ['init', '-q', '-b', 'main'],
    ['add', '-A'],
    ['commit', '-q', '-m', 'base'],
  ])
    assert.equal(spawnSync('git', args, { cwd: repo, env: gitEnv }).status, 0, `git ${args[0]}`)
  ledger.appendLedger(ledger.ledgerPath(stateDir), [FINDING])
  return { root, repo, stateDir }
}

test('dispatchOpenP0s: the real supervisor runs a full-output dispatcher and owns the P0', async t => {
  const { repo, stateDir } = p0Repo(t)
  const script = fakeDispatcher({ chatMs: 500, everyMs: 50, start: true })
  let supervisor: ChildProcess | undefined
  // Real spawn of the real supervisor; only the kovo-dispatch argv after `--` is swapped for the fake dispatcher.
  // dispatchOne asks for a detached process group, which spawnDisposable always creates (and kills after the test).
  const realSupervisor = ((cmd: string, argv: string[], { detached: _, ...opts }: SpawnOptions) => {
    supervisor = spawnDisposable(
      t,
      cmd,
      [...argv.slice(0, argv.indexOf('--') + 1), '-e', script],
      opts,
    ).child
    return supervisor
  }) as unknown as typeof spawn
  const [out] = await p0.dispatchOpenP0s(
    { repo, stateDir, findings: [FINDING] },
    {
      env: { ...process.env, [p0.AUTODISPATCH_ENV]: '1' },
      spawn: realSupervisor,
      startTimeoutMs: E2E_IDLE_MS,
      pollMs: POLL_MS,
      say: () => {},
    },
  )
  assert.equal(out!.status, 'dispatched', JSON.stringify(out))
  const log = readFileSync(p0.p0DispatchLogPath(stateDir, ID), 'utf8')
  assert.match(
    log,
    new RegExp(`verbose=1\\n`),
    'the dispatcher runs with full (non-compact) output',
  )
  assert.ok(log.includes(p0.START_MARKER))
  await exited(supervisor!)
})

test('dispatchOpenP0s: the P0 supervisor starts in its own kovo-pmr systemd scope (QA 6f19eae57)', async t => {
  const { root, repo, stateDir } = p0Repo(t)
  const shims = join(root, 'shims')
  mkdirSync(shims)
  const sh = (name: string, body: string) =>
    writeFileSync(join(shims, name), `#!/bin/sh\n${body}\n`, { mode: 0o755 })
  // User systemd answers the memcap probe (`systemd-run --version`, `systemctl --user show kovo-workers.slice`).
  sh('systemd-run', '[ "$1" = --version ] && { echo "systemd 257"; exit 0; }\nexit 1')
  sh('systemctl', '[ "$3" = kovo-workers.slice ] && { echo MemoryMax=infinity; exit 0; }\nexit 1')
  const spawned: Array<[string, string[]]> = []
  // Records the scoped argv, then runs a fake dispatcher that prints the start marker in place of systemd-run.
  const recordScoped = ((cmd: string, argv: string[], { detached: _, ...opts }: SpawnOptions) => {
    spawned.push([cmd, argv])
    const script = fakeDispatcher({ chatMs: 0, everyMs: 20, start: true })
    return spawnDisposable(t, process.execPath, ['-e', script], opts).child
  }) as unknown as typeof spawn
  const env = {
    ...process.env,
    [p0.AUTODISPATCH_ENV]: '1',
    KOVO_WORKER_MEM_CAP: '1',
    PATH: `${shims}:${process.env.PATH}`,
  }
  const lines: string[] = []
  const [out] = await p0.dispatchOpenP0s(
    { repo, stateDir, findings: [FINDING] },
    {
      env,
      spawn: recordScoped,
      startTimeoutMs: E2E_IDLE_MS,
      pollMs: POLL_MS,
      say: l => void lines.push(l),
    },
  )
  assert.equal(out!.status, 'dispatched', JSON.stringify(out))
  const [[cmd, argv]] = spawned as [[string, string[]]]
  assert.equal(cmd, 'systemd-run')
  const sep = argv.indexOf('--')
  assert.deepEqual(argv.slice(0, 4), ['--user', '--scope', '--quiet', '--collect'])
  assert.match(argv[4]!, new RegExp(`^--unit=kovo-pmr-${ID}-[0-9a-z]+-[0-9a-f]{6}$`))
  assert.deepEqual(argv.slice(5, sep + 2), ['--slice=kovo-workers.slice', '--', process.execPath])
  assert.match(
    argv[sep + 2]!,
    /post-merge-p0-widen\.mts$/,
    'the attempt supervisor runs inside the scope',
  )
  assert.ok(!lines.some(l => l.startsWith('POST_MERGE_REVIEW_UNSCOPED')), lines.join('\n'))
})
