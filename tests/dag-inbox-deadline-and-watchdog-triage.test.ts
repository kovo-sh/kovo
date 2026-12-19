/**
 * Fail-closed seams of two long-running operator loops:
 * - kovo-dispatch `--append`: a record whose real `appendedTs` lands past the append deadline is withdrawn and the
 *   appender exits non-zero (never APPENDED for a ticket the runner rejects); every runner-side rejection lands in
 *   the dispatch-rejection ledger that `merge-queue-daemon.mjs --status` reports.
 * - velocity-watchdog triage: credential masking runs on parsed detail leaves (serialized-JSON masking corrupted the
 *   brief and the re-parse killed the daemon), and a triage attempt that throws is logged + ledgered while the
 *   daemon keeps scanning.
 * Real scripts run against temp repos / state dirs; placeholder credentials only.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  realpathSync,
  renameSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { spawnDisposable } from './helpers/disposable.ts'
import {
  dagRunsDir,
  openDagRun,
  readDagRunMeta,
  runDagAppend,
} from '../scripts/lib/kovo-dispatch-dag-inbox.mts'
import { settleWrittenAppend } from '../scripts/lib/kovo-dispatch-dag-append-guard.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const DISPATCH = join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')
const DAEMON = join(REPO_ROOT, 'scripts', 'merge-queue-daemon.mjs')
const WATCHDOG = join(REPO_ROOT, 'scripts', 'velocity-watchdog.mjs')
type Fn = (...a: any[]) => any
const { normalizeJob } = (await import(
  new URL('../scripts/kovo-dispatch.mjs', import.meta.url).href
)) as Record<string, Fn>
const { KovoDispatchUsageError } = (await import(
  new URL('../scripts/lib/kovo-dispatch-results.mjs', import.meta.url).href
)) as { KovoDispatchUsageError: new (message: string) => Error }

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
const tempRoot = (tag: string) => {
  const root = realpathSync(mkdtempSync(join(tmpdir(), tag)))
  roots.push(root)
  return root
}
const sleep = (ms: number) => new Promise(r => setTimeout(r, ms))
async function until(cond: () => boolean, what: () => string, ms = 4000) {
  const deadline = Date.now() + ms
  while (!cond()) {
    assert.ok(Date.now() < deadline, `timed out waiting for ${what()}`)
    await sleep(15)
  }
}
const sink = () => {
  let text = ''
  return { write: (s: string) => ((text += s), true), text: () => text }
}

function repoFixture() {
  const root = tempRoot('dag-deadline-')
  const repo = join(root, 'repo')
  mkdirSync(repo)
  const git = (...a: string[]) =>
    execFileSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@t', ...a])
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'README.md'), 'x\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'init')
  const state = join(root, 'state')
  const env: Record<string, string> = {
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_WORKTREES_DIR: join(root, 'worktrees'),
    HOME: root,
  }
  return { root, repo, state, env }
}

const inboxJson = (dir: string) => readdirSync(join(dir, 'inbox')).filter(f => f.endsWith('.json'))

describe('kovo-dispatch --append deadline is checked against the real appendedTs', () => {
  it('a record stamped past the deadline is withdrawn and the appender exits 2 (never APPENDED)', () => {
    const fx = repoFixture()
    const T0 = Date.now()
    const live = openDagRun({
      env: fx.env,
      repo: fx.repo,
      baseRef: 'HEAD',
      waveTitle: 'w',
      appendWindowSec: 60,
      normalizeJob,
      UsageError: KovoDispatchUsageError,
      say: () => {},
      now: () => T0,
    })
    try {
      const extra = join(fx.root, 'extra.json')
      writeFileSync(extra, JSON.stringify([{ id: 'late', cmd: 'true' }]))
      // First clock read = the live check (inside the window); second = appendedTs (past the deadline).
      const clock = [T0 + 1_000, T0 + 61_000]
      const stdout = sink()
      const stderr = sink()
      const code = runDagAppend(['--append', live.runId, '--dag', extra], {
        env: fx.env,
        cwd: fx.repo,
        stdout,
        stderr,
        normalizeJob,
        UsageError: KovoDispatchUsageError,
        branchPrefix: 'agents/',
        runModels: (j: { model: string }) => [j.model],
        resolveRepoContext: () => ({
          repoRoot: fx.repo,
          mainRepo: fx.repo,
          worktreesDir: join(fx.root, 'wt'),
          worktreeByBranch: new Map(),
        }),
        now: () => clock.shift() ?? T0 + 99_000,
      })
      assert.equal(code, 2, stdout.text())
      assert.doesNotMatch(stdout.text(), /APPENDED/)
      assert.match(
        stderr.text(),
        /DAG_APPEND_CLOSED run \S+ appended_at=\S+ is past append_until=\S+ \(record withdrawn\)/,
      )
      assert.deepEqual(inboxJson(live.dir), [])
    } finally {
      live.close()
    }
  })

  it('a late record the runner already claimed still fails the appender; an in-window claim stands', () => {
    const dir = tempRoot('dag-settle-')
    const meta = { runId: 'r1', appendDeadlineTs: 1_000 }
    const file = join(dir, 'gone.json') // missing = the runner renamed it into claimed/ first
    const late = settleWrittenAppend({ file, meta, appendedTs: 1_001, closed: false })
    assert.match(late ?? '', /the runner claimed and rejects it/)
    assert.equal(settleWrittenAppend({ file, meta, appendedTs: 999, closed: true }), null)
    assert.equal(settleWrittenAppend({ file, meta, appendedTs: 999, closed: false }), null)
  })

  it(
    'real runner: a late inbox record is rejected into the dispatch-rejection ledger --status reports',
    { timeout: 20_000 },
    async t => {
      const fx = repoFixture()
      const dagFile = join(fx.root, 'dag.json')
      writeFileSync(
        dagFile,
        JSON.stringify([{ id: 'hold', cmd: 'while [ ! -f release ]; do sleep 0.05; done' }]),
      )
      const env = { ...process.env, ...fx.env, KOVO_POOL_OFF: '1', CI: '' }
      const runner = spawnDisposable(t, process.execPath, [DISPATCH, '--dag', dagFile], {
        cwd: fx.repo,
        env,
        stdio: ['ignore', 'pipe', 'pipe'],
      })
      let out = ''
      let err = ''
      runner.child.stdout!.on('data', c => (out += c))
      runner.child.stderr!.on('data', c => (err += c))
      const exited = new Promise<number | null>(r => runner.child.on('close', code => r(code)))
      await until(
        () => /run_id=(\S+)/.test(err) || runner.child.exitCode !== null,
        () => err,
      )
      const runId = /run_id=(\S+)/.exec(err)?.[1] ?? ''
      const dir = join(dagRunsDir(fx.env), runId)
      const read = readDagRunMeta(dir)
      assert.ok(read.ok && read.meta.appendDeadlineTs !== null, JSON.stringify(read))
      const appendedTs = read.meta.appendDeadlineTs + 1
      const record = { version: 1, runId, appendedTs, baseDir: fx.repo, autoChain: true }
      const body = JSON.stringify({ ...record, entries: [{ id: 'ghost', cmd: 'touch ghost-ran' }] })
      const tmp = join(dir, 'inbox', '.late.tmp')
      writeFileSync(tmp, body, { mode: 0o600 })
      renameSync(tmp, join(dir, 'inbox', `${appendedTs}-1-late.json`))
      const ledger = join(fx.state, 'dispatch-rejections.jsonl')
      // The runner writes both stderr lines before the ledger line, but the ledger file can become visible to this
      // poll before the parent's event loop has drained the stderr pipe: wait on every observed fact asserted below.
      await until(
        () =>
          existsSync(ledger) &&
          /dag_append_rejected/.test(readFileSync(ledger, 'utf8')) &&
          /DISPATCH_REJECTED stream=ghost reason=dag_append_rejected/.test(err),
        () => `ledger line + stderr:\n${err}`,
      )
      assert.match(err, /DAG_APPEND_REJECTED run_id=\S+ file=\S+ reason="append window closed"/)
      assert.match(err, /DISPATCH_REJECTED stream=ghost reason=dag_append_rejected/)
      const [rec] = readFileSync(ledger, 'utf8')
        .trim()
        .split('\n')
        .map(l => JSON.parse(l))
      assert.equal(rec.stream, 'ghost')
      assert.match(rec.message, new RegExp(`run_id=${runId} .*reason=append window closed`))
      const status = spawnSync(
        process.execPath,
        [DAEMON, '--status', '--json', '--repo', fx.repo],
        {
          cwd: fx.repo,
          env,
          encoding: 'utf8',
        },
      )
      assert.equal(status.status, 0, status.stderr)
      const s = JSON.parse(status.stdout.trim().split('\n').at(-1) ?? '{}')
      const reported = s.dispatchRejections.map((r: any) => r.record.reason)
      assert.ok(reported.includes('dag_append_rejected'), status.stdout)
      assert.ok(s.silentFailureCount >= 1)
      writeFileSync(join(fx.repo, 'release'), '')
      assert.equal(await exited, 0, `${out}\n${err}`)
      assert.ok(!existsSync(join(fx.repo, 'ghost-ran')), 'the late record never ran')
    },
  )
})

describe('velocity-watchdog triage never dies on one bad item', () => {
  /** A hung `node --test` row whose argv ends in a credential-shaped flag (the masked value hits end of string). */
  const HUNG_ROW = `${'8080'.padStart(7)} ${'1'.padStart(7)} ${'720'.padStart(9)} /usr/bin/node --test x.test.ts --api-token=placeholder-not-a-secret`

  function watchdogFixture() {
    const root = tempRoot('watchdog-triage-')
    const dirs = { state: join(root, 'state'), git: join(root, 'git'), logs: join(root, 'logs') }
    for (const d of Object.values(dirs)) mkdirSync(d, { recursive: true })
    const bin = join(root, 'bin')
    mkdirSync(bin)
    writeFileSync(join(root, 'ps.txt'), `${HUNG_ROW}\n`)
    writeFileSync(join(bin, 'ps'), `#!/bin/sh\ncat '${join(root, 'ps.txt')}'\n`, { mode: 0o755 })
    const codex = join(root, 'codex', '2026', '12', '11')
    mkdirSync(codex, { recursive: true }) // exhausted quota: opus tier, no host codex probe
    writeFileSync(
      join(codex, 'rollout-a.jsonl'),
      '{"rate_limits":{"primary":{"used_percent":99}}}\n',
    )
    const incidents = join(root, 'incidents.jsonl')
    const args = [
      WATCHDOG,
      ...['--state-dir', dirs.state, '--git-dir', dirs.git, '--log-dir', dirs.logs],
      ...['--worker-log-dir', join(dirs.state, 'worker-logs'), '--incidents', incidents],
      ...['--codex-session-dir', join(root, 'codex'), '--triage'],
    ]
    const env = {
      ...process.env,
      PATH: `${bin}:${process.env.PATH ?? ''}`,
      KOVO_STATE_DIR: dirs.state,
    }
    return { root, args, env, incidents }
  }

  it('a credential-shaped value at the end of a detail string is masked and triage completes', () => {
    const w = watchdogFixture()
    const brief = join(w.root, 'brief-copy.md')
    const cmd = `cp "$KOVO_WATCHDOG_BRIEF" '${brief}'; echo '{"verdict":"ABORT_AND_FIX","rootCause":"r","recommendedAction":"a"}' > "$KOVO_WATCHDOG_OUT"`
    const r = spawnSync(process.execPath, [...w.args, '--scan-once', '--triage-cmd', cmd], {
      encoding: 'utf8',
      env: { ...w.env, KOVO_TMPDIR: join(w.root, 'tmp') },
    })
    assert.equal(r.status, 3, r.stderr)
    assert.match(r.stdout, /TRIAGE verdict=ABORT_AND_FIX model=opus/)
    const text = readFileSync(brief, 'utf8')
    assert.match(text, /--api-token=<redacted>/)
    assert.doesNotMatch(text, /placeholder-not-a-secret/)
    assert.match(text, /"pid": 8080/) // fields after the masked value survive
  })

  it('daemon loop: a triage that throws is logged + ledgered and the daemon keeps running', async t => {
    const w = watchdogFixture()
    const notADir = join(w.root, 'tmp-is-a-file')
    writeFileSync(notADir, '') // the triage scratch dir cannot be created: runTriage throws
    const d = spawnDisposable(
      t,
      process.execPath,
      [...w.args, '--interval-sec', '1', '--triage-cmd', 'true'],
      {
        env: { ...w.env, KOVO_TMPDIR: notADir },
        stdio: ['ignore', 'pipe', 'pipe'],
      },
    )
    let out = ''
    let err = ''
    d.child.stdout!.on('data', c => (out += c))
    d.child.stderr!.on('data', c => (err += c))
    await until(
      () => /TRIAGE verdict=FAILED/.test(out) || d.child.exitCode !== null,
      () => `${out}\n${err}`,
    )
    assert.match(out, /TRIAGE verdict=FAILED model=none fallback=- error=triage_threw:/)
    const [rec] = readFileSync(w.incidents, 'utf8')
      .trim()
      .split('\n')
      .map(l => JSON.parse(l))
    assert.equal(rec.verdict, 'TRIAGE_FAILED')
    assert.equal(rec.job, 'pid-8080')
    assert.match(rec.rootCause, /^triage_threw:/)
    await sleep(1_300) // past the next scan tick
    assert.equal(d.child.exitCode, null, `daemon died:\n${out}\n${err}`)
    assert.doesNotMatch(err, /velocity-watchdog: .*Error/)
  })
})
