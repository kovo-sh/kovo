/**
 * Real-process sandbox for the merge-batch FLAKY lane: a temp git repo whose `scripts/kovo-dispatch.mjs` is a stub
 * dispatcher (prints the start marker and stays alive while the fixture exists, for at most 60 seconds),
 * a temp state dir, and a deterministic compute pool. The pool is one headless node `kw-flaky` probed
 * through an ssh PATH shim (`KOVO_SSH_BIN`) that prints a fixed probe line. With 16 cores and 32 GiB total,
 * `availGb` sets how many coding-workers pool-scheduler admits: 14 GiB -> 2, 32 GiB -> every candidate in the tests.
 * `holdStart` models a dispatcher back-pressure parks: the stub stays alive but prints its start marker only after
 * `releaseStart()`. merge-batch never waits for that marker; the next sweep reads it (flaky-test-dispatch.mts).
 */
import type { TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import type { FlakeCause } from '../../scripts/lib/flake-ledger-sink.mts'
import { readFlakyRows } from '../../scripts/lib/flaky-test-ledger.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..')
const KB_PER_GB = 1024 * 1024

export function flakyMergeBatchSandbox(
  t: TestContext,
  { availGb, holdStart = false }: { availGb: number; holdStart?: boolean },
) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-flaky-mb-'))
  const repo = join(dir, 'repo')
  const stateDir = join(dir, 'state')
  const stubPids = join(dir, 'stub-pids')
  const startGate = join(dir, 'release-start')
  if (!holdStart) writeFileSync(startGate, '')
  t.after(() => {
    try {
      // The stub registers itself before its start marker, even if dispatch never writes a ledger row.
      for (const entry of existsSync(stubPids) ? readdirSync(stubPids) : []) {
        const pid = Number(entry)
        if (!Number.isSafeInteger(pid) || pid <= 0 || pid === process.pid) continue
        try {
          process.kill(-pid, 'SIGKILL') // the detached stub dispatcher's process group
        } catch (err) {
          if ((err as NodeJS.ErrnoException).code !== 'ESRCH') throw err
        }
      }
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  mkdirSync(stateDir, { recursive: true })
  mkdirSync(stubPids)
  writeFileSync(
    join(repo, 'scripts', 'kovo-dispatch.mjs'),
    `import { existsSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'

const repo = ${JSON.stringify(repo)}
const stateDir = ${JSON.stringify(stateDir)}
const pidFile = join(${JSON.stringify(stubPids)}, String(process.pid))
writeFileSync(pidFile, '')
process.on('exit', () => rmSync(pidFile, { force: true }))

function stop() {
  clearInterval(watch)
  clearTimeout(deadline)
}
let started = false
const startGate = ${JSON.stringify(startGate)}
const announce = () => {
  if (started || !existsSync(startGate)) return
  started = true
  console.log('[kovo-dispatch] start ' + process.argv.slice(2).join(' '))
}
const watch = setInterval(() => {
  if (!existsSync(repo) || !existsSync(stateDir)) stop()
  else announce()
}, 50)
const deadline = setTimeout(stop, 60_000)
announce()
`,
  )
  const ssh = join(dir, 'ssh')
  writeFileSync(ssh, '#!/bin/sh\necho "$FLAKY_PROBE_LINE"\n')
  chmodSync(ssh, 0o755)
  const git = (...args: string[]): string => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8' })
    assert.equal(r.status, 0, r.stderr)
    return r.stdout.trim()
  }
  const commit = (msg: string) =>
    git(
      '-c',
      'user.email=qa@example.test',
      '-c',
      'user.name=qa',
      'commit',
      '-q',
      '--allow-empty',
      '-m',
      msg,
    )
  git('init', '-q', '-b', 'main')
  commit('init')
  git('branch', 'landed-already')
  // Hermetic: no inherited state-dir overrides or dispatch switches from the runner's environment.
  const env: NodeJS.ProcessEnv = {}
  for (const [k, v] of Object.entries(process.env))
    if (!/^KOVO_/.test(k) && !/^GIT_/.test(k)) env[k] = v
  Object.assign(env, {
    KOVO_GATE_STATE_DIR: stateDir,
    KOVO_STATE_DIR: stateDir,
    KOVO_MERGE_NO_PUSH: '1',
    KOVO_NO_OPUS_REVIEW: '1',
    KOVO_POOL_LEASES_OFF: '1',
    KOVO_COMPUTE_POOL: 'kw-flaky',
    KOVO_SSH_BIN: ssh,
  })
  /** The probed node's available memory for the next runs (the shim does not see the running stubs). */
  const setAvailGb = (gb: number) => {
    env.FLAKY_PROBE_LINE = `0 0 16 ${32 * KB_PER_GB} ${gb * KB_PER_GB} 1 0`
  }
  setAvailGb(availGb)
  /** One row per dispatch attempt (spawned detached; its start is verified by a later sweep). */
  const dispatched = () =>
    readFlakyRows(stateDir).flatMap(r => (r.kind === 'flaky_spawned' ? [r] : []))
  /** Back-pressure releases the parked stub: it prints its start marker on its next poll. */
  const releaseStart = () => writeFileSync(startGate, '')
  /** FLAKY_PASS rows for `file`, one per sha, at consecutive hours from `hour0`, whose failing runs share `cause`. */
  const seed = (
    file: string,
    shas: string[],
    { cause, hour0 = 1 }: { readonly cause: FlakeCause; readonly hour0?: number },
  ) =>
    writeFileSync(
      join(stateDir, 'flake-ledger.jsonl'),
      shas
        .map((s, i) =>
          JSON.stringify({
            ts: `2026-12-12T${String(hour0 + i).padStart(2, '0')}:00:00.000Z`,
            sha: s,
            file,
            reason: 'contention_fail_isolated_pass: race > settles — timed out',
            cause,
          }),
        )
        .join('\n') + '\n',
      { flag: 'a' },
    )
  const run = (script: string, args: string[]) =>
    spawnSync(process.execPath, [join(ROOT, 'scripts', script), ...args], {
      cwd: repo,
      env,
      encoding: 'utf8',
      timeout: 30_000,
    })
  const mergeBatch = (): string => {
    const r = run('merge-batch.mjs', ['landed-already', '--json', '--remote-gate', 'off'])
    assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
    return r.stderr
  }
  const status = (): string => {
    const r = run('merge-queue-daemon.mjs', ['--status'])
    assert.equal(r.status, 0, r.stderr)
    return r.stdout
  }
  /** Any repo script under the sandbox's hermetic env (stdout, stderr and exit status for the caller to assert). */
  const script = (name: string, args: string[]) => run(name, args)
  return {
    repo,
    stateDir,
    git,
    commit,
    seed,
    mergeBatch,
    status,
    script,
    dispatched,
    setAvailGb,
    releaseStart,
  }
}
