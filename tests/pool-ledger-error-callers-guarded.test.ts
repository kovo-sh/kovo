/**
 * Pool-ledger failures outside run-batch go through the same guarded ledger writer (run-batch-leases guardedPoolWrite):
 *
 *   - pool-daemon `acquireLease` direct-ledger fallback (daemon unreachable / `useDaemon: false`, the pool-exec path):
 *     a coded ledger throw (an fs errno, the lock's ELEASELOCKBUSY) is a logged `ledger_error` wait the caller
 *     re-probes, an uncoded one a logged `ledger_fault` wait; never a throw that ends the caller's whole batch.
 *   - post-job placement's local gate slot release (`withPostJobPlacement` finally): a failed release is logged on
 *     `say` (the lease lapses by TTL) and never replaces the finished step's own result.
 *
 * Real child process for the CLI module (a pool ledger path that is a directory: EISDIR) plus an in-process fault
 * store and a scratch ledger that turns into a directory mid-step. < 2s.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync, type SpawnSyncOptions } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const DAEMON = pathToFileURL(join(REPO_ROOT, 'scripts', 'pool-daemon.mjs')).href
const daemon = await import(DAEMON)
const pjp = await import(pathToFileURL(join(REPO_ROOT, 'scripts/lib/post-job-placement.mts')).href)

const GB = 1024 * 1024
const NODE = {
  name: 'box-a',
  host: 'box-a',
  local: false,
  interactive: false,
  online: true,
  load1: 0,
  load5: 0,
  nproc: 32,
  memTotalKb: 92 * GB,
  memAvailKb: 80 * GB,
  hasClaude: true,
  hasDocker: true,
  hasKvm: true,
}

function scratch(t: { after: (fn: () => void) => void }, prefix: string) {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

test('acquireLease direct-ledger fallback: an unavailable ledger is a logged ledger_error wait (real process)', t => {
  const ledgerPath = join(scratch(t, 'pool-ledger-err-'), 'pool-leases.json')
  mkdirSync(ledgerPath) // the ledger "file" is a directory: every ledger read throws EISDIR (a coded errno)
  const script = [
    `const { acquireLease } = await import(${JSON.stringify(DAEMON)})`,
    `const node = ${JSON.stringify(NODE)}`,
    'const r = await acquireLease({ caller: "guard-suite", jobKind: "tsc", useDaemon: false,',
    '  fallbackProbe: async () => ({ probedAt: Date.now(), nodes: [node] }) })',
    'process.stdout.write(JSON.stringify(r))',
  ].join('\n')
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    KOVO_POOL_LEASES_PATH: ledgerPath,
    KOVO_POOL_EVENTS_OFF: '1',
  }
  delete env.NODE_TEST_CONTEXT
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', script], {
    encoding: 'utf8',
    env,
    timeout: 20_000,
  })
  assert.equal(r.status, 0, `the caller survived the ledger failure: ${r.stderr}`)
  const res = JSON.parse(r.stdout)
  assert.deepEqual(
    { ok: res.ok, action: res.action, reason: res.reason, leaseId: res.leaseId, via: res.via },
    { ok: false, action: 'wait', reason: 'ledger_error', leaseId: null, via: 'ledger' },
  )
  assert.match(r.stderr, /POOL_LEASE place failed job=guard-suite:tsc \(.*EISDIR/)
})

test('acquireLease direct-ledger fallback: a permanent (uncoded) ledger fault is a logged ledger_fault wait', async t => {
  const store = {
    kind: 'memory',
    get ledger(): never {
      throw new Error('ledger invariant broken')
    },
  }
  const lines: string[] = []
  t.mock.method(process.stderr, 'write', (chunk: string) => (lines.push(String(chunk)), true))
  const res = await daemon.acquireLease({
    caller: 'guard-suite',
    jobKind: 'tsc',
    useDaemon: false,
    ledger: { store },
    fallbackProbe: async () => ({ probedAt: Date.now(), nodes: [NODE] }),
  })
  t.mock.restoreAll()
  assert.deepEqual(
    [res.ok, res.action, res.reason, res.leaseId],
    [false, 'wait', 'ledger_fault', null],
  )
  assert.match(
    lines.join(''),
    /POOL_LEASE place failed job=guard-suite:tsc \(ledger invariant broken\)/,
  )
})

test("post-job local gate slot: a failed release is logged and never replaces the step's result", t => {
  const ledgerPath = join(scratch(t, 'pjp-release-err-'), 'pool-leases.json')
  const env = {
    ...process.env,
    KOVO_POOL_OFF: '',
    CI: '',
    KOVO_POOL_LEASES_PATH: ledgerPath,
    KOVO_POOL_EVENTS_OFF: '1',
  }
  // Scripted scheduler: every remote pick waits; the local host is healthy, so the gate spills local (slot held).
  const spawnSyncStub = (_cmd: string, args: string[], _opts: SpawnSyncOptions) => {
    const sub = String(args[1])
    const out = (d: object, status: number) => ({ status, stdout: `${JSON.stringify(d)}\n` })
    if (sub === 'status')
      return out(
        {
          nodes: [
            { name: 'local', local: true, online: true, headroom: { effectiveFreeRatio: 0.8 } },
          ],
        },
        0,
      )
    if (sub === 'pick') return out({ action: 'wait', reason: 'gate_priority', bestNode: null }, 3)
    return { status: 0, stdout: '' }
  }
  let now = 5_000
  const clock = { now: () => now, sleep: (ms: number) => void (now += ms) }
  const lines: string[] = []
  const deps = {
    repoRoot: REPO_ROOT,
    env,
    say: (l: string) => lines.push(l),
    spawnSync: spawnSyncStub,
    clock,
  }
  const job = { stream: 'feat', branch: 'agents/feat', localWorktree: REPO_ROOT }
  const out = pjp.withPostJobPlacement(job, 'preflight-review', deps, (p: { where: string }) => {
    // The ledger becomes unreadable while the gate runs: the finally's slot release throws EISDIR.
    rmSync(ledgerPath, { force: true })
    mkdirSync(ledgerPath)
    return { ran: p.where }
  })
  assert.deepEqual(out, { ran: 'local' })
  assert.ok(
    lines.some(l => /POST_JOB_LEASE release failed job=feat \(.*EISDIR/.test(l)),
    lines.join('\n'),
  )
})
