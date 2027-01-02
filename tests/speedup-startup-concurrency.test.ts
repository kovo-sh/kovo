/**
 * SPEEDUP-DYAD(d): parallel run startup + workload-scaled worker concurrency.
 *
 * Behavioral (no source-regex) guards for:
 *  - `resolveRunWorkerConcurrency` scaling / precedence / hard ceiling;
 *  - `runBoundedParallel` (bounded width, input order, per-item failure isolation, abort);
 *  - `runKeyedExclusive` (per-key serialization of check-then-commit sections);
 *  - scan-start linked-repo sync fan-out (real Store + temp linked checkouts, injected syncer);
 *  - persona login fan-out in `PersonaAuthManager.startRunRefreshers` (real Store + personas);
 *  - auth-overlapped repo-sync prefetch/join and one-time worker-concurrency persistence.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { after } from 'node:test'
import { defaultWorkerConcurrency, maxWorkerConcurrency, newProject, newRun } from '../src/domain.ts'
import { PersonaAuthManager, type AuthenticateResult } from '../src/server/boundary/auth/persona-auth.ts'
import type { PlaywrightStorageState } from '../src/server/boundary/auth/browser-session-auth.ts'
import { createBrowserSessionPersona } from '../src/server/boundary/custody/vault.ts'
import { GlobalKillSwitch } from '../src/server/kill-switch.ts'
import {
  joinScanStartRepoSync,
  prefetchScanStartRepoSync,
  resolveRunWorkerConcurrency,
  resolveStartupConcurrency,
  runBoundedParallel,
  runKeyedExclusive,
  scaleRunWorkerConcurrency,
  settledValuesOrThrow,
} from '../src/server/orchestration/startup-parallel.ts'
import { shownRunError } from '../src/server/orchestration/run-secrets.ts'
import { projectReposDir } from '../src/server/remediation/github-repo-sync.ts'
import { syncLinkedReposAtScanStart, type ScanStartRepoSyncOutcome } from '../src/server/remediation/scan-start-repo-sync.ts'
import { RUN_WORKER_CONCURRENCY_HARD_CEILINGS, STARTUP_CONCURRENCY_DEFAULTS } from '../src/server/run-safety-budgets.ts'

const DEFAULT_AUTH_CONCURRENCY = STARTUP_CONCURRENCY_DEFAULTS.authConcurrency
const DEFAULT_REPO_SYNC_CONCURRENCY = STARTUP_CONCURRENCY_DEFAULTS.repoSyncConcurrency
import { Store } from '../src/server/store.ts'
import { realRunStore } from './helpers/real-run-store.ts'
import { withEnv } from './helpers/with-env.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { ok } from '../src/server/core/fx/result.ts'

const sleep = (ms: number) => new Promise<void>(resolve => setTimeout(resolve, ms))

// ---------------------------------------------------------------------------
// 1. resolveRunWorkerConcurrency
// ---------------------------------------------------------------------------

test('resolveRunWorkerConcurrency: small 1–3 host runs keep the historical default of 6', () => {
  for (const approvedHosts of [0, 1, 2, 3]) {
    for (const budgetUsd of [0, 1, 5, 25]) {
      const r = resolveRunWorkerConcurrency({ approvedHosts, mountedRepos: 1, budgetUsd, env: {} })
      assert.equal(r.concurrency, 6, `hosts=${approvedHosts} usd=${budgetUsd}`)
      assert.equal(r.source, 'scaled')
    }
  }
  assert.equal(resolveRunWorkerConcurrency({ env: {} }).concurrency, defaultWorkerConcurrency)
})

test('resolveRunWorkerConcurrency: 21-host / 15-repo / $25 org scan scales to 12–14 slots', () => {
  const r = resolveRunWorkerConcurrency({ approvedHosts: 21, mountedRepos: 15, budgetUsd: 25, env: {} })
  assert.ok(r.concurrency >= 12 && r.concurrency <= 14, `got ${r.concurrency}`)
  assert.equal(r.source, 'scaled')
  // Monotone in workload, never above the scaled cap even for huge orgs.
  const mid = resolveRunWorkerConcurrency({ approvedHosts: 9, mountedRepos: 0, budgetUsd: 25, env: {} }).concurrency
  assert.ok(mid > 6 && mid <= r.concurrency)
  const huge = resolveRunWorkerConcurrency({ approvedHosts: 500, mountedRepos: 500, budgetUsd: 1_000, env: {} })
  assert.equal(huge.concurrency, RUN_WORKER_CONCURRENCY_HARD_CEILINGS.maxWorkerConcurrency) // no invented maxScaled
  // A tiny USD budget bounds the fan-out back to the default.
  assert.equal(resolveRunWorkerConcurrency({ approvedHosts: 21, mountedRepos: 15, budgetUsd: 2, env: {} }).concurrency, 6)
})

test('resolveRunWorkerConcurrency: explicit option and KOVO_WORKER_CONCURRENCY win and clamp at the hard ceiling', () => {
  assert.equal(RUN_WORKER_CONCURRENCY_HARD_CEILINGS.maxWorkerConcurrency, maxWorkerConcurrency)
  const big = { approvedHosts: 21, mountedRepos: 15, budgetUsd: 25 }
  const explicit = resolveRunWorkerConcurrency({ ...big, explicit: 2, env: { KOVO_WORKER_CONCURRENCY: '9' } })
  assert.deepEqual([explicit.concurrency, explicit.source], [2, 'explicit'])
  assert.equal(resolveRunWorkerConcurrency({ ...big, explicit: 99, env: {} }).concurrency, maxWorkerConcurrency)
  const fromEnv = resolveRunWorkerConcurrency({ approvedHosts: 1, env: { KOVO_WORKER_CONCURRENCY: '9' } })
  assert.deepEqual([fromEnv.concurrency, fromEnv.source], [9, 'env'])
  assert.equal(resolveRunWorkerConcurrency({ env: { KOVO_WORKER_CONCURRENCY: '400' } }).concurrency, maxWorkerConcurrency)
  // Malformed env is ignored (falls back to scaling) rather than silently zeroing concurrency.
  for (const raw of ['', '0', '-3', 'abc', '2.5']) {
    assert.equal(resolveRunWorkerConcurrency({ env: { KOVO_WORKER_CONCURRENCY: raw } }).source, 'scaled', raw)
  }
})

test('resolveStartupConcurrency: auth=4 / repo-sync=5 defaults, env override, hard ceiling', () => {
  assert.equal(DEFAULT_AUTH_CONCURRENCY, 4)
  assert.equal(DEFAULT_REPO_SYNC_CONCURRENCY, 5)
  assert.equal(resolveStartupConcurrency('authConcurrency', { env: {} }), 4)
  assert.equal(resolveStartupConcurrency('repoSyncConcurrency', { env: {} }), 5)
  assert.equal(resolveStartupConcurrency('repoSyncConcurrency', { env: { KOVO_REPO_SYNC_CONCURRENCY: '1' } }), 1)
  assert.equal(resolveStartupConcurrency('authConcurrency', { env: { KOVO_AUTH_CONCURRENCY: '999' } }), 8)
  assert.equal(resolveStartupConcurrency('repoSyncConcurrency', { explicit: 2, env: { KOVO_REPO_SYNC_CONCURRENCY: '7' } }), 2)
})

// ---------------------------------------------------------------------------
// 2. runBoundedParallel / settledValuesOrThrow / runKeyedExclusive
// ---------------------------------------------------------------------------

test('runBoundedParallel: 15 × 40ms tasks at width 5 finish well under serial time, in input order', async () => {
  let inFlight = 0
  let peak = 0
  const items = Array.from({ length: 15 }, (_, i) => i)
  const started = Date.now()
  const settled = await runBoundedParallel(items, 5, async (item, index) => {
    inFlight += 1
    peak = Math.max(peak, inFlight)
    // Reverse-skewed delays so completion order differs from input order.
    await sleep(40 - (index % 5))
    inFlight -= 1
    return item * 10
  })
  const elapsed = Date.now() - started
  checkPerfBudget({ file: import.meta.filename, name: 'runboundedparallel-15-40ms-tasks-at-width', ms: elapsed, budgetMs: 200 })
  assert.equal(peak, 5, 'never exceeds the concurrency bound')
  assert.deepEqual(settledValuesOrThrow(settled), items.map(i => i * 10))
})

test('runBoundedParallel: one item failing never aborts siblings; settledValuesOrThrow rethrows the lowest-index failure', async () => {
  const ran: number[] = []
  const settled = await runBoundedParallel([0, 1, 2, 3, 4, 5], 3, async item => {
    await sleep(item === 4 ? 1 : 10)
    ran.push(item)
    if (item === 4) throw new Error('fail-4')
    if (item === 2) throw new Error('fail-2')
    return item
  })
  assert.deepEqual(ran.sort(), [0, 1, 2, 3, 4, 5])
  assert.deepEqual(settled.map(s => s.ok), [true, true, false, true, false, true])
  assert.throws(() => settledValuesOrThrow(settled), /fail-2/)
  assert.deepEqual(await runBoundedParallel([], 4, async () => 1), [])
})

test('runBoundedParallel: abort settles not-yet-started items with the abort reason', async () => {
  const controller = new AbortController()
  const started: number[] = []
  const settled = await runBoundedParallel([0, 1, 2, 3], 1, async item => {
    started.push(item)
    if (item === 1) controller.abort(new Error('run stopped'))
    return item
  }, { signal: controller.signal })
  assert.deepEqual(started, [0, 1])
  assert.deepEqual(settled.map(s => s.ok), [true, true, false, false])
  assert.throws(() => settledValuesOrThrow(settled), /run stopped/)
})

test('runKeyedExclusive: same key serializes check-then-commit; different keys overlap', async () => {
  let ledger = 0
  const quota = 3
  const commits: boolean[] = []
  // Each "sync" reads the ledger, yields (simulated disk measurement), then commits if under quota.
  await Promise.all(Array.from({ length: 6 }, () => runKeyedExclusive('project-root-a', async () => {
    const observed = ledger
    await sleep(5)
    const ok = observed + 1 <= quota
    if (ok) ledger = observed + 1
    commits.push(ok)
  })))
  assert.equal(ledger, quota, 'no stale-read over-commit under concurrency')
  assert.deepEqual(commits.filter(Boolean).length, quota)

  const started = Date.now()
  await Promise.all(['k1', 'k2', 'k3'].map(key => runKeyedExclusive(key, () => sleep(40))))
  checkPerfBudget({
    file: import.meta.filename,
    name: 'runkeyedexclusive-same-key-serializes-check-then',
    ms: Date.now() - started,
    budgetMs: 100,
  })
  // A throwing holder releases the key for the next waiter.
  await assert.rejects(runKeyedExclusive('k-err', async () => { throw new Error('boom') }), /boom/)
  assert.equal(await runKeyedExclusive('k-err', () => 7), 7)
})

// ---------------------------------------------------------------------------
// 3. Scan-start linked-repo sync fan-out (real Store, temp linked checkouts)
// ---------------------------------------------------------------------------

function tempStore(t: test.TestContext, prefix: string): { dir: string; store: Store } {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  const store = new Store(dir, { ftsMode: 'preview' })
  t.after(() => {
    try { store.close() } catch { /* already closed */ }
    rmSync(dir, { recursive: true, force: true })
  })
  return { dir, store }
}

function linkFakeRepos(dir: string, projectId: string, count: number): string[] {
  const names: string[] = []
  for (let i = 0; i < count; i += 1) {
    const fullName = `acme/svc-${String(i).padStart(2, '0')}`
    const gitDir = join(projectReposDir(dir, projectId), fullName, '.git')
    mkdirSync(gitDir, { recursive: true })
    writeFileSync(join(gitDir, 'config'), `[remote "origin"]\n\turl = https://github.com/${fullName}.git\n`)
    names.push(fullName)
  }
  return names.sort()
}

test('scan-start repo sync: 15 linked repos sync with bounded parallelism, linked order, isolated failures', async t => {
  const { dir, store } = tempStore(t, 'kovo-speedup-reposync-')
  const project = store.createProject(newProject.parse({ requestId: randomUUID(), name: 'Org', seeds: ['https://app.example.test'] }))
  const run = store.createRun(newRun.parse({ requestId: randomUUID(), projectId: project.id, goal: 'Parallel startup QA' }))
  const names = linkFakeRepos(dir, project.id, 15)

  let inFlight = 0
  let peak = 0
  const started = Date.now()
  const outcome = await syncLinkedReposAtScanStart(store, { id: run.id, projectId: project.id }, {
    shownError: (error, max) => shownRunError(store, store.run(run.id), error, max),
    env: {},
    hasCredential: () => true,
    concurrency: 5,
    resync: async (_projectId, fullName) => {
      inFlight += 1
      peak = Math.max(peak, inFlight)
      await sleep(fullName.endsWith('03') ? 5 : 60)
      inFlight -= 1
      if (fullName.endsWith('07')) throw new Error('GitHub API GET failed (502)')
      return ok({ fullName, commitSha: `sha${fullName.slice(-2)}`, defaultBranch: 'main', warnings: [], specsUnchanged: false })
    },
  })
  const elapsed = Date.now() - started
  assert.equal(outcome.status, 'synced')
  assert.ok(peak <= 5 && peak >= 2, `peak in-flight ${peak}`)
  checkPerfBudget({ file: import.meta.filename, name: 'scan-start-repo-sync-15-linked', ms: elapsed, budgetMs: 15 * 60 })
  assert.deepEqual(outcome.repos.map(r => r.fullName), names, 'pinned records stay in linked order')
  assert.equal(outcome.repos.find(r => r.fullName.endsWith('07'))?.source, 'cached')
  assert.equal(outcome.repos.filter(r => r.source === 'synced').length, 14)
  assert.deepEqual(outcome.warnings.map(w => w.fullName), ['acme/svc-07'])
})

test('scan-start repo sync: abort mid-fan-out still throws (never pins a partial run)', async t => {
  const { dir, store } = tempStore(t, 'kovo-speedup-reposync-abort-')
  const project = store.createProject(newProject.parse({ requestId: randomUUID(), name: 'Org', seeds: ['https://app.example.test'] }))
  const run = store.createRun(newRun.parse({ requestId: randomUUID(), projectId: project.id, goal: 'Abort QA' }))
  linkFakeRepos(dir, project.id, 6)
  const controller = new AbortController()
  await assert.rejects(syncLinkedReposAtScanStart(store, { id: run.id, projectId: project.id }, {
    shownError: (error, max) => shownRunError(store, store.run(run.id), error, max),
    env: {},
    hasCredential: () => true,
    concurrency: 2,
    signal: controller.signal,
    resync: async (_projectId, fullName) => {
      controller.abort(new Error('run paused'))
      return ok({ fullName, commitSha: 'abc', defaultBranch: 'main', warnings: [], specsUnchanged: false })
    },
  }), /run paused/)
})

function gitInitCommit(repoDir: string, origin: string | null): string {
  const env = Object.fromEntries(Object.entries(process.env).filter(([key]) => !key.startsWith('GIT_')))
  const git = (...args: string[]) => execFileSync('git', ['-C', repoDir, ...args], { encoding: 'utf8', env }).trim()
  mkdirSync(repoDir, { recursive: true })
  git('init', '-q', '-b', 'main')
  if (origin) git('remote', 'add', 'origin', origin)
  git('-c', 'user.name=QA', '-c', 'user.email=qa@example.test', 'commit', '-q', '--allow-empty', '-m', 'init')
  return git('rev-parse', '--short', 'HEAD')
}

test('scan-start repo sync: cached HEAD pin ignores an inherited GIT_DIR (hook / worktree / rebase --exec)', async t => {
  const { dir, store } = tempStore(t, 'kovo-speedup-reposync-gitdir-')
  const project = store.createProject(newProject.parse({ requestId: randomUUID(), name: 'Org', seeds: ['https://app.example.test'] }))
  const run = store.createRun(newRun.parse({ requestId: randomUUID(), projectId: project.id, goal: 'GIT_DIR QA' }))
  const fullName = 'acme/svc-pin'
  const innerSha = gitInitCommit(join(projectReposDir(dir, project.id), fullName), `https://github.com/${fullName}.git`)
  const outerDir = join(dir, 'outer')
  gitInitCommit(outerDir, null)
  execFileSync('git', ['-C', outerDir, 'checkout', '-q', '-b', 'outer-branch'])
  using _env = withEnv({ GIT_DIR: join(outerDir, '.git'), GIT_WORK_TREE: outerDir })
  const outcome = await syncLinkedReposAtScanStart(store, { id: run.id, projectId: project.id }, {
    shownError: (error, max) => shownRunError(store, store.run(run.id), error, max),
    env: {},
    hasCredential: () => true,
    resync: async () => { throw new Error('GitHub API GET failed (502)') },
  })
  assert.deepEqual(outcome.repos.map(r => [r.fullName, r.source, r.commitSha, r.branch]), [[fullName, 'cached', innerSha, 'main']])
  assert.equal(outcome.warnings[0]?.fallbackCommitSha, innerSha)
})

// ---------------------------------------------------------------------------
// 4. Persona login fan-out (real Store + browser-session personas, stubbed login)
// ---------------------------------------------------------------------------

const APP_ORIGIN = 'https://app.speedup-startup.example'

function storageState(value: string): PlaywrightStorageState {
  return {
    cookies: [{ name: 'app_session', value, domain: 'app.speedup-startup.example', path: '/', expires: -1, httpOnly: true, secure: true, sameSite: 'Lax' }],
    origins: [],
  }
}

class TimedLoginManager extends PersonaAuthManager {
  inFlight = 0
  peak = 0
  failHandle: string | null = null
  handles = new Map<string, string>()
  override async authenticatePersona(_storage: Store, _projectId: string, personaId: string) {
    const handle = this.handles.get(personaId) ?? personaId
    this.inFlight += 1
    this.peak = Math.max(this.peak, this.inFlight)
    await sleep(50)
    this.inFlight -= 1
    if (handle === this.failHandle) throw new Error(`login failed for ${handle}`)
    return ok<AuthenticateResult>({
      ...{ personaId, handle, adapterUsed: 'browser_session', headerType: 'cookie' },
      ...{ pageGets: [], accountAnswers: [], heldBack: [], unopenedPage: null },
    })
  }
}

function setupPersonaRun(t: test.TestContext, count: number) {
  const { store } = tempStore(t, 'kovo-speedup-auth-')
  const project = store.createProject({ requestId: randomUUID(), name: 'Auth App', seeds: [APP_ORIGIN] })
  const handles = new Map<string, string>()
  const personaIds = Array.from({ length: count }, (_, i) => createBrowserSessionPersona(store, {
    requestId: randomUUID(),
    projectId: project.id,
    handle: `user-${String.fromCharCode(97 + i)}`,
    roleLabel: 'Member',
    originAllowlist: [APP_ORIGIN],
    storageState: storageState(`sess_cookie_value_${i}_abcdef123456`),
    verifyPath: '/dashboard',
  })).map(p => { handles.set(p.id, p.handle); return p.id })
  const { id: runId } = store.createRun({
    requestId: randomUUID(), projectId: project.id, goal: 'Parallel persona login QA', 
    capabilityTier: 2, approvedPersonaIds: personaIds, budgetUsd: 5, budgetRequests: 0, maxRpsPerOrigin: 5,
    workerConcurrency: 1, workerMaxTurns: 5,
  })
  return { store, projectId: project.id, personaIds, runId, handles }
}

test('startRunRefreshers: personas log in concurrently (bounded at 4) and results keep persona order', async t => {
  const { store, projectId, personaIds, runId, handles } = setupPersonaRun(t, 6)
  const mgr = new TimedLoginManager({ resolveHost: async () => ['93.184.216.34'], killSwitch: new GlobalKillSwitch() })
  mgr.handles = handles
  t.after(() => mgr.stopAll())
  const started = Date.now()
  const results = await mgr.startRunRefreshers(store, runId, projectId, personaIds)
  const elapsed = Date.now() - started
  assert.deepEqual(results.map(r => r.personaId), personaIds)
  assert.equal(mgr.peak, DEFAULT_AUTH_CONCURRENCY)
  checkPerfBudget({
    file: import.meta.filename,
    name: 'startrunrefreshers-personas-log-in-concurrently-bounded',
    ms: elapsed,
    budgetMs: 6 * 50,
  })
  store.flushNow()
  assert.equal(store.eventsAfter(runId, 0, 1_000).filter(e => e.kind === 'persona.authenticated').length, 6)
})

test('startRunRefreshers: one failed persona still fails the run with that persona’s error and releases sessions', async t => {
  const { store, projectId, personaIds, runId, handles } = setupPersonaRun(t, 3)
  const mgr = new TimedLoginManager({ resolveHost: async () => ['93.184.216.34'], killSwitch: new GlobalKillSwitch() })
  mgr.handles = handles
  mgr.failHandle = 'user-b'
  t.after(() => mgr.stopAll())
  await assert.rejects(mgr.startRunRefreshers(store, runId, projectId, personaIds), /login failed for user-b/)
  assert.equal(mgr.sessions.has('user-a', runId), false, 'failed startup stops the run refreshers')
})

// ---------------------------------------------------------------------------
// 5. Auth-overlapped repo-sync prefetch/join + one-time concurrency persistence
// ---------------------------------------------------------------------------

test('joinScanStartRepoSync consumes an in-flight prefetch; a failed/aborted prefetch is re-run', async t => {
  const { store } = tempStore(t, 'kovo-speedup-join-')
  const project = store.createProject(newProject.parse({ requestId: randomUUID(), name: 'Org', seeds: ['https://app.example.test'] }))
  const { id } = store.createRun(newRun.parse({ requestId: randomUUID(), projectId: project.id, goal: 'Join QA' }))
  const run = store.run(id)
  const sentinel: ScanStartRepoSyncOutcome = { status: 'synced', repos: [], warnings: [], elapsedMs: 1 }
  let spawns = 0
  const spawn = () => { spawns += 1; return sleep(20).then(() => sentinel) }
  prefetchScanStartRepoSync(store, run, spawn)
  prefetchScanStartRepoSync(store, run, spawn)
  assert.equal(spawns, 1, 'prefetch is idempotent per run')
  assert.equal(await joinScanStartRepoSync(store, run, new AbortController().signal), sentinel)

  // A supervised prefetch that aborted resolves `undefined`: join falls back to its own sync.
  prefetchScanStartRepoSync(store, run, () => Promise.resolve(undefined))
  const env = withEnv({ KOVO_SKIP_SCAN_REPO_SYNC: '1' })
  t.after(() => env[Symbol.dispose]())
  assert.equal((await joinScanStartRepoSync(store, run, new AbortController().signal)).status, 'skipped_opt_out')
})

/** A real store that keeps every write of a run's worker concurrency, equal values too. */
function concurrencyStore() {
  const { store, addRun, events } = realRunStore(after)
  store.client.exec(`
    CREATE TABLE test_concurrency_writes (runId TEXT NOT NULL, workerConcurrency INTEGER NOT NULL);
    CREATE TRIGGER test_concurrency_write AFTER UPDATE OF worker_concurrency ON runs
    BEGIN INSERT INTO test_concurrency_writes VALUES (NEW.id, NEW.worker_concurrency); END;`)
  const newRunOf = (workerConcurrency = defaultWorkerConcurrency) => {
    const id = `run-${randomUUID()}`
    addRun({ id, scopeRevision: 1, workerConcurrency, budgetUsd: 25 })
    return store.run(id)
  }
  const updates = () => store.client.prepare('SELECT * FROM test_concurrency_writes').all().map(row => ({ ...row }))
  return { store, newRunOf, updates, events }
}

test('scaleRunWorkerConcurrency: persists the scaled value once for large org runs, never for small runs', () => {
  const { store, newRunOf, updates, events } = concurrencyStore()
  const big = newRunOf()
  const scaled = scaleRunWorkerConcurrency(store, big, { approvedHosts: () => 21, mountedRepos: () => 15, env: {} })
  assert.ok(scaled.workerConcurrency >= 12 && scaled.workerConcurrency <= 14)
  assert.deepEqual(updates(), [{ runId: big.id, workerConcurrency: scaled.workerConcurrency }])
  assert.equal(store.run(big.id).workerConcurrency, scaled.workerConcurrency)
  assert.equal(events()[0]?.kind, 'run.worker_concurrency_scaled')
  // Same scope revision: memoized no-op (no re-read of hosts/repos, no second write).
  let reads = 0
  scaleRunWorkerConcurrency(store, scaled, { approvedHosts: () => { reads += 1; return 99 }, mountedRepos: () => 99, env: {} })
  assert.equal(reads, 0)
  assert.equal(updates().length, 1)

  const small = newRunOf()
  assert.equal(scaleRunWorkerConcurrency(store, small, { approvedHosts: () => 2, mountedRepos: () => 1, env: {} }).workerConcurrency, 6)
  assert.equal(updates().length, 1, 'small runs are never rewritten')
})

test('scaleRunWorkerConcurrency: explicit option, env override, and operator-chosen run concurrency always win', () => {
  const { store, newRunOf, updates } = concurrencyStore()
  const workload = { approvedHosts: () => 21, mountedRepos: () => 15 }
  assert.equal(scaleRunWorkerConcurrency(store, newRunOf(), { ...workload, explicitOverride: 3, env: {} }).workerConcurrency, 6)
  assert.equal(scaleRunWorkerConcurrency(store, newRunOf(), { ...workload, env: { KOVO_WORKER_CONCURRENCY: '4' } }).workerConcurrency, 6)
  assert.equal(scaleRunWorkerConcurrency(store, newRunOf(), { ...workload, env: { KOVO_PHASE_B_CONCURRENCY: '4' } }).workerConcurrency, 6)
  assert.equal(scaleRunWorkerConcurrency(store, newRunOf(2), { ...workload, env: {} }).workerConcurrency, 2)
  assert.deepEqual(updates(), [])
})
