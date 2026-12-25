/**
 * Rung-1 guards: remediation checkout / Docker verdicts and storage citation / maintenance failures fail closed.
 *  1. `cloneGithubRepos` never reports a real repo as empty when the post-clone HEAD probes fail (PATH-shimmed git).
 *  2. A killed container (`exitCode === null`) is `toolchain_unavailable`, never a patch `failed` (PATH-shimmed docker).
 *  3. `listProtectedExchangeIdsForRun` throws `StageError` on corrupt citation JSON / SQLite errors (real node:sqlite).
 *  4. `AppRuntime` maintenance failures are counted, logged, and surfaced (real Store + real GC liveness fault).
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { chmodSync, existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'
import { AppRuntime } from '../src/server/app-runtime.ts'
import { StageError } from '../src/server/core/result/stage-result.ts'
import { cloneGithubRepos, projectReposDir } from '../src/server/remediation/github-repo-sync.ts'
import { verifyPatchApplicability } from '../src/server/remediation/patch-workflow-validate.ts'
import type { WorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import { listProtectedExchangeIdsForRun } from '../src/server/storage/repos/findings-queries.ts'

function tempDir(t: test.TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** Prepend a dir holding an executable `name` shim to PATH for the duration of the test. */
function shimOnPath(t: test.TestContext, root: string, name: string, script: string): void {
  const bin = join(root, `shim-${name}`)
  mkdirSync(bin, { recursive: true })
  writeFileSync(join(bin, name), script, { mode: 0o755 })
  chmodSync(join(bin, name), 0o755)
  const saved = process.env.PATH
  process.env.PATH = `${bin}:${saved ?? ''}`
  t.after(() => {
    // Drop only this shim's entry: a test shims twice and `t.after` runs its hooks in registration (non-LIFO) order.
    const path = (process.env.PATH ?? '')
      .split(':')
      .filter(p => p !== bin)
      .join(':')
    if (saved === undefined && path === '') delete process.env.PATH
    else process.env.PATH = path
  })
}

function bareOrigin(work: string, repo: string, withCommit: boolean): string {
  const originRoot = join(work, 'origin')
  const bare = join(originRoot, 'acme', `${repo}.git`)
  mkdirSync(join(originRoot, 'acme'), { recursive: true })
  if (!withCommit) {
    execFileSync('git', ['init', '-q', '--bare', '-b', 'main', bare])
    return originRoot
  }
  const src = join(work, `src-${repo}`)
  execFileSync('git', ['init', '-q', '-b', 'main', src])
  writeFileSync(join(src, 'app.js'), 'export const ok = true\n')
  const id = ['-c', 'user.email=qa@example.test', '-c', 'user.name=QA']
  execFileSync('git', ['-C', src, 'add', '.'])
  execFileSync('git', ['-C', src, ...id, 'commit', '-q', '-m', 'init'])
  execFileSync('git', ['clone', '-q', '--bare', src, bare])
  return originRoot
}

function cloneOpts(work: string, originRoot: string) {
  const patPath = join(work, 'test-github.pat')
  writeFileSync(patPath, 'github_pat_11TEST_SL4_FIX3_0123456789\n', { mode: 0o600 })
  return { patPath, gitBaseUrl: `file://${originRoot}`, allowLocalFileProtocol: true }
}

test('clone: a genuinely empty repo syncs empty; a failing HEAD probe fails closed (never a silent treeCount 0)', async t => {
  const work = tempDir(t, 'kovo-sl4f3-clone-')
  const reposDir = projectReposDir(work, 'proj-sl4f3')

  const emptyOrigin = bareOrigin(work, 'empty', false)
  const empty = await cloneGithubRepos(
    ['acme/empty'],
    reposDir,
    undefined,
    cloneOpts(work, emptyOrigin),
  )
  assert.equal(empty.length, 1)
  assert.equal(empty[0]!.commitSha, undefined)
  assert.equal(empty[0]!.treeCount, 0)

  const fullOrigin = bareOrigin(work, 'full', true)
  const healthy = await cloneGithubRepos(
    ['acme/full'],
    reposDir,
    undefined,
    cloneOpts(work, fullOrigin),
  )
  assert.match(healthy[0]!.commitSha ?? '', /^[0-9a-f]{7,}$/)
  assert.ok(healthy[0]!.treeCount > 0)

  // Real git for everything except the ref-listing probe, which dies like a corrupt/timed-out git would.
  const realGit = execFileSync('sh', ['-c', 'command -v git'], { encoding: 'utf8' }).trim()
  shimOnPath(
    t,
    work,
    'git',
    `#!/bin/sh\nfor a in "$@"; do [ "$a" = for-each-ref ] && { echo 'fatal: shim' >&2; exit 128; }; done\nexec ${realGit} "$@"\n`,
  )
  await assert.rejects(
    () =>
      cloneGithubRepos(
        ['acme/broken'],
        reposDir,
        undefined,
        cloneOpts(work, bareOrigin(work, 'broken', true)),
      ),
    /fatal: shim/,
  )
  assert.equal(
    existsSync(join(reposDir, 'acme', 'broken')),
    false,
    'no half-synced repo left behind',
  )
})

const BEFORE = 'export function allow() {\n  return true\n}\n'
const AFTER = 'export function allow() {\n  return false\n}\n'
const DIFF = `--- a/src/a.txt\n+++ b/src/a.txt\n@@ -1,3 +1,3 @@\n export function allow() {\n-  return true\n+  return false\n }\n`

async function validateWithDockerShim(t: test.TestContext, script: string, abortOnMarker: boolean) {
  const work = tempDir(t, 'kovo-sl4f3-docker-')
  const repoRoot = join(work, 'repo')
  mkdirSync(join(repoRoot, 'src'), { recursive: true })
  mkdirSync(join(repoRoot, 'node_modules'), { recursive: true })
  writeFileSync(join(repoRoot, 'src', 'a.txt'), BEFORE)
  writeFileSync(join(repoRoot, 'node_modules', 'dep.js'), '')
  const marker = join(work, 'docker-started')
  shimOnPath(t, work, 'docker', script.replaceAll('$MARKER', marker))
  const ac = new AbortController()
  const poll = abortOnMarker
    ? setInterval(() => {
        if (existsSync(marker)) ac.abort()
      }, 10)
    : undefined
  try {
    return await verifyPatchApplicability({
      registryPolicy: 'offline_only',
      repoRoot,
      repo: 'svc',
      diff: DIFF,
      fixBefore: '  return true',
      fixAfter: '  return false',
      codeLocations: [{ repo: 'svc', file: 'src/a.txt', startLine: 2, endLine: 2 }],
      backend: { workerImage: 'kovo-worker:test' } as WorkerBackend,
      testCommand: 'npm test',
      signal: ac.signal,
    })
  } finally {
    clearInterval(poll)
  }
}

test('repoExec: a killed container is toolchain_unavailable and never blames the patch', async t => {
  const hung = await validateWithDockerShim(
    t,
    '#!/bin/sh\n[ "$1" = run ] || exit 0\n: > "$MARKER"\nexec sleep 30\n',
    true,
  )
  assert.equal(hung.repoExec?.status, 'toolchain_unavailable')
  assert.equal(hung.repoExec?.reason, 'container_timeout_or_aborted')
  assert.equal(hung.repoExec?.exitCode, null)
  assert.doesNotMatch(hung.error ?? '', /Repo tests failed/)

  const red = await validateWithDockerShim(t, '#!/bin/sh\necho "1 failing" >&2\nexit 1\n', false)
  assert.equal(red.repoExec?.status, 'failed')
  assert.equal(red.error, 'Repo tests failed on the patched copy (exit 1).')
})

test('protected exchanges: optional tables are skipped; corrupt JSON and SQLite errors throw StageError', () => {
  const db = new DatabaseSync(':memory:')
  assert.equal(listProtectedExchangeIdsForRun(db, 'run-1').size, 0, 'minimal schema cites nothing')

  db.exec(`
    CREATE TABLE findings (run_id TEXT, finding TEXT);
    CREATE TABLE replay_specs (run_id TEXT, spec TEXT);
    CREATE TABLE second_order_canaries (run_id TEXT, surfaced_exchange_id TEXT);
    CREATE TABLE broker_exchanges (id TEXT, run_id TEXT);
  `)
  for (const id of ['ex-c', 'ex-f', 'ex-s']) {
    db.prepare('INSERT INTO broker_exchanges VALUES (?, ?)').run(id, 'run-1')
  }
  db.prepare('INSERT INTO findings VALUES (?, ?)').run(
    'run-1',
    JSON.stringify({ exchangeIds: ['ex-f'] }),
  )
  db.prepare('INSERT INTO replay_specs VALUES (?, ?)').run(
    'run-1',
    JSON.stringify({ exchangeId: 'ex-s' }),
  )
  db.prepare('INSERT INTO second_order_canaries VALUES (?, ?)').run('run-1', 'ex-c')
  db.prepare('INSERT INTO second_order_canaries VALUES (?, NULL)').run('run-1')
  assert.deepEqual([...listProtectedExchangeIdsForRun(db, 'run-1')].sort(), [
    'ex-c',
    'ex-f',
    'ex-s',
  ])

  db.exec('CREATE TABLE facts (run_id TEXT, exchange_ids TEXT, data TEXT)')
  db.prepare('INSERT INTO facts VALUES (?, ?, ?)').run('run-1', '["ex-x"', '{}')
  assert.throws(
    () => listProtectedExchangeIdsForRun(db, 'run-1'),
    (err: unknown) =>
      err instanceof StageError &&
      err.stageCode === 'corrupt_reference' &&
      /facts\.exchange_ids/.test(err.message),
  )

  const broken = new DatabaseSync(':memory:')
  broken.exec(`
    CREATE TABLE gone (x TEXT);
    CREATE VIEW findings AS SELECT x AS run_id, x AS finding FROM gone;
    DROP TABLE gone;
  `)
  assert.throws(
    () => listProtectedExchangeIdsForRun(broken, 'run-1'),
    (err: unknown) => err instanceof StageError && err.stageCode === 'exception',
  )
})

test('maintenance: AppRuntime counts + logs every background failure and surfaces it in health and dispose', async t => {
  const dir = tempDir(t, 'kovo-sl4f3-maint-')
  const warnings: string[] = []
  t.mock.method(console, 'warn', (line: string) => warnings.push(String(line)))
  const runtime = new AppRuntime({
    dataDir: dir,
    autoStartMaintenance: false,
    maintenance: {
      ttlRetention: { kind: 'from_env' },
      walCheckpointIntervalMs: 0,
      maintenanceIntervalMs: 0,
    },
  })
  t.after(async () => {
    if (!runtime.isDisposed) await runtime.dispose()
  })
  assert.deepEqual(runtime.maintenance.health(), { errorCount: 0, lastMaintenanceError: null })

  // A required GC liveness table vanishing is a real `schema_missing` fault, not a silent no-op.
  runtime.store.client.exec('ALTER TABLE evidence RENAME TO evidence_quarantined')
  const report = runtime.maintenance.runMaintenanceCycle()
  assert.equal(report.gcAborted, true)
  const health = runtime.maintenance.health()
  assert.ok(health.errorCount >= 1)
  assert.equal(health.lastMaintenanceError?.code, 'schema_missing')
  assert.ok(
    warnings.some(w => w.includes('storage-maintenance error') && w.includes('"schema_missing"')),
    warnings.join('\n'),
  )

  const disposed = await runtime.dispose()
  assert.ok(
    disposed.errors.some(e =>
      /^maintenance: \d+ background error\(s\); last liveness\/schema_missing/.test(e),
    ),
    disposed.errors.join('\n'),
  )
})
