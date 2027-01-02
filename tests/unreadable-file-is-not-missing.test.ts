/**
 * A file or folder that cannot be read, or cannot be closed after a write, is a named failure: never "not found", never a
 * clean sweep, never a finished sync. Real folders and the real store; each case also shows the readable twin.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import fs, {
  chmodSync,
  existsSync,
  mkdirSync,
  readFileSync,
  readlinkSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
import { dirname, join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { cloneGithubRepos } from '../src/server/remediation/github-repo-sync.ts'
import { purgeExpiredArtifacts } from '../src/server/storage/artifact-ttl.ts'
import { StorageMaintenanceController } from '../src/server/storage/storage-maintenance.ts'
import {
  recordLostAnswers,
  STORED_ANSWERS_LOST_EVENT,
} from '../src/server/storage/repos/lost-answers.ts'
import { Store } from '../src/server/store.ts'
import { placeRun } from './helpers/place-run.ts'
import { makeStore, makeTempDir, setupApprovedRun } from './v4-tier-helpers.ts'

const DAY_MS = 24 * 60 * 60_000
const ORIGIN = 'http://127.0.0.1:4319'

/** Sets the mode of `path` until the end of the block. */
function lock(path: string, mode = 0o000): Disposable {
  chmodSync(path, mode)
  return { [Symbol.dispose]: () => chmodSync(path, 0o700) }
}

function staleFile(path: string): string {
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, 'x')
  utimesSync(path, 1_000_000, 1_000_000)
  return path
}

async function runWithArtifact(t: TestContext) {
  const { storage } = makeStore(t)
  const { runId } = await setupApprovedRun(storage, { seeds: [ORIGIN] })
  const run = storage.run(runId)
  const worker = storage.makeWorker(run, 'investigation', run.candidates[0]!, 'Probe', 'reads')
  const artifact = storage.addArtifact(run, worker, 'observation', 'note', 'the content')
  storage.flushNow()
  return { storage, runId, worker, artifact, runDir: join(storage.directory, 'artifacts', runId) }
}

function recordPost(storage: Store, runId: string, assignmentId: string) {
  return storage.recordExchange({
    ...{ runId, assignmentId, scopeRevision: storage.run(runId).scopeRevision },
    ...{ origin: ORIGIN, finalOrigin: ORIGIN, redirectOrigins: [], mediaType: 'text/plain' },
    ...{ respHeaders: {}, durationMs: 1, method: 'POST', personaHandle: null, status: 200 },
    pathAndQuery: '/api/user_settings',
    reqHeaders: { 'content-type': 'application/json' },
    reqBody: { text: '{"a":1}', wireBytes: 7, truncated: false },
    body: 'ok',
    extent: 'whole',
  })
}

describe('unreadable folders', { skip: process.getuid?.() === 0 && 'root ignores modes' }, () => {
  test('an artifact in a locked folder is refused by the disk, not "not found"', async t => {
    const { storage, runId, artifact, runDir } = await runWithArtifact(t)
    assert.equal(storage.artifact(runId, artifact.id).content, 'the content')
    for (const mode of [0o000, 0o400]) {
      using _locked = lock(runDir, mode)
      assert.throws(() => storage.artifact(runId, artifact.id), { code: 'EACCES' })
    }
    fs.rmSync(runDir, { recursive: true })
    assert.throws(() => storage.artifact(runId, artifact.id), /Artifact not found/)
  })

  test('a blob in a locked folder is refused by the disk, not "not found"', async t => {
    const { storage, runId, runDir } = await runWithArtifact(t)
    const { id } = storage.writeBlob('the body', [], runId)
    assert.equal(storage.readBlob(id, runId), 'the body')
    {
      using _locked = lock(runDir)
      assert.throws(() => storage.readBlob(id, runId), { code: 'EACCES' })
    }
    fs.rmSync(runDir, { recursive: true })
    assert.throws(() => storage.readBlob(id, runId), /Artifact not found/)
  })

  test('an answer that the disk refuses to read is not called gone or damaged; a removed one is', async t => {
    const { storage, runId, worker, runDir } = await runWithArtifact(t)
    recordPost(storage, runId, worker.id)
    storage.flushNow()
    const told = async () => {
      await recordLostAnswers(storage.session, runId)
      return storage.eventsAfter(runId, 0).findLast(e => e.kind === STORED_ANSWERS_LOST_EVENT)
        ?.message
    }
    assert.equal(await told(), undefined)
    {
      using _locked = lock(join(runDir, 'blobs'))
      const message = await told()
      assert.match(message!, /2 stored answers could not be read \(EACCES\)\./)
      assert.doesNotMatch(message!, /gone or damaged/)
    }
    fs.rmSync(join(runDir, 'blobs'), { recursive: true })
    assert.match((await told())!, /2 stored answers were gone or damaged, as after a power cut\./)
  })

  test('the store still opens when the saved request body of a finding is in a locked folder', async t => {
    const { storage, runId, worker, runDir } = await runWithArtifact(t)
    const run = storage.run(runId)
    const exchange = recordPost(storage, runId, worker.id)
    storage.flushNow()
    const finding = {
      ...{ origin: ORIGIN, cwe: 'CWE-639', category: 'bac', method: 'POST' },
      ...{ endpoint: '/api/user_settings', exchangeIds: [exchange.id] },
    }
    storage.client.exec('DROP TRIGGER IF EXISTS findings_confirmation_evidence_insert')
    storage.client
      .prepare(
        `INSERT INTO findings (id, run_id, asset_id, goal_revision, check_id, case_id, finding_kind, provenance,
           verification_class, source_origins, status, severity, cwe, origin, triage_status, fingerprint_hash, finding)
         VALUES ('f1', ?, ?, 0, 'c', 'f1', 'exploit', 'agent_only', 'runtime_confirmed', '[]', 'needs_review', 'high',
           'CWE-639', ?, 'open', 'stored-hash', ?)`,
      )
      .run(runId, run.approved[0]!, ORIGIN, JSON.stringify(finding))
    storage.close()
    const warnings: string[] = []
    t.mock.method(console, 'warn', (line: unknown) => void warnings.push(String(line)))
    const reopen = () => {
      const other = new Store(storage.directory)
      const row = other.client.prepare(`SELECT fingerprint_hash AS hash FROM findings`).get()
      other.close()
      return { hash: row?.hash, named: warnings.filter(w => w.includes('body_unreadable')).length }
    }
    assert.deepEqual(reopen(), { hash: 'stored-hash', named: 0 })
    using _locked = lock(runDir)
    assert.deepEqual(reopen(), { hash: 'stored-hash', named: 1 })
  })

  test('the orphan sweep counts each folder it may not read', async t => {
    const { storage, runId, runDir } = await runWithArtifact(t)
    const controller = new StorageMaintenanceController({
      store: storage,
      ttlRetention: { kind: 'disabled' },
    })
    const refused = () => controller.sweepOrphans({ graceMs: 0 }).scratchEacces
    const artifacts = join(storage.directory, 'artifacts')
    const sessions = join(storage.directory, 'agent-sessions')
    mkdirSync(sessions, { recursive: true })
    placeRun(storage, runId, { status: 'complete' })
    assert.equal(refused(), 0)
    for (const dir of [artifacts, sessions, runDir])
      for (const mode of [0o000, 0o400]) {
        if (dir === sessions) staleFile(join(sessions, 'orphan.sqlite'))
        using _locked = lock(dir, mode)
        assert.ok(refused() > 0, `${dir} ${mode.toString(8)}`)
      }
    assert.equal(refused(), 0)
    assert.equal(existsSync(join(sessions, 'orphan.sqlite')), false)
  })

  test('the TTL purge and its audit entry count each temp entry it may not read or remove', async t => {
    const { storage } = makeStore(t)
    const tmp = join(storage.directory, 'tmp')
    const purge = () => {
      const result = purgeExpiredArtifacts(storage, {
        ...{ tempFileTtlMs: DAY_MS, pinnedRunIds: new Set<string>() },
        runGuard: { kind: 'terminal_only', protectedRunIds: new Set() },
      })
      const audit = storage.client
        .prepare(
          `SELECT json_extract(detail, '$.unreadable') AS n FROM tenant_audit_log
           WHERE action = 'artifact.ttl_purge' ORDER BY rowid DESC LIMIT 1`,
        )
        .get()
      assert.equal(audit?.n, result.unreadable)
      return [result.tempFilesDeleted, result.unreadable]
    }
    assert.deepEqual(purge(), [0, 0], 'no temp folder is nothing to clean')
    for (const mode of [0o000, 0o400, 0o500]) {
      const kept = staleFile(join(tmp, 'locked', 'old'))
      staleFile(join(tmp, 'open', 'old'))
      {
        using _locked = lock(dirname(kept), mode)
        assert.deepEqual(purge(), [1, 1], mode.toString(8))
      }
      assert.ok(existsSync(kept))
      assert.deepEqual(purge(), [1, 0])
    }
  })
})

test('a repository file whose close fails stops the sync', async t => {
  const work = makeTempDir(t, 'kovo-close-fails-')
  const origin = join(work, 'origin', 'acme', 'app.git')
  const source = join(work, 'source')
  const git = (...args: string[]) => execFileSync('git', args, { stdio: 'ignore' })
  mkdirSync(source)
  writeFileSync(join(source, 'full.txt'), 'content')
  writeFileSync(join(source, 'empty.txt'), '')
  git('init', '-b', 'main', source)
  git('-C', source, 'add', '.')
  const author = ['-c', 'user.name=QA', '-c', 'user.email=qa@example.test']
  git('-C', source, ...author, 'commit', '-m', 'files')
  git('clone', '--bare', source, origin)
  const patPath = join(work, 'pat')
  writeFileSync(patPath, `github_pat_${'a'.repeat(30)}`, { mode: 0o600 })

  const close = fs.closeSync
  let failing: string | null = null
  fs.closeSync = fd => {
    const path = readlinkSync(`/proc/self/fd/${fd}`)
    close(fd)
    if (failing !== null && path.endsWith(failing))
      throw Object.assign(new Error('EDQUOT: quota exceeded, close'), { code: 'EDQUOT' })
  }
  syncBuiltinESMExports()
  t.after(() => {
    fs.closeSync = close
    syncBuiltinESMExports()
  })
  const sync = (name: string) =>
    cloneGithubRepos(['acme/app'], join(work, name), undefined, {
      patPath,
      gitBaseUrl: `file://${join(work, 'origin')}`,
      allowLocalFileProtocol: true,
    })
  await sync('ok')
  assert.equal(readFileSync(join(work, 'ok', 'acme', 'app', 'full.txt'), 'utf8'), 'content')
  for (failing of ['/full.txt', '/empty.txt']) {
    await assert.rejects(sync('bad'), { code: 'EDQUOT' }, failing)
    assert.equal(existsSync(join(work, 'bad', 'acme', 'app')), false)
  }
})
