/**
 * Zero non-kernel `-> storage` DAG (Council 15 Phase 2B final), runtime half: persona custody/auth, the canary broker,
 * model settings and the worker session reader reach storage only through typed `Store` repositories and the
 * load-time registration ports in `core/ports/storage-boundary-ports.ts` (OOB relay factory, default store,
 * mounted-repo reader). The import-edge and facade-size half is
 * `scripts/static-invariants/dag-zero-nonkernel-storage.mts` (`check-repo-invariants`).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { constants as sqliteConstants } from 'node:sqlite'
import { describe, test } from 'node:test'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import type { BoundaryStore } from '../src/server/core/ports/boundary-storage.ts'
import {
  mountedRepoReaderPort,
  oobRelayModulePort,
} from '../src/server/core/ports/storage-boundary-ports.ts'
import '../src/server/remediation/github-connector.ts'
import {
  listModelProfiles,
  setModelProfileEnabled,
} from '../src/server/runtime/llm/model-settings.ts'
import { OobProfileError, OobRelay } from '../src/server/storage/oob-relay.ts'
import { Store } from '../src/server/store.ts'
import { resolvePrimaryLabRepoDir } from '../src/server/worker-session-reader.ts'

// Compile-time contract: the concrete facade satisfies the boundary view, row port included.
const storeSatisfiesPort: (store: Store) => BoundaryStore = store => store
void storeSatisfiesPort

/** Drizzle wraps the engine error; the SQLite authorizer denial is its `cause`. */
const deniedRead = (error: unknown): boolean =>
  error instanceof Error &&
  error.cause instanceof Error &&
  /access to \S+ is prohibited/.test(error.cause.message)

function withStore(t: { after(fn: () => void): void }): Store {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-dag-zero-storage-'))
  const store = new Store(dir)
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  return store
}

describe('zero non-kernel storage edges', () => {
  test('storage registers the real OOB relay module exports with the port', () => {
    const port = oobRelayModulePort()
    assert.equal(port.OobRelay, OobRelay)
    assert.equal(port.OobProfileError, OobProfileError)
    assert.equal(port.resolveOobRelayProfile(undefined, {}).mode, 'loopback')
  })

  test('canary rows round-trip through store.boundaryRows (mint, callback backfill, run scoping)', t => {
    const store = withStore(t)
    const project = store.projectsRepo.createProject({
      requestId: randomUUID(),
      name: 'DAG zero storage canaries',
      seeds: ['https://app.example.test'],
      environment: 'public',
    })
    const run = store.createRun({
      requestId: randomUUID(),
      projectId: project.id,
      goal: 'Benign canary verification.',
      sourceMode: 'public',
      capabilityTier: 1,
      budgetUsd: 1,
      budgetRequests: 0,
      maxRpsPerOrigin: 1,
      workerConcurrency: 1,
      workerMaxTurns: 1,
    })
    const broker = new CanaryBroker({ storage: store })
    t.after(() => broker.closeOob())
    const minted = broker.mint(store, run.id, 'assignment', 'benign canary verification')
    assert.equal(store.boundaryRows.findCanary(minted.token, run.id)?.triggered, false)
    assert.equal(store.boundaryRows.findCanary(minted.token, randomUUID()), undefined)
    broker.recordCallback(minted.token, { protocol: 'http', method: 'GET' })
    const checked = broker.check(store, run.id, minted.token)
    assert.equal(checked.found, true)
    assert.equal(checked.triggered, true)
    assert.equal(store.boundaryRows.findCanary(minted.token)?.triggered, true)
    assert.equal(broker.check(store, randomUUID(), minted.token).found, false)
  })

  test('model profiles and run telemetry resolve through typed Store repositories', t => {
    const store = withStore(t)
    assert.deepEqual(listModelProfiles(store), [])
    assert.throws(
      () => setModelProfileEnabled(randomUUID(), true, store),
      /Model profile not found/,
    )
    const telemetry = store.runTelemetryRows.coverageTelemetry(randomUUID())
    assert.deepEqual(
      Object.values(telemetry).map(rows => rows.length),
      [0, 0, 0, 0, 0, 0],
    )
    assert.equal(store.runTelemetryRows.assignment(randomUUID()), undefined)
  })

  test('typed repositories read the live store connection (a real SQLite read fault surfaces)', t => {
    const store = withStore(t)
    // Allowed fault edge: SQLite's own authorizer denies table reads on the live connection.
    store.client.setAuthorizer(action =>
      action === sqliteConstants.SQLITE_READ
        ? sqliteConstants.SQLITE_DENY
        : sqliteConstants.SQLITE_OK,
    )
    try {
      assert.throws(() => store.boundaryRows.listProjectPersonaRows(randomUUID()), deniedRead)
      assert.throws(() => store.modelProfileRows.list(), deniedRead)
      assert.throws(() => store.runTelemetryRows.assignment(randomUUID()), deniedRead)
    } finally {
      store.client.setAuthorizer(null)
    }
    assert.deepEqual(store.boundaryRows.listProjectPersonaRows(randomUUID()), [])
  })

  test('lab repo resolution uses the registered mounted-repo reader', t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-dag-zero-repos-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const projectId = randomUUID()
    const base = mountedRepoReaderPort().projectReposDir(dir, projectId)
    assert.equal(resolvePrimaryLabRepoDir(dir, projectId), base)
    mkdirSync(join(base, 'acme', 'web', '.git'), { recursive: true })
    assert.equal(resolvePrimaryLabRepoDir(dir, projectId, 'web'), join(base, 'acme', 'web'))
  })
})
