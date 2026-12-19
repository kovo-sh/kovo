/**
 * Workspace enumeration reads a nested `.gitignore` only when it is a regular file inside the root, and a `.gitignore`
 * it cannot read never silently drops the directory subtree: the walk continues and the cause is counted. The walk
 * outcome is a required-member ADT that Phase-0 reports verbatim in `phase0.discovery.staticWorkspace`.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { runPhase0Recon } from '../src/server/discovery/providers/phase0-recon.ts'
import { enumerateWorkspaceFiles } from '../src/server/discovery/workspace-file-budget.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import { buildStaticWorkspaceSnapshot } from '../src/server/static-workspace-snapshot.ts'
import { makeLabGrant, makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'http://127.0.0.1:4010'

function makeRoot(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-wfb-gitignore-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function writeSdlPackage(root: string): void {
  mkdirSync(join(root, 'pkg', 'schema'), { recursive: true })
  writeFileSync(join(root, 'pkg', 'schema', 'api.graphql'), 'type Query { ping: String }\n')
  writeFileSync(join(root, 'pkg', 'main.ts'), 'export const x = 1\n')
}

const rels = (root: string) => enumerateWorkspaceFiles(root, { maxEntries: 1000 })

test('a regular nested .gitignore is honoured and reports nothing unreadable', t => {
  const root = makeRoot(t)
  writeSdlPackage(root)
  writeFileSync(join(root, 'pkg', '.gitignore'), 'schema/\n')
  const out = rels(root)
  assert.deepEqual(out.entries.map(e => e.rel).sort(), ['pkg/.gitignore', 'pkg/main.ts'])
  assert.deepEqual(out.unreadable, {})
})

test('a symlinked .gitignore pointing outside the root is never followed or parsed', t => {
  const root = makeRoot(t)
  const outside = makeRoot(t)
  writeSdlPackage(root)
  writeFileSync(join(outside, 'host-rules'), '*\n')
  symlinkSync(join(outside, 'host-rules'), join(root, 'pkg', '.gitignore'))
  const out = rels(root)
  assert.deepEqual(out.entries.map(e => e.rel).sort(), ['pkg/main.ts', 'pkg/schema/api.graphql'])
  assert.equal(
    Object.values(out.unreadable).reduce((a, b) => a + b, 0),
    1,
  )
  assert.ok(
    Object.keys(out.unreadable).every(cause => cause.startsWith('gitignore_')),
    JSON.stringify(out.unreadable),
  )
})

test(
  'a FIFO .gitignore neither blocks the synchronous walk nor drops the subtree',
  { timeout: 4000 },
  t => {
    const root = makeRoot(t)
    writeSdlPackage(root)
    execFileSync('mkfifo', [join(root, 'pkg', '.gitignore')])
    const out = rels(root)
    assert.deepEqual(out.entries.map(e => e.rel).sort(), ['pkg/main.ts', 'pkg/schema/api.graphql'])
    assert.deepEqual(out.unreadable, { gitignore_not_regular: 1 })
  },
)

test('a directory named .gitignore keeps the subtree and surfaces the cause in snapshot walkStats', t => {
  const root = makeRoot(t)
  writeSdlPackage(root)
  mkdirSync(join(root, 'pkg', '.gitignore'))
  const out = rels(root)
  assert.deepEqual(out.entries.map(e => e.rel).sort(), ['pkg/main.ts', 'pkg/schema/api.graphql'])
  assert.deepEqual(out.unreadable, { gitignore_not_regular: 1 })

  const snap = buildStaticWorkspaceSnapshot(root, { maxFiles: 100, retainSource: () => true })
  assert.ok(
    snap.sourceByPath.has('pkg/schema/api.graphql'),
    'SDL under the directory must still be cached',
  )
  assert.equal(snap.walkStats.kind, 'walked')
  assert.deepEqual(snap.walkStats.unreadable, { gitignore_not_regular: 1 })
})

test('a missing repos dir is a no_root walk, never a clean walked one', t => {
  const snap = buildStaticWorkspaceSnapshot(join(makeRoot(t), 'absent'), {
    maxFiles: 100,
    retainSource: () => true,
  })
  assert.deepEqual(
    { ...snap.walkStats },
    { kind: 'no_root', walkCount: 1, filesScanned: 0, bytesRead: 0 },
  )
})

test(
  'Phase-0 surfaces the walk outcome (FIFO .gitignore, unlistable dir) in phase0.discovery without blocking',
  { timeout: 4000 },
  async t => {
    const reposDir = makeRoot(t)
    const repo = join(reposDir, 'acme', 'tenant-api')
    writeSdlPackage(repo)
    execFileSync('mkfifo', [join(repo, 'pkg', '.gitignore')])
    const locked = join(repo, 'locked')
    mkdirSync(locked)
    chmodSync(locked, 0o000)
    const lockedUnreadable = process.getuid?.() !== 0

    const { storage } = makeStore(t, 'kovo-wfb-gitignore-phase0-')
    const setup = await setupApprovedRun(storage, { seeds: [ORIGIN], budgetRequests: 100 })
    t.after(() => runAllRunDisposers(setup.runId))
    // Restore before the root's rmSync after-hook (after-hooks run in registration order).
    await runPhase0Recon({
      storage,
      runId: setup.runId,
      scopeRevision: setup.run.scopeRevision,
      tier: 0,
      origins: [ORIGIN],
      budgetRequests: 100,
      reposDir,
      personas: [],
      browser: null,
      assignmentId: 'asg-wfb-gitignore-phase0',
      onExchange: () => assert.fail('Tier-0 Phase-0 never issues live requests'),
      broker: new RequestBroker({ rejectUnauthorized: false }),
      grant: makeLabGrant(ORIGIN, { tier: 0 }),
      signal: AbortSignal.timeout(4_000),
    }).finally(() => chmodSync(locked, 0o700))
    const event = storage
      .eventsAfter(setup.runId, 0, 5_000)
      .find(e => e.kind === 'phase0.discovery')
    const detail = (
      typeof event?.detail === 'string' ? JSON.parse(event.detail) : event?.detail
    ) as { staticWorkspace?: unknown } | undefined
    assert.deepEqual(detail?.staticWorkspace, {
      kind: 'walked',
      walkCount: 1,
      filesScanned: 2,
      bytesRead: 'type Query { ping: String }\n'.length,
      filesObserved: 2,
      maxFiles: 20_000,
      enumerationCapped: false,
      unreadable: { gitignore_not_regular: 1, ...(lockedUnreadable ? { dir_EACCES: 1 } : {}) },
    })
  },
)
