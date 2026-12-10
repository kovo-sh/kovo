/**
 * Runtime <-> discovery compute seam: discovery submits sandboxed parsing through the core
 * `ComputePoolPort` (registered by the runtime pool facade) and owns its own worker entry, so no
 * runtime file imports discovery and no discovery file imports runtime or remediation.
 */
import assert from 'node:assert/strict'
import { readdirSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { after, test } from 'node:test'
import { extractResolvedImports, loadResolverConfig } from '../scripts/lib/ts-imports.ts'
import {
  runComputeTask,
  UntrustedComputeAbortedError,
} from '../src/server/core/ports/runtime-discovery.ts'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const DISCOVERY_ENTRY = 'src/server/discovery/providers/phase0/untrusted-task-worker-entry.ts'

const RUNTIME_SIDE = [
  'src/server/parser-worker-entry.ts',
  ...readdirSync(join(REPO_ROOT, 'src/server/runtime/sandbox'))
    .filter(name => name.startsWith('untrusted-compute-pool'))
    .map(name => `src/server/runtime/sandbox/${name}`),
]
const DISCOVERY_SIDE = [
  'src/server/static-workspace-snapshot.ts',
  'src/server/discovery/providers/phase0-recon.ts',
  ...readdirSync(join(REPO_ROOT, 'src/server/discovery/providers/phase0'), { recursive: true })
    .map(String)
    .filter(name => name.endsWith('.ts'))
    .map(name => `src/server/discovery/providers/phase0/${name}`),
]
const DISCOVERY_FLAT_FILES = new Set(['src/server/static-workspace-snapshot.ts'])

function importTargets(files: readonly string[]): Array<{ from: string; to: string }> {
  const config = loadResolverConfig(REPO_ROOT)
  return files.flatMap(from =>
    extractResolvedImports(from, config).flatMap(edge =>
      edge.resolved ? [{ from, to: edge.resolved }] : [],
    ),
  )
}

after(async () => {
  const { closeSharedUntrustedComputePool } =
    await import('../src/server/runtime/sandbox/untrusted-compute-pool.ts')
  await closeSharedUntrustedComputePool()
})

test('runtime compute files never import discovery; discovery compute files never import runtime or remediation', () => {
  const upward = importTargets(RUNTIME_SIDE).filter(
    e => e.to.startsWith('src/server/discovery/') || DISCOVERY_FLAT_FILES.has(e.to),
  )
  assert.deepEqual(upward, [])
  const sideways = importTargets(DISCOVERY_SIDE).filter(
    e => e.to.startsWith('src/server/runtime/') || e.to.startsWith('src/server/remediation/'),
  )
  assert.deepEqual(sideways, [])
})

test('an unregistered compute pool fails closed as an abort instead of degrading to an empty parse', async () => {
  await assert.rejects(
    runComputeTask(
      'parse_json_or_yaml',
      { text: '{"openapi":"3.0.0"}' },
      {},
      {
        lane: 'thread',
        workerEntry: DISCOVERY_ENTRY,
      },
    ),
    (err: unknown) =>
      err instanceof UntrustedComputeAbortedError &&
      /untrusted compute pool is not registered/.test(err.message),
  )
})

test('the runtime pool serves discovery tasks from the discovery worker entry and refuses foreign entries', async () => {
  await import('../src/server/runtime/sandbox/untrusted-compute-pool.ts')
  const { parseJsonOrYamlInWorker } =
    await import('../src/server/discovery/providers/phase0/untrusted-tasks.ts')
  const doc = await parseJsonOrYamlInWorker('openapi: 3.0.0\npaths:\n  /docs:\n    get: {}\n', {
    timeoutMs: 5_000,
  })
  assert.deepEqual(doc, { openapi: '3.0.0', paths: { '/docs': { get: {} } } })

  for (const workerEntry of [
    'src/server/../../evil-worker-entry.ts',
    'worker/bridge.ts',
    'src/server/store.ts',
  ]) {
    await assert.rejects(
      runComputeTask('parse_json_or_yaml', {}, {}, { lane: 'thread', workerEntry }),
      /Refusing untrusted compute worker entry/,
    )
  }
})

test('the discovery worker entry serves document parsing only: the retired grep_source scan kind is refused', async () => {
  await import('../src/server/runtime/sandbox/untrusted-compute-pool.ts')
  await assert.rejects(
    runComputeTask(
      'grep_source',
      { canonicalRoot: REPO_ROOT, start: REPO_ROOT, query: 'x' },
      { timeoutMs: 5_000 },
      { lane: 'host-compute', workerEntry: DISCOVERY_ENTRY },
    ),
    /Unsupported discovery compute task kind: grep_source/,
  )
})
