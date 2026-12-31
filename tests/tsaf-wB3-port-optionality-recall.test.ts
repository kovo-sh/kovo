/**
 * Recall seam ports are required, never `?` with a silent fallback: a runtime names its run id and its per-worker
 * workspace provider (`provisioned` | `host_only` + reason), and a live seam always meters. Type-level pins fail
 * `tsc` if a member turns optional again; the ratchet runs for real; a real in-process seam binds every member.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import {
  openSwarmWorkspace,
  type SwarmWorkspace,
} from '../src/server/engine/coding-swarm/run-artifacts.ts'
import type { SeamCodingSwarmRuntime } from '../src/server/engine/coding-swarm/seam-runtime-bridge.ts'
import type { MinimalSwarmRuntime } from '../src/server/engine/coding-swarm/worker-loop.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const ROOT = join(import.meta.dirname, '..')

/** `true` only when `K` is a required member of `T` that never admits `undefined`. */
type RequiredMember<T, K extends keyof T> =
  T extends Record<K, unknown> ? (undefined extends T[K] ? false : true) : false

const requiredMembers: readonly true[] = [
  true satisfies RequiredMember<MinimalSwarmRuntime, 'runId'>,
  true satisfies RequiredMember<MinimalSwarmRuntime, 'workspaces'>,
  true satisfies RequiredMember<SeamCodingSwarmRuntime, 'workspaces'>,
  true satisfies RequiredMember<V9Option7ExecutionSeam, 'getMetrics'>,
  true satisfies RequiredMember<V9Option7ExecutionSeam, 'deadlineMs'>,
  true satisfies RequiredMember<V9Option7ExecutionSeam, 'signal'>,
  true satisfies RequiredMember<V9Option7ExecutionSeam, 'onEvent'>,
  true satisfies RequiredMember<V9Option7ExecutionSeam, 'onTurn'>,
  true satisfies RequiredMember<V9Option7ExecutionSeam, 'onComplete'>,
  true satisfies RequiredMember<V9Option7ExecutionSeam, 'onError'>,
]

describe('recall seam port optionality', () => {
  it('the ratchet passes with the burned-down entries gone from code and baseline', () => {
    assert.equal(requiredMembers.length, 10)
    const r = spawnSync(process.execPath, ['scripts/check-port-optionality.mts', '--json'], {
      cwd: ROOT,
      encoding: 'utf8',
    })
    assert.equal(r.status, 0, r.stderr)
    const report = JSON.parse(r.stdout) as {
      current: number
      baseline: number
      unexpected: unknown[]
      removed: string[]
    }
    assert.deepEqual(report.unexpected, [])
    assert.deepEqual(report.removed, [], 'the baseline holds no entry already gone from code')
    assert.ok(report.baseline <= 8, `baseline grew to ${report.baseline}`)
  })

  it('a live seam without a shell pool binds a named host-only provider, its run id and its metrics', async t => {
    const rt = await createSeamScanRuntime({ target: 'http://127.0.0.1:9' })
    t.after(() => rt.dispose())
    assert.equal(rt.runId, rt.cell.run.id)
    assert.deepEqual(rt.workspaces, { kind: 'host_only', reason: 'no_worker_shell_pool' })
    const { signal } = new AbortController()
    assert.equal(await openSwarmWorkspace(rt.workspaces, 'w1', signal), undefined)
    assert.equal(rt.cell.seam.getMetrics().probesSent, 0)
    assert.ok(rt.telemetry.elapsedSec() >= 0)
  })

  it('a provisioned provider opens for exactly the asking worker and its failure propagates', async () => {
    const { signal } = new AbortController()
    const asked: string[] = []
    const workspace = { scratchDir: '/scratch/w1' } as SwarmWorkspace
    const open = async (workerId: string, s: AbortSignal): Promise<SwarmWorkspace> => {
      assert.equal(s, signal)
      asked.push(workerId)
      if (workerId === 'w2') throw new Error('pool exhausted')
      return workspace
    }
    const leaseModeOf = () => 'sticky_workspace' as const
    const containerOpen = () => true
    const provider = { kind: 'provisioned', open, leaseModeOf, containerOpen } as const
    assert.equal(await openSwarmWorkspace(provider, 'w1', signal), workspace)
    await assert.rejects(openSwarmWorkspace(provider, 'w2', signal), /pool exhausted/)
    assert.deepEqual(asked, ['w1', 'w2'])
  })
})
