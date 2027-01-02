/**
 * Real seam pieces of the swarm retention tests over the real run store, faked only at the outer edges (a `127.0.0.1`
 * target and the container exec boundary): `loopbackKernel` is the production kernel port over a target whose requests
 * park until released, `whiteBoxBridge` the production runtime bridge over a repository.
 */
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, type TestContext } from 'node:test'
import { liveHostRuntime } from '../../src/server/core/fx/host-runtime.ts'
import {
  createSeamKernelPort,
  type SeamKernelPort,
} from '../../src/server/engine/coding-swarm/seam-kernel-port.ts'
import {
  buildCodingSwarmRuntimeFromSeam,
  type SeamRuntimeBridge,
} from '../../src/server/engine/coding-swarm/seam-runtime-bridge.ts'
import { withWorkerIdentity } from '../../src/server/engine/coding-swarm/seam-worker-identity.ts'
import type { MinimalSwarmRuntime } from '../../src/server/engine/coding-swarm/worker-loop.ts'
import { bindSwarmLeadPersistence } from '../../src/server/engine/live-adapters.ts'
import { realRunStore } from './real-run-store.ts'
import { realScanSeam } from './real-scan-seam.ts'

/** `dead`: the database refuses every write of the run (a full or read-only disk). */
export async function loopbackKernel(o: { readonly store: 'ok' | 'dead' }) {
  const runId = 'swarm-retention'
  const { store } = realRunStore(after, { runs: [runId] })
  const storedRun = store.run(runId)
  if (o.store === 'dead') store.client.exec('PRAGMA query_only = ON')
  const bumps: string[] = []
  const requests: string[] = []
  // `/api/slow*` never answers: only its round's abort ends it.
  const server = createServer((req, res) => {
    requests.push(`${req.method} ${req.url}`)
    if (!req.url?.startsWith('/api/slow')) res.end('{}')
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  const run = new AbortController()
  const kernel: SeamKernelPort = createSeamKernelPort(
    {
      runId,
      seam: {
        hostRuntime: liveHostRuntime,
        browser: null,
        deadlineMs: Date.now() + 60_000,
        signal: run.signal,
        storage: store,
        v9FsSentinel: { kind: 'host_local_tmp', reason: 'loopback_fixture' },
        swarmRuntime: { persistSwarmLead: bindSwarmLeadPersistence(store, storedRun, []) },
      },
      counters: new Map(),
      bump: (name: string) => void bumps.push(name),
    } as unknown as Parameters<typeof createSeamKernelPort>[0],
    async (_persona, req, signal) => {
      const { method = 'GET', url } = req
      const res = await fetch(url, { method, signal })
      const headers = Object.fromEntries(res.headers)
      return { status: res.status, headers, body: await res.text() }
    },
    [origin],
    [{ id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} }],
  )
  /** One pool child's explore rounds, stamped with its caller exactly like a live worker's. */
  const child = new AbortController()
  const worker = withWorkerIdentity(
    { broker: {}, kernel } as unknown as MinimalSwarmRuntime,
    'w1',
    AbortSignal.any([run.signal, child.signal]),
    new AbortController().signal,
    { refusedWrite: () => {} },
  )
  return {
    kernel,
    bumps,
    requests,
    child,
    explore: (script: string) =>
      worker.kernel.runExploreScript({
        script,
        timeoutMs: 20_000,
      }),
    received: async (request: string): Promise<void> => {
      while (!requests.includes(request)) await new Promise(resolve => setTimeout(resolve, 5))
    },
    close: async (): Promise<void> => {
      server.closeAllConnections()
      await new Promise<void>(resolve => server.close(() => resolve()))
    },
  }
}

/** The production bridge over `repoDir`; `onEvent` observes each durable run event as it is written. */
export function whiteBoxBridge(
  t: Pick<TestContext, 'after'>,
  o: {
    readonly repoDir: string
    readonly onEvent: (kind: string) => void
  },
): SeamRuntimeBridge {
  const scan = realScanSeam(t, {
    ...{ origins: ['http://app.test:8080'], budgetUsd: 5 },
    containers: {
      openSession: async () => ({
        close: async () => {},
        shellExec: async () => ({
          ...{ exitCode: 0, signal: null, timedOut: false, durationMs: 1, truncated: false },
          ...{ stdout: '', stderr: '', totalBytes: 0 },
        }),
      }),
    },
  })
  t.after(scan.stored.store.session.onRunEvent(scan.run.id, ({ kind }) => o.onEvent(kind)))
  return buildCodingSwarmRuntimeFromSeam({ ...scan.seam, v9RepoDir: o.repoDir }, scan.run)
}
