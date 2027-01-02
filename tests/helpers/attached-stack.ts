/**
 * An attached stack over the real attach router, pool and DB discovery, through a real `docker` child process
 * (`sealed-egress-docker-shim.ts`); only archives of a container, which the shim does not model, are answered here (no
 * SQLite file in them).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { TestContext } from 'node:test'
import { ContainerSupervisor } from '../../src/server/lab-runner.ts'
import type { DbPlantExecutor } from '../../src/server/runtime/lab/db-plant.ts'
import { discoverAttachLiveDbs } from '../../src/server/runtime/lab/lab-fork-adapter-attach.ts'
import type { ForkSnapshots } from '../../src/server/runtime/lab/lab-fork-snapshot.ts'
import { S0Ledger } from '../../src/server/runtime/lab/lab-s0-forkability.ts'
import { HERMETIC_READS } from './hermetic-db-reads.ts'
import type { ShimContainer, ShimTopology } from './sealed-egress-docker-shim.ts'
import { sqliteFiles } from './sqlite-archives.ts'
import { composeTopology, dockerShim } from './sealed-egress-lab.ts'
import { COLD_DOCKER_ONLY, hostAttachForks } from './fork-db-ports.ts'
import { unwatchedForks } from './fork-sensor-watch.ts'

export const RUN = 'run-no-db'
export const ORIGIN = 'http://127.0.0.1:3000'

const FULL = composeTopology({ project: 'app-a', hostPort: 3000, oneOff: 'absent' })
const serviceOf = (service: string): ShimContainer => ({
  ...(FULL.containers.find(c => c.service === service) ?? assert.fail(service)),
  ...(service === 'db' ? {} : { env: [] }),
})
export const [WEB, WORKER, DB] = [serviceOf('web'), serviceOf('worker'), serviceOf('db')]
export const stackOf = (...containers: readonly ShimContainer[]): ShimTopology => ({
  ...FULL,
  containers,
})
export const STATELESS = stackOf(WEB, WORKER)

/** `listing`: what the app containers' file listing does (`fails` leaves a real discovery gap). */
export function attached(
  t: Pick<TestContext, 'after' | 'signal'>,
  topology: ShimTopology,
  listing: 'empty' | 'fails' = 'empty',
  snapshots: ForkSnapshots = COLD_DOCKER_ONLY,
) {
  const shim = dockerShim(t, topology)
  const state = { listing, discoveries: 0 }
  const exec: DbPlantExecutor = {
    run: shim.run,
    listSqliteFiles: (query, signal) =>
      (state.listing === 'empty' ? sqliteFiles([]) : shim.listSqliteFiles)(query, signal),
    readSession: HERMETIC_READS,
  }
  const docker = (argv: readonly string[], signal?: AbortSignal) =>
    shim.run(argv, signal ?? t.signal)
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-no-db-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const router = hostAttachForks({
    watchForkSensors: unwatchedForks,
    s0: new S0Ledger(),
    docker,
    exec,
    discover: (scope, signal, peers) => {
      state.discoveries += 1
      return discoverAttachLiveDbs(exec, scope, signal, peers)
    },
    supervisor: new ContainerSupervisor({ docker, stateDir, ownerPid: process.pid }),
    healthTimeoutMs: 1_000,
    relayImage: { kind: 'lab_proxy_default' },
    fsSentinelFor: () => undefined,
    env: {},
    snapshots,
  })
  t.after(() => router.disposeAll())
  return { shim, state, router, port: router.portFor(RUN, ORIGIN) }
}
