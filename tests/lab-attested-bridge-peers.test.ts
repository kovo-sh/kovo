/**
 * Host-attested external bridge peers (hermetic, < 3s, no Docker; the engine CLI is the wire boundary): an attached
 * external stack's own sidecars join an isolated Postgres fork's `--internal` bridge ONLY when the operator's 0600,
 * `O_NOFOLLOW`, origin-pinned `KOVO_LAB_SENSORS_FILE` descriptor names their full 64-hex engine id in `bridgePeers`.
 *
 *   - The descriptor accepts strict 64-hex ids only (no short id, uppercase, name or label value) and needs `extHost`
 *     or a non-empty `bridgePeers`; a peers-only descriptor opens with no ext host and keeps its 0600 refusal.
 *   - An attested sidecar is admitted bridgeable and dual-homed onto the fork's `kovo-lab-forknet-*` bridge (never the
 *     fork joining the live network); the stop reaper detaches it.
 *   - A sidecar spoofing `kovo.harness.role` / `dev.kovo.role` labels without attestation is a sibling to freeze, never
 *     carried live, and an attested peer fronting a cloned server or labelled `db-tap` stays refused.
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import type { TestContext } from 'node:test'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { ContainerSupervisor } from '../src/server/lab-runner.ts'
import {
  freezeServerS0,
  inspectClonedServerSpec,
  type ForkLedger,
  startForkIsolation,
  stopForkIsolation,
  hostForkIo,
} from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import { LabForkMountCache } from '../src/server/runtime/lab/lab-fork-mount-cache.ts'
import {
  admitIsolatedFork,
  readmitIsolatedFork,
} from '../src/server/runtime/lab/lab-fork-pg-route.ts'
import { PG_ADAPTER, type PgLiveConnection } from '../src/server/runtime/lab/lab-fork-pg-server.ts'
import {
  LAB_SENSORS_FILE_ENV,
  LabSensorsHandoffError,
  openLabSensorsHandoff,
  readLabSensorsDescriptor,
} from '../src/server/runtime/lab/lab-sensors-handoff.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import {
  idOf,
  networkIdOf,
  pgForkEngine,
  type PgForkEngineHost,
} from './helpers/pg-fork-server-engine.ts'
import { closedSurvey } from './helpers/stack-survey.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { bareRefusal } from './helpers/bare-refusal.ts'
import { noSiblings } from './helpers/fork-db-ports.ts'
import { clonedOrThrow } from './helpers/volume-clone-results.ts'

const dir = mkdtempSync(join(tmpdir(), 'kovo-abp-'))
after(() => rmSync(dir, { recursive: true, force: true }))

const ORIGIN = 'http://127.0.0.1:43919'
const RUN_ID = 'run-abp'
const LIVE_NET = 'app-a_default'
const LIVE: PgLiveConnection = {
  engine: 'postgres',
  container: 'app-a-db-1',
  user: 'app',
  database: 'app',
  auth: { kind: 'password_env', password: 'pw' },
}
const PRIMARY = { name: 'app-a-web-1', id: idOf('app-a-web-1') }
const signal = (): AbortSignal => AbortSignal.timeout(5_000)

/** The external stack's own mail sidecar (no Kovo labels at all: only the descriptor can attest it). */
const SIDECAR: PgForkEngineHost = { container: 'app-a-ext-mailer-1', aliases: ['mailer'] }
/** A compose sibling stamping lookalike harness labels and a sidecar-ish name, never attested. */
const SPOOF: PgForkEngineHost = {
  container: 'kovo-ext-sidecar-app-a',
  aliases: ['webhooks'],
  labels: { 'kovo.harness.role': 'ext-sidecar', 'dev.kovo.role': 'ext-sidecar' },
}
/** An attested peer answering the cloned server's own name (a pooler fronting the live server). */
const POOLER: PgForkEngineHost = { container: 'app-a-pooler-1', aliases: ['db'] }
/** An attested peer labelled as a db tap (it forwards to a live server). */
const TAP: PgForkEngineHost = {
  container: 'app-a-tap-1',
  aliases: ['tap'],
  labels: { 'dev.kovo.role': 'db-tap' },
}

let seq = 0
function writeDescriptor(body: unknown, mode = 0o600): string {
  const path = join(dir, `descriptor-${seq++}.json`)
  writeFileSync(path, JSON.stringify(body), { mode })
  chmodSync(path, mode)
  return path
}

const refusal =
  (code: string) =>
  (err: unknown): boolean =>
    err instanceof LabSensorsHandoffError && err.code === code

/** The live engine (one Postgres server, `peers` on its network) and the run's frozen `S_0` of that server. */
async function liveStack(t: TestContext, peers: readonly PgForkEngineHost[]) {
  const stateDir = mkdtempSync(join(dir, 'state-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const engine = pgForkEngine({
    network: LIVE_NET,
    servers: [{ container: LIVE.container, aliases: ['db', 'postgres'] }],
    primary: { ...PRIMARY, mountArgs: [] },
    peers,
  })
  const calls: string[][] = []
  const docker: DockerRunner = async args => {
    calls.push([...args])
    return engine.answer(args) ?? ''
  }
  const exec = {
    run: async (argv: readonly string[]) => {
      calls.push([...argv])
      return engine.answer(argv) ?? assert.fail(argv.join(' '))
    },
    listSqliteFiles: noSqliteSearch,
    readSession: HERMETIC_READS,
  }
  const io = hostForkIo({
    docker,
    exec,
    supervisor: new ContainerSupervisor({ docker, stateDir, ownerPid: process.pid }),
  })
  const spec = await inspectClonedServerSpec(PG_ADAPTER, exec, {
    live: LIVE,
    networkNames: [networkIdOf(LIVE_NET)],
    fronts: () => [],
    signal: signal(),
  })
  const s0 = clonedOrThrow(
    await freezeServerS0(PG_ADAPTER, io, {
      runId: RUN_ID,
      spec,
      identities: [LIVE],
      signal: signal(),
    }),
  )
  const attest = (externalBridgePeerIds: ReadonlySet<string>) =>
    closedSurvey(exec, {
      ...{ runId: RUN_ID, primary: PRIMARY, servers: [s0], externalBridgePeerIds },
      signal: signal(),
    })
  const mountCache = new LabForkMountCache()
  const inputOf = (externalBridgePeerIds: ReadonlySet<string>) => ({
    runId: RUN_ID,
    primary: PRIMARY,
    ...{ primaryMounts: [], hostOwnedMounts: [] },
    servers: [s0],
    siblings: new Set<string>(),
    externalBridgePeerIds,
    mountCache,
    signal: signal(),
  })
  const admit = (ids: ReadonlySet<string>) => admitIsolatedFork(io, inputOf(ids))
  const readmit = (ids: ReadonlySet<string>, peers: Parameters<typeof readmitIsolatedFork>[2]) =>
    readmitIsolatedFork(io, inputOf(ids), peers)
  return { io, engine, calls, s0, attest, admit, readmit }
}

test('a peers-only 0600 descriptor opens with no ext host and the attested ids; mode / shape refusals hold', async () => {
  const id = idOf(SIDECAR.container)
  const path = writeDescriptor({ origin: `${ORIGIN}/`, bridgePeers: [id] })
  assert.deepEqual(readLabSensorsDescriptor(path).bridgePeers, [id])
  const env: NodeJS.ProcessEnv = { [LAB_SENSORS_FILE_ENV]: path }
  const handoff = await openLabSensorsHandoff({
    origins: [ORIGIN],
    env,
    workBaseDir: dir,
    signal: signal(),
  })
  assert.equal(env[LAB_SENSORS_FILE_ENV], undefined, 'the env entry is always consumed')
  assert.equal(handoff.kind, 'opened')
  if (handoff.kind !== 'opened') return
  assert.deepEqual(handoff.extHost, { kind: 'none' })
  assert.deepEqual([...handoff.bridgePeers], [id])
  await handoff.close()
  // The owner-only, origin-pinned checks still guard a peers-only descriptor.
  assert.throws(
    () => readLabSensorsDescriptor(writeDescriptor({ origin: ORIGIN, bridgePeers: [id] }, 0o644)),
    refusal('mode_too_open'),
  )
  await assert.rejects(
    openLabSensorsHandoff({
      origins: ['http://127.0.0.1:1'],
      env: { [LAB_SENSORS_FILE_ENV]: path },
      workBaseDir: dir,
      signal: signal(),
    }),
    refusal('origin_mismatch'),
  )
})

test('bridgePeers accepts only full lowercase 64-hex ids and a descriptor needs extHost or a non-empty list', () => {
  const id = idOf(SIDECAR.container)
  for (const bad of [
    id.slice(0, 12),
    id.toUpperCase(),
    `${id}0`,
    SIDECAR.container,
    'ext-sidecar',
    ` ${id}`,
    7,
  ])
    assert.throws(
      () => readLabSensorsDescriptor(writeDescriptor({ origin: ORIGIN, bridgePeers: [id, bad] })),
      refusal('invalid_schema'),
      JSON.stringify(bad),
    )
  for (const body of [{ origin: ORIGIN }, { origin: ORIGIN, bridgePeers: [] }])
    assert.throws(() => readLabSensorsDescriptor(writeDescriptor(body)), refusal('invalid_schema'))
})

test('an attested external sidecar is admitted and dual-homed only onto the --internal fork bridge', async t => {
  const stack = await liveStack(t, [SIDECAR])
  const id = idOf(SIDECAR.container)
  // Without the descriptor's attestation the sidecar is a live sibling: the fork is refused.
  assert.deepEqual(bareRefusal(await stack.admit(new Set())), {
    kind: 'unavailable',
    reason: 'fork_peers_unattested',
  })
  const admission = await stack.admit(new Set([id]))
  assert.deepEqual(admission, {
    kind: 'admitted',
    peers: [
      {
        container: id,
        name: SIDECAR.container,
        aliases: ['mailer'],
        attestedBy: 'sensors_descriptor',
        endpoints: [{ network: networkIdOf(LIVE_NET), aliases: ['mailer'] }],
      },
    ],
  })
  if (admission.kind !== 'admitted') return
  const ledger: ForkLedger = { runId: RUN_ID, created: [] }
  const iso = clonedOrThrow(
    await startForkIsolation(
      stack.io,
      {
        runId: RUN_ID,
        servers: [stack.s0],
        peers: admission.peers,
        resolver: { kind: 'engine_internal' },
        ...noSiblings(networkIdOf(LIVE_NET)),
        readyTimeoutMs: 2_000,
        signal: signal(),
      },
      ledger,
    ),
  )
  assert.match(iso.network, /^kovo-lab-forknet-[0-9a-f]{12}$/)
  const create = stack.calls.find(a => a[0] === 'network' && a[1] === 'create')
  assert.ok(create?.includes('--internal'))
  assert.deepEqual(stack.engine.connects, [
    ['network', 'connect', '--alias', 'mailer', iso.network, id],
  ])
  assert.ok(
    !stack.calls.some(a => a[0] === 'network' && a.includes(LIVE_NET) && a[1] !== 'inspect'),
    'nothing is ever connected to the live network',
  )
  for (const argv of stack.calls.filter(a => a[0] === 'network')) assertSandboxRuleArgv(argv, 'lab')
  await stopForkIsolation(stack.io, ledger)
  assert.deepEqual(stack.engine.disconnects, [
    ['network', 'disconnect', '--force', iso.network, id],
  ])
  assert.deepEqual(stack.engine.removedNetworks, [iso.network])
})

test('spoofed harness labels never attest; attested peers fronting a clone or labelled db-tap stay refused', async t => {
  const stack = await liveStack(t, [SIDECAR, SPOOF, POOLER, TAP])
  const sidecar = {
    container: idOf(SIDECAR.container),
    name: SIDECAR.container,
    aliases: ['mailer'],
    attestedBy: 'sensors_descriptor',
    endpoints: [{ network: networkIdOf(LIVE_NET), aliases: ['mailer'] }],
  }
  const surveyed = async (ids: ReadonlySet<string>) => {
    const { peers, siblings, refused } = await stack.attest(ids)
    return { peers, siblings: siblings.map(([name]) => name), refused }
  }
  // Labels and names alone: only the attested sidecar bridges. The spoof and the tap are live siblings a fork gets only
  // as its own frozen copy; the pooler answers the clone's own name, which no copy may.
  assert.deepEqual(await surveyed(new Set([sidecar.container])), {
    peers: [sidecar],
    siblings: [POOLER, TAP, SPOOF].map(host => host.container),
    refused: [POOLER.container],
  })
  // Listing the pooler and the tap never admits them: they front a live server.
  const listed = new Set([SIDECAR, POOLER, TAP].map(h => idOf(h.container)))
  assert.deepEqual(await surveyed(listed), {
    peers: [sidecar],
    siblings: [SPOOF.container],
    refused: [POOLER, TAP].map(host => host.container),
  })
  assert.deepEqual(bareRefusal(await stack.admit(listed)), {
    kind: 'unavailable',
    reason: 'fork_peers_unattested',
  })
})

test('a peer set that changed under an admitted fork is a failed checkout, never an unforkable topology', async t => {
  const drifted = { kind: 'unavailable', reason: 'fork_peers_unattested' } as const
  const stack = await liveStack(t, [SIDECAR])
  const attested = new Set([idOf(SIDECAR.container)])
  const admission = await stack.admit(attested)
  assert.equal(admission.kind, 'admitted')
  if (admission.kind !== 'admitted') return
  assert.deepEqual(await stack.readmit(attested, admission.peers), { kind: 'admitted' })
  // The carried sidecar was not there at admission; then a live sibling that arrived after it.
  assert.deepEqual(bareRefusal(await stack.readmit(attested, [])), drifted)
  assert.deepEqual(bareRefusal(await stack.readmit(new Set(), admission.peers)), drifted)
})
