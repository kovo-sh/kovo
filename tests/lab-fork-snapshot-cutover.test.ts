/**
 * Snapshot-fork cutover (`$0`, no Docker, no KVM): which boot serves which round.
 *
 * Real prove host, broker, kernel, run binding, attach router, launch queue, clone gates and guest DB executor over a
 * real SQLite file and loopback apps. The scripted edges are the container CLI and the two VM operations
 * (`SnapshotEngine`), whose clones answer from an app of their own.
 *
 *   (1) `kvm_snapshot`: explore rounds and Round 1 wake clones of one capture, Round 2 boots containers of its own;
 *   (2) `cold_docker_only`: the same proof confirms with no VM call at all, and explore reuse is reported as zero;
 *   (3) a checkout is matched to the grade it asked for, whatever else is ready;
 *   (4) a refused capture or an unusable template turns the run cold, once; a clone that fails its restore or a gate
 *       costs its own checkout alone; neither leaves anything;
 *   (5) a fork's databases are read on the engine that runs them;
 *   (6) this host's own eligibility: a plan of the run's real stack, or cold Docker with what no clone
 *       stands in for.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { subscribe, unsubscribe } from 'node:diagnostics_channel'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import type { RequestListener } from 'node:http'
import { tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { describe, it, type TestContext } from 'node:test'
import type { ForkNeed } from '../src/server/core/ports/fork-entropy.ts'
import {
  labForkDbSnapshots,
  runForkUniverseBinding,
} from '../src/server/orchestration/run-fork-prewarm.ts'
import { eligibleOn, hostForkSnapshots } from '../src/server/runtime/lab/lab-fork-snapshot-host.ts'
import type { RunRelayLookup } from '../src/server/runtime/lab/lab-fork-snapshot-host.ts'
import type {
  ForkBridgePeer,
  ForkPgResolverPlan,
} from '../src/server/runtime/lab/lab-fork-pg-bridge.ts'
import { mintLabFsSentinel, removeLabFsSentinel } from '../src/server/runtime/lab/oss-onboarder.ts'
import { parseLabBridgeIpv4 } from '../src/server/runtime/lab/sandbox-rule-dns.ts'
import { hashFrozenStateDigest } from '../src/server/runtime/lab/lab-s0-universe.ts'
import type { ForkSqlState } from '../src/server/runtime/lab/lab-s0-universe.ts'
import type { TemplateBinding } from '../src/server/runtime/lab/vm/vm-template-store.ts'
import type { LaunchedForkUniverse } from '../src/server/runtime/lab/lab-fork-coordinator.ts'
import { vmGuestDockerRunner } from '../src/server/runtime/lab/vm/vm-guest-agent.ts'
import { attestCleanS0Heap, attestCloneGates } from '../src/server/runtime/lab/vm/vm-clone-gates.ts'
import type { CloneGatesReceipt } from '../src/server/runtime/lab/vm/vm-clone-gates.ts'
import type { VmGuestEngine } from '../src/server/runtime/lab/vm/vm-guest-engine.ts'
import type {
  EligibleRun,
  ForkSnapshots,
  SnapshotCandidate,
  SnapshotEngine,
  SnapshotPlan,
} from '../src/server/runtime/lab/lab-fork-snapshot.ts'
import { resolveOracleRoute } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { attachedSqliteLab, NOTHING } from './helpers/attached-sqlite-lab.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { FRESH_STATE, databasesOf } from './helpers/fork-db-ports.ts'
import { NO_CLONE_HOST } from './helpers/lab-run-sensor-journal.ts'
import { NO_RUN_RELAYS } from './helpers/vm-host-artifacts.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

type SinkholeSpec = Extract<ForkPgResolverPlan, { spec: unknown }>['spec']

const RUN = 'run-snapshot-cutover'
const ROUND_TWO = { kind: 'independent_boot', why: 'round_two' } as const
const signal = (): AbortSignal => AbortSignal.timeout(10_000)

function published(t: TestContext, name: string): Record<string, unknown>[] {
  const seen: Record<string, unknown>[] = []
  const on = (message: unknown): void => void seen.push(message as Record<string, unknown>)
  subscribe(name, on)
  t.after(() => void unsubscribe(name, on))
  return seen
}

const SESSIONS: Readonly<Record<string, string>> = { 'tok-a': 'tenant-a', 'tok-b': 'tenant-b' }
const PERSONAS = {
  member_a: { headers: { 'x-session': 'tok-a' }, tenant: 'tenant-a', role: 'member' },
  owner_b: { headers: { 'x-session': 'tok-b' }, tenant: 'tenant-b', role: 'member' },
}

/** `app-a`: hands its item ids out in sequence and serves an item to whoever knows its id. */
function sequentialApp(): RequestListener {
  const items = new Map<string, string>()
  return (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (chunk: Buffer) => chunks.push(chunk))
    req.on('end', () => {
      const answer = (status: number, body: unknown): void =>
        void res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
      if (SESSIONS[String(req.headers['x-session'] ?? '')] === undefined)
        return answer(401, { error: 'unauthorized' })
      if (req.method === 'POST') {
        const { name = '' } = JSON.parse(Buffer.concat(chunks).toString() || '{}') as {
          name?: string
        }
        const id = String(773_000_001 + items.size)
        items.set(id, name)
        return answer(201, { id, name })
      }
      const id = (req.url ?? '').split('/').at(-1) ?? ''
      const name = items.get(id)
      return name === undefined ? answer(404, { error: 'not_found' }) : answer(200, { id, name })
    })
  }
}

type Fault = 'none' | 'capture' | 'template' | 'restore' | 'gate'

/** A host that snapshots `app-a`, its guest engines a `docker` shim that logs which socket each client dialed. */
function kvmHost(
  t: TestContext,
  fault: Fault = 'none',
  faultyClones = Infinity,
  stack: 'sqlite' | 'database_free' = 'sqlite',
) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-cutover-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = join(dir, 'pod.sqlite')
  const db = new DatabaseSync(file)
  db.exec(
    "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT); INSERT INTO notes VALUES (1, 's0')",
  )
  db.close()
  const bin = join(dir, 'bin')
  const log = join(dir, 'dialed')
  mkdirSync(bin)
  writeFileSync(log, '')
  writeFileSync(
    join(bin, 'docker'),
    `#!/bin/sh\necho "$DOCKER_HOST" >> '${log}'\n` +
      'while [ $# -gt 0 ]; do case "$1" in sqlite3|python3) break;; esac; shift; done\n' +
      '[ "$1" = python3 ] || { echo "no such client" >&2; exit 127; }\nexec "$@"\n',
    { mode: 0o755 },
  )
  const sql: ForkSqlState =
    stack === 'sqlite'
      ? { kind: 'sql', connections: [{ engine: 'sqlite', container: 'guest-app', file }], gaps: [] }
      : { kind: 'none' }
  const calls = {
    ...{ eligible: 0, captured: 0, restored: 0 },
    sealed: [] as TemplateBinding[],
    bindings: [] as TemplateBinding[],
  }
  const live = { clones: new Set<string>(), templates: 0 }
  const socketOf = (cloneId: string): string => `/run/kovo/${cloneId}/docker.sock`

  const guestEngine = (cloneId: string, lifetime: AbortSignal): VmGuestEngine => ({
    endpoint: { kind: 'guest', cloneId, engineSocketPath: socketOf(cloneId) },
    docker: vmGuestDockerRunner(async () => '/guest-app\trunning\n', cloneId),
    env: {
      ...process.env,
      PATH: `${bin}${delimiter}${process.env.PATH ?? ''}`,
      DOCKER_HOST: `unix://${socketOf(cloneId)}`,
    },
    lifetime,
    appOrigin: 'http://127.0.0.1:9',
    routeApp: () => assert.fail('the scripted pod routes nothing'),
    routePeer: () => assert.fail('the scripted pod routes nothing'),
  })

  const vmstateSha256 = 'a'.repeat(64)
  const engine: SnapshotEngine = {
    capture: async input => {
      calls.captured += 1
      if (fault === 'capture')
        return { kind: 'cold_docker_only', detail: 'scripted capture refusal' }
      const up = new AbortController()
      await input.bringUpS0(
        guestEngine('template', up.signal),
        input.signal,
        new Map(input.images.map(image => [image, image])),
      )
      up.abort(new Error('captured'))
      calls.sealed.push(input.binding)
      live.templates += 1
      const digest = 'b'.repeat(64)
      return {
        kind: 'captured',
        template: {
          ...{ dir, guest: input.guest, ramBytes: 1024 ** 3, seals: { ram: 'r', disk: 'd' } },
          identity: {
            ...{ templateId: 'template-app-a', templateGenId: randomUUID(), vmstateSha256 },
            s0Epoch: input.binding.s0Epoch,
            s0StateDigest: hashFrozenStateDigest(input.binding.s0State),
            topologyDigest: digest,
            ...{ templateRamSha256: digest, templateDiskSha256: digest },
          },
        },
        dispose: async () => void (live.templates -= 1),
      }
    },
    restore: async ({ forkId, template: { identity }, binding }) => {
      calls.restored += 1
      calls.bindings.push(binding)
      const faulty = calls.restored <= faultyClones
      if (fault === 'template')
        return { kind: 'template_unusable', reason: 'scripted template mismatch' }
      if (fault === 'restore' && faulty)
        return { kind: 'clone_failed', reason: 'scripted restore failure' }
      live.clones.add(forkId)
      const up = new AbortController()
      const app = await listenDisposable(t, sequentialApp())
      const cloneGenId = randomUUID()
      const base = {
        ...{ forkId, process: { pid: process.pid, vmToken: 'none' } },
        dispose: async () => {
          up.abort(new Error('clone ended'))
          live.clones.delete(forkId)
        },
      }
      const serving = (gates: CloneGatesReceipt) => ({
        ...{ ...base, phase: 'serving' as const, gates, engine: guestEngine(forkId, up.signal) },
        appOrigin: app.origin,
        agent: { hostPort: 9, key: Buffer.alloc(32) },
        entropy: {
          ...{ kind: 'template_clone' as const, templateId: identity.templateId },
          ...{ cloneId: forkId, vmgenidUuid: gates.cloneGenId },
        },
        heap: attestCleanS0Heap({ kind: 'snapshot_clone', gates }),
      })
      const gate = async () => {
        const gates = attestCloneGates({
          ...{ template: identity, restoredVmstateSha256: vmstateSha256, cloneGenId },
          // The refused gate is the real one: a guest that still sees its template's generation.
          guestGenId: fault === 'gate' && faulty ? identity.templateGenId : cloneGenId,
          clock: { hostBeforeNs: 1_000_000n, guestRealtimeNs: 1_500_000n, hostAfterNs: 2_000_000n },
        })
        return { ...base, phase: 'gated' as const, gates, serve: async () => serving(gates) }
      }
      return { kind: 'restored', clone: { ...base, phase: 'restored_paused', gate } }
    },
  }
  const plan: SnapshotPlan = {
    kind: 'kvm_snapshot',
    host: {
      ...{ kind: 'kvm_snapshot', arch: 'x86_64', firmwareDir: dir },
      ...{ qemu: { argv: [], env: {} }, qemuImg: { argv: [], env: {} } },
      socat: { argv: [], env: {} },
      guestImage: { path: file, sha256: vmstateSha256, boot: { kind: 'boot_sector' } },
    },
    ...{ scratchBaseDir: dir, socketBaseDir: dir, env: {} },
    relayed: { kind: 'none' },
    pod: {
      guest: {
        ...{ shape: { cpus: 1, memoryMiB: 1024 }, agentPort: 7000, appPort: 8080 },
        agentKey: Buffer.alloc(32),
      },
      backend: stack === 'sqlite' ? 'sqlite_s0' : 'opaque_s0',
      images: ['app-a:1'],
      cachedImages: [],
      start: async () => ({
        ...{ containers: ['guest-app'], sql, journals: [] },
        witness: { kind: 'mounted', netnsPids: [42] },
      }),
    },
  }
  const snapshots: ForkSnapshots = {
    engine,
    eligibilityOf: async ({ key }): Promise<EligibleRun> => {
      calls.eligible += 1
      return { kind: 'eligible', key, plan }
    },
  }
  const dialed = (): string[] => readFileSync(log, 'utf8').split('\n').filter(Boolean)
  return { snapshots, calls, live, dialed, socketOf }
}

/** `cold_docker_only` as this host's own probe answers it, over VM operations that must not run. */
function coldHost() {
  const calls = { vm: 0 }
  const refuse = async (): Promise<never> => {
    calls.vm += 1
    throw new Error('a cold-Docker host started a VM')
  }
  const snapshots: ForkSnapshots = {
    engine: { capture: refuse, restore: refuse },
    eligibilityOf: async () => ({ kind: 'cold_docker_only', detail: 'kvm_absent: /dev/kvm' }),
  }
  return { snapshots, calls }
}

/** The run's real prove host over the real attach router, bound as a live session binds it. */
async function proveLab(
  t: TestContext,
  snapshots: ForkSnapshots,
  stack: 'sqlite' | 'database_free' = 'sqlite',
) {
  const lab = await attachedSqliteLab(t, RUN, sequentialApp(), snapshots, stack)
  const universe = runForkUniverseBinding(
    { forkPortFor: () => lab.port },
    ...([RUN, { kind: 'lab' }, labForkDbSnapshots] as const),
  )
  const forkUniverse = universe.kind === 'bound' ? universe : assert.fail(universe.kind)
  const rt = await createSeamScanRuntime({ target: lab.origin, personas: PERSONAS, forkUniverse })
  t.after(() => rt.dispose())
  const mode = resolveOracleRoute('tenancy_handle_squat')?.spec.modes.find(
    m => m.mode === 'sequential_prediction',
  )
  const prove = () =>
    rt.kernel.runProofScript({
      ...{ oracle: 'tenancy_handle_squat', mode: 'sequential_prediction' },
      script: mode?.exampleScript ?? assert.fail('registry mode sequential_prediction'),
    })
  const explore = () =>
    rt.kernel.runExploreScript({
      script: `return (await kovo.user('member_a').fetch('/fixture-a/items', { method: 'POST', json: {} })).status`,
    })
  const count = (name: string): number | undefined => rt.counters()[`coding_prove.fork.${name}`]
  return { lab, prove, explore, count }
}

describe('a kvm_snapshot host', () => {
  it('serves explore and Round 1 from one capture, and decides Round 2 on an independent boot', async t => {
    const kvm = kvmHost(t)
    const served = published(t, 'lab.fork.snapshot_cold_docker_only')
    const { lab, prove, explore, count } = await proveLab(t, kvm.snapshots)
    for (let round = 0; round < 2; round += 1) assert.equal((await explore()).ok, true)
    const out = await prove()
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.equal(out.round, 2)
    assert.equal(count('r1_snapshot_clone'), 1)
    assert.equal(count('r2_independent_boot'), 1)
    assert.equal(count('explore_checked_out'), 2)
    assert.equal(count('explore_reused'), undefined, 'a clone costs no boot to account for')
    assert.equal(kvm.calls.captured, 1)
    assert.ok(kvm.calls.restored >= 3, 'every explore round and Round 1 woke a clone of its own')
    assert.equal(new Set(kvm.calls.bindings.map(b => JSON.stringify(b))).size, 1)
    assert.deepEqual(served, [])
    await lab.router.disposeRun(RUN)
    assert.deepEqual(lab.leaks(), NOTHING)
    assert.deepEqual([kvm.live.clones.size, kvm.live.templates], [0, 0])
  })

  it('clones a target without a database the same way, bound to the S_0 its freeze minted', async t => {
    const kvm = kvmHost(t, 'none', Infinity, 'database_free')
    const queries = published(t, 'lab.fork.vm_guest_db_queries')
    const { lab, prove, count } = await proveLab(t, kvm.snapshots, 'database_free')
    const out = await prove()
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.deepEqual(
      [out.round, count('r1_snapshot_clone'), count('r2_independent_boot')],
      [2, 1, 1],
    )
    const [sealed] = kvm.calls.sealed
    assert.equal(sealed?.s0State.kind, 'opaque_only')
    for (const binding of kvm.calls.bindings) assert.deepEqual(binding, sealed)
    assert.deepEqual(queries, [], 'nothing asks a database that is not there')
    for (const need of [FRESH_STATE, ROUND_TWO]) {
      const forked = await lab.port.fork(signal(), need)
      const fork = forked.kind === 'forked' ? forked.fork : assert.fail(JSON.stringify(forked))
      assert.deepEqual([fork.backend, fork.sql], ['opaque_s0', { kind: 'none' }])
      if (need === FRESH_STATE) {
        const { fsSentinel, witness } = fork
        assert.ok(fsSentinel.kind === 'guest_witness')
        assert.equal(witness, fsSentinel.witness, 'a clone has one witness: its own guest')
      }
      assert.deepEqual(labForkDbSnapshots(fork), {
        ...{ kind: 'unavailable', reason: 'fork_without_database' },
      })
    }
    await lab.router.disposeRun(RUN)
    assert.deepEqual(lab.leaks(), NOTHING)
    assert.deepEqual([kvm.live.clones.size, kvm.live.templates], [0, 0])
  })

  it('matches each checkout to the grade it asked for, however many clones are ready', async t => {
    const kvm = kvmHost(t)
    const lab = await attachedSqliteLab(t, RUN, sequentialApp(), kvm.snapshots)
    assert.deepEqual(await lab.port.prewarm(signal()), { kind: 'ready' })
    const needs: ForkNeed[] = [
      ROUND_TWO,
      FRESH_STATE,
      { kind: 'cold_restart_container' },
      ROUND_TWO,
      FRESH_STATE,
      FRESH_STATE,
    ]
    const forks = await Promise.all(
      needs.map(async need => {
        const out = await lab.port.fork(signal(), need)
        return out.kind === 'forked' ? out.fork : assert.fail(JSON.stringify(out))
      }),
    )
    assert.deepEqual(
      forks.map(fork => fork.entropy.kind),
      needs.map(need => (need.kind === 'fresh_state' ? 'template_clone' : 'independent_boot')),
    )
    assert.deepEqual(
      forks.map(({ heap }) => [heap.heapEpoch, heap.origin.kind]),
      needs.map(need => [0, need.kind === 'fresh_state' ? 'snapshot_clone' : 'independent_boot']),
    )
    assert.equal(new Set(forks.map(fork => fork.forkId)).size, needs.length)
    for (const fork of forks) {
      if (fork.entropy.kind === 'template_clone')
        assert.deepEqual(await fork.coldRestart(signal()), {
          kind: 'unsupported',
          reason: 'template_clone',
        })
      else assert.equal(fork.entropy.restartability, 'restartable_container')
    }
  })

  it("reads each fork's databases on the engine that runs them", async t => {
    const kvm = kvmHost(t)
    const queries = published(t, 'lab.fork.vm_guest_db_queries')
    const lab = await attachedSqliteLab(t, RUN, sequentialApp(), kvm.snapshots)
    const open = async (need: ForkNeed) => {
      const out = await lab.port.fork(signal(), need)
      return out.kind === 'forked' ? out.fork : assert.fail(JSON.stringify(out))
    }
    const [clone, boot] = [await open(FRESH_STATE), await open(ROUND_TWO)]
    assert.equal(databasesOf(boot).dbExecutor.endpoint.kind, 'host')
    assert.deepEqual(databasesOf(clone).dbExecutor.endpoint, {
      ...{ kind: 'guest', cloneId: clone.forkId, engineSocketPath: kvm.socketOf(clone.forkId) },
    })
    const port = labForkDbSnapshots(clone)
    const read = port.kind === 'bound' ? await port.digestScope(signal()) : assert.fail(port.reason)
    assert.equal(read.kind, 'attested')
    assert.ok(queries.length > 0)
    assert.deepEqual(new Set(queries.map(q => q.cloneId)), new Set([clone.forkId]))
    assert.ok(kvm.dialed().includes(`unix://${kvm.socketOf(clone.forkId)}`))
    const before = queries.length
    labForkDbSnapshots(boot)
    assert.equal(queries.length, before, 'a host fork reports no guest query')
  })

  for (const fault of ['capture', 'template'] as const)
    it(`a refused ${fault} turns the run cold once, and leaves no VM`, async t => {
      const kvm = kvmHost(t, fault)
      const cold = published(t, 'lab.fork.snapshot_cold_docker_only')
      const lab = await attachedSqliteLab(t, RUN, sequentialApp(), kvm.snapshots)
      for (let at = 0; at < 3; at += 1) {
        const out = await lab.port.fork(signal(), FRESH_STATE)
        assert.equal(out.kind === 'forked' && out.fork.entropy.kind, 'independent_boot')
      }
      assert.equal(cold.length, 1, JSON.stringify(cold))
      assert.match(String(cold[0]?.detail), /scripted/)
      assert.equal(kvm.calls.captured, 1)
      assert.equal(kvm.live.clones.size, 0)
      const { restored } = kvm.calls
      assert.equal((await lab.port.fork(signal(), FRESH_STATE)).kind, 'forked')
      assert.equal(kvm.calls.restored, restored, 'a cold run asks for no clone again')
      await lab.router.disposeRun(RUN)
      assert.deepEqual(lab.leaks(), NOTHING)
      assert.equal(kvm.live.templates, 0)
    })

  for (const [fault, why] of [
    ['restore', /^scripted restore failure$/],
    ['gate', /^VM clone gate: .*generation_not_observed/],
  ] as const) {
    it(`a failed ${fault} costs one checkout its clone, and the next ones are cloned`, async t => {
      const kvm = kvmHost(t, fault, 1)
      const cold = published(t, 'lab.fork.snapshot_cold_docker_only')
      const failed = published(t, 'lab.fork.vm_clone_failed')
      const lab = await attachedSqliteLab(t, RUN, sequentialApp(), kvm.snapshots)
      const grades: string[] = []
      for (let at = 0; at < 3; at += 1) {
        const out = await lab.port.fork(signal(), FRESH_STATE)
        grades.push(out.kind === 'forked' ? out.fork.entropy.kind : JSON.stringify(out))
        if (at === 0) assert.equal(kvm.live.clones.size, 0, 'nothing of the failed clone is left')
      }
      assert.deepEqual(grades, ['independent_boot', 'template_clone', 'template_clone'])
      assert.deepEqual(cold, [])
      assert.equal(failed.length, 1)
      assert.match(String(failed[0]?.reason), why)
      assert.deepEqual([failed[0]?.runId, failed[0]?.templateId], [RUN, 'template-app-a'])
      assert.deepEqual([kvm.calls.captured, kvm.calls.restored], [1, 3])
      await lab.router.disposeRun(RUN)
      assert.deepEqual(lab.leaks(), NOTHING)
      assert.deepEqual([kvm.live.clones.size, kvm.live.templates], [0, 0])
    })

    it(`a ${fault} that fails every time still serves each checkout, by one try and one boot`, async t => {
      const kvm = kvmHost(t, fault)
      const lab = await attachedSqliteLab(t, RUN, sequentialApp(), kvm.snapshots)
      for (let at = 1; at <= 3; at += 1) {
        const out = await lab.port.fork(signal(), FRESH_STATE)
        assert.equal(out.kind === 'forked' && out.fork.entropy.kind, 'independent_boot')
        assert.equal(kvm.calls.restored, at)
      }
      assert.equal(kvm.live.clones.size, 0)
    })
  }

  it('a cold boot in place of a failed clone is stock for the round that wanted the clone', async t => {
    const kvm = kvmHost(t, 'restore')
    const lab = await attachedSqliteLab(t, RUN, sequentialApp(), kvm.snapshots)
    for (const need of [FRESH_STATE, FRESH_STATE] as const) {
      // Stock is booted before each checkout: one still booting may be overtaken by the checkout's own boot.
      assert.deepEqual(await lab.port.prewarm(signal()), { kind: 'ready' })
      const out = await lab.port.fork(signal(), need)
      const fork = out.kind === 'forked' ? out.fork : assert.fail(JSON.stringify(out))
      assert.equal(fork.entropy.kind, 'independent_boot')
      assert.notEqual(fork.servedFrom, 'cold_launch')
    }
    await lab.router.disposeRun(RUN)
    assert.deepEqual(lab.leaks(), NOTHING)
  })
})

describe('a cold_docker_only host', () => {
  it('confirms the same proof on container boots alone, and reports that no explore fork was reused', async t => {
    const cold = coldHost()
    const why = published(t, 'lab.fork.snapshot_cold_docker_only')
    const { lab, prove, explore, count } = await proveLab(t, cold.snapshots)
    for (let round = 0; round < 2; round += 1) assert.equal((await explore()).ok, true)
    assert.equal(count('explore_checked_out'), 2)
    assert.equal(count('explore_reused'), 0, 'reported, and zero')
    const out = await prove()
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.equal(out.round, 1, 'an attested container boot decides alone')
    assert.equal(count('r1_snapshot_clone'), undefined)
    assert.equal(count('r2_independent_boot'), undefined)
    assert.equal(cold.calls.vm, 0, 'no VM was started, or tried')
    assert.deepEqual(why, [{ by: 1, runId: RUN, detail: 'kvm_absent: /dev/kvm' }])
    await lab.router.disposeRun(RUN)
    assert.deepEqual(lab.leaks(), NOTHING)
  })

  it('hands out no heap a round dialed: a dirty one does not compile', async t => {
    const lab = await attachedSqliteLab(t, RUN, sequentialApp(), coldHost().snapshots)
    const heaps = await Promise.all(
      [FRESH_STATE, ROUND_TWO, FRESH_STATE].map(async need => {
        const out = await lab.port.fork(signal(), need)
        return out.kind === 'forked' ? out.fork.heap : assert.fail(JSON.stringify(out))
      }),
    )
    const boots = heaps.map(({ heapEpoch, origin }) => {
      assert.equal(heapEpoch, 0)
      return origin.kind === 'independent_boot' ? origin.boot.bootId : assert.fail(origin.kind)
    })
    assert.equal(new Set(boots).size, boots.length)
    // @ts-expect-error a heap is clean by the evidence its attestation carries, never by its label
    const forged: LaunchedForkUniverse['heap'] = { kind: 'clean_s0_heap', heapEpoch: 0 }
    // @ts-expect-error no epoch past zero is ever handed out
    const dirty: LaunchedForkUniverse['heap']['heapEpoch'] = 1
    assert.ok([forged, dirty].every(Boolean))
  })
})

describe('the eligibility of a run on this host', () => {
  /** The real candidate of the attached lab's run, as its coordinator makes it. */
  async function candidateOf(t: TestContext) {
    const seen: SnapshotCandidate[] = []
    const { snapshots } = coldHost()
    const lab = await attachedSqliteLab(t, RUN, sequentialApp(), {
      engine: snapshots.engine,
      eligibilityOf: candidate => {
        seen.push(candidate)
        return snapshots.eligibilityOf(candidate)
      },
    })
    assert.equal((await lab.port.fork(signal(), FRESH_STATE)).kind, 'forked')
    return seen[0] ?? assert.fail('the coordinator asked for no eligibility')
  }
  const launcher = { argv: [], env: {} }
  const host: Parameters<typeof eligibleOn>[0] = {
    kind: 'cloning_host',
    vm: {
      kind: 'kvm_snapshot',
      ...{ qemu: launcher, qemuImg: launcher, socat: launcher },
      ...{ arch: 'x86_64', firmwareDir: '/fw' },
      guestImage: {
        ...{ path: '/guest.qcow2', sha256: 'a'.repeat(64) },
        boot: { kind: 'boot_sector' },
      },
    },
    agentKey: Buffer.alloc(32, 7),
  }

  it('plans the pod of the run from its target, its frozen S_0 and its limits', async t => {
    const candidate = await candidateOf(t)
    const out = await eligibleOn(host, candidate, NO_RUN_RELAYS)
    assert.ok(out.kind === 'eligible', JSON.stringify(out))
    assert.equal(out.key, candidate.key)
    const { host: vm, pod, relayed, scratchBaseDir } = out.plan
    assert.deepEqual([vm, relayed], [host.vm, { kind: 'none' }])
    assert.equal(scratchBaseDir, candidate.io.supervisor.stateDir)
    assert.deepEqual(pod.images, [candidate.target.image, candidate.relayImage])
    assert.equal(pod.guest.agentKey, host.agentKey)
    assert.ok(pod.guest.shape.memoryMiB * 1024 ** 2 > candidate.memoryBytes)
  })

  const sinkhole = parseLabBridgeIpv4('10.220.0.14')
  const sinkholeIp = sinkhole.kind === 'admitted' ? sinkhole.ip : assert.fail(sinkhole.kind)
  const emit = (): void => undefined
  const fork_sinkhole = {
    kind: 'fork_sinkhole',
    spec: { emit } as unknown as SinkholeSpec,
  } as const
  const peer = { container: 'c'.repeat(64), name: 'app-a-relay', aliases: ['relay'] }
  const bridging = (...attestedBy: readonly ForkBridgePeer['attestedBy'][]) => ({
    peers: attestedBy.map(by => ({ ...peer, attestedBy: by, endpoints: [] })),
  })

  it('stays on cold Docker for whatever no clone of the run can stand in for', async t => {
    const candidate = await candidateOf(t)
    const { target } = candidate
    const originBase = { scheme: 'http', host: '[::1]', bind: '::1' } as const
    const relayedCanaries = { KOVO_CANARY_RELAY_SOCKET: join(tmpdir(), 'canary.sock') }
    const losses: readonly (readonly [RegExp, Partial<SnapshotCandidate>])[] = [
      [/^sinkhole/, { target: { ...target, resolver: fork_sinkhole } }],
      [/^resolver/, { target: { ...target, resolver: { kind: 'undeclared' } as never } }],
      [/^origin/, { target: { ...target, originBase } }],
      [/^bridged_peer: app-a-relay/, bridging('run_egress_sink', 'sensors_descriptor')],
      // The app may dial the mail catcher or the sign-in provider in any request, long after its health check.
      [/^bridged_peer: app-a-relay/, bridging('run_egress_sink', 'run_ext_sidecar')],
      [/^bridged_peer: app-a-relay/, { ...bridging('run_egress_sink'), env: relayedCanaries }],
    ]
    for (const [why, change] of losses) {
      const out = await eligibleOn(host, { ...candidate, ...change }, NO_RUN_RELAYS)
      assert.match(out.kind === 'cold_docker_only' ? out.detail : out.kind, why)
    }
  })

  it('clones a run with a sentinel, an unbound egress sink, a sinkhole or services no peer serves', async t => {
    const candidate = await candidateOf(t)
    const mount = mintLabFsSentinel({ baseDir: candidate.io.supervisor.stateDir })
    t.after(() => removeLabFsSentinel(mount))
    const extHost = NO_CLONE_HOST
    const relaysOf = (ip: typeof sinkholeIp | undefined, ext: typeof extHost | undefined) => ({
      ...NO_RUN_RELAYS,
      sinkholeIpFor: () => ip,
      extServices: {
        extHostFor: () => ext,
        servesSocketsIn: () => false,
        bindClone: () => assert.fail('no clone was made'),
      },
    })
    const relayedOf = async (change: Partial<SnapshotCandidate>, relays: RunRelayLookup) => {
      const out = await eligibleOn(host, { ...candidate, ...change }, relays)
      return out.kind === 'eligible' ? out.plan.relayed : assert.fail(out.detail)
    }
    for (const change of [{ sentinelSpec: mount }, { ...bridging('run_egress_sink'), env: {} }])
      assert.deepEqual(await relayedOf(change, NO_RUN_RELAYS), { kind: 'none' })
    const armed = { target: { ...candidate.target, resolver: fork_sinkhole } }
    for (const [change, ip, ext] of [
      [armed, sinkholeIp, undefined],
      [{}, undefined, extHost],
      [armed, sinkholeIp, extHost],
    ] as const) {
      const relayed = await relayedOf(change, relaysOf(ip, ext))
      assert.ok(relayed.kind === 'run_services')
      assert.deepEqual([relayed.sinkholeIp, relayed.ext?.host], [ip ?? null, ext])
      if (ip !== undefined) assert.equal(relayed.emit, emit, "the run's own event sink")
    }
  })

  it('starts no VM where the guest image was never provisioned', async t => {
    const home = mkdtempSync(join(tmpdir(), 'kovo-vm-home-'))
    t.after(() => rmSync(home, { recursive: true, force: true }))
    const captured = published(t, 'lab.fork.vm_template_captured')
    const why = published(t, 'lab.fork.snapshot_cold_docker_only')
    const lab = await attachedSqliteLab(
      t,
      RUN,
      sequentialApp(),
      hostForkSnapshots(home)(NO_RUN_RELAYS),
    )
    const out = await lab.port.fork(signal(), FRESH_STATE)
    assert.equal(out.kind === 'forked' && out.fork.entropy.kind, 'independent_boot')
    const isAppleSilicon = process.platform === 'darwin' && process.arch === 'arm64'
    const refusal = isAppleSilicon
      ? /^hvf_not_enabled: /
      : /^(?:guest_image_missing|cpu_unsupported)/
    assert.match(String(why[0]?.detail), refusal)
    assert.deepEqual([why.length, captured.length], [1, 0])
  })
})
