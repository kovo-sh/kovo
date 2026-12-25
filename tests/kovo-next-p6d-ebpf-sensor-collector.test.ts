/**
 * P6D: the host `kovo-sensor-bpf` collector over a REAL local AF_UNIX loopback daemon speaking the JSON-lines wire.
 * Pins cgroup-v2 isolation (foreign-cgroup frames are dropped), digest-only storage (no raw secret bytes in the
 * journal), one strictly monotonic `hostOrder` shared with the webhook sensor, fail-closed gaps (lost / malformed /
 * disconnect make the envelope `truncated`), and the clean `bpf_daemon_absent` / `cgroup_unmapped` outcomes.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdtempSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { signSensorFactEnvelope } from '../src/server/core/ports/kernel-host-ports.ts'
import { MockHttpSink } from '../src/server/runtime/lab/ext-mock-http.ts'
import { resolveLabContainerCgroup } from '../src/server/runtime/lab/lab-cgroup-resolver.ts'
import {
  attachLabEbpfSensors,
  type LabEbpfAttachment,
  type LabEbpfSensorCollector,
} from '../src/server/runtime/lab/lab-ebpf-sensor-collector.ts'
import { LabExternalServicesHost } from '../src/server/runtime/lab/lab-external-host.ts'
import type { DockerRunner } from '../src/server/runtime/lab/lab-proxy-spec.ts'
import { openRunSensorJournal } from '../src/server/runtime/lab/lab-runner-sensors.ts'
import {
  LAB_PHYSICAL_SENSOR_KINDS,
  LabPhysicalSensorJournal,
  processHostOrderClock,
} from '../src/server/runtime/lab/physical-sensor-envelope.ts'
import { loopbackSensorDaemon, sensorFrame } from './helpers/kovo-sensor-bpf-loopback.ts'

const BUDGET = 64 * 1024
const b64 = (text: string): string => Buffer.from(text).toString('base64')

/** Docker fake: `app-a` is THIS test process (a real cgroup-v2 member), `stopped` has no init pid. */
const docker: DockerRunner = async args => {
  assert.deepEqual(args.slice(0, -1), [
    'inspect',
    '--type',
    'container',
    '--format',
    '{{.State.Pid}}',
  ])
  return args.at(-1) === 'app-a' ? `${process.pid}\n` : '0\n'
}

function scratch(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-p6d-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** The loopback daemon; `ack` rewrites the ids of its first `watch_add` ack. */
const mockDaemon = (t: TestContext, ack?: (want: string[]) => string[]) =>
  loopbackSensorDaemon(t, ack === undefined ? {} : { firstAck: ack })

async function until(cond: () => boolean): Promise<void> {
  while (!cond()) await new Promise(resolve => setTimeout(resolve, 2))
}

function attached(a: LabEbpfAttachment): LabEbpfSensorCollector {
  assert.equal(a.kind, 'attached', JSON.stringify(a))
  return (a as Extract<LabEbpfAttachment, { kind: 'attached' }>).collector
}

const frame = sensorFrame

test('the cgroup resolver maps a live pid through /proc + cgroupfs and refuses a stopped container', async () => {
  const resolved = await resolveLabContainerCgroup(docker, 'app-a', AbortSignal.timeout(60_000))
  assert.equal(resolved.kind, 'resolved', JSON.stringify(resolved))
  const stopped = await resolveLabContainerCgroup(docker, 'stopped', AbortSignal.timeout(60_000))
  assert.equal(stopped.kind === 'unmapped' ? stopped.reason : stopped.kind, 'container_not_running')
})

test('foreign cgroups are dropped, only digests are stored, and hostOrder interleaves with the webhook sensor', async t => {
  let now = 50_000
  const journal = new LabPhysicalSensorJournal(BUDGET, () => now++, processHostOrderClock())
  const secret = `kovo-canary-${'c'.repeat(48)}`
  const secretDigest = journal.watchSecret(secret)
  const sink = MockHttpSink.create(BUDGET, () => now, journal)
  const daemon = await mockDaemon(t)
  const sentinelRoot = scratch(t)
  const sentinelPath = join(sentinelRoot, 'read')
  writeFileSync(sentinelPath, `${secret}\n`, { mode: 0o444 })
  const sentinel = statSync(sentinelPath, { bigint: true })
  const appFile = statSync(process.execPath, { bigint: true })
  const signal = AbortSignal.timeout(60_000)
  const resolved = await resolveLabContainerCgroup(docker, 'app-a', signal)
  assert.equal(resolved.kind, 'resolved')
  const own = resolved.kind === 'resolved' ? resolved.cgroupId : ''
  const foreign = (BigInt(own) + 1n).toString()

  const hook = (body: string) =>
    sink.handle(
      { method: 'POST', path: '/sink/hook', headers: [], body: Buffer.from(body) },
      { kind: 'loopback_tcp', peerIp: '127.0.0.1' },
    )
  assert.equal(hook('{"before":true}').status, 200)
  const collector = attached(
    await attachLabEbpfSensors(journal, {
      containers: ['app-a'],
      docker,
      socketPath: daemon.socketPath,
      fsSentinelRoots: [sentinelRoot],
      frameBudgetBytes: BUDGET,
      signal,
    }),
  )
  t.after(() => collector.close())
  const { socket, watchAdd: subscribe } = await daemon.client
  assert.deepEqual(subscribe.cgroupIds, [own])

  const canaryBin = `/tmp/${secret}`
  socket.write(
    [
      // Foreign cgroup carrying the secret: never journaled.
      frame({
        type: 'execve',
        cgroupId: foreign,
        filename: b64(canaryBin),
        argv: [b64(canaryBin)],
        ret: -2,
        truncated: false,
      }),
      // The blind command-execution witness: -ENOENT exec of the nonexistent canary binary.
      frame({
        type: 'execve',
        cgroupId: own,
        filename: b64(canaryBin),
        argv: [b64(canaryBin), b64('-x')],
        ret: -2,
        truncated: false,
      }),
      // An unwatched exec, an open of a non-sentinel inode, and an O_PATH handle on the sentinel: dropped, not gaps.
      frame({
        type: 'execve',
        cgroupId: own,
        filename: b64('/bin/ls'),
        argv: [b64('ls')],
        ret: 0,
        truncated: false,
      }),
      frame({
        type: 'file_open',
        cgroupId: own,
        dev: appFile.dev.toString(),
        ino: appFile.ino.toString(),
        flags: 0,
      }),
      frame({
        type: 'file_open',
        cgroupId: own,
        dev: sentinel.dev.toString(),
        ino: sentinel.ino.toString(),
        flags: 0o10000000,
      }),
      // The kernel-resolved open of the host-minted sentinel inode (whatever path string the app used).
      frame({
        type: 'file_open',
        cgroupId: own,
        dev: sentinel.dev.toString(),
        ino: sentinel.ino.toString(),
        flags: 0,
      }),
      frame({ type: 'connect4', cgroupId: own, proto: 'tcp', daddr: '10.0.0.5', dport: 80 }),
      frame({ type: 'connect4', cgroupId: own, proto: 'tcp', daddr: '169.254.169.254', dport: 80 }),
    ].join(''),
  )
  await until(() => {
    const s = collector.status()
    return s.kind === 'streaming' && s.telemetry.recorded === 3
  })
  assert.equal(hook('{"after":true}').status, 200)

  const status = collector.status()
  assert.equal(status.kind, 'streaming')
  if (status.kind !== 'streaming') return
  assert.deepEqual(status.telemetry, {
    recorded: 3,
    foreignCgroupDropped: 1,
    unwatchedDropped: 1,
    unwatchedInodeDropped: 1,
    sentinelUnreadable: 0,
    lastSentinelFailure: null,
    pathOnlyOpenDropped: 1,
    nonMetadataDropped: 1,
    malformedFrames: 0,
    gapObservations: 0,
  })
  const envelopes = LAB_PHYSICAL_SENSOR_KINDS.map(kind => journal.envelopeFor(kind))
  assert.ok(envelopes.every(e => e.status === 'complete'))
  const envelope = {
    records: envelopes.flatMap(e => e.records).sort((a, b) => a.hostOrder - b.hostOrder),
  }
  assert.deepEqual(
    envelope.records.map(r => r.kind),
    ['webhook_delivery', 'host_exec_observer', 'vfs_access', 'net_sinkhole', 'webhook_delivery'],
  )
  const orders = envelope.records.map(r => r.hostOrder)
  assert.deepEqual(
    orders,
    [...orders].sort((a, b) => a - b),
  )
  assert.equal(new Set(orders).size, orders.length)
  assert.ok(envelope.records.every(r => r.orderEpochId === journal.orderEpochId))

  const [exec, open, connect] = envelope.records.slice(1, 4)
  assert.ok(exec?.kind === 'host_exec_observer')
  assert.equal(exec.canaryDigest, secretDigest)
  assert.deepEqual(exec.watchedSecretDigests, [secretDigest])
  assert.deepEqual(exec.peer, { kind: 'host_observer' })
  assert.ok(open?.kind === 'vfs_access')
  const pathDigest = createHash('sha256').update(sentinelPath).digest('hex')
  assert.deepEqual(open.entry, {
    kind: 'open_read',
    path: `sha256:${pathDigest}`,
    witness: 'fs_event',
  })
  assert.ok(connect?.kind === 'net_sinkhole')
  assert.deepEqual(
    [connect.transport, connect.dstHost, connect.dstPort],
    ['tcp', '169.254.169.254', 80],
  )
  assert.equal(journal.silenceControl('host_exec_observer', secretDigest).kind, 'observed')

  const sealed = JSON.stringify(
    LAB_PHYSICAL_SENSOR_KINDS.map(kind =>
      signSensorFactEnvelope(journal.envelopeFor(kind), 'k'.repeat(32)),
    ),
  )
  assert.equal(sealed.includes(secret), false, 'raw secret bytes never enter the journal')
  assert.equal(sealed.includes(b64(canaryBin)), false)
})

test('a lost frame, a malformed frame, or a dropped stream truncates the envelope (never silent)', async t => {
  for (const poison of [
    'lost',
    'not json\n',
    frame({
      type: 'execve',
      cgroupId: '1',
      filename: b64('/bin/x'),
      argv: [],
      ret: 0,
      truncated: false,
      extra: 1,
    }),
    null,
  ]) {
    const journal = new LabPhysicalSensorJournal(BUDGET, () => 1, processHostOrderClock())
    const digest = journal.watchSecret('s'.repeat(40))
    const daemon = await mockDaemon(t)
    const collector = attached(
      await attachLabEbpfSensors(journal, {
        containers: ['app-a'],
        docker,
        socketPath: daemon.socketPath,
        fsSentinelRoots: [],
        frameBudgetBytes: BUDGET,
        signal: AbortSignal.timeout(60_000),
      }),
    )
    t.after(() => collector.close())
    assert.equal(journal.silenceControl('host_exec_observer', digest).kind, 'silent')
    const { socket, watchAdd } = await daemon.client
    if (poison === null) socket.destroy()
    else if (poison === 'lost')
      socket.write(frame({ type: 'lost', cgroupId: watchAdd.cgroupIds[0], count: 3 }))
    else socket.write(poison)
    await until(() => journal.status('host_exec_observer') === 'truncated')
    assert.deepEqual(journal.silenceControl('host_exec_observer', digest), {
      kind: 'inconclusive',
      reason: 'truncated',
    })
    if (poison === null) assert.equal(collector.status().kind, 'disconnected')
  }
})

test('an unwatched truncated frame is a gap: the cut tail may have carried the secret', async t => {
  const journal = new LabPhysicalSensorJournal(BUDGET, () => 1, processHostOrderClock())
  journal.watchSecret('t'.repeat(40))
  const daemon = await mockDaemon(t)
  const collector = attached(
    await attachLabEbpfSensors(journal, {
      containers: ['app-a'],
      docker,
      socketPath: daemon.socketPath,
      fsSentinelRoots: [],
      frameBudgetBytes: BUDGET,
      signal: AbortSignal.timeout(60_000),
    }),
  )
  t.after(() => collector.close())
  const { socket, watchAdd: subscribe } = await daemon.client
  const own = subscribe.cgroupIds[0]
  socket.write(
    frame({
      type: 'execve',
      cgroupId: own,
      filename: b64('/bin/sh'),
      argv: [b64('sh')],
      ret: 0,
      truncated: true,
    }),
  )
  await until(() => journal.status('host_exec_observer') === 'truncated')
  const status = collector.status()
  assert.equal(status.kind === 'streaming' ? status.telemetry.gapObservations : -1, 1)
})

test('no daemon socket is bpf_daemon_absent; an unmappable container is cgroup_unmapped; a wrong ack throws', async t => {
  const journal = new LabPhysicalSensorJournal(BUDGET, () => 1, processHostOrderClock())
  const base = {
    docker,
    fsSentinelRoots: [],
    frameBudgetBytes: BUDGET,
    signal: AbortSignal.timeout(60_000),
  }
  const absent = await attachLabEbpfSensors(journal, {
    ...base,
    containers: ['app-a'],
    socketPath: join(scratch(t), 'missing.sock'),
  })
  assert.equal(absent.kind === 'unavailable' ? absent.reason : absent.kind, 'bpf_daemon_absent')
  const unmapped = await attachLabEbpfSensors(journal, {
    ...base,
    containers: ['app-a', 'stopped'],
    socketPath: join(scratch(t), 'missing.sock'),
  })
  assert.equal(unmapped.kind === 'unavailable' ? unmapped.reason : unmapped.kind, 'cgroup_unmapped')
  const liar = await mockDaemon(t, want => [...want, '424242'])
  await assert.rejects(
    attachLabEbpfSensors(journal, { ...base, containers: ['app-a'], socketPath: liar.socketPath }),
    /does not name the requested cgroup set/,
  )
  assert.deepEqual(
    LAB_PHYSICAL_SENSOR_KINDS.filter(kind => journal.status(kind) !== 'complete'),
    [],
    'an unavailable sensor never truncates the shared journal',
  )
})

test("a run's sensors attach the collector to the ext host's shared journal and close it on close()", async t => {
  const dir = scratch(t)
  const daemon = await mockDaemon(t)
  const host = await LabExternalServicesHost.create(
    { issuer: 'http://mock-idp:8080', tokenLifetimeSec: 300, captureBudgetBytes: BUDGET },
    { statePath: join(dir, 'state.json'), socketDir: dir, loopback: 'disabled', nowMs: () => 1 },
  )
  let dbTapsAttached = 0
  const sensors = await openRunSensorJournal(
    {
      journal: host.sensors,
      frameBudgetBytes: host.captureBudgetBytes,
      socketPath: daemon.socketPath,
      signal: AbortSignal.timeout(60_000),
    },
    {
      containers: ['app-a'],
      docker,
      fsSentinelRoots: [],
      attachDbWireJournal: journal => {
        assert.equal(journal, host.sensors, 'DB taps record on the same journal')
        dbTapsAttached += 1
        return () => void (dbTapsAttached -= 1)
      },
    },
  )
  assert.equal(dbTapsAttached, 1)
  assert.equal(sensors.status().kind, 'streaming')
  const secret = 'h'.repeat(40)
  const digest = host.sensors.watchSecret(secret)
  const { socket, watchAdd: subscribe } = await daemon.client
  socket.write(
    frame({
      type: 'execve',
      cgroupId: subscribe.cgroupIds[0],
      filename: b64(`/x/${secret}`),
      argv: [],
      ret: -2,
      truncated: false,
    }),
  )
  await until(() => host.sensors.envelopeFor('host_exec_observer').records.length === 1)
  assert.equal(host.sensors.envelopeFor('host_exec_observer').records[0]?.canaryDigest, digest)
  const report = await sensors.close()
  assert.equal(report.ebpf.kind, 'closed')
  assert.equal(dbTapsAttached, 0, 'close detaches the DB taps')
  assert.equal(await sensors.close(), report, 'close is idempotent')
  await host.close()
  assert.deepEqual(
    LAB_PHYSICAL_SENSOR_KINDS.filter(kind => host.sensors.status(kind) !== 'complete'),
    [],
    'an orderly close is not a gap',
  )
})
