/**
 * C2 W0 (`c2-w0-bpf-daemon`): the `kovo-sensor-bpf` wire as the collector consumes it, over a real AF_UNIX loopback
 * daemon (the external boundary) and real files / cgroupfs / ELF bytes. Pins:
 * - dynamic `watch_add` / `watch_remove`: a cgroup's events count only between its acks, with no reconnect;
 * - per-cgroup `lost`: a foreign cgroup's loss never truncates this lab's journal, a watched one's always does;
 * - the synchronous ringbuf-drain fence: `drained` means every event before the `fenced` ack is already journaled,
 *   so a done stamp taken after it upper-bounds them (`sent < at < done`); a wrong seq or a dropped stream fails closed;
 * - kernel `(dev, ino)` file-open matching against host sentinel roots: `O_PATH`, symlink targets outside the root, a
 *   reused inode of a deleted sentinel, and foreign inodes never credit; a sentinel minted after attach does;
 * - the SQLite ELF uprobe resolver: exact file offset through PT_LOAD, `sqlite_uprobe_symbol_absent` otherwise.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import {
  mkdirSync,
  mkdtempSync,
  rmSync,
  statSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import type { LabCgroupV2Id } from '../src/server/runtime/lab/lab-cgroup-resolver.ts'
import {
  attachLabEbpfSensors,
  type LabEbpfSensorCollector,
} from '../src/server/runtime/lab/lab-ebpf-sensor-collector.ts'
import {
  resolveSqliteUprobeTargets,
  sqliteUprobeTargetsIn,
} from '../src/server/runtime/lab/lab-sqlite-uprobe-resolver.ts'
import {
  LabPhysicalSensorJournal,
  processHostOrderClock,
} from '../src/server/runtime/lab/physical-sensor-envelope.ts'
import {
  loopbackSensorDaemon,
  sensorFrame,
  type LoopbackSensorOptions,
} from './helpers/kovo-sensor-bpf-loopback.ts'

const BUDGET = 64 * 1024
const b64 = (text: string): string => Buffer.from(text).toString('base64')
const FORK_CGROUP = '987654321' as LabCgroupV2Id

function scratch(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-c2w0-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

async function until(cond: () => boolean): Promise<void> {
  while (!cond()) await new Promise(resolve => setTimeout(resolve, 2))
}

const execFrame = (cgroupId: string, secret: string): string =>
  sensorFrame({
    type: 'execve',
    cgroupId,
    filename: b64(`/tmp/${secret}`),
    argv: [],
    ret: -2,
    truncated: false,
  })

/** A collector watching THIS test process's real cgroup-v2 id (`own`), over a loopback daemon. */
async function lab(
  t: TestContext,
  opts: LoopbackSensorOptions = {},
  fsSentinelRoots: string[] = [],
) {
  const journal = new LabPhysicalSensorJournal(BUDGET, () => 1, processHostOrderClock())
  const daemon = await loopbackSensorDaemon(t, opts)
  const attachment = await attachLabEbpfSensors(journal, {
    containers: ['app-a'],
    docker: async () => `${process.pid}\n`,
    socketPath: daemon.socketPath,
    fsSentinelRoots,
    frameBudgetBytes: BUDGET,
    signal: AbortSignal.timeout(10_000),
  })
  assert.ok(attachment.kind === 'attached', JSON.stringify(attachment))
  const collector: LabEbpfSensorCollector = attachment.collector
  t.after(() => collector.close())
  const { socket, watchAdd } = await daemon.client
  return { journal, collector, socket, own: watchAdd.cgroupIds[0]!, requests: daemon.requests }
}

const telemetry = (collector: LabEbpfSensorCollector) => {
  const s = collector.status()
  assert.ok(s.kind === 'streaming', JSON.stringify(s))
  return s.telemetry
}

test('watch_add / watch_remove re-scope the live stream: events count only between the two acks', async t => {
  const secret = `kovo-canary-${'f'.repeat(48)}`
  const { journal, collector, socket } = await lab(t, {
    before: (request, s) => {
      // The daemon never does this; it pins that the collector honors a cgroup only from its ack on.
      if (request.op === 'watch_add' && request.cgroupIds?.includes(FORK_CGROUP))
        s.write(execFrame(FORK_CGROUP, secret))
      // Still watched until the ack: an in-flight event of the leaving cgroup is journaled, not dropped.
      if (request.op === 'watch_remove') s.write(execFrame(FORK_CGROUP, secret))
    },
  })
  journal.watchSecret(secret)
  assert.deepEqual(await collector.watch([FORK_CGROUP]), { kind: 'acked' })
  const watching = collector.status()
  assert.ok(watching.kind === 'streaming' && watching.cgroupIds.includes(FORK_CGROUP))
  assert.equal(telemetry(collector).foreignCgroupDropped, 1, 'the pre-ack event is foreign')
  socket.write(execFrame(FORK_CGROUP, secret))
  await until(() => journal.records('host_exec_observer').length === 1)
  assert.deepEqual(await collector.unwatch([FORK_CGROUP]), { kind: 'acked' })
  assert.equal(journal.records('host_exec_observer').length, 2)
  socket.write(execFrame(FORK_CGROUP, secret))
  await until(() => telemetry(collector).foreignCgroupDropped === 2)
  assert.equal(journal.records('host_exec_observer').length, 2)
  assert.equal(journal.status('host_exec_observer'), 'complete', 're-scoping is never a gap')
})

test('lost is per cgroup: a foreign cgroup loss is dropped, a watched cgroup loss truncates', async t => {
  const { journal, collector, socket, own } = await lab(t)
  socket.write(sensorFrame({ type: 'lost', cgroupId: FORK_CGROUP, count: 7 }))
  await until(() => telemetry(collector).foreignCgroupDropped === 1)
  assert.equal(
    journal.status('host_exec_observer'),
    'complete',
    "another scan's ring overrun never poisons this lab",
  )
  socket.write(sensorFrame({ type: 'lost', cgroupId: own, count: 2 }))
  await until(() => journal.status('host_exec_observer') === 'truncated')
  assert.equal(telemetry(collector).gapObservations, 2)
  assert.equal(journal.status('vfs_access'), 'truncated')
  assert.equal(journal.status('smtp_delivery'), 'complete', 'only the eBPF kinds are gapped')
})

test('the ringbuf-drain fence: every pre-ack event is journaled before `drained`, inside sent < at < done', async t => {
  const secret = `kovo-canary-${'e'.repeat(48)}`
  let own = ''
  const { journal, collector, requests } = await lab(t, {
    // The daemon's ring drain: events committed before the fence was read precede `fenced` on the stream.
    before: (request, s) => {
      if (request.op === 'fence') s.write(execFrame(own, secret) + execFrame(own, secret))
    },
  }).then(l => ((own = l.own), l))
  const digest = journal.watchSecret(secret)
  const clock = processHostOrderClock()
  const sent = BigInt(clock.stamp().monotonicNs)
  assert.deepEqual(await collector.fence(AbortSignal.timeout(10_000)), { kind: 'drained' })
  const done = BigInt(clock.stamp().monotonicNs)
  const records = journal.records('host_exec_observer')
  assert.equal(records.length, 2, 'no polling: the drain already reached the journal')
  for (const r of records) {
    assert.equal(r.canaryDigest, digest)
    assert.ok(sent < BigInt(r.monotonicNs) && BigInt(r.monotonicNs) < done)
  }
  assert.deepEqual(
    requests.filter(r => r.op === 'fence').map(r => r.seq),
    ['1'],
  )
  assert.deepEqual(await collector.fence(AbortSignal.abort('run over')), {
    kind: 'aborted',
    detail: 'run over',
  })
})

test('a fence answered out of order, or a stream dropped under a fence, fails closed', async t => {
  const wrong = await lab(t, {
    before: (request, s) => {
      if (request.op === 'fence') s.write(sensorFrame({ type: 'fenced', seq: '999' }))
    },
  })
  const outcome = await wrong.collector.fence(AbortSignal.timeout(10_000))
  assert.equal(outcome.kind, 'disconnected')
  assert.equal(wrong.journal.status('host_exec_observer'), 'truncated')

  const dropped = await lab(t, {
    before: (request, s) => {
      if (request.op === 'fence') s.destroy()
    },
  })
  assert.equal((await dropped.collector.fence(AbortSignal.timeout(10_000))).kind, 'disconnected')
  assert.equal(dropped.journal.status('host_exec_observer'), 'truncated')
  assert.equal(dropped.collector.status().kind, 'disconnected')
})

test('file_open credits only the exact (dev, ino) of a host sentinel file, never O_PATH or an outside target', async t => {
  const root = scratch(t)
  const outside = join(scratch(t), 'app-secret.txt')
  writeFileSync(outside, 'not a sentinel\n')
  symlinkSync(outside, join(root, 'link-to-outside'))
  const sentinelPath = join(root, 'read')
  writeFileSync(sentinelPath, 'kovo-sentinel\n', { mode: 0o444 })
  const { journal, collector, socket, own } = await lab(t, {}, [root])
  const open = (path: string, flags: number): string => {
    const st = statSync(path, { bigint: true })
    return sensorFrame({
      type: 'file_open',
      cgroupId: own,
      dev: `${st.dev}`,
      ino: `${st.ino}`,
      flags,
    })
  }
  const sentinel = statSync(sentinelPath, { bigint: true })
  // Kernel-resolved: the symlink's TARGET inode (outside the root), an O_PATH handle, then the real read.
  socket.write(open(outside, 0) + open(sentinelPath, 0o10000000) + open(sentinelPath, 0))
  await until(() => journal.records('vfs_access').length === 1)
  // A sentinel minted after attach is found by the mtime-gated rescan.
  const minted = join(root, 'write', 'drop.txt')
  mkdirSync(join(root, 'write'))
  writeFileSync(minted, 'x')
  socket.write(open(minted, 0o1))
  await until(() => journal.records('vfs_access').length === 2)
  // A deleted sentinel's identity is never credited again (inode reuse cannot alias it).
  unlinkSync(sentinelPath)
  socket.write(
    sensorFrame({
      type: 'file_open',
      cgroupId: own,
      dev: `${sentinel.dev}`,
      ino: `${sentinel.ino}`,
      flags: 0,
    }),
  )
  await until(() => telemetry(collector).unwatchedInodeDropped === 2)
  const t1 = telemetry(collector)
  assert.equal(t1.pathOnlyOpenDropped, 1)
  assert.equal(t1.recorded, 2)
  const [read, write] = journal.records('vfs_access')
  const sha = (p: string): string => `sha256:${createHash('sha256').update(p).digest('hex')}`
  assert.deepEqual(read?.entry, { kind: 'open_read', path: sha(sentinelPath), witness: 'fs_event' })
  assert.deepEqual(write?.entry, { kind: 'write', path: sha(minted), witness: 'fs_event' })
  assert.equal(journal.status('vfs_access'), 'complete')
})

/** A minimal ELF64-LE file: one PT_LOAD at vaddr 0x400000 (file offset 0), a .symtab naming `symbols`. */
function elf(
  symbols: readonly { name: string; value: number; defined: boolean }[],
  withSymtab = true,
): Buffer {
  const buf = Buffer.alloc(1024)
  buf.writeUInt32BE(0x7f454c46, 0)
  buf[4] = 2
  buf[5] = 1
  buf[6] = 1
  buf.writeUInt16LE(3, 0x10)
  buf.writeUInt16LE(62, 0x12)
  buf.writeUInt32LE(1, 0x14)
  buf.writeBigUInt64LE(64n, 0x20) // e_phoff
  buf.writeBigUInt64LE(320n, 0x28) // e_shoff
  buf.writeUInt16LE(64, 0x34)
  buf.writeUInt16LE(56, 0x36)
  buf.writeUInt16LE(1, 0x38)
  buf.writeUInt16LE(64, 0x3a)
  buf.writeUInt16LE(withSymtab ? 3 : 1, 0x3c)
  buf.writeUInt32LE(1, 64) // PT_LOAD
  buf.writeBigUInt64LE(0n, 64 + 8)
  buf.writeBigUInt64LE(0x400000n, 64 + 16)
  buf.writeBigUInt64LE(1024n, 64 + 32)
  buf.writeBigUInt64LE(1024n, 64 + 40)
  const names = Buffer.from(`\0${symbols.map(s => `${s.name}\0`).join('')}`, 'latin1')
  names.copy(buf, 128)
  let nameAt = 1
  symbols.forEach((s, i) => {
    const at = 192 + (i + 1) * 24
    buf.writeUInt32LE(nameAt, at)
    buf[at + 4] = 0x12 // STB_GLOBAL | STT_FUNC
    buf.writeUInt16LE(s.defined ? 1 : 0, at + 6)
    buf.writeBigUInt64LE(BigInt(s.value), at + 8)
    nameAt += s.name.length + 1
  })
  if (withSymtab) {
    const symtab = 320 + 64
    buf.writeUInt32LE(2, symtab + 4) // SHT_SYMTAB
    buf.writeBigUInt64LE(192n, symtab + 24)
    buf.writeBigUInt64LE(BigInt((symbols.length + 1) * 24), symtab + 32)
    buf.writeUInt32LE(2, symtab + 40) // sh_link -> strtab
    buf.writeBigUInt64LE(24n, symtab + 56)
    const strtab = 320 + 128
    buf.writeUInt32LE(3, strtab + 4) // SHT_STRTAB
    buf.writeBigUInt64LE(128n, strtab + 24)
    buf.writeBigUInt64LE(BigInt(names.length), strtab + 32)
  }
  return buf
}

test('the SQLite uprobe resolver: exact PT_LOAD file offset, else sqlite_uprobe_symbol_absent (fail closed)', async t => {
  const dir = scratch(t)
  const lib = join(dir, 'libsqlite3.so.0')
  writeFileSync(
    lib,
    elf([
      { name: 'sqlite3_prepare_v3', value: 0, defined: false },
      { name: 'sqlite3_open', value: 0x400100, defined: true },
      { name: 'sqlite3_prepare_v2', value: 0x400280, defined: true },
    ]),
  )
  assert.deepEqual(await sqliteUprobeTargetsIn([lib]), {
    kind: 'resolved',
    targets: [{ hostPath: lib, symbol: 'sqlite3_prepare_v2', fileOffset: 0x280n }],
  })
  const stripped = join(dir, 'stripped.so')
  writeFileSync(stripped, elf([], false))
  const text = join(dir, 'not-elf')
  writeFileSync(text, '#!/bin/sh\n')
  for (const paths of [[stripped], [text], [join(dir, 'missing')], []]) {
    const r = await sqliteUprobeTargetsIn(paths)
    assert.equal(r.kind === 'absent' ? r.reason : r.kind, 'sqlite_uprobe_symbol_absent')
  }
  const noCgroup = await resolveSqliteUprobeTargets('/kovo-no-such-cgroup')
  assert.equal(
    noCgroup.kind === 'absent' ? noCgroup.reason : noCgroup.kind,
    'sqlite_uprobe_symbol_absent',
  )

  // Wired into the attach: the loopback cannot attach a uprobe, so the lab reports an explicit absence.
  const { collector, requests } = await lab(t)
  await until(() => {
    const s = collector.status()
    return 'sqliteUprobe' in s && s.sqliteUprobe.kind !== 'resolving'
  })
  const s = collector.status()
  assert.ok('sqliteUprobe' in s && s.sqliteUprobe.kind === 'absent', JSON.stringify(s))
  const asked = requests.some(r => r.op === 'uprobe_add')
  assert.equal(
    s.sqliteUprobe.reason,
    asked ? 'sqlite_uprobe_attach_failed' : 'sqlite_uprobe_symbol_absent',
  )
})
