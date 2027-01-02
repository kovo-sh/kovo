/**
 * A process that exits after the scan read its SQLite library but before the uprobe attached must not leave that library
 * unhooked for good: the hook belongs to the file, which another process may map now or later.
 * The processes, `/proc`, the ELF file (this Node runtime, with SQLite linked in) and the path lookup that fails are real;
 * the loopback daemon stands in for the kernel attach. Only the pid list (a scratch `cgroup.procs`) and the instant of the
 * exit are arranged, so no process here shows up as a new library in the cgroup other test files scan.
 */
import assert from 'node:assert/strict'
import type { ChildProcess } from 'node:child_process'
import { once } from 'node:events'
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, relative } from 'node:path'
import { describe, it, type TestContext } from 'node:test'

import type { LabCgroupV2Id } from '../src/server/runtime/lab/lab-cgroup-resolver.ts'
import { LabEbpfSensorCollector } from '../src/server/runtime/lab/lab-ebpf-sensor-collector.ts'
import {
  LabPhysicalSensorJournal,
  processHostOrderClock,
} from '../src/server/runtime/lab/physical-sensor-envelope.ts'
import { spawnDisposable } from './helpers/disposable.ts'
import { loopbackSensorDaemon, sensorFrame } from './helpers/kovo-sensor-bpf-loopback.ts'

const [ENOENT, EACCES] = [2, 13]
const CGROUP_ID = '123456789' as LabCgroupV2Id
const signal = () => AbortSignal.timeout(10_000)

/** A cgroup whose `cgroup.procs` lists the runtime processes started here, in start order. */
function arrangedCgroup(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-uprobe-exit-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const running = new Map<number, ChildProcess>()
  const list = () =>
    writeFileSync(join(dir, 'cgroup.procs'), [...running.keys()].map(p => `${p}\n`).join(''))
  list()
  return {
    path: relative('/sys/fs/cgroup', dir),
    start: async (): Promise<void> => {
      const { child } = spawnDisposable(
        t,
        process.execPath,
        ['-e', `process.stdout.write('up'); setInterval(() => {}, 1000)`],
        { stdio: ['ignore', 'pipe', 'inherit'] },
      )
      await once(child.stdout!, 'data')
      running.set(child.pid!, child)
      list()
    },
    /** Kill the process `hostPath` leads through; returns once the kernel no longer resolves the path. */
    exitBehind: (hostPath: string): void => {
      const pid = Number(hostPath.split('/')[2])
      running.get(pid)!.kill('SIGKILL')
      while (existsSync(hostPath));
      running.delete(pid)
      list()
    },
  }
}

/** A collector over `cgroupPath`; `onAttach` runs ahead of the n-th (from 1) attach and may refuse it. */
async function lab(
  t: TestContext,
  cgroupPath: string,
  onAttach: (nth: number, hostPath: string) => number | undefined,
) {
  /** Every attach asked for, in order, and its outcome. */
  const attaches: { readonly hostPath: string; readonly errno: number | undefined }[] = []
  const daemon = await loopbackSensorDaemon(t, {
    uprobeErrno: hostPath => {
      const refused = onAttach(attaches.length + 1, hostPath)
      const errno = refused ?? (existsSync(hostPath) ? undefined : ENOENT)
      attaches.push({ hostPath, errno })
      return errno
    },
  })
  const attachment = await LabEbpfSensorCollector.subscribe(
    new LabPhysicalSensorJournal(1 << 20, () => 1, processHostOrderClock()),
    {
      socketPath: daemon.socketPath,
      fsSentinelRoots: [],
      frameBudgetBytes: 1 << 20,
      signal: signal(),
    },
    [{ cgroupId: CGROUP_ID, cgroupPath }],
    async () => ({ kind: 'none' }),
  )
  assert.ok(attachment.kind === 'attached', JSON.stringify(attachment))
  const { collector } = attachment
  t.after(() => collector.close())
  const { socket } = await daemon.client
  const uprobe = () => {
    const s = collector.status()
    assert.ok(s.kind === 'streaming', JSON.stringify(s))
    return s.sqliteUprobe
  }
  const scanned = async () => {
    while (uprobe().kind === 'resolving') await new Promise(resolve => setTimeout(resolve, 2))
  }
  await scanned()
  const prepare = (sql: string): void => {
    socket.write(
      sensorFrame({
        type: 'sqlite_prepare',
        cgroupId: CGROUP_ID,
        sql: Buffer.from(sql).toString('base64'),
        truncated: false,
      }),
    )
  }
  /** The offset of every attach that succeeded, in order. */
  const hooked = () =>
    daemon.requests
      .filter(r => r.op === 'uprobe_add')
      .flatMap((r, i) => (attaches[i]!.errno === undefined ? [r.offset!] : []))
  return { collector, uprobe, prepare, attaches, hooked }
}

/** Both prepare entries, each hooked exactly once. */
function hookedOnce(offsets: readonly string[]): void {
  assert.equal(offsets.length, 2, offsets.join())
  assert.equal(new Set(offsets).size, 2, offsets.join())
}

describe(
  'a process that exits between the read of its SQLite library and the attach',
  { skip: process.platform !== 'linux' },
  () => {
    it('control: a process that stays gets both entries hooked', async t => {
      const cgroup = arrangedCgroup(t)
      await cgroup.start()
      const { uprobe, hooked } = await lab(t, cgroup.path, () => undefined)
      assert.deepEqual(uprobe(), { kind: 'attached', uprobes: 2 })
      hookedOnce(hooked())
    })

    it('leaves the library to the next process that maps it, whose statements are logged', async t => {
      const cgroup = arrangedCgroup(t)
      await cgroup.start()
      const l = await lab(t, cgroup.path, (nth, path) => {
        if (nth === 1) cgroup.exitBehind(path)
        return undefined
      })
      assert.equal(l.attaches[0]?.errno, ENOENT)
      assert.deepEqual(l.hooked(), [])
      const none = l.uprobe()
      assert.ok(none.kind === 'absent' && none.reason === 'sqlite_uprobe_symbol_absent', none.kind)

      await cgroup.start()
      const deadline = signal()
      while (l.uprobe().kind !== 'attached') {
        deadline.throwIfAborted()
        assert.equal(l.collector.sqliteStatementLog(), null)
        await new Promise(resolve => setTimeout(resolve, 2))
      }
      hookedOnce(l.hooked())
      l.prepare('SELECT 1')
      assert.equal((await l.collector.fence(signal())).kind, 'drained')
      const log = l.collector.sqliteStatementLog()
      assert.ok(log !== null)
      const bracket = await log.open(signal())
      l.prepare('SELECT 2')
      const read = await bracket.close(signal())
      assert.ok(read.kind === 'complete', JSON.stringify(read))
      assert.deepEqual(
        read.statements.map(s => s.sql),
        ['SELECT 2'],
      )
    })

    it('does not hide the library from another live process in the same scan', async t => {
      const cgroup = arrangedCgroup(t)
      await cgroup.start()
      await cgroup.start()
      const { uprobe, attaches, hooked } = await lab(t, cgroup.path, (nth, path) => {
        if (nth === 1) cgroup.exitBehind(path)
        return undefined
      })
      assert.deepEqual(uprobe(), { kind: 'attached', uprobes: 2 })
      hookedOnce(hooked())
      assert.notEqual(attaches.at(-1)!.hostPath, attaches[0]!.hostPath)
    })

    it('never hooks an entry twice when the exit falls between two entries', async t => {
      const cgroup = arrangedCgroup(t)
      await cgroup.start()
      await cgroup.start()
      const { uprobe, attaches, hooked } = await lab(t, cgroup.path, (nth, path) => {
        if (nth === 2) cgroup.exitBehind(path)
        return undefined
      })
      assert.deepEqual(uprobe(), { kind: 'attached', uprobes: 2 })
      assert.deepEqual(
        attaches.map(a => a.errno),
        [undefined, ENOENT, undefined],
      )
      hookedOnce(hooked())
    })

    it('a refusal on a live process still means no log, for good', async t => {
      const cgroup = arrangedCgroup(t)
      await cgroup.start()
      const l = await lab(t, cgroup.path, () => EACCES)
      const refused = (): void => {
        const s = l.uprobe()
        assert.ok(s.kind === 'absent' && s.reason === 'sqlite_uprobe_attach_failed', s.kind)
      }
      refused()
      cgroup.exitBehind(l.attaches[0]!.hostPath)
      l.prepare('SELECT 1')
      assert.equal((await l.collector.fence(signal())).kind, 'drained')
      assert.equal(l.collector.sqliteStatementLog(), null)
      refused()
    })
  },
)
