/**
 * A process that exits after the scan read its SQLite library but before the uprobe attached must not leave that library
 * unhooked for good: the hook belongs to the file, which another process may map now or later.
 * The processes, `/proc`, the ELF file and the path lookup that fails are real; the loopback daemon stands in for the
 * kernel attach, and only the instant of the exit is arranged.
 */
import assert from 'node:assert/strict'
import type { ChildProcess } from 'node:child_process'
import { once } from 'node:events'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'

import { attachLabEbpfSensors } from '../src/server/runtime/lab/lab-ebpf-sensor-collector.ts'
import {
  LabPhysicalSensorJournal,
  processHostOrderClock,
} from '../src/server/runtime/lab/physical-sensor-envelope.ts'
import { spawnDisposable } from './helpers/disposable.ts'
import { loopbackSensorDaemon, sensorFrame } from './helpers/kovo-sensor-bpf-loopback.ts'
import { sqliteElf } from './helpers/sqlite-elf.ts'

const [ENOENT, EACCES] = [2, 13]
const signal = () => AbortSignal.timeout(10_000)

/** A SQLite library of the test's own, and real processes that map it in this test's cgroup. */
function ownLibrary(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-uprobe-exit-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const library = join(dir, 'own-sqlite')
  writeFileSync(library, sqliteElf(), { mode: 0o755 })
  const running = new Map<number, ChildProcess>()
  return {
    library,
    start: async (): Promise<number> => {
      const { child } = spawnDisposable(t, library, [], { stdio: ['pipe', 'ignore', 'ignore'] })
      await once(child, 'spawn')
      // `spawn` fires when the exec starts, before the kernel has mapped the new image.
      while (!readFileSync(`/proc/${child.pid}/maps`, 'utf8').includes(library))
        await new Promise(resolve => setTimeout(resolve, 2))
      running.set(child.pid!, child)
      return child.pid!
    },
    /** Kill the process `hostPath` leads through; returns once the kernel no longer resolves the path. */
    exitBehind: (hostPath: string): void => {
      running.get(Number(hostPath.split('/')[2]))!.kill('SIGKILL')
      while (existsSync(hostPath));
    },
  }
}

/** A collector over this test's cgroup; `onOwn` runs ahead of the n-th (from 1) attach on the own library. */
async function lab(
  t: TestContext,
  library: string,
  onOwn: (nth: number, hostPath: string) => number | undefined,
) {
  /** Every attach on the own library, in order. */
  const attaches: { readonly hostPath: string; readonly errno: number | undefined }[] = []
  const daemon = await loopbackSensorDaemon(t, {
    uprobeErrno: hostPath => {
      if (!hostPath.endsWith(library)) return undefined
      const refused = onOwn(attaches.length + 1, hostPath)
      const errno = refused ?? (existsSync(hostPath) ? undefined : ENOENT)
      attaches.push({ hostPath, errno })
      return errno
    },
  })
  const attachment = await attachLabEbpfSensors(
    new LabPhysicalSensorJournal(1 << 20, () => 1, processHostOrderClock()),
    {
      containers: ['app-a'],
      docker: async () => `${process.pid}\n`,
      socketPath: daemon.socketPath,
      fsSentinelRoots: [],
      frameBudgetBytes: 1 << 20,
      signal: signal(),
    },
  )
  assert.ok(attachment.kind === 'attached', JSON.stringify(attachment))
  const { collector } = attachment
  t.after(() => collector.close())
  const { socket, watchAdd } = await daemon.client
  const uprobe = () => {
    const s = collector.status()
    assert.ok(s.kind === 'streaming', JSON.stringify(s))
    return s.sqliteUprobe
  }
  while (uprobe().kind === 'resolving') await new Promise(resolve => setTimeout(resolve, 2))
  const prepare = (sql: string): void => {
    socket.write(
      sensorFrame({
        type: 'sqlite_prepare',
        cgroupId: watchAdd.cgroupIds[0]!,
        sql: Buffer.from(sql).toString('base64'),
        truncated: false,
      }),
    )
  }
  const hooked = () =>
    daemon.requests
      .filter(r => r.op === 'uprobe_add')
      .filter(r => Buffer.from(r.path!, 'base64').toString('utf8').endsWith(library))
      .flatMap((r, i) => (attaches[i]!.errno === undefined ? [r.offset!] : []))
  return { collector, uprobe, prepare, attaches, hooked }
}

describe(
  'a process that exits between the read of its SQLite library and the attach',
  { skip: process.platform !== 'linux' },
  () => {
    it('control: a process that stays gets both entries hooked', async t => {
      const own = ownLibrary(t)
      await own.start()
      const { uprobe, hooked } = await lab(t, own.library, () => undefined)
      assert.equal(uprobe().kind, 'attached', JSON.stringify(uprobe()))
      assert.equal(new Set(hooked()).size, 2)
    })

    it('leaves the library to the next process that maps it, whose statements are logged', async t => {
      const own = ownLibrary(t)
      await own.start()
      const l = await lab(t, own.library, (nth, path) => {
        if (nth === 1) own.exitBehind(path)
        return undefined
      })
      assert.equal(l.attaches[0]?.errno, ENOENT)
      assert.deepEqual(l.hooked(), [])
      assert.equal(l.uprobe().kind, 'attached', JSON.stringify(l.uprobe()))

      l.prepare('SELECT 1')
      assert.equal((await l.collector.fence(signal())).kind, 'drained')
      const log = l.collector.sqliteStatementLog()
      assert.ok(log !== null)
      await own.start()
      const bracket = await log.open(signal())
      assert.equal(new Set(l.hooked()).size, 2)
      l.prepare('SELECT 2')
      const read = await bracket.close(signal())
      assert.ok(read.kind === 'complete', JSON.stringify(read))
      assert.deepEqual(
        read.statements.map(s => s.sql),
        ['SELECT 2'],
      )
    })

    it('does not hide the library from another live process in the same scan', async t => {
      const own = ownLibrary(t)
      await own.start()
      await own.start()
      const { uprobe, attaches, hooked } = await lab(t, own.library, (nth, path) => {
        if (nth === 1) own.exitBehind(path)
        return undefined
      })
      assert.equal(uprobe().kind, 'attached', JSON.stringify(uprobe()))
      assert.equal(new Set(hooked()).size, 2)
      assert.notEqual(attaches.at(-1)!.hostPath, attaches[0]!.hostPath)
    })

    it('never hooks an entry twice when the exit falls between two entries', async t => {
      const own = ownLibrary(t)
      await own.start()
      await own.start()
      const { uprobe, attaches, hooked } = await lab(t, own.library, (nth, path) => {
        if (nth === 2) own.exitBehind(path)
        return undefined
      })
      assert.equal(uprobe().kind, 'attached', JSON.stringify(uprobe()))
      assert.deepEqual(
        attaches.map(a => a.errno),
        [undefined, ENOENT, undefined],
      )
      assert.equal(new Set(hooked()).size, 2)
    })

    it('a refusal on a live process still means no log, for good', async t => {
      const own = ownLibrary(t)
      await own.start()
      const { collector, uprobe, prepare, attaches } = await lab(t, own.library, () => EACCES)
      const refused = (): void => {
        const s = uprobe()
        assert.ok(s.kind === 'absent' && s.reason === 'sqlite_uprobe_attach_failed', s.kind)
      }
      refused()
      own.exitBehind(attaches[0]!.hostPath)
      prepare('SELECT 1')
      assert.equal((await collector.fence(signal())).kind, 'drained')
      assert.equal(collector.sqliteStatementLog(), null)
      refused()
    })
  },
)
