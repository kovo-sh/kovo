/**
 * A helper process that exits between the scan's read of `/proc/<pid>/maps` and its open of the mapped ELF must not
 * hide that file (the runtime with SQLite linked in) from the target's other processes or from a later scan.
 * `/proc`, the processes, the ELF files and the open errors are real; only the pid list (a scratch `cgroup.procs`) and
 * the instant of the exit are arranged.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import fsPromises from 'node:fs/promises'
import { syncBuiltinESMExports } from 'node:module'
import { tmpdir } from 'node:os'
import { join, relative } from 'node:path'
import { describe, it, type TestContext } from 'node:test'

import { resolveSqliteUprobeTargets } from '../src/server/runtime/lab/lab-sqlite-uprobe-resolver.ts'
import { spawnDisposable } from './helpers/disposable.ts'

/** A cgroup path whose `cgroup.procs` the test writes. */
function arrangedCgroup(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-uprobe-rescan-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return {
    path: relative('/sys/fs/cgroup', dir),
    setPids: (...pids: number[]) =>
      writeFileSync(join(dir, 'cgroup.procs'), pids.map(p => `${p}\n`).join('')),
  }
}

/** A running process of this same Node runtime. */
async function runtimeHelper(t: TestContext) {
  const { child, killGroup } = spawnDisposable(
    t,
    process.execPath,
    ['-e', `process.stdout.write('up'); setInterval(() => {}, 1000)`],
    { stdio: ['ignore', 'pipe', 'inherit'] },
  )
  await once(child.stdout!, 'data')
  return { pid: child.pid!, exit: () => killGroup('SIGKILL') }
}

/** Runs `before` ahead of every real `open`; returns the paths opened. */
function watchOpens(t: TestContext, before: (path: string) => Promise<void>): string[] {
  const real = fsPromises.open
  const opened: string[] = []
  fsPromises.open = async (path, ...rest) => {
    opened.push(String(path))
    await before(String(path))
    return real(path, ...rest)
  }
  syncBuiltinESMExports()
  t.after(() => {
    fsPromises.open = real
    syncBuiltinESMExports()
  })
  return opened
}

describe('SQLite uprobe scan: a process that exits mid-scan', () => {
  it('leaves its files to a later scan, which judges each one once', async t => {
    const cgroup = arrangedCgroup(t)
    const helper = await runtimeHelper(t)
    const opened = watchOpens(t, path =>
      path.startsWith(`/proc/${helper.pid}/`) ? helper.exit() : Promise.resolve(),
    )
    const seen = new Set<string>()

    cgroup.setPids(helper.pid)
    const first = await resolveSqliteUprobeTargets(cgroup.path, seen)
    assert.ok(opened.length > 0, 'the scan read the live helper maps and reached its files')
    assert.equal(first.kind, 'absent')
    assert.equal(seen.size, 0, 'no unread file counts as judged')

    cgroup.setPids(process.pid)
    const second = await resolveSqliteUprobeTargets(cgroup.path, seen)
    assert.equal(second.kind, 'resolved', second.kind)

    opened.length = 0
    assert.equal((await resolveSqliteUprobeTargets(cgroup.path, seen)).kind, 'absent')
    assert.deepEqual(opened, [], 'a judged file is never read again')
  })

  it('does not hide a file another live process maps in the same scan', async t => {
    const cgroup = arrangedCgroup(t)
    const helper = await runtimeHelper(t)
    watchOpens(t, path =>
      path.startsWith(`/proc/${helper.pid}/`) ? helper.exit() : Promise.resolve(),
    )
    cgroup.setPids(helper.pid, process.pid)
    const scan = await resolveSqliteUprobeTargets(cgroup.path, new Set())
    assert.ok(scan.kind === 'resolved', scan.kind)
    for (const { hostPath } of scan.targets)
      assert.ok(hostPath.startsWith(`/proc/${process.pid}/root/`), hostPath)
  })

  it('control: a helper that outlives the scan resolves in it', async t => {
    const cgroup = arrangedCgroup(t)
    const helper = await runtimeHelper(t)
    cgroup.setPids(helper.pid)
    assert.equal((await resolveSqliteUprobeTargets(cgroup.path, new Set())).kind, 'resolved')
  })
})
