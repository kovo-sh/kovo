/**
 * Run directories of the fast-test runners: every per-file sandbox (`prepareHermeticTestDir`) of one runner process
 * lives under that process's run dir, so a killed runner's sandboxes can be attributed and removed.
 *
 *   <short root>/kr-XXXXXX/owner     the runner's pid + boot identity (`boot-safe-lock.mts`)
 *   <short root>/kr-XXXXXX/kf-1      one sandbox (prefix = runner kind, then a base-36 counter: AF_UNIX paths are short)
 *
 *   - A runner's first sandbox in a root opens its run dir there and starts one background sweep of that root: a run dir
 *     whose recorded owner is no longer running is removed. Ownership decides, never age; a missing, unreadable or
 *     foreign-host record keeps the dir. The sweep never throws and nothing waits for it.
 *   - `KOVO_WATCHED_TMPDIR` (the root of the few files marked `@watches-folder`) is swept by every runner, also by one
 *     that makes no sandbox there.
 *   - The owner record goes last, once every sandbox is gone: an interrupted or deferred removal (a leaked child still
 *     writing) stays attributable, so the next sweep finishes it. Concurrent sweeps of one dir are safe.
 *   - The same sweep, once per process, removes the dead `/dev/shm/kovo*` dirs of tests and scans (`dead-shm-dirs.mts`).
 *   - The process removes its own run dirs on exit. A runner that dies by a re-raised signal has no `exit` event and
 *     calls `installRunDirSignalTeardown`. SIGKILL is left to the next runner's sweep.
 */
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  writeFileSync,
} from 'node:fs'
import { hostname } from 'node:os'
import { join, resolve } from 'node:path'
import { currentOwner, ownerAlive, parseBootIdentity } from './boot-safe-lock.mts'
import { sweepDeadShmDirs } from './dead-shm-dirs.mts'
import { removeTestSandboxDir, removeTestSandboxDirAsync } from './fast-test-sandbox-cleanup.mts'

/** Name prefix of a run dir (`mkdtemp` appends six characters). */
export const TEST_RUN_DIR_PREFIX = 'kr-'
/** Name prefixes of the sandboxes inside it: isolated, warm, scoped, oracle gate. */
export const TEST_SANDBOX_PREFIXES = ['kf-', 'kw-', 'ks-', 'ko-'] as const
export type TestSandboxPrefix = (typeof TEST_SANDBOX_PREFIXES)[number]

const OWNER_FILE = 'owner'

interface RunDir {
  readonly dir: string
  sandboxes: number
}

/** The temp root where `fs.watch` on a folder works, on a machine whose usual one reports no such events; else null. */
export function watchedTmpRoot(): string | null {
  const root = process.env.KOVO_WATCHED_TMPDIR?.trim()
  return root ? resolve(root) : null
}

/** This process's run dir per root (a nested runner's root is its own test's TMPDIR). */
const ownRunDirs = new Map<string, RunDir>()
let exitHookInstalled = false

/** Is the recorded owner of `runDir` proven gone? A record that cannot be read or judged here is never proof. */
function ownerGone(runDir: string): boolean {
  let record: { pid?: unknown; owner?: unknown } | null
  try {
    record = JSON.parse(readFileSync(join(runDir, OWNER_FILE), 'utf8')) as typeof record
  } catch {
    return false // Missing, unreadable or half-written: the contract is to leave the dir alone.
  }
  const pid = record?.pid
  const owner = parseBootIdentity(record?.owner)
  if (typeof pid !== 'number' || !Number.isSafeInteger(pid) || pid <= 0) return false
  return owner !== null && owner.host === hostname() && !ownerAlive(pid, owner)
}

/** Everything in `runDir` but its owner record; empty when another remover already took the dir. */
function runDirContents(runDir: string): string[] {
  try {
    return readdirSync(runDir)
      .filter(name => name !== OWNER_FILE)
      .map(name => join(runDir, name))
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return []
    throw err
  }
}

/** Remove every run dir in `root` whose owner is gone. Never rejects: a failure is one stderr line. */
export async function sweepDeadRunDirs(root: string): Promise<void> {
  try {
    for (const entry of readdirSync(root, { withFileTypes: true })) {
      if (!entry.isDirectory() || !entry.name.startsWith(TEST_RUN_DIR_PREFIX)) continue
      const runDir = join(root, entry.name)
      if (!ownerGone(runDir)) continue
      let emptied = true
      for (const path of runDirContents(runDir))
        emptied = (await removeTestSandboxDirAsync(path)) && emptied
      if (emptied) await removeTestSandboxDirAsync(runDir)
    }
  } catch (err) {
    process.stderr.write(`TEST_RUN_DIR_SWEEP_FAILED root=${root} reason=${String(err)}\n`)
  }
}

function removeOwnRunDirs(): void {
  for (const { dir } of ownRunDirs.values()) {
    try {
      const left = runDirContents(dir).filter(path => !removeTestSandboxDir(path))
      if (left.length === 0) removeTestSandboxDir(dir)
    } catch (err) {
      process.stderr.write(`TEST_RUN_DIR_REMOVE_FAILED dir=${dir} reason=${String(err)}\n`)
    }
  }
  ownRunDirs.clear()
}

function openRunDir(root: string): RunDir {
  const run: RunDir = { dir: mkdtempSync(join(root, TEST_RUN_DIR_PREFIX)), sandboxes: 0 }
  ownRunDirs.set(root, run)
  if (!exitHookInstalled) {
    exitHookInstalled = true
    process.on('exit', removeOwnRunDirs)
    void sweepDeadShmDirs()
    const watched = watchedTmpRoot()
    if (watched !== null && watched !== root && existsSync(watched)) void sweepDeadRunDirs(watched)
  }
  const record = JSON.stringify({ pid: process.pid, owner: currentOwner() })
  writeFileSync(join(run.dir, OWNER_FILE), record, { mode: 0o600 })
  void sweepDeadRunDirs(root)
  return run
}

/** Create one empty sandbox dir in this process's run dir under the existing dir `root`. */
export function createRunSandbox(root: string, prefix: TestSandboxPrefix): string {
  for (;;) {
    const run = ownRunDirs.get(root) ?? openRunDir(root)
    run.sandboxes += 1
    const dir = join(run.dir, `${prefix}${run.sandboxes.toString(36)}`)
    try {
      mkdirSync(dir, { mode: 0o700 })
      return dir
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err
      // The run dir went away with its root (a warm process whose earlier test file's TMPDIR was removed): open another.
      ownRunDirs.delete(root)
    }
  }
}

/**
 * For a runner whose signal listeners tear down and re-raise: remove its run dirs on SIGTERM / SIGINT / SIGHUP, then die
 * by that signal. The first delivery only re-raises, so every other `once` listener (which kills the test children) has
 * run before the second one removes the dirs those children were writing to.
 */
export function installRunDirSignalTeardown(): void {
  for (const signal of ['SIGTERM', 'SIGINT', 'SIGHUP'] as const) {
    process.once(signal, () => {
      process.once(signal, () => {
        removeOwnRunDirs()
        process.kill(process.pid, signal)
      })
      process.kill(process.pid, signal)
    })
  }
}
