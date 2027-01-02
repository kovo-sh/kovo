/**
 * Removal of the `/dev/shm/kovo*` dirs whose owner is dead (`/dev/shm` is RAM, and nothing else ever empties it).
 * It runs with the sweep of dead run dirs (`test-run-dir.mts`), at most once per runner process, in the background.
 *
 * A dir of this user is removed only when no process uses it (an open file or working directory in it, or a mount of
 * it: a container's `/kovo-ipc`) and one of these holds:
 *   - its name records an owner (`ownedDirPrefix`: `<prefix><pid>-<start ticks>-XXXXXX`) that is proven dead;
 *   - it records none (made before owners were recorded) and it is older than every live Kovo process, so whichever
 *     process made it is gone.
 * Never age alone. A Kovo process is a `node` process of this user that runs in, or names, a Kovo checkout; one whose
 * checkout was deleted cannot be judged and counts as one. Outside the initial PID namespace nothing is removed: the
 * host's processes are invisible there, so every owner would look dead.
 */
import { lstat, readdir, readFile, readlink, realpath, stat } from 'node:fs/promises'
import { basename, dirname, isAbsolute, join } from 'node:path'
import { ownerTagDead } from './boot-safe-lock.mts'
import { removeTestSandboxDirAsync } from './fast-test-sandbox-cleanup.mts'

const NAME_PREFIX = 'kovo-'
const OWNER_IN_NAME = /-(\d+-\d+)-[A-Za-z0-9]{6}$/
const INITIAL_PID_NS = 'pid:[4026531836]'
/** `/proc/<pid>/stat` counts start times in USER_HZ, which Linux fixes at 100 per second. */
const MS_PER_TICK = 10
const DELETED = ' (deleted)'

/** The sweep's view of the host (production: the defaults; a test passes a scratch root and a planted `/proc`). */
export interface ShmSweepHost {
  readonly root: string
  readonly proc: string
}
const HOST: ShmSweepHost = { root: '/dev/shm', proc: '/proc' }

/** `read`'s result, or null when the process exited meanwhile or belongs to someone else. */
async function ofProcess<T>(read: Promise<T>): Promise<T | null> {
  try {
    return await read
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code ?? ''
    if (['ENOENT', 'ESRCH', 'EACCES', 'EPERM', 'EINVAL', 'ENOTDIR', 'ENAMETOOLONG'].includes(code))
      return null
    throw err
  }
}

/** Does `path` lie in a Kovo checkout (or an installed `kovo` package)? `seen` memoizes by directory. */
async function inKovoPackage(path: string, seen: Map<string, boolean>): Promise<boolean> {
  const known = seen.get(path)
  if (known !== undefined) return known
  let found = false
  try {
    found = /"name"\s*:\s*"kovo"/.test(await readFile(join(path, 'package.json'), 'utf8'))
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code ?? ''
    if (!['ENOENT', 'ENOTDIR', 'EACCES', 'ENAMETOOLONG'].includes(code)) throw err
  }
  const parent = dirname(path)
  if (!found && parent !== path) found = await inKovoPackage(parent, seen)
  seen.set(path, found)
  return found
}

/** Is the process at `dir` (`/proc/<pid>`, one of this user's) a Kovo process? */
async function isKovoProcess(dir: string, seen: Map<string, boolean>): Promise<boolean> {
  const exe = await ofProcess(readlink(join(dir, 'exe')))
  if (exe === null || basename(exe.replace(DELETED, '')) !== 'node') return false
  const cwd = await ofProcess(readlink(join(dir, 'cwd')))
  if (cwd === null || cwd.endsWith(DELETED) || (await inKovoPackage(cwd, seen))) return true
  const args = ((await ofProcess(readFile(join(dir, 'cmdline'), 'utf8'))) ?? '')
    .split('\0')
    .slice(1)
  for (const arg of args) {
    if (isAbsolute(arg) && (await ofProcess(stat(arg))) === null) return true
    // Also the paths inside `--import=file:///…` and `-e "import('/…')"`.
    for (const path of arg.match(/\/[^\s'"`()]+/g) ?? [])
      if (await inKovoPackage(path.replace(/^\/{2,}/, '/'), seen)) return true
  }
  return false
}

/** What the live processes say: the names under `root` in use, and when the oldest Kovo process started. */
async function liveUse(host: ShmSweepHost): Promise<{ used: Set<string>; oldestKovoMs: number }> {
  const bootSec = /^btime (\d+)$/m.exec(await readFile(join(host.proc, 'stat'), 'utf8'))?.[1]
  if (bootSec === undefined) throw new Error(`no btime in ${host.proc}/stat`)
  const used = new Set<string>()
  const seen = new Map<string, boolean>()
  let oldestKovoMs = Number.POSITIVE_INFINITY
  for (const pid of (await readdir(host.proc)).filter(name => /^\d+$/.test(name))) {
    const dir = join(host.proc, pid)
    const fds = (await ofProcess(readdir(join(dir, 'fd')))) ?? []
    for (const link of ['cwd', ...fds.map(fd => join('fd', fd))]) {
      const target = await ofProcess(readlink(join(dir, link)))
      if (target?.startsWith(`${host.root}/`))
        used.add(target.slice(host.root.length + 1).split('/')[0]!)
    }
    // A bind mount names its source relative to the tmpfs, so any mount path naming the dir counts.
    const mounts = (await ofProcess(readFile(join(dir, 'mountinfo'), 'utf8'))) ?? ''
    for (const [, name] of mounts.matchAll(/\/(kovo-[^/\s]+)/g)) used.add(name!)
    if (
      (await ofProcess(stat(dir)))?.uid !== process.getuid?.() ||
      !(await isKovoProcess(dir, seen))
    )
      continue
    const line = await ofProcess(readFile(join(dir, 'stat'), 'utf8'))
    if (line === null) continue
    const ticks = Number(line.slice(line.lastIndexOf(')') + 2).split(' ')[19])
    if (!Number.isFinite(ticks)) throw new Error(`no start time in ${dir}/stat`)
    oldestKovoMs = Math.min(oldestKovoMs, Number(bootSec) * 1000 + ticks * MS_PER_TICK)
  }
  return { used, oldestKovoMs }
}

/** Remove the dead `kovo*` dirs of `/dev/shm` (rules: module header). Never rejects: a failure is one stderr line. */
export async function sweepDeadShmDirs(at: ShmSweepHost = HOST): Promise<void> {
  try {
    if ((await ofProcess(readlink('/proc/self/ns/pid'))) !== INITIAL_PID_NS) return
    const root = await ofProcess(realpath(at.root))
    if (root === null) return
    const host = { ...at, root }
    const dead: { name: string; bornMs: number | null }[] = []
    for (const entry of await readdir(root, { withFileTypes: true })) {
      if (!entry.isDirectory() || !entry.name.startsWith(NAME_PREFIX)) continue
      const info = await ofProcess(lstat(join(root, entry.name)))
      if (info === null || info.uid !== process.getuid?.()) continue
      const tag = OWNER_IN_NAME.exec(entry.name)?.[1]
      if (tag === undefined) dead.push({ name: entry.name, bornMs: info.birthtimeMs })
      else if (ownerTagDead(tag)) dead.push({ name: entry.name, bornMs: null })
    }
    if (dead.length === 0) return
    // Read after the listing: a process that made one of these dirs is seen here, or it is gone.
    const { used, oldestKovoMs } = await liveUse(host)
    for (const { name, bornMs } of dead)
      if (!used.has(name) && (bornMs === null || (bornMs > 0 && bornMs < oldestKovoMs)))
        await removeTestSandboxDirAsync(join(root, name))
  } catch (err) {
    process.stderr.write(`SHM_DIR_SWEEP_FAILED root=${at.root} reason=${String(err)}\n`)
  }
}
