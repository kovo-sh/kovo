/**
 * Deterministic stale-lock reclaim race for the lock primitives in scripts/ (file-lock.mts and its callers).
 *
 * The parent (contender A) acquires the lock in-process with two `node:fs` hooks (`syncBuiltinESMExports`):
 *   1. when A first reads the stale lock text `staleText`, contender B is spawned (a real process running the real
 *      primitive) and A pauses until B has replaced the lock or `PAUSE_MS` after B started;
 *   2. the first time A then renames or removes the lock path, contender C is spawned at that instant and A pauses
 *      until C has published a lock or finished.
 * B holds its lock until C finished its attempt (or a short grace when no C was spawned), so any reclaim that lets
 * C win while B holds is recorded as a violation (two contenders inside the critical section at once). Each contender
 * records its outcome.
 */
import { spawnSync } from 'node:child_process'
import fs from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
import { join } from 'node:path'
import type { TestContext } from 'node:test'
import { spawnDisposable } from './disposable.ts'

const PAUSE_MS = 300
const WAIT_CAP_MS = 4000
const sleep = (ms: number) => void Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms)

/** A pid that is certainly dead (a child that already exited). */
export function deadPid(): number {
  const r = spawnSync(process.execPath, ['-e', ''])
  if (typeof r.pid !== 'number') throw new Error('no pid for dead-pid probe')
  return r.pid
}

/** Shared critical-section body (child source and parent): `inside` is an O_EXCL marker of the current holder. */
const CRITICAL_SRC = `
const raceSleep = ms => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms)
function critical(dir, name) {
  const inside = join(dir, 'inside')
  let owned = true
  try { writeFileSync(inside, name, { flag: 'wx' }) } catch { owned = false; appendFileSync(join(dir, 'violations'), name + '\\n') }
  const until = Date.now() + ${WAIT_CAP_MS}
  const entered = Date.now()
  // A buggy reclaim spawns C within milliseconds of B entering; with no C by ${PAUSE_MS}ms, B lets A proceed.
  const released = () =>
    existsSync(join(dir, 'finished-C')) || (!existsSync(join(dir, 'spawned-C')) && Date.now() - entered > ${PAUSE_MS})
  if (name === 'B') while (!released() && Date.now() < until) raceSleep(5)
  else raceSleep(30)
  if (owned) rmSync(inside, { force: true })
}
`

function childSource(body: string): string {
  return `import { appendFileSync, existsSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
${CRITICAL_SRC}
const [dir, name] = process.argv.slice(-2)
let outcome = 'unset'
try {
  writeFileSync(join(dir, 'started-' + name), '')
  outcome = await (async () => { ${body} })()
} catch (err) {
  outcome = 'error: ' + (err?.message ?? err)
} finally {
  writeFileSync(join(dir, 'outcome-' + name), String(outcome))
  writeFileSync(join(dir, 'finished-' + name), '')
}
`
}

// Parent-side twin of CRITICAL_SRC.
function parentCritical(dir: string): void {
  const inside = join(dir, 'inside')
  let owned = true
  try {
    fs.writeFileSync(inside, 'A', { flag: 'wx' })
  } catch {
    owned = false
    fs.appendFileSync(join(dir, 'violations'), 'A\n')
  }
  sleep(30)
  if (owned) fs.rmSync(inside, { force: true })
}

export interface ReclaimRace {
  /** Scratch dir for markers (the lock may live elsewhere). */
  readonly dir: string
  /** The lock file path contended for. */
  readonly lock: string
  /** The stale lock text the parent must judge stale (already written to `lock`). */
  readonly staleText: string
  /**
   * Child body (async fn body; `critical(dir, name)` runs the critical section, `dir`/`name` in scope): acquire,
   * call critical while held, release, and `return` an outcome string ('held' / 'busy' / ...).
   */
  readonly childBody: string
  /** Parent acquire: run `critical()` while holding; returns the parent's outcome. */
  readonly parentAcquire: (critical: () => void) => string
}

export interface ReclaimRaceResult {
  readonly violations: string[]
  readonly outcomes: Record<string, string>
  /** Whether hook 2 fired (the parent emptied the lock path while reclaiming). */
  readonly emptied: boolean
}

function readText(path: string, read: typeof fs.readFileSync): string | null {
  try {
    return String(read(path, 'utf8'))
  } catch {
    return null
  }
}

function waitFor(cond: () => boolean): void {
  const until = Date.now() + WAIT_CAP_MS
  while (!cond() && Date.now() < until) sleep(2)
}

export async function runReclaimRace(
  t: TestContext,
  race: ReclaimRace,
): Promise<ReclaimRaceResult> {
  const { dir, lock, staleText } = race
  const src = childSource(race.childBody)
  const children: Promise<unknown>[] = []
  const spawnContender = (name: string) => {
    const c = spawnDisposable(
      t,
      process.execPath,
      ['--input-type=module', '-e', src, '--', dir, name],
      {
        stdio: 'ignore',
      },
    )
    children.push(new Promise(res => c.child.once('exit', res)))
  }
  const orig = { readFileSync: fs.readFileSync, renameSync: fs.renameSync, rmSync: fs.rmSync }
  let phase: 'armed' | 'paused' | 'done' = 'armed'
  let emptied = false
  const startedAt = (name: string) =>
    fs.statSync(join(dir, `started-${name}`), { throwIfNoEntry: false })?.mtimeMs
  const afterEmpty = (path: unknown) => {
    if (phase !== 'paused' || path !== lock) return
    phase = 'done'
    emptied = true
    fs.writeFileSync(join(dir, 'spawned-C'), '')
    spawnContender('C')
    waitFor(() => fs.existsSync(lock) || fs.existsSync(join(dir, 'finished-C')))
  }
  const patched = {
    readFileSync: ((path: fs.PathOrFileDescriptor, ...rest: unknown[]) => {
      const out = (orig.readFileSync as (...a: unknown[]) => unknown)(path, ...rest)
      if (phase === 'armed' && path === lock && String(out) === staleText) {
        phase = 'paused'
        spawnContender('B')
        waitFor(() => {
          const now = readText(lock, orig.readFileSync)
          if (now !== null && now !== staleText) return true
          const b = startedAt('B')
          return b !== undefined && Date.now() - b > PAUSE_MS
        })
      }
      return out
    }) as typeof fs.readFileSync,
    renameSync: ((from: fs.PathLike, to: fs.PathLike) => {
      orig.renameSync(from, to)
      afterEmpty(from)
    }) as typeof fs.renameSync,
    rmSync: ((path: fs.PathLike, opts?: fs.RmOptions) => {
      orig.rmSync(path, opts)
      afterEmpty(path)
    }) as typeof fs.rmSync,
  }
  Object.assign(fs, patched)
  syncBuiltinESMExports()
  let parent: string
  try {
    parent = race.parentAcquire(() => parentCritical(dir))
  } catch (err) {
    parent = `error: ${(err as Error).message}`
  } finally {
    Object.assign(fs, orig)
    syncBuiltinESMExports()
  }
  await Promise.all(children)
  const outcomes: Record<string, string> = { A: parent }
  for (const name of ['B', 'C']) {
    const text = readText(join(dir, `outcome-${name}`), fs.readFileSync)
    if (text !== null) outcomes[name] = text
  }
  const violations = (readText(join(dir, 'violations'), fs.readFileSync) ?? '')
    .split('\n')
    .filter(Boolean)
  return { violations, outcomes, emptied }
}
