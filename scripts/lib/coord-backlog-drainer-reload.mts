/**
 * Self-reload of the coord-backlog drainer daemon (moved verbatim from `scripts/coord-backlog-drainer.mts`): before
 * every tick a lock-holder daemon compares its loaded code (the entry script plus every
 * `scripts/lib/coord-backlog-drainer*.mts` module) with the main ref and hands the lock to a successor once the
 * checkout holds main's newer drainer code.
 */
import { spawn, spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { readdirSync, readFileSync, watch } from 'node:fs'
import { dirname, join } from 'node:path'
import { childVerdict, closeExit, foldInfraVerdict } from './merge-infra-verdict.mts'
import type { ChildExit, InfraVerdict } from './merge-infra-verdict.mts'

const REPO_DIR = dirname(dirname(import.meta.dirname))
const DRAINER_ENTRY = 'scripts/coord-backlog-drainer.mts'
const DRAINER_LIB = 'scripts/lib'
/** The drainer's own code: this entry script plus every `scripts/lib/coord-backlog-drainer*.mts` module. */
const isDrainerCode = (path: string) =>
  path === DRAINER_ENTRY ||
  (path.startsWith(`${DRAINER_LIB}/coord-backlog-drainer`) && path.endsWith('.mts'))
/** Blob ids of the drainer code (`<blob> <path>` rows, sorted) and their short digest for the log line. */
export type CodeFingerprint = { readonly id: string; readonly blobs: string }
/** One pre-tick comparison of the loaded drainer code with the main ref and the checkout. */
type ReloadCheck =
  | { readonly kind: 'current' }
  | { readonly kind: 'reload'; readonly from: CodeFingerprint; readonly to: CodeFingerprint }
  | { readonly kind: 'held'; readonly key: string; readonly detail: string }
/** A successor started on reloaded code: it published its PID (it holds the lock), or it ended first. */
type Successor =
  | { readonly kind: 'ready'; readonly pid: number }
  | { readonly kind: 'ended'; readonly detail: string; readonly stopping: boolean }

/** `git -C <repo> …` stdout: a spawn failure, signal or non-zero exit is inconclusive (detail names git's stderr). */
function gitText(args: readonly string[]): InfraVerdict<string> {
  const run = spawnSync('git', ['-C', REPO_DIR, ...args], { encoding: 'utf8', maxBuffer: Infinity })
  const exit: ChildExit = run.error
    ? { kind: 'spawn_error', message: run.error.message }
    : closeExit(run.status, run.signal, '')
  const read = childVerdict(exit, `git ${args.join(' ')}`, code => (code === 0 ? run.stdout : null))
  return read.kind === 'inconclusive' && run.stderr?.trim()
    ? { ...read, detail: `${read.detail}: ${run.stderr.trim()}` }
    : read
}

function fingerprint(rows: readonly string[]): CodeFingerprint {
  const blobs = [...rows].sort().join('\n')
  return { id: createHash('sha1').update(blobs).digest('hex').slice(0, 12), blobs }
}

/** The drainer code in the checkout now (what a successor would load). */
function diskCode(): InfraVerdict<CodeFingerprint> {
  const lib = readdirSync(join(REPO_DIR, DRAINER_LIB)).map(name => `${DRAINER_LIB}/${name}`)
  const paths = [DRAINER_ENTRY, ...lib.filter(isDrainerCode)]
  const read = gitText(['hash-object', '--', ...paths])
  if (read.kind === 'inconclusive') return read
  const blobs = read.value.trim().split('\n')
  if (blobs.length !== paths.length)
    throw new Error(`git hash-object named ${blobs.length} blobs for ${paths.length} drainer files`)
  return { kind: 'conclusive', value: fingerprint(paths.map((path, i) => `${blobs[i]} ${path}`)) }
}

/** The drainer code this process loaded (read at startup): unreadable fails the daemon before its first tick. */
export function loadedCode(): CodeFingerprint {
  return foldInfraVerdict(diskCode(), {
    conclusive: code => code,
    inconclusive: (_fault, detail) => {
      throw new Error(`cannot fingerprint the loaded drainer code: ${detail}`)
    },
  })
}

/** The drainer code committed on `ref` (no fetch: the ref as this checkout last saw it). */
function refCode(ref: string): InfraVerdict<CodeFingerprint> {
  const read = gitText(['ls-tree', '-r', ref, '--', DRAINER_ENTRY, DRAINER_LIB])
  if (read.kind === 'inconclusive') return read
  const rows = read.value.split('\n').flatMap(line => {
    const tab = line.indexOf('\t')
    const path = line.slice(tab + 1)
    return tab >= 0 && isDrainerCode(path) ? [`${line.slice(0, tab).split(' ')[2]} ${path}`] : []
  })
  return { kind: 'conclusive', value: fingerprint(rows) }
}

/**
 * Pre-tick reload check of a daemon that loaded `running`. Reload only once the checkout holds exactly the main ref's
 * drainer code (the merge train fast-forwards the `main` checkout on landing): the drainer never moves the checkout
 * itself. `attempted`: main-ref code a successor already died on, never retried (no reload loop).
 */
export function checkReload(
  running: CodeFingerprint,
  mainRef: string,
  attempted: ReadonlySet<string>,
): ReloadCheck {
  const held = (key: string, detail: string) => ({ kind: 'held', key, detail }) as const
  return foldInfraVerdict(refCode(mainRef), {
    inconclusive: (_fault, detail) =>
      held(`unreadable ${detail}`, `${mainRef} unreadable: ${detail}`),
    conclusive: (upstream): ReloadCheck => {
      if (upstream.blobs === running.blobs) return { kind: 'current' }
      if (attempted.has(upstream.blobs))
        return held(`failed ${upstream.id}`, `${upstream.id} already failed to reload; not retried`)
      return foldInfraVerdict(diskCode(), {
        inconclusive: (_fault, detail) =>
          held(`unreadable ${detail}`, `checkout unreadable: ${detail}`),
        conclusive: (disk): ReloadCheck =>
          disk.blobs === upstream.blobs
            ? { kind: 'reload', from: running, to: upstream }
            : held(
                `behind ${upstream.id} ${disk.id}`,
                `${mainRef} drainer code ${upstream.id} differs from the checkout's ${disk.id}; ` +
                  `still running ${running.id} until the checkout reaches ${mainRef}`,
              ),
      })
    },
  })
}

/**
 * Start the daemon again (same argv) on the checkout's code. Settles `ready` once the successor publishes its PID
 * (it took the lock), else `ended` with how it exited; `stopping` forwards this daemon's stop to the successor.
 */
export function startSuccessor(env: NodeJS.ProcessEnv, pidPath: string, stopping: AbortSignal) {
  const successor = spawn(process.execPath, [...process.execArgv, ...process.argv.slice(1)], {
    cwd: REPO_DIR,
    env,
    stdio: 'inherit',
  })
  return new Promise<Successor>(resolve => {
    let settled = false
    const settle = (result: Successor) => {
      if (settled) return
      settled = true
      watcher.close()
      stopping.removeEventListener('abort', stop)
      resolve(result)
    }
    const ready = () => {
      if (successor.pid === undefined || readOwnPid(pidPath) !== String(successor.pid)) return
      // The successor owns the daemon now: it must not keep this (draining-out) process alive.
      successor.unref()
      settle({ kind: 'ready', pid: successor.pid })
    }
    // A daemon never names a verdict: every exit before `ready` is the failed reload (detail: how it ended).
    const ended = (exit: ChildExit) =>
      settle({
        kind: 'ended',
        detail: foldInfraVerdict(
          childVerdict(exit, 'reloaded drainer', () => null),
          {
            conclusive: () => 'reloaded drainer: ended',
            inconclusive: (_fault, detail) => detail,
          },
        ),
        stopping: stopping.aborted,
      })
    const stop = () => successor.kill('SIGTERM')
    const watcher = watch(dirname(pidPath), ready)
    stopping.addEventListener('abort', stop, { once: true })
    successor.once('error', err => ended({ kind: 'spawn_error', message: err.message }))
    successor.once('exit', (code, signal) => ended(closeExit(code, signal, '')))
    ready()
  })
}

export function readOwnPid(path: string): string | null {
  try {
    return readFileSync(path, 'utf8').trim()
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err
    return null // An operator removed it: nothing of ours to clean up.
  }
}
